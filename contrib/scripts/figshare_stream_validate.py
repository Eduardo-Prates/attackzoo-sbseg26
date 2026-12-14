#!/usr/bin/env python3
"""Validate the published Figshare dataset archive without extracting it.

The Figshare package is a single ``.tar.gz`` (about 16.9 GB compressed, about
225 GB once extracted, all dataset CSVs). Extracting it needs ~260 GB of free
disk. This script reads the archive as a stream instead:

* the source is either a local archive or the Figshare download URL (then
  nothing is written to disk besides the manifest);
* the MD5 of the compressed stream is computed on the fly and compared with
  the checksum Figshare publishes;
* every ``<attack>/datasets/<attack>-L<n>-run<NN>.csv`` member is counted and
  its first line (CSV header) is read; the rest of the member is skipped;
* optionally, the CSVs of one attack are extracted as a small sample.

It writes the same manifest fields as ``run_claim3.sh`` and prints the seven
metric lines that ``run_claim3.sh`` reads (attacks, dataset CSVs, readable
headers, raw PCAPs, missing combos, reports, manifest path).

Disk needed: ~0 when streaming from the URL; the archive size (~17 GB) when
reading a local copy; plus the optional sample.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import sys
import tarfile
import time
import urllib.request
from pathlib import Path
from typing import BinaryIO, Dict, List, Optional, Set, Tuple

FILENAME_RE = re.compile(r"-(L[0-3])-(run[0-9]{2})\.csv$")
CHUNK = 1024 * 1024


class HashingReader:
    """File-like wrapper that hashes and counts every byte read."""

    def __init__(self, raw: BinaryIO, total: int = 0) -> None:
        self.raw = raw
        self.md5 = hashlib.md5()
        self.read_bytes = 0
        self.total = total
        self._last_report = 0.0

    def read(self, size: int = -1) -> bytes:
        data = self.raw.read(size)
        if data:
            self.md5.update(data)
            self.read_bytes += len(data)
            self._progress()
        return data

    def drain(self) -> None:
        while self.read(CHUNK):
            pass

    def _progress(self) -> None:
        now = time.monotonic()
        if now - self._last_report < 30:
            return
        self._last_report = now
        done_gb = self.read_bytes / 1e9
        if self.total:
            pct = 100.0 * self.read_bytes / self.total
            print(f"[INFO] Read {done_gb:.1f} / {self.total / 1e9:.1f} GB ({pct:.0f}%)", file=sys.stderr)
        else:
            print(f"[INFO] Read {done_gb:.1f} GB", file=sys.stderr)


def dataset_member(name: str) -> Optional[Tuple[str, str]]:
    """Return (attack_id, file_name) for ``.../<attack>/datasets/<file>.csv``."""
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if len(parts) < 3 or parts[-2] != "datasets" or not parts[-1].endswith(".csv"):
        return None
    return parts[-3], parts[-1]


def open_source(source: str) -> Tuple[BinaryIO, int]:
    if re.match(r"^https?://", source):
        request = urllib.request.Request(source, headers={"User-Agent": "attackzoo-artifact-check"})
        response = urllib.request.urlopen(request, timeout=120)
        total = int(response.headers.get("Content-Length") or 0)
        return response, total
    path = Path(source)
    return path.open("rb"), path.stat().st_size


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source", required=True, help="Local .tar.gz path or Figshare download URL.")
    parser.add_argument("--md5", default="", help="Expected MD5 of the compressed archive.")
    parser.add_argument("--report-dir", required=True)
    parser.add_argument("--expected-attacks", type=int, default=60)
    parser.add_argument("--levels", default="L0,L1,L2,L3")
    parser.add_argument("--runs", default="run01,run02,run03,run04,run05")
    parser.add_argument("--sample-attack", default="", help="Extract this attack's CSVs as a sample.")
    parser.add_argument("--sample-dir", default="downloads/figshare/sample")
    args = parser.parse_args()

    levels = tuple(x for x in args.levels.split(",") if x)
    runs = tuple(x for x in args.runs.split(",") if x)
    expected_pairs = {(lv, rn) for lv in levels for rn in runs}
    expected_datasets = args.expected_attacks * len(expected_pairs)

    raw, total = open_source(args.source)
    reader = HashingReader(raw, total)
    started = time.monotonic()

    by_attack: Dict[str, Set[Tuple[str, str]]] = {}
    dataset_count = 0
    readable_headers = 0
    pcap_count = 0
    csv_bytes = 0
    bad_names: List[str] = []
    unreadable: List[str] = []
    sample_files: List[str] = []
    sample_dir = Path(args.sample_dir)

    with tarfile.open(fileobj=reader, mode="r|gz") as archive:
        for member in archive:
            if not member.isfile():
                continue
            if member.name.endswith(".pcap") or member.name.endswith(".pcapng"):
                pcap_count += 1
                continue
            info = dataset_member(member.name)
            if info is None:
                continue
            attack_id, file_name = info
            dataset_count += 1
            csv_bytes += member.size
            combos = by_attack.setdefault(attack_id, set())
            match = FILENAME_RE.search(file_name)
            if match:
                combos.add((match.group(1), match.group(2)))
            else:
                bad_names.append(member.name)

            handle = archive.extractfile(member)
            header = b""
            if handle is not None:
                if args.sample_attack and attack_id == args.sample_attack:
                    target = sample_dir / attack_id / "datasets" / file_name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with target.open("wb") as out:
                        first = True
                        while True:
                            chunk = handle.read(CHUNK)
                            if not chunk:
                                break
                            if first:
                                header = chunk.split(b"\n", 1)[0]
                                first = False
                            out.write(chunk)
                    sample_files.append(str(target))
                else:
                    header = handle.readline()
            header_text = header.decode("utf-8", errors="replace").strip()
            if header_text and "," in header_text:
                readable_headers += 1
            else:
                unreadable.append(member.name)
        # Read the tar/gzip trailer so the MD5 covers the whole file.
        reader.drain()

    observed_md5 = reader.md5.hexdigest()
    md5_ok = (not args.md5) or observed_md5.lower() == args.md5.lower()

    missing_by_attack = {
        attack: [f"{lv}-{rn}" for lv, rn in sorted(expected_pairs - combos)]
        for attack, combos in sorted(by_attack.items())
        if expected_pairs - combos
    }
    missing_combo_count = sum(len(v) for v in missing_by_attack.values())
    missing_combo_count += max(0, args.expected_attacks - len(by_attack)) * len(expected_pairs)

    manifest = {
        "generated_at_utc": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        "mode": "figshare-stream",
        "source": args.source,
        "expected": {
            "attacks": args.expected_attacks,
            "dataset_csvs": expected_datasets,
            "levels": levels,
            "runs": runs,
            "raw_pcaps_required": False,
            "archive_md5": args.md5,
        },
        "observed": {
            "archive_bytes": reader.read_bytes,
            "archive_md5": observed_md5,
            "archive_md5_ok": md5_ok,
            "attack_dirs": len(by_attack),
            "dataset_csvs": dataset_count,
            "dataset_csv_bytes_uncompressed": csv_bytes,
            "readable_csv_headers": readable_headers,
            "raw_pcaps": pcap_count,
            "missing_level_run_combos": missing_combo_count,
            "bad_dataset_filenames": len(bad_names),
            "empty_or_unreadable_csvs": len(unreadable),
            "elapsed_s": round(time.monotonic() - started, 1),
        },
        "attack_ids": sorted(by_attack),
        "missing_by_attack": missing_by_attack,
        "bad_dataset_filenames_sample": bad_names[:20],
        "empty_or_unreadable_csvs_sample": unreadable[:20],
        "sample_attack": args.sample_attack or None,
        "sample_files": sample_files,
    }

    report_dir = Path(args.report_dir)
    report_dir.mkdir(parents=True, exist_ok=True)
    manifest_path = report_dir / "manifest.json"
    with manifest_path.open("w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2, sort_keys=True)
        handle.write("\n")

    if not md5_ok:
        print(f"[ERROR] MD5 mismatch: expected {args.md5}, got {observed_md5}", file=sys.stderr)

    print(len(by_attack))
    print(dataset_count)
    print(readable_headers)
    print(pcap_count)
    print(missing_combo_count)
    print("yes" if md5_ok else "md5-mismatch")
    print(manifest_path)
    return 0 if md5_ok else 3


if __name__ == "__main__":
    sys.exit(main())
