"""Docker-free regression tests for the artifact checks (run by CI).

* docker_stop_and_remove: an attack container started with --rm that already
  exited, or that Docker is removing, must count as stopped (Claim 2 race).
* figshare_stream_validate.py: the streamed validation must require the full
  attack x level x run matrix and verify the archive MD5 (Claim 3).
"""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from modules import runners  # noqa: E402

STREAM_SCRIPT = ROOT / "contrib" / "scripts" / "figshare_stream_validate.py"


class StopAndRemoveTests(unittest.TestCase):
    def test_container_already_gone(self):
        with mock.patch.object(runners, "docker_container_id_by_name", return_value=None), \
             mock.patch.object(runners, "docker_rm_force") as rm:
            result = runners.docker_stop_and_remove("attack-x")
        self.assertTrue(result["ok"])
        self.assertTrue(result["already_gone"])
        rm.assert_not_called()

    def test_removal_already_in_progress(self):
        ids = iter(["abc123", "abc123", None])
        with mock.patch.object(runners, "docker_container_id_by_name", side_effect=lambda _n: next(ids)), \
             mock.patch.object(runners, "docker_rm_force", return_value={
                 "ok": False, "returncode": 1,
                 "stderr": "Error response from daemon: removal of container abc123 is already in progress",
             }):
            result = runners.docker_stop_and_remove("attack-x", timeout_s=2, poll_s=0.01)
        self.assertTrue(result["ok"])
        self.assertTrue(result["already_gone"])

    def test_running_container_removed(self):
        with mock.patch.object(runners, "docker_container_id_by_name", return_value="abc123"), \
             mock.patch.object(runners, "docker_rm_force", return_value={"ok": True, "returncode": 0, "stderr": ""}):
            result = runners.docker_stop_and_remove("attack-x")
        self.assertTrue(result["ok"])
        self.assertFalse(result["already_gone"])

    def test_real_error_is_reported(self):
        with mock.patch.object(runners, "docker_container_id_by_name", return_value="abc123"), \
             mock.patch.object(runners, "docker_rm_force", return_value={
                 "ok": False, "returncode": 1, "stderr": "permission denied while trying to connect",
             }):
            result = runners.docker_stop_and_remove("attack-x")
        self.assertFalse(result["ok"])


def _make_archive(path: Path, attacks, levels, runs, skip=()):
    with tarfile.open(path, "w:gz") as tar:
        for attack in attacks:
            for level in levels:
                for run in runs:
                    if (attack, level, run) in skip:
                        continue
                    data = b"frame.number,ip.src,ip.dst\n1,10.0.0.1,10.0.0.2\n"
                    info = tarfile.TarInfo(f"all_5runs_4levels/{attack}/datasets/x-{attack}-{level}-{run}.csv")
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
    return hashlib.md5(path.read_bytes()).hexdigest()


class FigshareStreamTests(unittest.TestCase):
    def _run(self, archive: Path, md5: str, report: Path):
        cmd = [sys.executable, str(STREAM_SCRIPT), "--source", str(archive), "--md5", md5,
               "--report-dir", str(report), "--expected-attacks", "2",
               "--levels", "L0,L1", "--runs", "run01,run02"]
        return subprocess.run(cmd, capture_output=True, text=True)

    def test_complete_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            archive = tmp / "a.tar.gz"
            md5 = _make_archive(archive, ["a1", "a2"], ["L0", "L1"], ["run01", "run02"])
            proc = self._run(archive, md5, tmp / "report")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            lines = proc.stdout.split()
            self.assertEqual(lines[:6], ["2", "8", "8", "0", "0", "yes"])
            manifest = json.loads((tmp / "report" / "manifest.json").read_text())
            self.assertTrue(manifest["observed"]["archive_md5_ok"])

    def test_missing_combo_and_bad_md5(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            archive = tmp / "a.tar.gz"
            _make_archive(archive, ["a1", "a2"], ["L0", "L1"], ["run01", "run02"], skip={("a2", "L1", "run02")})
            proc = self._run(archive, "0" * 32, tmp / "report")
            self.assertEqual(proc.returncode, 3)
            lines = proc.stdout.split()
            self.assertEqual(lines[1], "7")
            self.assertEqual(lines[4], "1")
            self.assertEqual(lines[5], "md5-mismatch")


if __name__ == "__main__":
    unittest.main()
