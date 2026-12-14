import json
import subprocess
from typing import Any, Dict, List, Optional, Tuple

def _run(cmd: List[str]) -> Tuple[int, str, str]:
    """
    Run a command.

    :param cmd: Intended command.
    :type cmd: List[str]
    :return: Return code, stdout, and stderr.
    :rtype: Tuple[int, str, str]
    """
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p.returncode, (p.stdout or "").strip(), (p.stderr or "").strip()

def docker_available() -> bool:
    """
    Check whether Docker is available.

    :return: True when Docker is available, otherwise false.
    :rtype: bool
    """
    rc, _, _ = _run(["docker", "version"])
    return rc == 0

def docker_container_id_by_name(name: str) -> Optional[str]:
    """
    Use an exact ^name$ regex to identify a container.

    :param name: Container name.
    :type name: str
    :return: Matching container ID, if found.
    :rtype: Optional[str]
    """
    rc, out, _ = _run(["docker", "ps", "-a", "-q", "--filter", f"name=^{name}$"])
    if rc != 0:
        return None
    cid = out.strip()
    return cid or None

def docker_rm_force(name_or_id: str) -> Dict[str, Any]:
    """
    Force-remove a container.

    :param name_or_id: Input name or ID.
    :type name_or_id: str
    :return: Command execution details.
    :rtype: Dict[str, Any]
    """
    rc, out, err = _run(["docker", "rm", "-f", name_or_id])
    return {
        "ok": rc == 0,
        "cmd": ["docker", "rm", "-f", name_or_id],
        "stdout": out,
        "stderr": err,
        "returncode": rc,
    }

_ALREADY_GONE_MARKERS = (
    "no such container",
    "already in progress",
    "is not running",
)


def docker_stop_and_remove(name: str, timeout_s: float = 15.0, poll_s: float = 0.5) -> Dict[str, Any]:
    """
    Stop and remove a container, tolerating containers that already exited.

    Attack containers run with ``--rm``. When the attack finishes on its own
    (for example after ``duration_s``), Docker starts removing the container
    while the CLI is also calling ``docker rm -f``; Docker then answers
    "removal of container ... is already in progress". That is a successful
    stop, not an error. This helper treats a missing container, or one that
    Docker is already removing, as stopped once it disappears.

    :param name: Container name.
    :type name: str
    :param timeout_s: Seconds to wait for an in-progress removal to finish.
    :type timeout_s: float
    :param poll_s: Polling interval in seconds.
    :type poll_s: float
    :return: Command execution details plus ``already_gone``.
    :rtype: Dict[str, Any]
    """
    import time

    if docker_container_id_by_name(name) is None:
        return {"ok": True, "already_gone": True, "cmd": [], "stdout": "", "stderr": "", "returncode": 0}

    result = docker_rm_force(name)
    if result.get("ok"):
        result["already_gone"] = False
        return result

    stderr = (result.get("stderr") or "").lower()
    if not any(marker in stderr for marker in _ALREADY_GONE_MARKERS):
        result["already_gone"] = False
        return result

    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if docker_container_id_by_name(name) is None:
            result.update({"ok": True, "already_gone": True})
            return result
        time.sleep(poll_s)

    result["already_gone"] = False
    return result

def docker_inspect(name_or_id: str) -> Optional[dict]:
    """
    Inspect a container.

    :param name_or_id: Input name or ID.
    :type name_or_id: str
    :return: Docker inspect payload, if available.
    :rtype: Dict[str, Any]
    """
    rc, out, _ = _run(["docker", "inspect", name_or_id])
    if rc != 0 or not out:
        return None
    try:
        data = json.loads(out)
        return data[0] if data else None
    except Exception:
        return None

def docker_container_status(name: str) -> Dict[str, Any]:
    """
    Get container status.

    :param name_or_id: Input name or ID.
    :type name_or_id: str
    :return: Status details.
    :rtype: Dict[str, Any]
    """
    cid = docker_container_id_by_name(name)
    if not cid:
        return {"exists": False, "name": name, "id": None, "status": "not_found"}

    inspected = docker_inspect(cid)
    if not inspected:
        return {"exists": True, "name": name, "id": cid[:12], "status": "unknown"}

    state = inspected.get("State") or {}
    status = (state.get("Status") or "unknown").lower()
    return {"exists": True, "name": name, "id": cid[:12], "status": status}

def docker_logs(name_or_id: str, tail: int = 200) -> Dict[str, Any]:
    """Fetch recent logs from a Docker container for CLI inspection."""
    rc, out, err = _run(["docker", "logs", "--tail", str(tail), name_or_id])
    return {
        "ok": rc == 0,
        "cmd": ["docker", "logs", "--tail", str(tail), name_or_id],
        "stdout": out,
        "stderr": err,
        "returncode": rc,
    }

def docker_run_detached(
    *,
    image: str,
    name: str,
    args: List[str],
    env: Optional[Dict[str, str]] = None,
    network: Optional[str] = None,
    remove_if_exists: bool = True,
) -> Dict[str, Any]:
    """
    Run a container in detached mode.

    :param image: Image name.
    :type image: str
    :param name: Container name.
    :type name: str
    :param args: Associated parameters.
    :type args: List[str]
    :param env: Environment variables to inject into the container, for example {"RATE": "500"}.
    :type env: Dict[str, str], optional
    :param remove_if_exists: Remove an existing container with the same name, defaults to true.
    :type remove_if_exists: bool, optional
    :return: Command execution details.
    :rtype: Dict[str, Any]
    """

    if remove_if_exists:
        existing = docker_container_id_by_name(name)
        if existing:
            docker_rm_force(existing)

    env_flags: List[str] = []
    for k, v in (env or {}).items():
        env_flags += ["-e", f"{k}={v}"]

    network_flags = ["--network", network] if network else []

    cmd = ["docker", "run", "--rm", "-d", "--name", name, *network_flags, *env_flags, image, *args]
    rc, out, err = _run(cmd)
    ok = (rc == 0)

    return {
        "ok": ok,
        "cmd": cmd,
        "container_id": out.strip() if ok else None,
        "stdout": out,
        "stderr": err,
        "returncode": rc,
    }
