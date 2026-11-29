"""Runs the read-only PowerShell collector and returns its JSON facts."""
from __future__ import annotations

import json
import subprocess
import sys

from .config import COLLECT_TIMEOUT, UPDATES_TIMEOUT, resource_path


class CollectError(Exception):
    def __init__(self, msg: str):
        super().__init__(msg)
        self.friendly = msg


def _powershell() -> str:
    import os
    root = os.environ.get("SystemRoot", r"C:\Windows")
    exe = os.path.join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    return exe if os.path.exists(exe) else "powershell.exe"


def collect(include_updates: bool = False) -> dict:
    """Return the raw facts dict. Raises CollectError if PowerShell can't run at all."""
    if sys.platform != "win32":
        raise CollectError("This tool checks Windows computers. Run it on the Windows PC you want to check.")
    script = str(resource_path("collect.ps1"))
    args = [_powershell(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script]
    if include_updates:
        args.append("-Updates")
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(args, capture_output=True, timeout=UPDATES_TIMEOUT if include_updates else COLLECT_TIMEOUT,
                              creationflags=flags)
    except subprocess.TimeoutExpired:
        raise CollectError("The check took too long. Try again without the Windows Update search.")
    except OSError as e:
        raise CollectError(f"Could not start Windows PowerShell: {e}")
    return parse_output(proc.stdout, proc.stderr)


def parse_output(stdout: bytes, stderr: bytes = b"") -> dict:
    text = _decode(stdout).strip()
    start = text.find("{")
    if start < 0:
        err = _decode(stderr).strip()[:400]
        raise CollectError("The check returned no results." + (f" PowerShell said: {err}" if err else ""))
    try:
        return json.loads(text[start:])
    except ValueError as e:
        raise CollectError(f"Could not read the check results ({e}).")


def _decode(data: bytes) -> str:
    for enc in ("utf-8", "cp1252", "cp1255"):
        try:
            return data.decode(enc)
        except (UnicodeDecodeError, AttributeError):
            continue
    return data.decode("utf-8", errors="replace")
