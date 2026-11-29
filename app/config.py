"""Central configuration for Endpoint Security Check for Windows."""
from __future__ import annotations

import os
import sys
from pathlib import Path

APP_NAME = "Endpoint Security Check for Windows"
APP_ID = "ECITEndpointSecurityCheck"
APP_VERSION = "0.1.0"
PUBLISHER = "ECIT IT Services"
CONTACT_EMAIL = "info@ecit.co.il"
WEBSITE = "https://ecit.co.il"
BRAND_LINE = f"Free tool by ECIT · {CONTACT_EMAIL} · ecit.co.il"
REPORT_TITLE = "Endpoint security report"
EULA_VERSION = "1.0"

# How long the collector may run (seconds). The Windows Update search can be slow.
COLLECT_TIMEOUT = 120
UPDATES_TIMEOUT = 300


def _base() -> Path:
    return Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))


def resource_path(relative: str) -> Path:
    """Path to a bundled resource; works from source and from a PyInstaller build."""
    return _base() / "resources" / relative


def data_dir() -> Path:
    """Per-user writable folder for settings and reports."""
    if sys.platform == "win32":
        root = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    elif sys.platform == "darwin":
        root = Path.home() / "Library" / "Application Support"
    else:
        root = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    path = root / APP_ID
    path.mkdir(parents=True, exist_ok=True)
    return path


def reports_dir() -> Path:
    path = Path.home() / "Documents" / "ECIT Endpoint Reports"
    try:
        path.mkdir(parents=True, exist_ok=True)
    except OSError:
        path = data_dir() / "reports"
        path.mkdir(parents=True, exist_ok=True)
    return path
