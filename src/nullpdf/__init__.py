"""NullPDF: destructive and forensically verifiable offline PDF redactor."""

from __future__ import annotations

import sys
from pathlib import Path

__version__ = "1.0.0"
__app_name__ = "NullPDF"


class EncryptedPDFError(RuntimeError):
    """Raised when a PDF requires a user password to open."""


def get_resource_path(relative_path: str) -> Path:
    """Resolve bundled resource paths for source, wheel, and PyInstaller builds."""
    # 1. PyInstaller frozen bundle
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidate = Path(meipass) / relative_path
        if candidate.exists():
            return candidate

    # 2. Installed wheel bundled resources
    pkg_dir = Path(__file__).resolve().parent
    bundled = pkg_dir / "_bundled" / relative_path
    if bundled.exists():
        return bundled

    # 3. Source tree root (src/nullpdf/../../<relative_path>)
    repo_root = pkg_dir.parent.parent
    candidate = repo_root / relative_path
    if candidate.exists():
        return candidate

    return candidate
