# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller specification for standalone NullPDF binaries (Windows & Linux)."""

from pathlib import Path
from PyInstaller.utils.hooks import collect_all, collect_data_files, collect_dynamic_libs, collect_submodules

root = Path(SPECPATH)

datas = [
    (str(root / "rules"), "rules"),
    (str(root / "assets" / "ui.html"), "assets"),
]
binaries = []
hiddenimports = [
    "uvicorn.logging",
    "uvicorn.loops",
    "uvicorn.loops.auto",
    "uvicorn.protocols",
    "uvicorn.protocols.http",
    "uvicorn.protocols.http.auto",
    "uvicorn.protocols.websockets",
    "uvicorn.protocols.websockets.auto",
    "uvicorn.lifespan",
    "uvicorn.lifespan.on",
    "nullpdf.rules_engine",
    "nullpdf.detectors",
    "nullpdf.redactor",
    "nullpdf.sanitizer",
    "nullpdf.verifier",
    "nullpdf.ui_server",
]

for pkg in ("pypdfium2", "pypdfium2_raw"):
    try:
        p_datas, p_bins, p_hidden = collect_all(pkg)
        datas += p_datas
        binaries += p_bins
        hiddenimports += p_hidden
    except Exception:
        pass

try:
    binaries += collect_dynamic_libs("pikepdf")
    datas += collect_data_files("pikepdf")
except Exception:
    pass

try:
    hiddenimports += collect_submodules("pdfplumber")
    hiddenimports += collect_submodules("pdfminer")
except Exception:
    pass

a = Analysis(
    [str(root / "src" / "nullpdf" / "__main__.py")],
    pathex=[str(root / "src")],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib", "numpy", "scipy", "pandas", "fitz", "pymupdf"],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="nullpdf",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
