"""Allow running NullPDF via `python -m nullpdf` or as a PyInstaller entrypoint."""

from nullpdf.cli import app

if __name__ == "__main__":
    app()
