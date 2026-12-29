"""Adversarial TDD test suite attempting to break NullPDF redaction."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pdfplumber
import pikepdf
import pytest

from tests.fixtures_gen import (
    MAILTO_SECRET,
    META_SECRET_AUTHOR,
    META_SECRET_EMAIL,
    ROTATED_CUIT,
    ROTATED_EMAIL,
    ROTATED_SECRET,
    SPLIT_EMAIL_FULL,
    SPLIT_EMAIL_PART1,
    SPLIT_EMAIL_PART2,
    SPLIT_FRAG_FULL,
    SYNTHETIC_CARD_FMT,
    SYNTHETIC_CARD_RAW,
    SYNTHETIC_CUIT,
    SYNTHETIC_CUIT_RAW,
    SYNTHETIC_DNI,
    SYNTHETIC_EMAIL,
    SYNTHETIC_PHONE,
    generate_all_fixtures,
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _attacker_scan_all_layers(pdf_path: Path, secrets: list[str]) -> list[str]:
    """Independent attacker helper: hunts for secrets in text, structure, streams, and raw bytes."""
    found: list[str] = []

    # 1. Logical text via pdfplumber
    with pdfplumber.open(pdf_path) as pdf:
        for i, page in enumerate(pdf.pages, start=1):
            text = page.extract_text() or ""
            collapsed = "".join(text.split()).lower()
            for secret in secrets:
                s_low = secret.lower()
                s_col = "".join(secret.split()).lower()
                if s_low in text.lower() or (len(s_col) >= 4 and s_col in collapsed):
                    found.append(f"text:page{i}:{secret}")

    # 2. PDF structure & decompressed indirect objects via pikepdf
    with pikepdf.open(pdf_path) as pdf:
        # docinfo
        for k, v in pdf.docinfo.items():
            val_str = str(v)
            for secret in secrets:
                if secret.lower() in val_str.lower():
                    found.append(f"docinfo:{k}:{secret}")

        # all indirect objects / streams
        for obj in pdf.objects:
            if isinstance(obj, pikepdf.Stream):
                try:
                    data = obj.read_bytes()
                except Exception:
                    data = obj.read_raw_bytes()
                for secret in secrets:
                    for enc in ("utf-8", "utf-16-be", "latin-1"):
                        needle = secret.encode(enc)
                        if needle.lower() in data.lower():
                            found.append(f"stream:{enc}:{secret}")
            else:
                text_repr = str(obj)
                for secret in secrets:
                    if secret.lower() in text_repr.lower():
                        found.append(f"obj:{secret}")

    # 3. Raw bytes on disk (catches incremental updates, comments, orphaned objects)
    raw = pdf_path.read_bytes()
    for secret in secrets:
        for enc in ("utf-8", "utf-16-be", "latin-1"):
            if secret.encode(enc).lower() in raw.lower():
                found.append(f"raw:{enc}:{secret}")

    return found


@pytest.fixture(scope="module")
def fixtures(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    return generate_all_fixtures(tmp_path_factory.mktemp("nullpdf_fixtures"))


def _apply_default(src: Path, dst: Path, **kwargs):
    from nullpdf.redactor import apply_redactions

    return apply_redactions(src, dst, **kwargs)


def test_pii_standard_no_leaks_and_anonymous(fixtures: dict[str, Path], tmp_path: Path) -> None:
    src = fixtures["pii_standard"]
    src_hash = _sha256(src)
    dst = tmp_path / "out_01.pdf"

    _apply_default(src, dst)

    assert _sha256(src) == src_hash, "Original PDF must never be modified in-place"
    secrets = [
        SYNTHETIC_EMAIL,
        SYNTHETIC_CARD_RAW,
        SYNTHETIC_CARD_FMT,
        SYNTHETIC_PHONE,
        SYNTHETIC_CUIT,
        SYNTHETIC_CUIT_RAW,
        SYNTHETIC_DNI,
    ]
    leaks = _attacker_scan_all_layers(dst, secrets)
    assert leaks == [], f"Leaks found: {leaks}"

    # Privacy by default: zero NullPDF / ScrubProof fingerprint
    raw_low = dst.read_bytes().lower()
    assert b"nullpdf" not in raw_low
    assert b"scrubproof" not in raw_low


def test_split_email_no_leaks(fixtures: dict[str, Path], tmp_path: Path) -> None:
    src = fixtures["split_email"]
    dst = tmp_path / "out_02.pdf"

    _apply_default(src, dst)

    leaks = _attacker_scan_all_layers(
        dst,
        [SPLIT_EMAIL_FULL, SPLIT_EMAIL_PART1, SPLIT_EMAIL_PART2, SPLIT_FRAG_FULL],
    )
    assert leaks == [], f"Split email leaked: {leaks}"


def test_rotated_90_no_leaks_and_visual_masking(fixtures: dict[str, Path], tmp_path: Path) -> None:
    src = fixtures["rotated_90"]
    dst = tmp_path / "out_03.pdf"

    _apply_default(src, dst, terms=[ROTATED_SECRET])

    leaks = _attacker_scan_all_layers(dst, [ROTATED_EMAIL, ROTATED_CUIT, ROTATED_SECRET])
    assert leaks == [], f"Rotated page leaked: {leaks}"


def test_hidden_mailto_destroyed(fixtures: dict[str, Path], tmp_path: Path) -> None:
    src = fixtures["hidden_mailto"]
    dst = tmp_path / "out_04.pdf"

    _apply_default(src, dst)

    with pikepdf.open(dst) as pdf:
        for page in pdf.pages:
            assert "/Annots" not in page or len(page["/Annots"]) == 0

    leaks = _attacker_scan_all_layers(dst, [MAILTO_SECRET, "mailto:"])
    assert leaks == [], f"Hidden mailto leaked: {leaks}"


def test_metadata_and_xmp_purged(fixtures: dict[str, Path], tmp_path: Path) -> None:
    src = fixtures["metadata_leak"]
    dst = tmp_path / "out_05.pdf"

    _apply_default(src, dst)

    with pikepdf.open(dst) as pdf:
        assert "/Metadata" not in pdf.Root
        for key in ("/Author", "/Title", "/Creator", "/Producer", "/Subject", "/Keywords"):
            assert key not in pdf.docinfo or str(pdf.docinfo[key]).strip() == ""

    leaks = _attacker_scan_all_layers(dst, [META_SECRET_AUTHOR, META_SECRET_EMAIL])
    assert leaks == [], f"Metadata leaked: {leaks}"


def test_five_pages_hybrid_selective_redaction(fixtures: dict[str, Path], tmp_path: Path) -> None:
    src = fixtures["five_pages"]
    dst = tmp_path / "out_06.pdf"

    _apply_default(src, dst)

    leaks = _attacker_scan_all_layers(
        dst,
        [SYNTHETIC_EMAIL, SYNTHETIC_CARD_RAW, SYNTHETIC_CUIT, SYNTHETIC_DNI],
    )
    assert leaks == [], f"Five-page PDF leaked PII: {leaks}"

    with pdfplumber.open(dst) as pdf:
        assert len(pdf.pages) == 5
        # Page 2 must be rasterized (no selectable text layer)
        p2_text = (pdf.pages[1].extract_text() or "").strip()
        assert p2_text == "", f"Page 2 should have no text layer, got: {p2_text!r}"
        # Pages 1, 3, 4, 5 MUST remain vectorial with selectable text
        for pno in (1, 3, 4, 5):
            text = pdf.pages[pno - 1].extract_text() or ""
            assert f"Contenido publico seleccionable de la pagina {pno}." in text, (
                f"Page {pno} lost selectable text: {text!r}"
            )


def test_verifier_detects_unredacted_secret(fixtures: dict[str, Path]) -> None:
    from nullpdf.verifier import verify_pdf

    report = verify_pdf(fixtures["pii_standard"], terms=[SYNTHETIC_EMAIL])
    assert report.passed is False
    assert any(leak.layer == "layer1_text" for leak in report.leaks)

    report_mailto = verify_pdf(fixtures["hidden_mailto"], terms=[MAILTO_SECRET])
    assert report_mailto.passed is False
    assert any(leak.layer == "layer2_structure" for leak in report_mailto.leaks)

    report_meta = verify_pdf(fixtures["metadata_leak"], terms=[META_SECRET_AUTHOR])
    assert report_meta.passed is False
    assert any(
        leak.layer in ("layer2_structure", "layer3_raw_streams")
        for leak in report_meta.leaks
    )
