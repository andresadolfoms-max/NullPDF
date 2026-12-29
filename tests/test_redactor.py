"""Tests for hybrid selective redaction, ink-saver mode, rotation masking, attestation, and Ed25519 receipts."""

from __future__ import annotations

import json
from pathlib import Path

import pdfplumber
import pikepdf
import pypdfium2 as pdfium
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from PIL import ImageChops

from nullpdf.detectors import scan_pdf
from nullpdf.redactor import apply_redactions, render_page_image
from nullpdf.verifier import verify_pdf
from tests.fixtures_gen import (
    ROTATED_CUIT,
    ROTATED_EMAIL,
    ROTATED_SECRET,
    SYNTHETIC_EMAIL,
    generate_all_fixtures,
)


@pytest.fixture(scope="module")
def fixtures(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    return generate_all_fixtures(tmp_path_factory.mktemp("red_fixtures"))


def _generate_ed25519_pair(tmp_path: Path) -> tuple[Path, Path]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_path = tmp_path / "test_priv.pem"
    pub_path = tmp_path / "test_pub.pem"
    priv_path.write_bytes(
        priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    pub_path.write_bytes(
        pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    return priv_path, pub_path


def test_refuse_inplace_overwrite(fixtures: dict[str, Path]) -> None:
    src = fixtures["pii_standard"]
    with pytest.raises(ValueError, match="in-place"):
        apply_redactions(src, src)


def test_ink_saver_mode_differs_from_black_and_passes(fixtures: dict[str, Path], tmp_path: Path) -> None:
    src = fixtures["pii_standard"]
    out_black = tmp_path / "black.pdf"
    out_ink = tmp_path / "ink.pdf"

    res_black = apply_redactions(src, out_black, style="black")
    res_ink = apply_redactions(src, out_ink, style="ink-saver")

    assert res_black.verification.passed is True
    assert res_ink.verification.passed is True

    # Visually compare rendered page: ink-saver must have bright gray boxes vs solid black
    img_black, _, _ = render_page_image(out_black, 1, dpi=100)
    img_ink, _, _ = render_page_image(out_ink, 1, dpi=100)
    diff = ImageChops.difference(img_black, img_ink)
    assert diff.getbbox() is not None, "Ink-saver rendering must visibly differ from black mode"

    # Ink-saver should also use strictly less dark ink than solid black
    dark_black = sum(1 for r, g, b in img_black.get_flattened_data() if r < 30 and g < 30 and b < 30)
    dark_ink = sum(1 for r, g, b in img_ink.get_flattened_data() if r < 30 and g < 30 and b < 30)
    assert dark_ink < dark_black


def test_rotated_90_visual_pixels_actually_masked(fixtures: dict[str, Path], tmp_path: Path) -> None:
    src = fixtures["rotated_90"]
    dst = tmp_path / "rot_masked.pdf"
    plan = scan_pdf(src, rule_specs=["latam_ar"], terms=[ROTATED_SECRET])
    res = apply_redactions(src, dst, plan=plan, style="black", dpi=150)
    assert res.verification.passed is True

    img, pw, ph = render_page_image(dst, 1, dpi=150)
    sx, sy = img.width / pw, img.height / ph
    for box in plan.boxes:
        if any(s in box.text for s in (ROTATED_EMAIL, ROTATED_CUIT, ROTATED_SECRET)):
            x0, y0, x1, y1 = box.bbox
            crop = img.crop((int(x0 * sx), int(y0 * sy), int(x1 * sx), int(y1 * sy)))
            pixels = list(crop.get_flattened_data())
            # Every pixel strictly inside the core bbox must be pure black (0,0,0)
            assert all(r < 5 and g < 5 and b < 5 for r, g, b in pixels), (
                f"Rotated box not fully masked: {box}"
            )


def test_attest_flag_controls_xmp_fingerprint(fixtures: dict[str, Path], tmp_path: Path) -> None:
    src = fixtures["pii_standard"]
    anon_out = tmp_path / "anon.pdf"
    attested_out = tmp_path / "attested.pdf"

    apply_redactions(src, anon_out, attest=False)
    assert b"nullpdf" not in anon_out.read_bytes().lower()
    with pikepdf.open(anon_out) as pdf:
        assert "/Metadata" not in pdf.Root

    apply_redactions(src, attested_out, attest=True)
    with pikepdf.open(attested_out) as pdf:
        assert "/Metadata" in pdf.Root
        xmp = pdf.Root["/Metadata"].read_bytes().decode("utf-8")
        assert 'nullpdf:tool="NullPDF/1.0.0"' in xmp
        assert 'nullpdf:verified="true"' in xmp
        assert 'nullpdf:redacted_pages="1"' in xmp
        assert "nullpdf:policy=" in xmp


def test_receipt_and_ed25519_signature_verification(fixtures: dict[str, Path], tmp_path: Path) -> None:
    src = fixtures["pii_standard"]
    dst = tmp_path / "signed_out.pdf"
    receipt_path = tmp_path / "recibo.json"
    priv_path, pub_path = _generate_ed25519_pair(tmp_path)

    res = apply_redactions(
        src,
        dst,
        receipt_path=receipt_path,
        sign_key_path=priv_path,
    )
    assert res.verification.passed is True
    assert receipt_path.exists()

    # Valid verification
    rep = verify_pdf(dst, terms=[SYNTHETIC_EMAIL], receipt_path=receipt_path, pubkey_path=pub_path)
    assert rep.passed is True
    assert rep.receipt_hash_valid is True
    assert rep.signature_valid is True

    # Tampered receipt MUST fail signature verification
    tampered = json.loads(receipt_path.read_text(encoding="utf-8"))
    tampered["box_count"] = 999
    tampered_path = tmp_path / "tampered_receipt.json"
    tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
    rep_tampered = verify_pdf(dst, receipt_path=tampered_path, pubkey_path=pub_path)
    assert rep_tampered.passed is False
    assert rep_tampered.signature_valid is False

    # Wrong key MUST fail signature verification
    _, other_pub = _generate_ed25519_pair(tmp_path / "other")
    rep_wrong_key = verify_pdf(dst, receipt_path=receipt_path, pubkey_path=other_pub)
    assert rep_wrong_key.passed is False
    assert rep_wrong_key.signature_valid is False


def test_verifier_catches_utf16be_raw_stream_leak(fixtures: dict[str, Path], tmp_path: Path) -> None:
    src = fixtures["metadata_leak"]
    poisoned = tmp_path / "poisoned_utf16.pdf"
    secret = "SECRETO-UTF16"
    with pikepdf.open(src) as pdf:
        # Embed UTF-16BE bytes inside a FlateDecode private stream so pikepdf keeps it untouched
        hidden_stream = pdf.make_stream(secret.encode("utf-16-be"))
        pdf.Root["/PieceInfo"] = pikepdf.Dictionary(
            HiddenApp=pikepdf.Dictionary(Private=hidden_stream)
        )
        pdf.save(poisoned)

    rep = verify_pdf(poisoned, terms=[secret])
    assert rep.passed is False
    assert any(leak.layer == "layer3_raw_streams" and "utf-16-be" in leak.detail for leak in rep.leaks)


def test_manual_box_on_five_pages_preserves_others(fixtures: dict[str, Path], tmp_path: Path) -> None:
    src = fixtures["five_pages"]
    dst = tmp_path / "manual_p3.pdf"
    plan = scan_pdf(src)
    # Add a manual box on page 3 covering its body line
    from nullpdf.models import RedactionBox

    plan.boxes.append(
        RedactionBox(page=3, bbox=(65, 80, 420, 120), rule="manual", label="[FIRMA]", source="manual")
    )
    res = apply_redactions(src, dst, plan=plan, style="ink-saver")
    assert res.redacted_pages == [2, 3]
    assert res.preserved_pages == [1, 4, 5]

    with pdfplumber.open(dst) as pdf:
        assert (pdf.pages[1].extract_text() or "").strip() == ""
        assert (pdf.pages[2].extract_text() or "").strip() == ""
        for pno in (1, 4, 5):
            assert f"Contenido publico seleccionable de la pagina {pno}." in (
                pdf.pages[pno - 1].extract_text() or ""
            )


def test_cropbox_offset_rendering_alignment(tmp_path: Path) -> None:
    """Verify CropBox non-zero origin pages render and mask accurately."""
    import io
    from reportlab.pdfgen import canvas

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=(612, 792))
    c.drawString(120, 600, f"Email: {SYNTHETIC_EMAIL}")
    c.save()
    src = tmp_path / "crop_src.pdf"
    with pikepdf.open(io.BytesIO(buf.getvalue())) as pdf:
        pdf.pages[0]["/CropBox"] = pikepdf.Array([50, 100, 550, 700])
        pdf.save(src)

    dst = tmp_path / "crop_out.pdf"
    res = apply_redactions(src, dst)
    assert res.verification.passed is True
    assert res.redacted_pages == [1]

    # Verify visual pixel dimensions match cropped aspect ratio and email pixels are black
    doc = pdfium.PdfDocument(str(dst))
    try:
        w, h = doc[0].get_size()
        assert abs(w - 500.0) < 1.0 and abs(h - 600.0) < 1.0
    finally:
        doc.close()

    plan = scan_pdf(src)
    img, pw, ph = render_page_image(dst, 1, dpi=150)
    sx, sy = img.width / pw, img.height / ph
    for box in plan.boxes:
        x0, y0, x1, y1 = box.bbox
        crop = img.crop((int(x0 * sx), int(y0 * sy), int(x1 * sx), int(y1 * sy)))
        assert all(r < 5 and g < 5 and b < 5 for r, g, b in crop.get_flattened_data())
