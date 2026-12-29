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

    _apply_default(src, dst, rule_specs=["latam_ar"])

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

    _apply_default(src, dst, rule_specs=["latam_ar"])

    leaks = _attacker_scan_all_layers(
        dst,
        [SPLIT_EMAIL_FULL, SPLIT_EMAIL_PART1, SPLIT_EMAIL_PART2, SPLIT_FRAG_FULL],
    )
    assert leaks == [], f"Split email leaked: {leaks}"


def test_rotated_90_no_leaks_and_visual_masking(fixtures: dict[str, Path], tmp_path: Path) -> None:
    src = fixtures["rotated_90"]
    dst = tmp_path / "out_03.pdf"

    _apply_default(src, dst, rule_specs=["latam_ar"], terms=[ROTATED_SECRET])

    leaks = _attacker_scan_all_layers(dst, [ROTATED_EMAIL, ROTATED_CUIT, ROTATED_SECRET])
    assert leaks == [], f"Rotated page leaked: {leaks}"


def test_hidden_mailto_destroyed(fixtures: dict[str, Path], tmp_path: Path) -> None:
    src = fixtures["hidden_mailto"]
    dst = tmp_path / "out_04.pdf"

    _apply_default(src, dst, rule_specs=["latam_ar"])

    with pikepdf.open(dst) as pdf:
        for page in pdf.pages:
            assert "/Annots" not in page or len(page["/Annots"]) == 0

    leaks = _attacker_scan_all_layers(dst, [MAILTO_SECRET, "mailto:"])
    assert leaks == [], f"Hidden mailto leaked: {leaks}"


def test_metadata_and_xmp_purged(fixtures: dict[str, Path], tmp_path: Path) -> None:
    src = fixtures["metadata_leak"]
    dst = tmp_path / "out_05.pdf"

    _apply_default(src, dst, rule_specs=["latam_ar"])

    with pikepdf.open(dst) as pdf:
        assert "/Metadata" not in pdf.Root
        for key in ("/Author", "/Title", "/Creator", "/Producer", "/Subject", "/Keywords"):
            assert key not in pdf.docinfo or str(pdf.docinfo[key]).strip() == ""

    leaks = _attacker_scan_all_layers(dst, [META_SECRET_AUTHOR, META_SECRET_EMAIL])
    assert leaks == [], f"Metadata leaked: {leaks}"


def test_five_pages_hybrid_selective_redaction(fixtures: dict[str, Path], tmp_path: Path) -> None:
    src = fixtures["five_pages"]
    dst = tmp_path / "out_06.pdf"

    _apply_default(src, dst, rule_specs=["latam_ar"])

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


def _qdf_bytes(pdf_path: Path, tmp_path: Path) -> bytes:
    qdf_path = tmp_path / f"{pdf_path.stem}.qdf.pdf"
    with pikepdf.open(pdf_path) as pk:
        pk.save(
            qdf_path,
            stream_decode_level=pikepdf.StreamDecodeLevel.all,
            qdf=True,
            compress_streams=False,
        )
    return qdf_path.read_bytes()


def test_hidden_ocg_layer_destroyed_and_stays_invisible(tmp_path: Path) -> None:
    """CRITICO-1: Hidden OFF OCG layer on a non-PII page must be flattened invisible and purged."""
    import io

    import pypdfium2 as pdfium
    from reportlab.lib.pagesizes import letter
    from reportlab.pdfgen import canvas

    from nullpdf.redactor import apply_redactions
    from nullpdf.verifier import verify_pdf

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    c.setFont("Helvetica", 12)
    c.drawString(72, 700, f"Pagina 1 correo: {SYNTHETIC_EMAIL}")
    c.showPage()
    c.drawString(72, 700, "Pagina 2 texto publico")
    c.showPage()
    c.save()

    src = tmp_path / "ocg_trap.pdf"
    with pikepdf.open(io.BytesIO(buf.getvalue())) as pk:
        ocg = pk.make_indirect(
            pikepdf.Dictionary(Type=pikepdf.Name("/OCG"), Name="SECRETO_CAPA_OCG")
        )
        pk.Root["/OCProperties"] = pikepdf.Dictionary(
            OCGs=pikepdf.Array([ocg]),
            D=pikepdf.Dictionary(
                Name="Default", OFF=pikepdf.Array([ocg]), ON=pikepdf.Array([])
            ),
        )
        if "/Resources" not in pk.pages[1]:
            pk.pages[1]["/Resources"] = pikepdf.Dictionary()
        pk.pages[1]["/Resources"]["/Properties"] = pikepdf.Dictionary(OC1=ocg)
        old_c = pk.pages[1]["/Contents"].read_bytes()
        extra_oc = b"\n/OC /OC1 BDC BT /F1 12 Tf 72 600 Td (SECRETO_CAPA_TEXTO_P2) Tj ET EMC\n"
        pk.pages[1]["/Contents"] = pk.make_stream(old_c + extra_oc)
        pk.save(src)

    # Verify catches /OCProperties and /OCG in the original trap PDF
    orig_report = verify_pdf(src, terms=["SECRETO_CAPA_OCG"])
    assert orig_report.passed is False
    assert any(lk.layer == "layer2_structure" for lk in orig_report.leaks)

    dst = tmp_path / "ocg_out.pdf"
    res = apply_redactions(src, dst)
    assert res.verification.passed is True
    assert 2 in res.redacted_pages, "Page 2 with OCG must be forced-rasterized"

    with pikepdf.open(dst) as pk:
        assert "/OCProperties" not in pk.Root
        for obj in pk.objects:
            if isinstance(obj, pikepdf.Dictionary):
                assert obj.get("/Type") not in (pikepdf.Name("/OCG"), pikepdf.Name("/OCMD"))

    qdf = _qdf_bytes(dst, tmp_path)
    raw = dst.read_bytes()
    for secret in (b"SECRETO_CAPA_OCG", b"SECRETO_CAPA_TEXTO_P2"):
        assert secret not in raw
        assert secret not in qdf

    # Hidden OFF layer text MUST remain invisible (0 dark pixels in hidden-layer zone)
    doc = pdfium.PdfDocument(str(dst))
    try:
        img = doc[1].render(scale=2.0).to_pil().convert("L")
        crop = img.crop((140, 355, 520, 395))
        dark_px = sum(1 for v in crop.get_flattened_data() if v < 128)
        assert dark_px == 0, f"Hidden OCG layer leaked visually: {dark_px} dark pixels"
    finally:
        doc.close()


def test_preserved_page_annotations_stripped_by_default_and_keep_links_optin(
    tmp_path: Path,
) -> None:
    """CRITICO-2: Sticky notes & /URI tokens on preserved pages purged by default; --keep-links is opt-in."""
    import io

    from reportlab.lib.pagesizes import letter
    from reportlab.pdfgen import canvas

    from nullpdf.detectors import scan_pdf
    from nullpdf.redactor import apply_redactions

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    c.setFont("Helvetica", 12)
    c.drawString(72, 700, f"Pagina 1 privada: {SYNTHETIC_EMAIL}")
    c.showPage()
    c.drawString(72, 700, "Pagina 2 publica sin PII")
    c.linkURL("https://portal.invalid/doc?token=SECRETO_URL_999", (70, 690, 260, 715), relative=0)
    c.linkURL("mailto:oculto@portal.invalid", (70, 640, 220, 665), relative=0)
    c.showPage()
    c.save()

    src = tmp_path / "annots_p2.pdf"
    with pikepdf.open(io.BytesIO(buf.getvalue())) as pk:
        note = pk.make_indirect(
            pikepdf.Dictionary(
                Type=pikepdf.Name("/Annot"),
                Subtype=pikepdf.Name("/Text"),
                Rect=pikepdf.Array([50, 500, 70, 520]),
                Contents="SECRETO_NOTA_P2",
                T="AutorNotaP2",
            )
        )
        pk.pages[1]["/Annots"].append(note)
        pk.save(src)

    plan = scan_pdf(src)
    assert plan.annotation_warnings, "scan_pdf must emit annotation_warnings"
    assert any("SECRETO_URL_999" in w or "SECRETO_NOTA_P2" in w for w in plan.annotation_warnings)

    # Case A: src contains mailto: PII on page 2 -> page 2 is redacted and ALL annots purged
    dst_default = tmp_path / "annots_default.pdf"
    res_def = apply_redactions(src, dst_default)
    assert res_def.verification.passed is True
    assert 2 in res_def.redacted_pages
    with pikepdf.open(dst_default) as pk:
        assert "/Annots" not in pk.pages[1]
    qdf_def = _qdf_bytes(dst_default, tmp_path)
    for needle in (b"SECRETO_NOTA_P2", b"SECRETO_URL_999", b"oculto@portal.invalid"):
        assert needle not in qdf_def
        assert needle not in dst_default.read_bytes()

    # Prepare safe_src: sticky note + /URI token on page 2, NO mailto: PII
    safe_src = tmp_path / "annots_safe_link.pdf"
    with pikepdf.open(src) as pk:
        safe_annots = pikepdf.Array(
            [a for a in pk.pages[1]["/Annots"] if "mailto:" not in str(a.get("/A", ""))]
        )
        pk.pages[1]["/Annots"] = safe_annots
        pk.save(safe_src)

    # Case B: Default on preserved page 2 -> stays vectorial, BOTH note & /URI token purged!
    dst_safe_def = tmp_path / "annots_safe_default.pdf"
    res_safe_def = apply_redactions(safe_src, dst_safe_def)
    assert res_safe_def.verification.passed is True
    assert 2 in res_safe_def.preserved_pages
    with pikepdf.open(dst_safe_def) as pk:
        assert "/Annots" not in pk.pages[1]
    qdf_safe_def = _qdf_bytes(dst_safe_def, tmp_path)
    for needle in (b"SECRETO_NOTA_P2", b"SECRETO_URL_999"):
        assert needle not in qdf_safe_def
        assert needle not in dst_safe_def.read_bytes()

    # Case C: Opt-in keep_links=True -> sticky note still purged, /Link preserved
    dst_links = tmp_path / "annots_keep_links.pdf"
    res_links = apply_redactions(safe_src, dst_links, keep_links=True)
    assert 2 in res_links.preserved_pages
    with pikepdf.open(dst_links) as pk:
        assert "/Annots" in pk.pages[1]
        assert len(pk.pages[1]["/Annots"]) == 1
        assert pk.pages[1]["/Annots"][0].get("/Subtype") == pikepdf.Name("/Link")
    assert b"SECRETO_NOTA_P2" not in _qdf_bytes(dst_links, tmp_path)


def test_user_password_pdf_clean_error_no_traceback(tmp_path: Path) -> None:
    """MEDIO-2: User-password-protected PDF must fail cleanly with EncryptedPDFError and no traceback."""
    import io

    from reportlab.lib.pagesizes import letter
    from reportlab.pdfgen import canvas
    from typer.testing import CliRunner

    from nullpdf import EncryptedPDFError
    from nullpdf.cli import app
    from nullpdf.detectors import scan_pdf
    from nullpdf.redactor import apply_redactions
    from nullpdf.verifier import verify_pdf

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    c.drawString(72, 700, f"Protegido: {SYNTHETIC_EMAIL}")
    c.save()

    enc_pdf = tmp_path / "encrypted_user.pdf"
    with pikepdf.open(io.BytesIO(buf.getvalue())) as pk:
        pk.save(enc_pdf, encryption=pikepdf.Encryption(owner="own2026", user="usr123", R=6))

    with pytest.raises(EncryptedPDFError):
        scan_pdf(enc_pdf)
    with pytest.raises(EncryptedPDFError):
        apply_redactions(enc_pdf, tmp_path / "should_not_exist.pdf")
    with pytest.raises(EncryptedPDFError):
        verify_pdf(enc_pdf, terms=[SYNTHETIC_EMAIL])

    runner = CliRunner()
    for args in (
        ["scan", str(enc_pdf)],
        ["apply", str(enc_pdf), "-o", str(tmp_path / "out_enc.pdf")],
        ["verify", str(enc_pdf), "--terms", SYNTHETIC_EMAIL],
    ):
        r = runner.invoke(app, args)
        assert r.exit_code == 1
        assert "Traceback" not in r.output
        assert "contraseña" in r.output.lower()


def test_rasterize_all_and_paranoid_mode(fixtures: dict[str, Path], tmp_path: Path) -> None:
    """P2: --rasterize-all removes shared /ToUnicode fonts; --paranoid adds width jitter and normalizes /Link."""
    from nullpdf.detectors import scan_pdf
    from nullpdf.redactor import _normalize_and_jitter_boxes, apply_redactions

    # 1. rasterize_all on 5-page PDF: zero preserved pages, zero text layer, zero /Font objects
    dst_all = tmp_path / "five_all_raster.pdf"
    res_all = apply_redactions(fixtures["five_pages"], dst_all, rasterize_all=True)
    assert res_all.verification.passed is True
    assert res_all.preserved_pages == []
    assert res_all.redacted_pages == [1, 2, 3, 4, 5]
    with pdfplumber.open(dst_all) as pdf:
        for pg in pdf.pages:
            assert (pg.extract_text() or "").strip() == ""
    with pikepdf.open(dst_all) as pk:
        for pg in pk.pages:
            assert "/Font" not in pg.get("/Resources", {})

    # 2. paranoid mode: implies rasterize_all, normalizes overlapping /Link height, adds width jitter (+2..12pt)
    dst_par = tmp_path / "five_paranoid.pdf"
    res_par = apply_redactions(fixtures["five_pages"], dst_par, paranoid=True)
    assert res_par.verification.passed is True
    assert res_par.preserved_pages == []
    assert res_par.redacted_pages == [1, 2, 3, 4, 5]

    from nullpdf.models import RedactionBox

    text_box = RedactionBox(page=1, bbox=(70.0, 100.0, 220.0, 112.0), rule="email", source="text")
    link_box = RedactionBox(page=1, bbox=(70.0, 96.0, 220.0, 118.0), rule="email", source="annotation")

    widths = set()
    for _ in range(10):
        adj = _normalize_and_jitter_boxes([text_box, link_box], page_w=612.0, page_h=792.0, paranoid=True)
        # Jitter adds [2.0, 12.0] pt to x1
        assert 222.0 <= adj[0].bbox[2] <= 232.0
        assert 222.0 <= adj[1].bbox[2] <= 232.0
        # Overlapping annotation height MUST be normalized to text height
        assert adj[1].bbox[1] == text_box.bbox[1]
        assert adj[1].bbox[3] == text_box.bbox[3]
        widths.add(round(adj[0].bbox[2], 4))
    assert len(widths) >= 5, "Paranoid width jitter must be randomized"

    # Also verify scan_pdf on hidden_mailto emits warning and paranoid apply succeeds cleanly
    plan_hm = scan_pdf(fixtures["hidden_mailto"])
    assert any("mailto:" in w for w in plan_hm.annotation_warnings)
    dst_hm = tmp_path / "hm_paranoid.pdf"
    res_hm = apply_redactions(fixtures["hidden_mailto"], dst_hm, paranoid=True)
    assert res_hm.verification.passed is True
