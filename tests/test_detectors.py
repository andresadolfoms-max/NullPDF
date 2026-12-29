"""Unit tests for YAML rules engine, validators, and orientation-aware detectors."""

from __future__ import annotations

from pathlib import Path

import pikepdf
import pytest

from nullpdf.detectors import pdf_rect_to_visual_bbox, scan_pdf
from nullpdf.rules_engine import (
    build_rules,
    validate_iban,
    validate_luhn,
    validate_mod11_ar,
)
from tests.fixtures_gen import (
    MAILTO_SECRET,
    ROTATED_CUIT,
    ROTATED_EMAIL,
    ROTATED_SECRET,
    SAFE_UNLABELED_8_DIGITS,
    SPLIT_EMAIL_FULL,
    SPLIT_EMAIL_PART1,
    SPLIT_EMAIL_PART2,
    SPLIT_FRAG_FULL,
    SYNTHETIC_CARD_FMT,
    SYNTHETIC_CARD_RAW,
    SYNTHETIC_CUIT,
    SYNTHETIC_DNI,
    SYNTHETIC_EMAIL,
    SYNTHETIC_PHONE,
    generate_all_fixtures,
    make_cuit_mod11,
    make_luhn_number,
)


@pytest.fixture(scope="module")
def fixtures(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    return generate_all_fixtures(tmp_path_factory.mktemp("det_fixtures"))


def test_luhn_validator() -> None:
    valid_card = make_luhn_number("411111111111111")
    invalid_card = valid_card[:-1] + str((int(valid_card[-1]) + 1) % 10)
    assert validate_luhn(valid_card) is True
    assert validate_luhn(SYNTHETIC_CARD_FMT) is True
    assert validate_luhn(invalid_card) is False
    assert validate_luhn("0000000000000000") is False
    assert validate_luhn("123456") is False


def test_mod11_ar_validator() -> None:
    valid = make_cuit_mod11("2030405060")
    bad_digit = valid[:-1] + str((int(valid[-1]) + 1) % 10)
    assert validate_mod11_ar(valid) is True
    assert validate_mod11_ar(valid.replace("-", "")) is True
    assert validate_mod11_ar(bad_digit) is False
    assert validate_mod11_ar("99-30405060-1") is False
    assert validate_mod11_ar("12345") is False


def test_iban_validator() -> None:
    # Well-known synthetic example IBAN from ISO documentation
    assert validate_iban("GB82 WEST 1234 5698 7654 32") is True
    assert validate_iban("GB82 WEST 1234 5698 7654 33") is False
    assert validate_iban("XX00 123") is False


def test_scan_pii_standard_no_false_positives(fixtures: dict[str, Path]) -> None:
    plan = scan_pdf(fixtures["pii_standard"])
    detected_rules = {b.rule for b in plan.boxes}
    detected_texts = [b.text for b in plan.boxes]

    assert {"email", "credit_card", "phone", "cuit_cuil", "dni_ar"}.issubset(detected_rules)
    assert any(SYNTHETIC_EMAIL in t for t in detected_texts)
    assert any(SYNTHETIC_CARD_RAW in t.replace(" ", "") for t in detected_texts)
    assert any(SYNTHETIC_PHONE in t for t in detected_texts)
    assert any(SYNTHETIC_CUIT in t for t in detected_texts)
    assert any(SYNTHETIC_DNI in t for t in detected_texts)

    # Unlabeled 8-digit batch number MUST NOT trigger dni_ar
    assert all(SAFE_UNLABELED_8_DIGITS not in t for t in detected_texts)
    # Date MUST NOT trigger phone or credit card
    assert all("2026-01-15" not in t for t in detected_texts)
    # Credit card MUST NOT also emit any overlapping phone match (5 exact boxes total)
    assert all(b.rule != "phone" or SYNTHETIC_PHONE in b.text for b in plan.boxes)
    assert len(plan.boxes) == 5, f"Expected 5 exact boxes, got: {plan.boxes}"


def test_scan_split_email_and_fragments(fixtures: dict[str, Path]) -> None:
    plan = scan_pdf(fixtures["split_email"])
    email_boxes = [b for b in plan.boxes if b.rule == "email"]

    # Case A: cross-line email produces 2 boxes (one on line 1, one on line 2)
    split_hits = [b for b in email_boxes if SPLIT_EMAIL_FULL in b.text]
    assert len(split_hits) == 2, f"Expected 2 line boxes for split email, got: {email_boxes}"
    # Different vertical coordinates
    assert abs(split_hits[0].bbox[1] - split_hits[1].bbox[1]) > 8.0

    # Case B: fragmented same-line BT..ET email detected as a single coherent bbox
    frag_hits = [b for b in email_boxes if SPLIT_FRAG_FULL in b.text]
    assert len(frag_hits) == 1
    assert SPLIT_EMAIL_PART1 in split_hits[0].text
    assert SPLIT_EMAIL_PART2 in split_hits[0].text


def test_scan_rotated_pages_all_angles(fixtures: dict[str, Path], tmp_path: Path) -> None:
    for rot in (90, 180, 270):
        pdf_path = tmp_path / f"rot_{rot}.pdf"
        with pikepdf.open(fixtures["rotated_90"]) as pdf:
            pdf.pages[0]["/Rotate"] = rot
            pdf.save(pdf_path)

        plan = scan_pdf(pdf_path, terms=[ROTATED_SECRET])
        texts = [b.text for b in plan.boxes]
        assert any(ROTATED_EMAIL in t for t in texts), f"rot={rot} missed email: {texts}"
        assert any(ROTATED_CUIT in t for t in texts), f"rot={rot} missed CUIT: {texts}"
        assert any(ROTATED_SECRET in t for t in texts), f"rot={rot} missed term: {texts}"


def test_scan_hidden_mailto_annotation(fixtures: dict[str, Path]) -> None:
    plan = scan_pdf(fixtures["hidden_mailto"])
    annot_hits = [b for b in plan.boxes if b.source == "annotation"]
    assert annot_hits, "Expected hidden mailto annotation to be detected"
    assert any(MAILTO_SECRET in b.text for b in annot_hits)


def test_scan_metadata_findings(fixtures: dict[str, Path]) -> None:
    plan = scan_pdf(fixtures["metadata_leak"])
    assert any("xmp:email" in m for m in plan.metadata_findings)
    assert any("docinfo:" in m for m in plan.metadata_findings)


def test_scan_five_pages_only_page_2(fixtures: dict[str, Path]) -> None:
    plan = scan_pdf(fixtures["five_pages"])
    assert len(plan.pages) == 5
    pages_with_boxes = {b.page for b in plan.boxes}
    assert pages_with_boxes == {2}


def test_explicit_plugin_loading(fixtures: dict[str, Path], tmp_path: Path) -> None:
    plugin = tmp_path / "custom_detector.py"
    plugin.write_text(
        "def detect(page_text, page_num, chars):\n"
        "    if page_num == 1 and 'DOCUMENTO' in page_text:\n"
        "        return [{'bbox': (70, 260, 250, 290), 'rule': 'custom_plug', 'text': 'HIT', 'label': '[PLUG]'}]\n"
        "    return []\n",
        encoding="utf-8",
    )

    # Without --plugin, custom detector never loads
    plan_no_plugin = scan_pdf(fixtures["pii_standard"])
    assert all(b.source != "plugin" for b in plan_no_plugin.boxes)

    # With explicit plugin_path, it executes
    plan_with_plugin = scan_pdf(fixtures["pii_standard"], plugin_path=plugin)
    assert any(b.source == "plugin" and b.rule == "custom_plug" for b in plan_with_plugin.boxes)


def test_pdf_rect_to_visual_bbox_with_cropbox() -> None:
    # CropBox shifted by (50, 100), visual size 400x500
    bbox = pdf_rect_to_visual_bbox((60, 500, 160, 520), (50, 100, 450, 600), rotation=0)
    assert bbox == (10.0, 80.0, 110.0, 100.0)


def test_build_rules_custom_yaml(tmp_path: Path) -> None:
    custom = tmp_path / "acme.yaml"
    custom.write_text(
        "name: acme\n"
        "rules:\n"
        "  - id: ticket_id\n"
        "    pattern: 'ACME-\\d{4}'\n"
        "    label: '[TICKET]'\n",
        encoding="utf-8",
    )
    # Default: stacks custom pack on top of global_pii.yaml
    names, rules = build_rules(rule_specs=[str(custom)])
    assert names == ["global_pii", "acme"]
    assert any(r.rule_id == "email" for r in rules)
    assert any(r.rule_id == "ticket_id" and r.label == "[TICKET]" for r in rules)

    # Explicit --no-default-rules: loads only custom pack
    names_only, rules_only = build_rules(rule_specs=[str(custom)], include_defaults=False)
    assert names_only == ["acme"]
    assert len(rules_only) == 1
    assert rules_only[0].label == "[TICKET]"


def test_rules_stack_latam_ar_on_global_pii_and_dedupe() -> None:
    names, rules = build_rules(rule_specs=["latam_ar"])
    assert names == ["global_pii", "latam_ar"]
    ids = {r.rule_id for r in rules}
    assert {"email", "credit_card", "phone", "iban", "cuit_cuil", "dni_ar"}.issubset(ids)

    # Deduplicated if global_pii is also explicitly repeated
    names_dup, _ = build_rules(rule_specs=["global_pii", "latam_ar"])
    assert names_dup == ["global_pii", "latam_ar"]

    # Disabled defaults loads only latam_ar
    names_ar, rules_ar = build_rules(rule_specs=["latam_ar"], include_defaults=False)
    assert names_ar == ["latam_ar"]
    assert {r.rule_id for r in rules_ar} == {"cuit_cuil", "dni_ar"}


def test_table_layout_cuit_phone_iban_luhn_decoy_and_hyphen_split_email(tmp_path: Path) -> None:
    import io
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.pdfgen import canvas
    from reportlab.platypus import Table, TableStyle

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    w, h = A4

    # Page 1: Word/Docs-style table
    data = [
        ["Campo", "Valor"],
        ["DNI", "DNI: 30.123.456"],
        ["CUIT / CUIL", "20-30123456-3"],
        ["Correo principal", "carlos.mendez.prueba@ejemplo.com"],
        ["Correo admin", "facturacion.interna@empresa-ficticia.org"],
        ["Telefono", "+54 9 11 5555-0192"],
        ["Tarjeta (Luhn valido)", "4532-0151-1283-0366"],
        ["Expediente (senuelo)", "4532-0151-1283-0367"],
        ["IBAN 1", "DE89 37040044 0532 0130 00"],
        ["IBAN 2", "DE89 3704 0044 0532 0130 00"],
    ]
    tbl = Table(data, colWidths=[180, 300])
    tbl.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
                ("FONTSIZE", (0, 0), (-1, -1), 10),
            ]
        )
    )
    tbl.wrapOn(c, w, h)
    tbl.drawOn(c, 50, h - 260)
    c.showPage()

    # Page 2: Clean public text
    c.setFont("Helvetica", 11)
    c.drawString(60, h - 100, "Pagina publica sin datos personales.")
    c.showPage()

    # Page 3: Email split by hyphen at end of line
    c.setFont("Helvetica", 11)
    c.drawString(60, h - 140, "Soporte: soporte.pagos.guayaba@dominio-largo-")
    c.drawString(60, h - 156, "prueba.com")
    c.showPage()
    c.save()

    pdf_path = tmp_path / "docs_table.pdf"
    pdf_path.write_bytes(buf.getvalue())

    # Pass ONLY latam_ar -> must automatically combine global_pii as base
    plan = scan_pdf(pdf_path, rule_specs=["latam_ar"])
    assert plan.rules_applied == ["global_pii", "latam_ar"]

    pairs = {(b.page, b.rule, b.text) for b in plan.boxes}
    assert (1, "dni_ar", "30.123.456") in pairs
    assert (1, "cuit_cuil", "20-30123456-3") in pairs
    assert (1, "email", "carlos.mendez.prueba@ejemplo.com") in pairs
    assert (1, "email", "facturacion.interna@empresa-ficticia.org") in pairs
    assert (1, "phone", "+54 9 11 5555-0192") in pairs
    assert (1, "credit_card", "4532-0151-1283-0366") in pairs
    assert (1, "iban", "DE89 37040044 0532 0130 00") in pairs
    assert (1, "iban", "DE89 3704 0044 0532 0130 00") in pairs

    # Hyphen-wrapped email on page 3 produces 2 line boxes
    p3_email_boxes = [
        b
        for b in plan.boxes
        if b.page == 3 and b.rule == "email" and b.text == "soporte.pagos.guayaba@dominio-largo-prueba.com"
    ]
    assert len(p3_email_boxes) == 2

    # Page 2 has zero detections
    assert all(b.page != 2 for b in plan.boxes)

    # Invalid Luhn decoy MUST NOT match credit_card OR phone
    assert all("4532-0151-1283-0367" not in b.text for b in plan.boxes)
    assert all("0151-1283-0367" not in b.text for b in plan.boxes)
    assert all("4532-0151-1283" not in b.text or b.rule == "credit_card" for b in plan.boxes)

    # DNI with dots MUST NOT falsely trigger phone
    assert all(not (b.rule == "phone" and "30.123.456" in b.text) for b in plan.boxes)


def test_actualtext_pua_glyph_decoding(tmp_path: Path) -> None:
    """Google Docs/Skia-style PUA glyphs wrapped in /ActualText must be decoded back to '-', '+'."""
    tounicode = (
        "/CIDInit /ProcSet findresource begin\n"
        "12 dict begin\n"
        "begincmap\n"
        "1 begincodespacerange <0000> <FFFF> endcodespacerange\n"
        "4 beginbfchar\n"
        "<0001> <E088>\n"  # PUA alternate for '-'
        "<0002> <E09D>\n"  # PUA alternate for '+'
        "<0003> <0020>\n"  # space
        "endbfchar\n"
        "1 beginbfrange\n"
        "<0010> <0019> <0030>\n"  # digits 0..9
        "endbfrange\n"
        "endcmap\n"
        "end\n"
    ).encode("ascii")

    def enc_digits(s: str) -> str:
        return "".join(f"{0x0010 + int(ch):04X}" for ch in s)

    # Encode CUIT "20-30123456-3" and phone "+54 9 11 5555-0192" using PUA <0001>/<0002>
    content = (
        "BT /F1 12 Tf 72 700 Td "
        f"<{enc_digits('20')}> Tj "
        "/Span <</ActualText (-)>> BDC <0001> Tj EMC "
        f"<{enc_digits('30123456')}> Tj "
        "/Span <</ActualText (-)>> BDC <0001> Tj EMC "
        f"<{enc_digits('3')}> Tj ET\n"
        "BT /F1 12 Tf 72 670 Td "
        "/Span <</ActualText (+)>> BDC <0002> Tj EMC "
        f"<{enc_digits('54')}0003{enc_digits('9')}0003{enc_digits('11')}0003{enc_digits('5555')}> Tj "
        "/Span <</ActualText (-)>> BDC <0001> Tj EMC "
        f"<{enc_digits('0192')}> Tj ET\n"
    ).encode("ascii")

    pdf = pikepdf.Pdf.new()
    desc_font = pdf.make_indirect(
        pikepdf.Dictionary(
            Type=pikepdf.Name("/Font"),
            Subtype=pikepdf.Name("/CIDFontType2"),
            BaseFont=pikepdf.Name("/AAAAAA+FakeInter"),
            CIDSystemInfo=pikepdf.Dictionary(
                Registry="Adobe", Ordering="Identity", Supplement=0
            ),
            DW=600,
        )
    )
    font = pdf.make_indirect(
        pikepdf.Dictionary(
            Type=pikepdf.Name("/Font"),
            Subtype=pikepdf.Name("/Type0"),
            BaseFont=pikepdf.Name("/AAAAAA+FakeInter"),
            Encoding=pikepdf.Name("/Identity-H"),
            DescendantFonts=pikepdf.Array([desc_font]),
            ToUnicode=pdf.make_stream(tounicode),
        )
    )
    page_dict = pikepdf.Dictionary(
        Type=pikepdf.Name("/Page"),
        MediaBox=pikepdf.Array([0, 0, 612, 792]),
        Resources=pikepdf.Dictionary(Font=pikepdf.Dictionary(F1=font)),
        Contents=pdf.make_stream(content),
    )
    pdf.pages.append(pikepdf.Page(pdf.make_indirect(page_dict)))
    pdf_path = tmp_path / "pua_actualtext.pdf"
    pdf.save(pdf_path)

    plan = scan_pdf(pdf_path, rule_specs=["latam_ar"])
    texts = {(b.rule, b.text) for b in plan.boxes}
    assert ("cuit_cuil", "20-30123456-3") in texts
    assert ("phone", "+54 9 11 5555-0192") in texts
