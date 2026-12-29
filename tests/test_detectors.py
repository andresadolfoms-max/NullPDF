"""Unit tests for YAML rules engine, validators, and orientation-aware detectors."""

from __future__ import annotations

from pathlib import Path

import pikepdf
import pytest

from nullpdf.detectors import pdf_rect_to_visual_bbox, scan_pdf
from nullpdf.rules_engine import (
    build_rules,
    discover_all_rule_packs,
    load_terms_file,
    validate_aba_routing,
    validate_es_cif,
    validate_es_dni,
    validate_iban,
    validate_luhn,
    validate_mod10_ar,
    validate_mod11_ar,
    validate_mod11_br,
    validate_mx_clabe,
    validate_mx_curp,
    validate_us_itin,
    validate_us_ssn,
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
    # Default loads ONLY global_pii (no country pack noise)
    plan_default = scan_pdf(fixtures["pii_standard"])
    assert plan_default.rules_applied == ["global_pii"]
    assert {"email", "credit_card", "phone"}.issubset({b.rule for b in plan_default.boxes})
    assert "dni_ar" not in {b.rule for b in plan_default.boxes}

    # Explicit --rules latam_ar stacks on top of global_pii
    plan = scan_pdf(fixtures["pii_standard"], rule_specs=["latam_ar"])
    assert plan.rules_applied == ["global_pii", "latam_ar"]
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

        plan = scan_pdf(pdf_path, rule_specs=["latam_ar"], terms=[ROTATED_SECRET])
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
    assert {r.rule_id for r in rules_ar} == {"cuit_cuil", "dni_ar", "cbu_ar", "alias_cbu_ar"}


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


def _make_cbu(block1_7: str, block2_13: str) -> str:
    d1 = [int(c) for c in block1_7]
    c1 = (10 - (sum(d * w for d, w in zip(d1, (7, 1, 3, 9, 7, 1, 3))) % 10)) % 10
    d2 = [int(c) for c in block2_13]
    c2 = (10 - (sum(d * w for d, w in zip(d2, (3, 9, 7, 1, 3, 9, 7, 1, 3, 9, 7, 1, 3))) % 10)) % 10
    return f"{block1_7}{c1}{block2_13}{c2}"


def _make_es_dni(num8: str) -> str:
    return f"{num8}{'TRWAGMYFPDXBNJZSQVHLCKE'[int(num8) % 23]}"


def _make_es_nie(prefix: str, num7: str) -> str:
    lead = {"X": "0", "Y": "1", "Z": "2"}[prefix]
    return f"{prefix}{num7}{'TRWAGMYFPDXBNJZSQVHLCKE'[int(lead + num7) % 23]}"


def _make_es_cif(org: str, mid7: str) -> str:
    mid = [int(c) for c in mid7]
    even_s = mid[1] + mid[3] + mid[5]
    odd_s = sum((2 * mid[i]) // 10 + (2 * mid[i]) % 10 for i in (0, 2, 4, 6))
    d_ctrl = (10 - ((even_s + odd_s) % 10)) % 10
    ctrl = "JABCDEFGHI"[d_ctrl] if org in "PQRSNW" else str(d_ctrl)
    return f"{org}{mid7}{ctrl}"


def _make_aba(prefix8: str) -> str:
    d = [int(c) for c in prefix8]
    rem = (3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5])) % 10
    return f"{prefix8}{(10 - rem) % 10}"


def _make_cpf(digits9: str) -> str:
    d = [int(c) for c in digits9]
    r1 = sum(x * w for x, w in zip(d, range(10, 1, -1))) % 11
    c1 = 0 if r1 < 2 else 11 - r1
    d.append(c1)
    r2 = sum(x * w for x, w in zip(d, range(11, 1, -1))) % 11
    c2 = 0 if r2 < 2 else 11 - r2
    return f"{digits9[:3]}.{digits9[3:6]}.{digits9[6:]}-{c1}{c2}"


def _make_cnpj(digits12: str) -> str:
    d = [int(c) for c in digits12]
    w1 = (5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)
    r1 = sum(x * w for x, w in zip(d, w1)) % 11
    c1 = 0 if r1 < 2 else 11 - r1
    d.append(c1)
    w2 = (6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)
    r2 = sum(x * w for x, w in zip(d, w2)) % 11
    c2 = 0 if r2 < 2 else 11 - r2
    return f"{digits12[:2]}.{digits12[2:5]}.{digits12[5:8]}/{digits12[8:]}-{c1}{c2}"


def _make_clabe(digits17: str) -> str:
    weights = (3, 7, 1)
    total = sum((int(digits17[i]) * weights[i % 3]) % 10 for i in range(17))
    return f"{digits17}{(10 - (total % 10)) % 10}"


def _make_curp(base17: str) -> str:
    alpha = "0123456789ABCDEFGHIJKLMNÑOPQRSTUVWXYZ"
    total = sum(alpha.find(ch) * (18 - idx) for idx, ch in enumerate(base17))
    return f"{base17}{(10 - (total % 10)) % 10}"


def _lines_to_pdf(tmp_path: Path, name: str, lines: list[str]) -> Path:
    import io
    from reportlab.lib.pagesizes import letter
    from reportlab.pdfgen import canvas

    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    c.setFont("Helvetica", 9)
    y = 750
    for ln in lines:
        c.drawString(40, y, ln)
        y -= 18
    c.save()
    out = tmp_path / name
    out.write_bytes(buf.getvalue())
    return out


def test_new_mathematical_validators_valid_and_decoy() -> None:
    # CBU mod10_ar
    cbu = _make_cbu("0170001", "4000001234567")
    assert validate_mod10_ar(cbu) is True
    assert validate_mod10_ar(cbu[:-1] + str((int(cbu[-1]) + 1) % 10)) is False
    assert validate_mod10_ar("0" * 22) is False

    # Spanish DNI/NIE & CIF
    dni = _make_es_dni("12345678")
    nie = _make_es_nie("X", "1234567")
    cif_b = _make_es_cif("B", "1234567")
    cif_p = _make_es_cif("P", "2800001")
    assert validate_es_dni(dni) is True
    assert validate_es_dni(nie) is True
    assert validate_es_dni("12345678" + ("A" if dni[-1] != "A" else "B")) is False
    assert validate_es_dni("00000000T") is False
    assert validate_es_cif(cif_b) is True
    assert validate_es_cif(cif_p) is True
    assert validate_es_cif(cif_b[:-1] + str((int(cif_b[-1]) + 1) % 10)) is False

    # US SSN, ITIN, ABA
    assert validate_us_ssn("123-45-6789") is True
    assert validate_us_ssn("000-45-6789") is False
    assert validate_us_ssn("666-45-6789") is False
    assert validate_us_ssn("912-45-6789") is False
    assert validate_us_ssn("123-00-6789") is False
    assert validate_us_ssn("123-45-0000") is False

    assert validate_us_itin("912-70-1234") is True
    assert validate_us_itin("912-69-1234") is False
    assert validate_us_itin("123-70-1234") is False

    aba = _make_aba("02100002")
    assert validate_aba_routing(aba) is True
    assert validate_aba_routing(aba[:-1] + str((int(aba[-1]) + 1) % 10)) is False
    assert validate_aba_routing("990000000") is False

    # Brazil CPF & CNPJ
    cpf = _make_cpf("529982247")
    cnpj = _make_cnpj("112223330001")
    assert validate_mod11_br(cpf) is True
    assert validate_mod11_br(cpf[:-1] + str((int(cpf[-1]) + 1) % 10)) is False
    assert validate_mod11_br("111.111.111-11") is False
    assert validate_mod11_br(cnpj) is True
    assert validate_mod11_br(cnpj[:-1] + str((int(cnpj[-1]) + 1) % 10)) is False

    # Mexico CLABE & CURP
    clabe = _make_clabe("03218000011835971")
    curp = _make_curp("GODE561231HGRXXB0")
    assert validate_mx_clabe(clabe) is True
    assert validate_mx_clabe(clabe[:-1] + str((int(clabe[-1]) + 1) % 10)) is False
    assert validate_mx_curp(curp) is True
    assert validate_mx_curp(curp[:-1] + str((int(curp[-1]) + 1) % 10)) is False


def test_all_new_yaml_packs_and_decoys(tmp_path: Path) -> None:
    cbu = _make_cbu("0170001", "4000001234567")
    bad_cbu = cbu[:-1] + str((int(cbu[-1]) + 1) % 10)
    dni = _make_es_dni("12345678")
    nie = _make_es_nie("Y", "7654321")
    cif = _make_es_cif("B", "1234567")
    aba = _make_aba("02100002")
    bad_aba = aba[:-1] + str((int(aba[-1]) + 1) % 10)
    cpf = _make_cpf("529982247")
    bad_cpf = cpf[:-1] + str((int(cpf[-1]) + 1) % 10)
    cnpj = _make_cnpj("112223330001")
    clabe = _make_clabe("03218000011835971")
    bad_clabe = clabe[:-1] + str((int(clabe[-1]) + 1) % 10)
    curp = _make_curp("GODE561231HGRXXB0")

    # Assemble obviously fake developer secrets (constructed dynamically to avoid secret scanners)
    fake_aws = "AKIA" + "0123456789ABCDEF"
    fake_gh = "ghp_" + ("aB1" * 12)
    fake_stripe = "sk_live_" + ("x9Y" * 8)
    fake_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6y"
    fake_pem = "-----BEGIN " + "PRIVATE KEY-----"
    fake_slack = "xoxb" + "-1234567890-abcdef12345"
    fake_discord = ".".join(["MTIzNDU2Nzg5" + "MDEyMzQ1Njc4", "GaBcDe", "abcde" * 6])
    fake_url = "https://api.example.invalid/data?token=FAKE_SECRET_999"

    # 1. latam_ar (CBU + Alias)
    p_ar = _lines_to_pdf(
        tmp_path, "ar.pdf",
        [f"CBU: {cbu}", f"Mal CBU: {bad_cbu}", "Alias bancario: PRUEBA.BANCO.TEST"],
    )
    rules_ar = {b.rule: b.text for b in scan_pdf(p_ar, rule_specs=["latam_ar"], include_defaults=False).boxes}
    assert rules_ar.get("cbu_ar") == cbu
    assert rules_ar.get("alias_cbu_ar") == "PRUEBA.BANCO.TEST"
    assert bad_cbu not in rules_ar.values()

    # 2. es_eu
    p_es = _lines_to_pdf(
        tmp_path, "es.pdf",
        [f"DNI {dni}", f"NIE {nie}", f"CIF {cif}", "NSS: 28 12345678 90", "VAT: ESB12345674"],
    )
    found_es = {b.rule for b in scan_pdf(p_es, rule_specs=["es_eu"], include_defaults=False).boxes}
    assert {"es_dni_nie", "es_cif", "es_nss", "eu_vat"}.issubset(found_es)

    # 3. us_pii
    p_us = _lines_to_pdf(
        tmp_path, "us.pdf",
        [
            "SSN: 123-45-6789",
            "Bad SSN: 666-45-6789",
            "ITIN: 912-70-1234",
            f"ABA Routing: {aba}",
            f"Bad ABA Routing: {bad_aba}",
            "Call (415) 555-0199",
        ],
    )
    boxes_us = scan_pdf(p_us, rule_specs=["us_pii"], include_defaults=False).boxes
    assert {"us_ssn", "us_itin", "us_aba_routing", "us_phone"}.issubset({b.rule for b in boxes_us})
    assert all("666-45-6789" not in b.text for b in boxes_us)
    assert all(bad_aba not in b.text for b in boxes_us)

    # 4. br_pii
    p_br = _lines_to_pdf(
        tmp_path, "br.pdf",
        [f"CPF: {cpf}", f"Bad CPF: {bad_cpf}", f"CNPJ: {cnpj}"],
    )
    boxes_br = scan_pdf(p_br, rule_specs=["br_pii"], include_defaults=False).boxes
    assert {"br_cpf", "br_cnpj"} == {b.rule for b in boxes_br}
    assert all(bad_cpf not in b.text for b in boxes_br)

    # 5. mx_pii
    p_mx = _lines_to_pdf(
        tmp_path, "mx.pdf",
        [f"CURP: {curp}", "RFC: GODE561231GR8", f"CLABE: {clabe}", f"Bad CLABE: {bad_clabe}"],
    )
    boxes_mx = scan_pdf(p_mx, rule_specs=["mx_pii"], include_defaults=False).boxes
    assert {"mx_curp", "mx_rfc", "mx_clabe"} == {b.rule for b in boxes_mx}
    assert all(bad_clabe not in b.text for b in boxes_mx)

    # 6. dev_secrets
    p_dev = _lines_to_pdf(
        tmp_path, "dev.pdf",
        [fake_aws, fake_gh, fake_stripe, fake_jwt, fake_pem, fake_slack, fake_discord, fake_url],
    )
    found_dev = {b.rule for b in scan_pdf(p_dev, rule_specs=["dev_secrets"], include_defaults=False).boxes}
    assert found_dev == {
        "aws_access_key",
        "github_token",
        "stripe_key",
        "jwt_token",
        "private_key_header",
        "slack_token",
        "discord_token",
        "sensitive_url_param",
    }

    # 7. finance_general
    p_fin = _lines_to_pdf(
        tmp_path, "fin.pdf",
        [
            "SWIFT: DEUTDEFF500",
            "Saldo disponible: $ 1,234.56 USD",
            "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
            "0x71C7656EC7ab88b098defB751B7401B5f6d8976F",
        ],
    )
    found_fin = {b.rule for b in scan_pdf(p_fin, rule_specs=["finance_general"], include_defaults=False).boxes}
    assert found_fin == {"swift_bic", "monetary_amount", "btc_address", "eth_address"}

    # 8. template_custom parses cleanly with 0 active rules
    names_tpl, rules_tpl = build_rules(rule_specs=["template_custom"], include_defaults=False)
    assert names_tpl == ["template_custom"]
    assert rules_tpl == []


def test_external_user_rules_dir_and_rules_list_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from typer.testing import CliRunner
    from nullpdf.cli import app

    ext_dir = tmp_path / "user_rules"
    ext_dir.mkdir()
    (ext_dir / "my_corp.yaml").write_text(
        "name: my_corp\n"
        "description: Internal test pack\n"
        "rules:\n"
        "  - id: corp_id\n"
        "    pattern: 'CORP-\\d{5}'\n"
        "    label: '[CORP]'\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("NULLPDF_RULES_DIR", str(ext_dir))

    packs = discover_all_rule_packs(include_templates=True)
    by_name = {p.name: p for p in packs}
    assert "global_pii" in by_name
    assert "latam_ar" in by_name
    assert "my_corp" in by_name
    assert by_name["my_corp"].origin == "user_config"
    assert by_name["template_custom"].is_template is True

    # Load external pack by short name
    pdf = _lines_to_pdf(tmp_path, "corp.pdf", ["Ref: CORP-12345"])
    plan = scan_pdf(pdf, rule_specs=["my_corp"], include_defaults=False)
    assert [(b.rule, b.text) for b in plan.boxes] == [("corp_id", "CORP-12345")]

    runner = CliRunner()
    res = runner.invoke(app, ["rules", "list"])
    assert res.exit_code == 0, res.output
    for expected in ("global_pii", "latam_ar", "es_eu", "us_pii", "br_pii", "mx_pii", "dev_secrets", "finance_general", "template_custom", "my_corp"):
        assert expected in res.output


def test_terms_file_and_manual_mode_cli(tmp_path: Path, fixtures: dict[str, Path]) -> None:
    from typer.testing import CliRunner
    from nullpdf.cli import app
    from nullpdf.models import Plan

    words = tmp_path / "words.txt"
    words.write_text(
        "# Comentario ignorado\n"
        "\n"
        "  Resumen de Cuenta  \n"
        "DOCUMENTO DE PRUEBA\n"
        "# Duplicado ignorado\n"
        "documento de prueba\n",
        encoding="utf-8",
    )
    loaded = load_terms_file(words)
    assert loaded == ["Resumen de Cuenta", "DOCUMENTO DE PRUEBA"]

    runner = CliRunner()
    plan_manual = tmp_path / "manual.plan.json"
    r_man = runner.invoke(app, ["scan", str(fixtures["pii_standard"]), "--manual", "-o", str(plan_manual)])
    assert r_man.exit_code == 0, r_man.output
    p_man = Plan.model_validate_json(plan_manual.read_text(encoding="utf-8"))
    assert p_man.boxes == []
    assert p_man.rules_applied == []

    plan_words = tmp_path / "words.plan.json"
    r_words = runner.invoke(
        app,
        ["scan", str(fixtures["pii_standard"]), "--manual", "--terms-file", str(words), "-o", str(plan_words)],
    )
    assert r_words.exit_code == 0, r_words.output
    p_words = Plan.model_validate_json(plan_words.read_text(encoding="utf-8"))
    assert {b.text.lower() for b in p_words.boxes} == {"resumen de cuenta", "documento de prueba"}

    out_pdf = tmp_path / "applied_words.pdf"
    r_apply = runner.invoke(
        app,
        ["apply", str(fixtures["pii_standard"]), "-o", str(out_pdf), "--manual", "--terms-file", str(words)],
    )
    assert r_apply.exit_code == 0, r_apply.output
