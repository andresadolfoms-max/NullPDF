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
    names, rules = build_rules(rule_specs=[str(custom)])
    assert names == ["acme"]
    assert len(rules) == 1
    assert rules[0].label == "[TICKET]"
