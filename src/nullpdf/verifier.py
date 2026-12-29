"""3-layer forensic PDF verifier and Ed25519 receipt signer/verifier."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path
from typing import Any

import pdfplumber
import pikepdf
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from pdfminer.pdfdocument import PDFPasswordIncorrect
from pdfplumber.utils.exceptions import PdfminerException

from nullpdf import EncryptedPDFError
from nullpdf.detectors import extract_all_oriented_text
from nullpdf.models import LeakFinding, Plan, Receipt, ReceiptSignature, VerificationReport
from nullpdf.rules_engine import CompiledRule, build_rules

_ENCRYPTED_MSG = (
    "El PDF está protegido con contraseña de apertura y no puede procesarse "
    "sin desbloquearlo previamente."
)


def sha256_file(path: Path) -> str:
    """Compute hex SHA-256 digest of a file."""
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical_receipt_payload(receipt: Receipt | dict[str, Any]) -> bytes:
    """Return canonical JSON bytes of a receipt excluding its signature."""
    data = receipt.model_dump() if isinstance(receipt, Receipt) else dict(receipt)
    data.pop("signature", None)
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_receipt(receipt: Receipt, private_key_path: Path) -> Receipt:
    """Sign a receipt with an Ed25519 PEM private key."""
    key_bytes = Path(private_key_path).read_bytes()
    private_key = serialization.load_pem_private_key(key_bytes, password=None)
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("Signing key must be an Ed25519 private key in PEM format")
    sig_bytes = private_key.sign(canonical_receipt_payload(receipt))
    sig_b64 = base64.b64encode(sig_bytes).decode("ascii")
    return receipt.model_copy(
        update={"signature": ReceiptSignature(algorithm="Ed25519", value_b64=sig_b64)}
    )


def _verify_receipt_and_signature(
    pdf_path: Path,
    receipt_path: Path,
    pubkey_path: Path | None = None,
) -> tuple[bool, bool | None, list[LeakFinding]]:
    """Validate receipt output_sha256 and optional Ed25519 signature."""
    raw = json.loads(Path(receipt_path).read_text(encoding="utf-8"))
    receipt = Receipt.model_validate(raw)
    actual_sha = sha256_file(pdf_path)
    hash_valid = receipt.output_sha256.lower() == actual_sha.lower()

    sig_valid: bool | None = None
    if pubkey_path is not None:
        if receipt.signature is None or receipt.signature.algorithm != "Ed25519":
            sig_valid = False
        else:
            try:
                pub_bytes = Path(pubkey_path).read_bytes()
                pubkey = serialization.load_pem_public_key(pub_bytes)
                if not isinstance(pubkey, Ed25519PublicKey):
                    raise ValueError("Public key must be Ed25519 in PEM format")
                sig_bytes = base64.b64decode(receipt.signature.value_b64)
                pubkey.verify(sig_bytes, canonical_receipt_payload(receipt))
                sig_valid = True
            except (InvalidSignature, ValueError):
                sig_valid = False

    return hash_valid, sig_valid, []


def _expand_forbidden_terms(terms: list[str] | None, plan: Plan | None) -> list[str]:
    """Deduplicate literal terms and derive safe high-signal variants (e.g. digits-only cards/CUITs)."""
    seen: set[str] = set()
    out: list[str] = []

    def _add(val: str) -> None:
        cleaned = val.strip()
        if not cleaned:
            return
        key = cleaned.lower()
        if key not in seen:
            seen.add(key)
            out.append(cleaned)

    for term in terms or []:
        _add(term)

    if plan is not None:
        for box in plan.boxes:
            if not box.enabled or not box.text.strip():
                continue
            txt = box.text.strip()
            _add(txt)
            # For structured numeric identifiers (cards, CUIT), also hunt stripped digits
            if box.rule in {"credit_card", "cuit_cuil"}:
                digits = re.sub(r"\D+", "", txt)
                if len(digits) >= 11:
                    _add(digits)

    return out


def _collect_structure_strings(obj: Any, prefix: str, _seen: set[tuple[int, int]] | None = None) -> list[tuple[str, str]]:
    """Recursively collect (location, text) pairs from PDF dictionaries/arrays/strings."""
    if _seen is None:
        _seen = set()
    if isinstance(obj, (pikepdf.Dictionary, pikepdf.Array)):
        og = obj.objgen
        if og != (0, 0):
            if og in _seen:
                return []
            _seen.add(og)

    out: list[tuple[str, str]] = []
    if isinstance(obj, pikepdf.String):
        out.append((prefix, str(obj)))
    elif isinstance(obj, pikepdf.Name):
        # Names rarely hold PII, but check URI/field names if non-trivial
        pass
    elif isinstance(obj, pikepdf.Dictionary):
        for k, v in obj.items():
            if k in ("/P", "/Parent", "/Next", "/Prev"):
                continue
            out.extend(_collect_structure_strings(v, f"{prefix}{k}", _seen))
    elif isinstance(obj, pikepdf.Array):
        for i, item in enumerate(obj):
            out.extend(_collect_structure_strings(item, f"{prefix}[{i}]", _seen))
    elif isinstance(obj, pikepdf.Stream):
        try:
            raw = obj.read_bytes()
        except Exception:
            raw = obj.read_raw_bytes()
        for enc in ("utf-8", "utf-16-be", "latin-1"):
            try:
                decoded = raw.decode(enc, errors="ignore")
            except Exception:
                continue
            if decoded:
                out.append((f"{prefix}({enc})", decoded))
    return out


def _term_in_bytes(data: bytes, term: str) -> str | None:
    """Return the matching encoding name if `term` appears in `data` (UTF-8, UTF-16BE, Latin-1)."""
    data_low = data.lower()
    variants = {term, term.lower()}
    for enc in ("utf-8", "utf-16-be", "latin-1"):
        for variant in variants:
            try:
                needle = variant.encode(enc)
            except UnicodeEncodeError:
                continue
            if not needle:
                continue
            if needle in data or (enc != "utf-16-be" and needle.lower() in data_low):
                return enc
            if enc == "utf-16-be" and needle.lower() in data_low:
                return enc
    return None


def _check_rules_in_text(text: str, rules: list[CompiledRule]) -> list[tuple[str, str]]:
    hits: list[tuple[str, str]] = []
    for rule in rules:
        for match in rule.regex.finditer(text):
            mtxt = match.group(0)
            if rule.is_valid_match(mtxt) and rule.matches_context(text, match.start(), match.end()):
                hits.append((rule.rule_id, mtxt))
    return hits


def verify_pdf(
    pdf_path: Path,
    *,
    terms: list[str] | None = None,
    regexes: list[str] | None = None,
    plan: Plan | None = None,
    rule_specs: list[str] | None = None,
    receipt_path: Path | None = None,
    pubkey_path: Path | None = None,
) -> VerificationReport:
    """Audit a PDF across 3 forensic layers and optionally validate receipt SHA-256 / Ed25519."""
    pdf_path = Path(pdf_path)
    if not pdf_path.exists():
        raise FileNotFoundError(f"PDF not found for verification: {pdf_path}")

    forbidden_terms = _expand_forbidden_terms(terms, plan)
    compiled_regexes: list[tuple[str, re.Pattern[str]]] = [
        (f"regex:{i}", re.compile(p)) for i, p in enumerate(regexes or [], start=1) if p
    ]

    # Load rule packs only when explicitly requested OR when no explicit target/receipt was provided
    extra_rules: list[CompiledRule] = []
    if rule_specs:
        _, extra_rules = build_rules(rule_specs=rule_specs, include_defaults=False)
    elif not forbidden_terms and not compiled_regexes and receipt_path is None:
        _, extra_rules = build_rules(include_defaults=True)

    leaks: list[LeakFinding] = []
    seen_leaks: set[tuple[str, str, str]] = set()

    def _add_leak(layer: str, term: str, location: str, detail: str) -> None:
        key = (layer, term.lower(), location)
        if key in seen_leaks:
            return
        seen_leaks.add(key)
        leaks.append(
            LeakFinding(layer=layer, term=term, location=location, detail=detail)  # type: ignore[arg-type]
        )

    # Early password check via pikepdf (raises EncryptedPDFError cleanly)
    try:
        with pikepdf.open(pdf_path):
            pass
    except pikepdf.PasswordError as exc:
        raise EncryptedPDFError(_ENCRYPTED_MSG) from exc

    # ── Layer 1: Logical text (pdfplumber + orientation-aware reconstruction) ──
    try:
        pdf_ctx = pdfplumber.open(pdf_path)
    except (PDFPasswordIncorrect, PdfminerException) as exc:
        if isinstance(exc, PDFPasswordIncorrect) or "password" in str(exc).lower():
            raise EncryptedPDFError(_ENCRYPTED_MSG) from exc
        raise
    with pdf_ctx as pdf:
        for page_num, page in enumerate(pdf.pages, start=1):
            text = page.extract_text() or ""
            low = text.lower()
            collapsed = "".join(low.split())
            for term in forbidden_terms:
                t_low = term.lower()
                t_col = "".join(t_low.split())
                if t_low in low or (len(t_col) >= 4 and t_col in collapsed):
                    _add_leak("layer1_text", term, f"page:{page_num}", "Detected in logical text")
            for rid, pat in compiled_regexes:
                m = pat.search(text)
                if m:
                    _add_leak("layer1_text", m.group(0), f"page:{page_num}:{rid}", "Regex matched logical text")
            for rid, mtxt in _check_rules_in_text(text, extra_rules):
                _add_leak("layer1_text", mtxt, f"page:{page_num}:{rid}", "Rule matched logical text")

    for page_num, oriented_text in extract_all_oriented_text(pdf_path):
        low = oriented_text.lower()
        collapsed = "".join(low.split())
        for term in forbidden_terms:
            t_low = term.lower()
            t_col = "".join(t_low.split())
            if t_low in low or (len(t_col) >= 4 and t_col in collapsed):
                _add_leak(
                    "layer1_text",
                    term,
                    f"page:{page_num}:oriented",
                    "Detected in orientation-reconstructed text",
                )
        for rid, pat in compiled_regexes:
            m = pat.search(oriented_text)
            if m:
                _add_leak("layer1_text", m.group(0), f"page:{page_num}:oriented:{rid}", "Regex matched oriented text")
        for rid, mtxt in _check_rules_in_text(oriented_text, extra_rules):
            _add_leak("layer1_text", mtxt, f"page:{page_num}:oriented:{rid}", "Rule matched oriented text")

    # ── Layer 2: PDF structure (docinfo, XMP, /Annots, /Outlines, /AcroForm, /Names, /OCProperties) ──
    try:
        pk_ctx = pikepdf.open(pdf_path)
    except pikepdf.PasswordError as exc:
        raise EncryptedPDFError(_ENCRYPTED_MSG) from exc
    with pk_ctx as pdf:
        struct_items: list[tuple[str, str]] = []
        for k, v in pdf.docinfo.items():
            struct_items.append((f"docinfo{k}", str(v)))

        if "/Metadata" in pdf.Root:
            struct_items.extend(_collect_structure_strings(pdf.Root["/Metadata"], "xmp"))

        for page_num, page in enumerate(pdf.pages, start=1):
            if "/Annots" in page:
                struct_items.extend(_collect_structure_strings(page["/Annots"], f"page:{page_num}/Annots"))

        for root_key in (
            "/Outlines",
            "/AcroForm",
            "/Names",
            "/StructTreeRoot",
            "/OpenAction",
            "/AA",
            "/AF",
            "/OCProperties",
        ):
            if root_key in pdf.Root:
                struct_items.extend(_collect_structure_strings(pdf.Root[root_key], f"root{root_key}"))

        if "/OCProperties" in pdf.Root:
            _add_leak(
                "layer2_structure",
                "/OCProperties",
                "root/OCProperties",
                "Optional content properties (/OCProperties) present in PDF",
            )

        for obj in pdf.objects:
            if isinstance(obj, pikepdf.Dictionary) and obj.get("/Type") in (
                pikepdf.Name("/OCG"),
                pikepdf.Name("/OCMD"),
            ):
                obj_loc = f"obj:{obj.objgen[0]}:{obj.objgen[1]}"
                struct_items.extend(_collect_structure_strings(obj, obj_loc))
                _add_leak(
                    "layer2_structure",
                    str(obj.get("/Name", "/OCG")),
                    obj_loc,
                    "Optional content layer (/OCG or /OCMD) survived in PDF",
                )

        for loc, val in struct_items:
            val_low = val.lower()
            for term in forbidden_terms:
                if term.lower() in val_low:
                    _add_leak("layer2_structure", term, loc, f"Found in PDF structure ({loc})")
            for rid, pat in compiled_regexes:
                m = pat.search(val)
                if m:
                    _add_leak("layer2_structure", m.group(0), f"{loc}:{rid}", "Regex matched PDF structure")
            for rid, mtxt in _check_rules_in_text(val, extra_rules):
                _add_leak("layer2_structure", mtxt, f"{loc}:{rid}", "Rule matched PDF structure")

        # ── Layer 3: Decompressed raw streams + all indirect objects ──
        for obj in pdf.objects:
            obj_id = f"obj:{obj.objgen[0]}:{obj.objgen[1]}"
            if isinstance(obj, pikepdf.Stream):
                try:
                    stream_bytes = obj.read_bytes()
                except Exception:
                    stream_bytes = obj.read_raw_bytes()
                for term in forbidden_terms:
                    enc = _term_in_bytes(stream_bytes, term)
                    if enc is not None:
                        _add_leak(
                            "layer3_raw_streams",
                            term,
                            obj_id,
                            f"Found in decompressed stream bytes ({enc})",
                        )
                if compiled_regexes or extra_rules:
                    stream_text = stream_bytes.decode("utf-8", errors="ignore")
                    for rid, pat in compiled_regexes:
                        m = pat.search(stream_text)
                        if m:
                            _add_leak("layer3_raw_streams", m.group(0), f"{obj_id}:{rid}", "Regex matched stream")
                    for rid, mtxt in _check_rules_in_text(stream_text, extra_rules):
                        _add_leak("layer3_raw_streams", mtxt, f"{obj_id}:{rid}", "Rule matched stream")
            elif isinstance(obj, pikepdf.String):
                s_val = str(obj)
                for term in forbidden_terms:
                    if term.lower() in s_val.lower():
                        _add_leak(
                            "layer3_raw_streams",
                            term,
                            obj_id,
                            "Found in indirect PDF string object",
                        )

    # Raw file bytes on disk (catches incremental updates, comments, deleted xref remnants)
    raw_bytes = pdf_path.read_bytes()
    for term in forbidden_terms:
        enc = _term_in_bytes(raw_bytes, term)
        if enc is not None:
            _add_leak(
                "layer3_raw_streams",
                term,
                "raw_file",
                f"Found in raw file bytes ({enc})",
            )

    # ── Optional receipt SHA-256 + Ed25519 signature check ──
    receipt_checked = False
    receipt_hash_valid: bool | None = None
    signature_checked = False
    signature_valid: bool | None = None

    if receipt_path is not None:
        receipt_checked = True
        receipt_hash_valid, signature_valid, r_leaks = _verify_receipt_and_signature(
            pdf_path, receipt_path, pubkey_path
        )
        leaks.extend(r_leaks)
        if pubkey_path is not None:
            signature_checked = True

    passed = (
        len(leaks) == 0
        and (receipt_hash_valid is not False)
        and (signature_valid is not False)
    )

    return VerificationReport(
        passed=passed,
        leaks=leaks,
        receipt_checked=receipt_checked,
        receipt_hash_valid=receipt_hash_valid,
        signature_checked=signature_checked,
        signature_valid=signature_valid,
    )
