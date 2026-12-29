"""Hybrid selective rasterization redactor with ink-saver mode and clean PDF assembly."""

from __future__ import annotations

import math
import os
import secrets
import tempfile
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import pikepdf
import pypdfium2 as pdfium
from PIL import Image, ImageDraw, ImageFont

from nullpdf import EncryptedPDFError, __app_name__, __version__
from nullpdf.detectors import scan_pdf
from nullpdf.models import Plan, Receipt, RedactionBox, RedactionStyle, VerificationReport
from nullpdf.rules_engine import merge_terms
from nullpdf.sanitizer import (
    inject_attestation_xmp,
    page_has_ocg,
    sanitize_pdf_metadata,
    sanitize_preserved_page,
    save_clean_pdf,
)
from nullpdf.verifier import sha256_file, sign_receipt, verify_pdf

_ENCRYPTED_MSG = (
    "El PDF está protegido con contraseña de apertura y no puede procesarse "
    "sin desbloquearlo previamente."
)

_CANDIDATE_FONTS = (
    # Windows
    "C:/Windows/Fonts/arialbd.ttf",
    "C:/Windows/Fonts/arial.ttf",
    "C:/Windows/Fonts/segoeui.ttf",
    "C:/Windows/Fonts/consolab.ttf",
    # Linux
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
    # macOS
    "/System/Library/Fonts/Helvetica.ttc",
)


@dataclass
class ApplyResult:
    """Outcome summary returned by `apply_redactions`."""

    output_path: Path
    input_sha256: str
    output_sha256: str
    redacted_pages: list[int]
    preserved_pages: list[int]
    box_count: int
    verification: VerificationReport
    receipt: Receipt | None = None
    receipt_path: Path | None = None


def _load_font(px_size: int) -> ImageFont.ImageFont | ImageFont.FreeTypeFont:
    px_size = max(8, px_size)
    for font_path in _CANDIDATE_FONTS:
        if os.path.exists(font_path):
            try:
                return ImageFont.truetype(font_path, size=px_size)
            except Exception:
                continue
    try:
        return ImageFont.load_default(size=px_size)
    except TypeError:
        return ImageFont.load_default()


def _paint_boxes_on_image(
    img: Image.Image,
    boxes: list[RedactionBox],
    *,
    page_w: float,
    page_h: float,
    style: RedactionStyle,
    padding_pt: float,
) -> Image.Image:
    """Opaque-mask every redaction box on the rendered RGB page image."""
    draw = ImageDraw.Draw(img)
    scale_x = img.width / page_w
    scale_y = img.height / page_h

    for box in boxes:
        bx0, by0, bx1, by1 = box.bbox
        x0 = max(0, int(math.floor((bx0 - padding_pt) * scale_x)))
        y0 = max(0, int(math.floor((by0 - padding_pt) * scale_y)))
        x1 = min(img.width, int(math.ceil((bx1 + padding_pt) * scale_x)))
        y1 = min(img.height, int(math.ceil((by1 + padding_pt) * scale_y)))
        if x1 <= x0 or y1 <= y0:
            continue

        if style == "ink-saver":
            border_w = max(2, int(round(1.5 * min(scale_x, scale_y))))
            draw.rectangle(
                [x0, y0, x1, y1],
                fill=(242, 242, 242),
                outline=(35, 35, 35),
                width=border_w,
            )
            label = (box.label or "[CENSURADO]").strip() or "[CENSURADO]"
            box_w = x1 - x0 - 2 * border_w - 4
            box_h = y1 - y0 - 2 * border_w - 2
            if box_w >= 20 and box_h >= 10:
                font_size = min(int(box_h * 0.72), 48)
                font = _load_font(font_size)
                while font_size >= 8:
                    tb = draw.textbbox((0, 0), label, font=font)
                    tw, th = tb[2] - tb[0], tb[3] - tb[1]
                    if tw <= box_w and th <= box_h:
                        tx = x0 + ((x1 - x0) - tw) / 2.0 - tb[0]
                        ty = y0 + ((y1 - y0) - th) / 2.0 - tb[1]
                        draw.text((tx, ty), label, fill=(25, 25, 25), font=font)
                        break
                    font_size -= 2
                    font = _load_font(font_size)
        else:
            # Classic opaque solid black fill
            draw.rectangle([x0, y0, x1, y1], fill=(0, 0, 0))

    return img


def _append_raster_page(
    out_pdf: pikepdf.Pdf,
    img: Image.Image,
    *,
    page_w: float,
    page_h: float,
) -> None:
    """Embed a flattened RGB image as a clean single PDF page with zero text layer."""
    rgb = img.convert("RGB")
    compressed = zlib.compress(rgb.tobytes(), level=6)

    img_stream = out_pdf.make_stream(compressed)
    img_stream["/Type"] = pikepdf.Name("/XObject")
    img_stream["/Subtype"] = pikepdf.Name("/Image")
    img_stream["/Width"] = rgb.width
    img_stream["/Height"] = rgb.height
    img_stream["/ColorSpace"] = pikepdf.Name("/DeviceRGB")
    img_stream["/BitsPerComponent"] = 8
    img_stream["/Filter"] = pikepdf.Name("/FlateDecode")

    content = f"q\n{page_w:.4f} 0 0 {page_h:.4f} 0 0 cm\n/Im0 Do\nQ\n".encode("ascii")
    content_stream = out_pdf.make_stream(content)

    page_dict = pikepdf.Dictionary(
        Type=pikepdf.Name("/Page"),
        MediaBox=pikepdf.Array([0, 0, float(page_w), float(page_h)]),
        Resources=pikepdf.Dictionary(
            XObject=pikepdf.Dictionary(Im0=img_stream),
        ),
        Contents=content_stream,
    )
    out_pdf.pages.append(pikepdf.Page(out_pdf.make_indirect(page_dict)))


def _normalize_and_jitter_boxes(
    boxes: list[RedactionBox],
    *,
    page_w: float,
    page_h: float,
    paranoid: bool,
) -> list[RedactionBox]:
    """In paranoid mode, normalize /Link annotation height to text height and jitter box widths."""
    if not paranoid:
        return boxes

    rng = secrets.SystemRandom()
    text_boxes = [b for b in boxes if b.source != "annotation"]
    adjusted: list[RedactionBox] = []

    for box in boxes:
        bx0, by0, bx1, by1 = box.bbox
        if box.source == "annotation" and text_boxes:
            overlapping = [
                tb
                for tb in text_boxes
                if min(bx1, tb.bbox[2]) > max(bx0, tb.bbox[0])
                and min(by1, tb.bbox[3]) > max(by0, tb.bbox[1])
            ]
            if overlapping:
                by0 = min(tb.bbox[1] for tb in overlapping)
                by1 = max(tb.bbox[3] for tb in overlapping)
        jitter = rng.uniform(2.0, 12.0)
        bx1 = min(page_w, bx1 + jitter)
        adjusted.append(box.model_copy(update={"bbox": (bx0, by0, bx1, by1)}))

    return adjusted


def render_page_image(
    pdf_path: Path,
    page_num: int,
    *,
    dpi: int = 150,
) -> tuple[Image.Image, float, float]:
    """Render a 1-indexed PDF page upright via pypdfium2 and return (image, width_pt, height_pt)."""
    try:
        with pikepdf.open(pdf_path):
            pass
    except pikepdf.PasswordError as exc:
        raise EncryptedPDFError(_ENCRYPTED_MSG) from exc

    try:
        pdfium_doc = pdfium.PdfDocument(str(pdf_path))
    except pdfium.PdfiumError as exc:
        if "password" in str(exc).lower():
            raise EncryptedPDFError(_ENCRYPTED_MSG) from exc
        raise
    try:
        idx = page_num - 1
        if idx < 0 or idx >= len(pdfium_doc):
            raise IndexError(f"Page {page_num} out of range (1..{len(pdfium_doc)})")
        page = pdfium_doc[idx]
        pw, ph = page.get_size()
        scale = dpi / 72.0
        bitmap = page.render(scale=scale)
        img = bitmap.to_pil().convert("RGB")
        page.close()
        return img, float(pw), float(ph)
    finally:
        pdfium_doc.close()


def apply_redactions(
    src_path: Path,
    dst_path: Path,
    *,
    plan: Plan | None = None,
    rule_specs: list[str] | None = None,
    terms: list[str] | None = None,
    terms_files: list[Path] | None = None,
    regexes: list[str] | None = None,
    include_defaults: bool = True,
    plugin_path: Path | None = None,
    style: RedactionStyle = "black",
    dpi: int = 250,
    padding_pt: float = 2.5,
    attest: bool = False,
    receipt_path: Path | None = None,
    sign_key_path: Path | None = None,
    keep_links: bool = False,
    rasterize_all: bool = False,
    paranoid: bool = False,
) -> ApplyResult:
    """Apply destructive hybrid selective redaction, sanitize structure, and verify output."""
    src_path = Path(src_path)
    dst_path = Path(dst_path)

    if not src_path.exists():
        raise FileNotFoundError(f"Input PDF not found: {src_path}")
    if src_path.resolve() == dst_path.resolve():
        raise ValueError("Refusing to modify input PDF in-place; specify a different output path.")
    if not (72 <= dpi <= 600):
        raise ValueError(f"DPI must be between 72 and 600, got {dpi}")
    if padding_pt < 0:
        raise ValueError(f"Padding must be non-negative, got {padding_pt}")

    effective_rasterize_all = rasterize_all or paranoid
    input_sha = sha256_file(src_path)
    merged_terms = merge_terms(terms, terms_files)

    active_plan = plan
    if active_plan is None:
        active_plan = scan_pdf(
            src_path,
            rule_specs=rule_specs,
            terms=merged_terms,
            regexes=regexes,
            include_defaults=include_defaults,
            plugin_path=plugin_path,
        )

    enabled_boxes = [b for b in active_plan.boxes if b.enabled]
    boxes_by_page: dict[int, list[RedactionBox]] = {}
    for box in enabled_boxes:
        boxes_by_page.setdefault(box.page, []).append(box)

    redacted_pages: list[int] = []
    preserved_pages: list[int] = []
    forbidden_terms_for_annots = list(merged_terms) + [b.text for b in enabled_boxes if b.text]

    dst_path.parent.mkdir(parents=True, exist_ok=True)
    out_pdf = pikepdf.Pdf.new()
    try:
        src_pdf = pikepdf.open(src_path)
    except pikepdf.PasswordError as exc:
        raise EncryptedPDFError(_ENCRYPTED_MSG) from exc
    try:
        pdfium_doc = pdfium.PdfDocument(str(src_path))
    except pdfium.PdfiumError as exc:
        src_pdf.close()
        if "password" in str(exc).lower():
            raise EncryptedPDFError(_ENCRYPTED_MSG) from exc
        raise
    try:
        num_pages = len(src_pdf.pages)
        for page_num in range(1, num_pages + 1):
            src_page = src_pdf.pages[page_num - 1]
            page_boxes = boxes_by_page.get(page_num)
            has_ocg = page_has_ocg(src_page, src_pdf)
            must_rasterize = bool(page_boxes) or effective_rasterize_all or has_ocg

            if not must_rasterize:
                # Copy vectorially into fresh PDF, purging annotations by default unless --keep-links
                out_pdf.pages.append(src_page)
                sanitize_preserved_page(
                    out_pdf.pages[-1],
                    strip_all_annots=not keep_links,
                    keep_links=keep_links,
                    forbidden_terms=forbidden_terms_for_annots,
                )
                preserved_pages.append(page_num)
            else:
                # Always render from the ORIGINAL PDF via pypdfium2 so OFF OCG layers stay invisible
                pdfium_page = pdfium_doc[page_num - 1]
                try:
                    fw, fh = pdfium_page.get_size()
                    # Always use pypdfium2's visual CropBox size so img/page ratios stay exact
                    page_w, page_h = float(fw), float(fh)
                    scale = dpi / 72.0
                    img = pdfium_page.render(scale=scale).to_pil().convert("RGB")
                finally:
                    pdfium_page.close()

                if page_boxes:
                    boxes_to_paint = _normalize_and_jitter_boxes(
                        page_boxes,
                        page_w=page_w,
                        page_h=page_h,
                        paranoid=paranoid,
                    )
                    _paint_boxes_on_image(
                        img,
                        boxes_to_paint,
                        page_w=page_w,
                        page_h=page_h,
                        style=style,
                        padding_pt=padding_pt,
                    )
                _append_raster_page(out_pdf, img, page_w=page_w, page_h=page_h)
                redacted_pages.append(page_num)

        # Always purge document-level metadata, forms, outlines, and embedded files
        sanitize_pdf_metadata(out_pdf)

        # Write atomically via temp file in destination directory
        with tempfile.NamedTemporaryFile(
            dir=dst_path.parent, suffix=".tmp.pdf", delete=False
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
        try:
            save_clean_pdf(out_pdf, tmp_path)
            os.replace(tmp_path, dst_path)
        finally:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)
    finally:
        pdfium_doc.close()
        src_pdf.close()

    # Forensic 3-layer verification BEFORE deciding whether to stamp verified="true"
    verification = verify_pdf(
        dst_path,
        terms=merged_terms,
        regexes=regexes,
        plan=active_plan,
    )

    # Optional explicit --attest XMP block (never emitted by default!)
    if attest:
        rules_summary = ",".join(active_plan.rules_applied) if active_plan.rules_applied else "plan"
        policy_str = f"{rules_summary};style={style}"
        if paranoid:
            policy_str += ";paranoid=true"
        elif rasterize_all:
            policy_str += ";rasterize_all=true"
        with tempfile.NamedTemporaryFile(
            dir=dst_path.parent, suffix=".tmp.pdf", delete=False
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
        try:
            with pikepdf.open(dst_path) as attested_pdf:
                sanitize_pdf_metadata(attested_pdf)
                inject_attestation_xmp(
                    attested_pdf,
                    verified=verification.passed,
                    redacted_pages=redacted_pages,
                    policy=policy_str,
                )
                save_clean_pdf(attested_pdf, tmp_path)
            # Replace only after closing dst_path (required on Windows)
            os.replace(tmp_path, dst_path)
        finally:
            if tmp_path.exists():
                tmp_path.unlink(missing_ok=True)

    output_sha = sha256_file(dst_path)

    receipt: Receipt | None = None
    if receipt_path is not None or sign_key_path is not None:
        receipt = Receipt(
            tool=f"{__app_name__}/{__version__}",
            timestamp_utc=datetime.now(timezone.utc).isoformat(),
            input_sha256=input_sha,
            output_sha256=output_sha,
            redacted_pages=redacted_pages,
            preserved_pages=preserved_pages,
            style=style,
            rules_applied=active_plan.rules_applied,
            box_count=len(enabled_boxes),
            verification=verification,
        )
        if sign_key_path is not None:
            receipt = sign_receipt(receipt, Path(sign_key_path))
        if receipt_path is not None:
            receipt_path = Path(receipt_path)
            receipt_path.parent.mkdir(parents=True, exist_ok=True)
            receipt_path.write_text(receipt.model_dump_json(indent=2), encoding="utf-8")

    return ApplyResult(
        output_path=dst_path,
        input_sha256=input_sha,
        output_sha256=output_sha,
        redacted_pages=redacted_pages,
        preserved_pages=preserved_pages,
        box_count=len(enabled_boxes),
        verification=verification,
        receipt=receipt,
        receipt_path=Path(receipt_path) if receipt_path is not None else None,
    )
