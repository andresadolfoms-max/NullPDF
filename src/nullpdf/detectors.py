"""Visual line reconstruction, orientation-aware char->bbox mapping, and PII scanning."""

from __future__ import annotations

import hashlib
import importlib.util
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pdfplumber
import pikepdf
from pdfminer.pdfdocument import PDFPasswordIncorrect
from pdfplumber.utils.exceptions import PdfminerException

from nullpdf import EncryptedPDFError
from nullpdf.models import BBox, PageInfo, Plan, RedactionBox
from nullpdf.rules_engine import CompiledRule, build_rules, merge_terms

_ENCRYPTED_MSG = (
    "El PDF está protegido con contraseña de apertura y no puede procesarse "
    "sin desbloquearlo previamente."
)

Orientation = str  # "h_ltr" | "h_rtl" | "v_ttb" | "v_btt"


@dataclass
class _MappedLine:
    orientation: Orientation
    perp_pos: float
    axis_start: float
    axis_end: float
    line_size: float
    text: str
    char_boxes: list[BBox | None]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _char_orientation(ch: dict[str, Any]) -> Orientation:
    """Classify character reading direction in visual page space from pdfminer matrix."""
    mat = ch.get("matrix")
    if mat and len(mat) >= 2:
        a, b = float(mat[0]), float(mat[1])
        if abs(a) >= abs(b):
            return "h_ltr" if a >= 0 else "h_rtl"
        # pdfminer matrix uses Y-up: b < 0 means advancing downward (visual top->bottom)
        return "v_ttb" if b < 0 else "v_btt"
    return "h_ltr"


def _bbox_of_chars(boxes: list[BBox]) -> BBox:
    return (
        min(b[0] for b in boxes),
        min(b[1] for b in boxes),
        max(b[2] for b in boxes),
        max(b[3] for b in boxes),
    )


def _clamp_bbox(bbox: BBox, width: float, height: float) -> BBox:
    x0 = max(0.0, min(width, float(bbox[0])))
    y0 = max(0.0, min(height, float(bbox[1])))
    x1 = max(0.0, min(width, float(bbox[2])))
    y1 = max(0.0, min(height, float(bbox[3])))
    if x1 <= x0:
        x1 = min(width, x0 + 1.0)
    if y1 <= y0:
        y1 = min(height, y0 + 1.0)
    return (round(x0, 2), round(y0, 2), round(x1, 2), round(y1, 2))


def pdf_rect_to_visual_bbox(
    rect: tuple[float, float, float, float],
    cropbox: tuple[float, float, float, float],
    rotation: int,
) -> BBox:
    """Convert an unrotated PDF bottom-left Rect into visual top-left page points."""
    bx0, by0, bx1, by1 = cropbox
    bw = bx1 - bx0
    bh = by1 - by0
    rot = rotation % 360

    def _transform_point(px: float, py: float) -> tuple[float, float]:
        u = px - bx0
        v = py - by0
        if rot == 90:
            return (v, u)
        if rot == 180:
            return (bw - u, v)
        if rot == 270:
            return (bh - v, bw - u)
        return (u, bh - v)

    llx, lly, urx, ury = rect
    pts = [
        _transform_point(llx, lly),
        _transform_point(llx, ury),
        _transform_point(urx, lly),
        _transform_point(urx, ury),
    ]
    xs = [p[0] for p in pts]
    ys = [p[1] for p in pts]
    vw, vh = (bh, bw) if rot in (90, 270) else (bw, bh)
    return _clamp_bbox((min(xs), min(ys), max(xs), max(ys)), vw, vh)


def reconstruct_visual_lines(chars: list[dict[str, Any]]) -> list[_MappedLine]:
    """Group chars into visual lines across all 4 rotations with exact char->bbox maps."""
    if not chars:
        return []

    buckets: dict[Orientation, list[dict[str, Any]]] = {}
    for ch in chars:
        txt = ch.get("text")
        if not txt or txt in ("\r", "\n", "\x00"):
            continue
        orient = _char_orientation(ch)
        buckets.setdefault(orient, []).append(ch)

    mapped_lines: list[_MappedLine] = []
    for orient, items in buckets.items():
        def _perp(c: dict[str, Any]) -> float:
            if orient in ("h_ltr", "h_rtl"):
                return (float(c["top"]) + float(c["bottom"])) / 2.0
            return (float(c["x0"]) + float(c["x1"])) / 2.0

        def _axis_key(c: dict[str, Any]) -> float:
            if orient == "h_ltr":
                return float(c["x0"])
            if orient == "h_rtl":
                return -float(c["x1"])
            if orient == "v_ttb":
                return float(c["top"])
            return -float(c["bottom"])

        items_sorted = sorted(items, key=lambda c: (_perp(c), _axis_key(c)))
        groups: list[list[dict[str, Any]]] = []
        group_centers: list[float] = []
        for ch in items_sorted:
            c_perp = _perp(ch)
            c_size = max(4.0, float(ch.get("size") or abs(float(ch["bottom"]) - float(ch["top"]))))
            tol = max(3.0, 0.45 * c_size)
            if groups and abs(c_perp - group_centers[-1]) <= tol:
                groups[-1].append(ch)
                n = len(groups[-1])
                group_centers[-1] = ((group_centers[-1] * (n - 1)) + c_perp) / n
            else:
                groups.append([ch])
                group_centers.append(c_perp)

        for grp, perp_pos in zip(groups, group_centers):
            grp.sort(key=_axis_key)
            sizes = [
                max(
                    4.0,
                    float(
                        c.get("size")
                        or (
                            abs(float(c["bottom"]) - float(c["top"]))
                            if orient in ("h_ltr", "h_rtl")
                            else abs(float(c["x1"]) - float(c["x0"]))
                        )
                    ),
                )
                for c in grp
            ]
            avg_size = sum(sizes) / len(sizes)
            space_gap = max(1.5, 0.22 * avg_size)

            text_parts: list[str] = []
            char_boxes: list[BBox | None] = []
            prev_end: float | None = None
            prev_char = ""

            for ch in grp:
                bbox: BBox = (
                    float(ch["x0"]),
                    float(ch["top"]),
                    float(ch["x1"]),
                    float(ch["bottom"]),
                )
                if orient == "h_ltr":
                    cur_start, cur_end = bbox[0], bbox[2]
                elif orient == "h_rtl":
                    cur_start, cur_end = -bbox[2], -bbox[0]
                elif orient == "v_ttb":
                    cur_start, cur_end = bbox[1], bbox[3]
                else:
                    cur_start, cur_end = -bbox[3], -bbox[1]

                ch_text = str(ch["text"])
                if (
                    prev_end is not None
                    and (cur_start - prev_end) > space_gap
                    and not ch_text.isspace()
                    and not prev_char.isspace()
                ):
                    text_parts.append(" ")
                    char_boxes.append(None)

                for sub in ch_text:
                    text_parts.append(sub)
                    char_boxes.append(bbox)

                prev_end = max(prev_end, cur_end) if prev_end is not None else cur_end
                prev_char = ch_text[-1]

            axis_start = _axis_key(grp[0])
            end_box = grp[-1]
            if orient == "h_ltr":
                axis_end = float(end_box["x1"])
            elif orient == "h_rtl":
                axis_end = -float(end_box["x0"])
            elif orient == "v_ttb":
                axis_end = float(end_box["bottom"])
            else:
                axis_end = -float(end_box["top"])

            mapped_lines.append(
                _MappedLine(
                    orientation=orient,
                    perp_pos=perp_pos,
                    axis_start=axis_start,
                    axis_end=axis_end,
                    line_size=avg_size,
                    text="".join(text_parts),
                    char_boxes=char_boxes,
                )
            )

    mapped_lines.sort(key=lambda ln: (ln.orientation, ln.perp_pos, ln.axis_start))
    return mapped_lines


def _split_match_into_line_bboxes(
    line_ids: list[int],
    char_boxes: list[BBox | None],
    start: int,
    end: int,
    page_w: float,
    page_h: float,
) -> list[BBox]:
    """Convert a character range [start, end) into one tight bbox per spanned visual line."""
    grouped: dict[int, list[BBox]] = {}
    for idx in range(start, end):
        bbox = char_boxes[idx]
        if bbox is None:
            continue
        lid = line_ids[idx]
        grouped.setdefault(lid, []).append(bbox)

    results: list[BBox] = []
    for lid in sorted(grouped):
        if grouped[lid]:
            results.append(_clamp_bbox(_bbox_of_chars(grouped[lid]), page_w, page_h))
    return results


def _build_context(text: str, start: int, end: int, radius: int = 24) -> str:
    lo = max(0, start - radius)
    hi = min(len(text), end + radius)
    return text[lo:hi].replace("\n", " ").strip()


def _bbox_contains(outer: BBox, inner: BBox, tol: float = 1.5) -> bool:
    return (
        inner[0] >= outer[0] - tol
        and inner[1] >= outer[1] - tol
        and inner[2] <= outer[2] + tol
        and inner[3] <= outer[3] + tol
    )


def _dedupe_boxes(boxes: list[RedactionBox]) -> list[RedactionBox]:
    seen: set[tuple[int, str, str, tuple[float, float, float, float]]] = set()
    unique: list[RedactionBox] = []
    for box in boxes:
        key = (
            box.page,
            box.rule,
            box.source,
            tuple(round(v, 1) for v in box.bbox),  # type: ignore[assignment]
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(box)

    # Suppress redundant unvalidated `phone`/`us_phone` boxes completely inside validated numeric IDs
    priority_rules = {"credit_card", "iban", "cuit_cuil", "cbu_ar", "mx_clabe", "br_cpf", "br_cnpj"}
    priority_boxes = [b for b in unique if b.rule in priority_rules]
    out: list[RedactionBox] = []
    for box in unique:
        if box.rule in {"phone", "us_phone"} and any(
            p.page == box.page and p.source == box.source and _bbox_contains(p.bbox, box.bbox)
            for p in priority_boxes
        ):
            continue
        out.append(box)
    return out


def _scan_lines_for_rules(
    lines: list[_MappedLine],
    rules: list[CompiledRule],
    page_num: int,
    page_w: float,
    page_h: float,
) -> list[RedactionBox]:
    found: list[RedactionBox] = []

    # 1. Per-line pass
    for lid, line in enumerate(lines):
        line_ids = [lid] * len(line.text)
        for rule in rules:
            for match in rule.regex.finditer(line.text):
                s, e = match.span()
                matched_text = match.group(0)
                if not rule.is_valid_match(matched_text):
                    continue
                if not rule.matches_context(line.text, s, e):
                    continue
                bboxes = _split_match_into_line_bboxes(
                    line_ids, line.char_boxes, s, e, page_w, page_h
                )
                ctx = _build_context(line.text, s, e)
                for bbox in bboxes:
                    found.append(
                        RedactionBox(
                            page=page_num,
                            bbox=bbox,
                            rule=rule.rule_id,
                            text=matched_text,
                            context=ctx,
                            label=rule.label,
                            source="text",
                        )
                    )

    # 2. Cross-line soft-joined pass for rules allowing split matches across line breaks
    join_rules = [r for r in rules if r.join_linebreaks]
    if join_rules and len(lines) >= 2:
        by_orient: dict[Orientation, list[tuple[int, _MappedLine]]] = {}
        for lid, ln in enumerate(lines):
            by_orient.setdefault(ln.orientation, []).append((lid, ln))

        for _, group in by_orient.items():
            stream_chars: list[str] = []
            stream_boxes: list[BBox | None] = []
            stream_lids: list[int] = []
            joined_positions: list[int] = []

            for g_idx, (lid, ln) in enumerate(group):
                if g_idx > 0:
                    prev_lid, prev_ln = group[g_idx - 1]
                    gap = abs(ln.perp_pos - prev_ln.perp_pos)
                    max_gap = max(28.0, 2.8 * max(ln.line_size, prev_ln.line_size))
                    prev_stripped = prev_ln.text.rstrip()
                    cur_stripped = ln.text.lstrip()
                    joinable_end = bool(prev_stripped) and prev_stripped[-1] in "@.-_/:"
                    joinable_start = bool(cur_stripped) and cur_stripped[0] in "@."
                    if gap <= max_gap and (joinable_end or joinable_start) and cur_stripped:
                        while stream_chars and stream_chars[-1] == " ":
                            stream_chars.pop()
                            stream_boxes.pop()
                            stream_lids.pop()
                        joined_positions.append(len(stream_chars))
                    else:
                        stream_chars.append("\n")
                        stream_boxes.append(None)
                        stream_lids.append(lid)

                for ch, cb in zip(ln.text, ln.char_boxes):
                    stream_chars.append(ch)
                    stream_boxes.append(cb)
                    stream_lids.append(lid)

            if not joined_positions:
                continue

            stream_text = "".join(stream_chars)
            for rule in join_rules:
                for match in rule.regex.finditer(stream_text):
                    s, e = match.span()
                    if not any(s < jp < e for jp in joined_positions):
                        continue
                    matched_text = match.group(0)
                    if not rule.is_valid_match(matched_text):
                        continue
                    if not rule.matches_context(stream_text, s, e):
                        continue
                    bboxes = _split_match_into_line_bboxes(
                        stream_lids, stream_boxes, s, e, page_w, page_h
                    )
                    ctx = _build_context(stream_text, s, e)
                    for bbox in bboxes:
                        found.append(
                            RedactionBox(
                                page=page_num,
                                bbox=bbox,
                                rule=rule.rule_id,
                                text=matched_text,
                                context=ctx,
                                label=rule.label,
                                source="text",
                            )
                        )

    return _dedupe_boxes(found)


def _extract_strings_from_obj(obj: Any, _seen: set[tuple[int, int]] | None = None) -> list[str]:
    """Recursively gather text strings inside a PDF dictionary/array (such as an annotation)."""
    if _seen is None:
        _seen = set()
    if isinstance(obj, (pikepdf.Dictionary, pikepdf.Array)):
        objgen = obj.objgen
        if objgen != (0, 0):
            if objgen in _seen:
                return []
            _seen.add(objgen)

    out: list[str] = []
    if isinstance(obj, pikepdf.String):
        out.append(str(obj))
    elif isinstance(obj, pikepdf.Dictionary):
        for k, v in obj.items():
            if k in ("/P", "/Parent", "/Next", "/Prev"):
                continue
            out.extend(_extract_strings_from_obj(v, _seen))
    elif isinstance(obj, pikepdf.Array):
        for item in obj:
            out.extend(_extract_strings_from_obj(item, _seen))
    return out


def _scan_annotations_and_metadata(
    pdf_path: Path,
    rules: list[CompiledRule],
) -> tuple[list[RedactionBox], list[str], list[str]]:
    """Inspect /Annots (e.g. hidden mailto: links) and docinfo/XMP/OCProperties for PII and warnings."""
    annot_boxes: list[RedactionBox] = []
    meta_findings: list[str] = []
    annot_warnings: list[str] = []

    try:
        pk_ctx = pikepdf.open(pdf_path)
    except pikepdf.PasswordError as exc:
        raise EncryptedPDFError(_ENCRYPTED_MSG) from exc

    with pk_ctx as pdf:
        if "/OCProperties" in pdf.Root:
            meta_findings.append("root:/OCProperties")

        for page_num, page in enumerate(pdf.pages, start=1):
            annots = page.get("/Annots")
            if not annots:
                continue
            crop_obj = page.get("/CropBox") or page.get("/MediaBox")
            cropbox = tuple(float(v) for v in crop_obj) if crop_obj else (0.0, 0.0, 612.0, 792.0)
            rot = int(page.get("/Rotate", 0)) % 360

            for annot in annots:
                if not isinstance(annot, pikepdf.Dictionary):
                    continue
                rect_obj = annot.get("/Rect")
                if rect_obj and len(rect_obj) == 4:
                    rect = tuple(float(v) for v in rect_obj)
                    visual_bbox = pdf_rect_to_visual_bbox(rect, cropbox, rot)  # type: ignore[arg-type]
                else:
                    vw, vh = (
                        (cropbox[3] - cropbox[1], cropbox[2] - cropbox[0])
                        if rot in (90, 270)
                        else (cropbox[2] - cropbox[0], cropbox[3] - cropbox[1])
                    )
                    visual_bbox = (0.0, 0.0, round(vw, 2), round(vh, 2))

                strings = _extract_strings_from_obj(annot)
                combined = " | ".join(s for s in strings if s)

                subtype = str(annot.get("/Subtype", "/Annot")).lstrip("/")
                action = annot.get("/A")
                if isinstance(action, pikepdf.Dictionary) and "/URI" in action:
                    detail = str(action["/URI"])
                else:
                    detail = combined[:80]
                if detail:
                    annot_warnings.append(f"page:{page_num}:{subtype}:{detail[:90]}")
                else:
                    annot_warnings.append(f"page:{page_num}:{subtype}")

                if not combined:
                    continue
                for rule in rules:
                    for match in rule.regex.finditer(combined):
                        mtxt = match.group(0)
                        if not rule.is_valid_match(mtxt):
                            continue
                        if not rule.matches_context(combined, match.start(), match.end()):
                            continue
                        annot_boxes.append(
                            RedactionBox(
                                page=page_num,
                                bbox=visual_bbox,
                                rule=rule.rule_id,
                                text=mtxt,
                                context=f"[ANNOT] {combined[:80]}",
                                label=rule.label,
                                source="annotation",
                            )
                        )

        for k, v in pdf.docinfo.items():
            val_str = str(v)
            for rule in rules:
                for match in rule.regex.finditer(val_str):
                    if rule.is_valid_match(match.group(0)) and rule.matches_context(
                        val_str, match.start(), match.end()
                    ):
                        meta_findings.append(f"docinfo:{k}:{rule.rule_id}")

        if "/Metadata" in pdf.Root:
            try:
                xmp_text = pdf.Root["/Metadata"].read_bytes().decode("utf-8", errors="ignore")
            except Exception:
                xmp_text = ""
            for rule in rules:
                for match in rule.regex.finditer(xmp_text):
                    if rule.is_valid_match(match.group(0)) and rule.matches_context(
                        xmp_text, match.start(), match.end()
                    ):
                        meta_findings.append(f"xmp:{rule.rule_id}")

    return _dedupe_boxes(annot_boxes), sorted(set(meta_findings)), sorted(set(annot_warnings))


def _load_explicit_plugin(plugin_path: Path) -> Any:
    """Explicitly load a user-supplied Python detector plugin (NEVER called automatically)."""
    if not plugin_path.exists():
        raise FileNotFoundError(f"Plugin file not found: {plugin_path}")
    spec = importlib.util.spec_from_file_location("nullpdf_user_plugin", plugin_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load plugin module from {plugin_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if not hasattr(module, "detect") or not callable(module.detect):
        raise ValueError("Plugin module must define a callable `detect(page_text, page_num, chars)`")
    return module


def _decode_cmap_hex(hex_str: str) -> str:
    raw = bytes.fromhex(hex_str)
    if len(raw) == 0:
        return ""
    if len(raw) == 1:
        return chr(raw[0])
    return raw.decode("utf-16-be", errors="ignore")


def _parse_tounicode_cmap(stream_bytes: bytes) -> tuple[dict[bytes, str], int]:
    """Parse bfchar/bfrange entries from a PDF ToUnicode CMap stream."""
    text = stream_bytes.decode("latin-1", errors="ignore")
    mapping: dict[bytes, str] = {}
    code_len = 2

    for block in re.findall(r"beginbfchar(.*?)endbfchar", text, flags=re.DOTALL):
        for src_hex, dst_hex in re.findall(r"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>", block):
            src_bytes = bytes.fromhex(src_hex)
            code_len = len(src_bytes)
            mapping[src_bytes] = _decode_cmap_hex(dst_hex)

    for block in re.findall(r"beginbfrange(.*?)endbfrange", text, flags=re.DOTALL):
        # Range mapped to array: <start> <end> [<dst1> <dst2> ...]
        for start_hex, end_hex, arr_body in re.findall(
            r"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*\[([^\]]*)\]",
            block,
            flags=re.DOTALL,
        ):
            width = len(start_hex) // 2
            code_len = width
            start_val = int(start_hex, 16)
            end_val = int(end_hex, 16)
            dsts = re.findall(r"<([0-9A-Fa-f]+)>", arr_body)
            for offset, dst_hex in enumerate(dsts):
                cur = start_val + offset
                if cur > end_val:
                    break
                mapping[cur.to_bytes(width, "big")] = _decode_cmap_hex(dst_hex)

        # Range mapped sequentially: <start> <end> <dst_start>
        cleaned = re.sub(
            r"<[0-9A-Fa-f]+>\s*<[0-9A-Fa-f]+>\s*\[[^\]]*\]",
            "",
            block,
            flags=re.DOTALL,
        )
        for start_hex, end_hex, dst_hex in re.findall(
            r"<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>\s*<([0-9A-Fa-f]+)>",
            cleaned,
        ):
            width = len(start_hex) // 2
            code_len = width
            start_val = int(start_hex, 16)
            end_val = int(end_hex, 16)
            dst_raw = bytes.fromhex(dst_hex)
            dst_int = int.from_bytes(dst_raw, "big")
            dst_width = len(dst_raw)
            for cur in range(start_val, end_val + 1):
                cur_dst = (dst_int + (cur - start_val)).to_bytes(dst_width, "big")
                mapping[cur.to_bytes(width, "big")] = _decode_cmap_hex(cur_dst.hex())

    return mapping, code_len


def _build_page_actualtext_pua_map(
    pk_page: pikepdf.Page,
) -> tuple[dict[tuple[str, str], str], dict[str, str]]:
    """Extract (font_base_name, PUA_char) -> ActualText mappings from a PDF page.

    PDF generators such as Google Docs / Skia emit OpenType alternate glyphs (e.g.
    '-', '+', ':', '(', ')') as Private Use Area codepoints (U+E000..U+F8FF) wrapped
    in `/Span << /ActualText (...) >> BDC ... EMC` operators. Resolving them directly
    from the content stream restores exact punctuation without hardcoded font tables.
    """
    by_font: dict[tuple[str, str], str] = {}
    candidates_global: dict[str, set[str]] = {}
    visited_forms: set[tuple[int, int]] = set()
    cmap_cache: dict[tuple[int, int], tuple[dict[bytes, str], int, str]] = {}

    def _get_font_info(font_dict: Any) -> tuple[dict[bytes, str], int, str] | None:
        if not isinstance(font_dict, pikepdf.Dictionary):
            return None
        og = font_dict.objgen
        if og != (0, 0) and og in cmap_cache:
            return cmap_cache[og]
        base_font = str(font_dict.get("/BaseFont", "")).lstrip("/")
        tu = font_dict.get("/ToUnicode")
        if tu is None:
            return None
        try:
            tu_bytes = tu.read_bytes()
        except Exception:
            return None
        cmap, code_len = _parse_tounicode_cmap(tu_bytes)
        if str(font_dict.get("/Subtype", "")) != "/Type0" and code_len not in (1, 2):
            code_len = 1
        info = (cmap, code_len, base_font)
        if og != (0, 0):
            cmap_cache[og] = info
        return info

    def _record_raw(raw_bytes: bytes, font_info: tuple[dict[bytes, str], int, str], actual: str) -> None:
        cmap, code_len, base_font = font_info
        if not actual or not raw_bytes:
            return
        if len(raw_bytes) % code_len != 0:
            return
        decoded_chars = [
            cmap.get(raw_bytes[i : i + code_len], "")
            for i in range(0, len(raw_bytes), code_len)
        ]
        decoded = "".join(decoded_chars)
        if len(decoded) == 1 and 0xE000 <= ord(decoded) <= 0xF8FF:
            if base_font:
                by_font[(base_font, decoded)] = actual
            candidates_global.setdefault(decoded, set()).add(actual)

    def _walk_stream(owner: Any, resources: Any) -> None:
        res_dict = resources if isinstance(resources, pikepdf.Dictionary) else pikepdf.Dictionary()
        fonts = res_dict.get("/Font", pikepdf.Dictionary())
        xobjects = res_dict.get("/XObject", pikepdf.Dictionary())

        try:
            instructions = list(pikepdf.parse_content_stream(owner))
        except Exception:
            return

        current_font: str | None = None
        actual_stack: list[str | None] = []

        for operands, operator in instructions:
            op = str(operator)
            if op == "Tf" and len(operands) >= 1:
                current_font = str(operands[0])
            elif op == "BDC":
                actual: str | None = None
                if len(operands) >= 2 and isinstance(operands[1], pikepdf.Dictionary):
                    at_obj = operands[1].get("/ActualText")
                    if at_obj is not None:
                        actual = str(at_obj)
                actual_stack.append(actual)
            elif op == "BMC":
                actual_stack.append(None)
            elif op == "EMC":
                if actual_stack:
                    actual_stack.pop()
            elif op in ("Tj", "TJ") and current_font and actual_stack:
                active_actual = next((a for a in reversed(actual_stack) if a is not None), None)
                if active_actual is None:
                    continue
                font_info = _get_font_info(fonts.get(current_font))
                if font_info is None:
                    continue
                if op == "Tj" and len(operands) >= 1 and isinstance(operands[0], pikepdf.String):
                    _record_raw(bytes(operands[0]), font_info, active_actual)
                elif op == "TJ" and len(operands) >= 1 and isinstance(operands[0], pikepdf.Array):
                    for item in operands[0]:
                        if isinstance(item, pikepdf.String):
                            _record_raw(bytes(item), font_info, active_actual)
            elif op == "Do" and len(operands) >= 1:
                xobj = xobjects.get(str(operands[0]))
                if isinstance(xobj, pikepdf.Stream) and str(xobj.get("/Subtype", "")) == "/Form":
                    og = xobj.objgen
                    if og != (0, 0):
                        if og in visited_forms:
                            continue
                        visited_forms.add(og)
                    nested_res = xobj.get("/Resources") or res_dict
                    _walk_stream(xobj, nested_res)

    _walk_stream(pk_page, pk_page.get("/Resources"))
    global_map = {ch: next(iter(vals)) for ch, vals in candidates_global.items() if len(vals) == 1}
    return by_font, global_map


def _normalize_pua_chars(
    chars: list[dict[str, Any]],
    by_font: dict[tuple[str, str], str],
    global_map: dict[str, str],
) -> list[dict[str, Any]]:
    if not by_font and not global_map:
        return chars
    out: list[dict[str, Any]] = []
    for ch in chars:
        txt = ch.get("text")
        if txt and len(txt) == 1 and 0xE000 <= ord(txt) <= 0xF8FF:
            fname = str(ch.get("fontname") or "")
            mapped = by_font.get((fname, txt))
            if mapped is None:
                # pdfplumber sometimes prefixes subset tags differently; also check unambiguous global map
                mapped = global_map.get(txt)
            if mapped is not None:
                nc = dict(ch)
                nc["text"] = mapped
                out.append(nc)
                continue
        out.append(ch)
    return out


def _extract_pua_maps_by_page(
    pdf_path: Path,
) -> list[tuple[dict[tuple[str, str], str], dict[str, str]]]:
    maps: list[tuple[dict[tuple[str, str], str], dict[str, str]]] = []
    try:
        pk_ctx = pikepdf.open(pdf_path)
    except pikepdf.PasswordError as exc:
        raise EncryptedPDFError(_ENCRYPTED_MSG) from exc
    with pk_ctx as pk_pdf:
        for pk_page in pk_pdf.pages:
            maps.append(_build_page_actualtext_pua_map(pk_page))
    return maps


def scan_pdf(
    pdf_path: Path,
    rule_specs: list[str] | None = None,
    terms: list[str] | None = None,
    terms_files: list[Path] | None = None,
    regexes: list[str] | None = None,
    include_defaults: bool = True,
    plugin_path: Path | None = None,
) -> Plan:
    """Scan a PDF for PII using YAML rules, literal terms, word-list files, regexes, and optional plugin."""
    pdf_path = Path(pdf_path)
    if not pdf_path.exists():
        raise FileNotFoundError(f"Input PDF not found: {pdf_path}")

    merged_terms = merge_terms(terms, terms_files)
    applied_names, rules = build_rules(
        rule_specs=rule_specs,
        terms=merged_terms,
        regexes=regexes,
        include_defaults=include_defaults,
    )

    plugin_mod = None
    if plugin_path is not None:
        plugin_mod = _load_explicit_plugin(Path(plugin_path))
        applied_names.append(f"plugin:{Path(plugin_path).name}")

    pages_info: list[PageInfo] = []
    all_boxes: list[RedactionBox] = []
    pua_maps = _extract_pua_maps_by_page(pdf_path)

    try:
        pdf_ctx = pdfplumber.open(pdf_path)
    except (PDFPasswordIncorrect, PdfminerException) as exc:
        if isinstance(exc, PDFPasswordIncorrect) or "password" in str(exc).lower():
            raise EncryptedPDFError(_ENCRYPTED_MSG) from exc
        raise

    with pdf_ctx as pdf:
        for page_num, page in enumerate(pdf.pages, start=1):
            # Intersect CropBox with MediaBox in visual top-left space so coords match pypdfium2
            mb = getattr(page, "mediabox", page.bbox) or page.bbox
            cb = getattr(page, "cropbox", mb) or mb
            # pdfplumber exposes mediabox/cropbox already in visual top-left coordinates
            eff_x0 = max(float(mb[0]), float(cb[0]))
            eff_y0 = max(float(mb[1]), float(cb[1]))
            eff_x1 = min(float(mb[2]), float(cb[2]))
            eff_y1 = min(float(mb[3]), float(cb[3]))
            if eff_x1 <= eff_x0 or eff_y1 <= eff_y0:
                eff_x0, eff_y0, eff_x1, eff_y1 = (
                    float(page.bbox[0]),
                    float(page.bbox[1]),
                    float(page.bbox[2]),
                    float(page.bbox[3]),
                )
            pw = eff_x1 - eff_x0
            ph = eff_y1 - eff_y0
            rot = int(page.rotation or 0) % 360
            pages_info.append(PageInfo(page=page_num, width=pw, height=ph, rotation=rot))

            # Shift chars into CropBox-origin visual space matching pypdfium2 render()
            if eff_x0 != 0.0 or eff_y0 != 0.0:
                shifted_chars = []
                for ch in page.chars:
                    sc = dict(ch)
                    sc["x0"] = float(ch["x0"]) - eff_x0
                    sc["x1"] = float(ch["x1"]) - eff_x0
                    sc["top"] = float(ch["top"]) - eff_y0
                    sc["bottom"] = float(ch["bottom"]) - eff_y0
                    shifted_chars.append(sc)
            else:
                shifted_chars = page.chars

            by_font, global_map = pua_maps[page_num - 1] if page_num - 1 < len(pua_maps) else ({}, {})
            normalized_chars = _normalize_pua_chars(shifted_chars, by_font, global_map)

            lines = reconstruct_visual_lines(normalized_chars)
            page_boxes = _scan_lines_for_rules(lines, rules, page_num, pw, ph)
            all_boxes.extend(page_boxes)

            if plugin_mod is not None:
                joined_text = "\n".join(ln.text for ln in lines)
                plugin_hits = plugin_mod.detect(joined_text, page_num, normalized_chars) or []
                for hit in plugin_hits:
                    if isinstance(hit, RedactionBox):
                        all_boxes.append(hit)
                    elif isinstance(hit, dict) and "bbox" in hit:
                        raw_bbox = tuple(float(v) for v in hit["bbox"])
                        all_boxes.append(
                            RedactionBox(
                                page=page_num,
                                bbox=_clamp_bbox(raw_bbox, pw, ph),  # type: ignore[arg-type]
                                rule=str(hit.get("rule", "plugin")),
                                text=str(hit.get("text", "")),
                                context=str(hit.get("context", "[PLUGIN]")),
                                label=str(hit.get("label", "[CENSURADO]")),
                                source="plugin",
                            )
                        )

    annot_boxes, meta_findings, annot_warnings = _scan_annotations_and_metadata(pdf_path, rules)
    all_boxes.extend(annot_boxes)
    all_boxes = _dedupe_boxes(all_boxes)

    return Plan(
        source_file=str(pdf_path.name),
        source_sha256=_sha256_file(pdf_path),
        pages=pages_info,
        rules_applied=applied_names,
        boxes=all_boxes,
        metadata_findings=meta_findings,
        annotation_warnings=annot_warnings,
    )


def extract_all_oriented_text(pdf_path: Path) -> list[tuple[int, str]]:
    """Extract orientation-aware reconstructed text per page (handles 0/90/180/270 deg + ActualText PUA)."""
    out: list[tuple[int, str]] = []
    pua_maps = _extract_pua_maps_by_page(Path(pdf_path))
    try:
        pdf_ctx = pdfplumber.open(pdf_path)
    except (PDFPasswordIncorrect, PdfminerException) as exc:
        if isinstance(exc, PDFPasswordIncorrect) or "password" in str(exc).lower():
            raise EncryptedPDFError(_ENCRYPTED_MSG) from exc
        raise
    with pdf_ctx as pdf:
        for page_num, page in enumerate(pdf.pages, start=1):
            by_font, global_map = pua_maps[page_num - 1] if page_num - 1 < len(pua_maps) else ({}, {})
            normalized_chars = _normalize_pua_chars(page.chars, by_font, global_map)
            lines = reconstruct_visual_lines(normalized_chars)
            out.append((page_num, "\n".join(ln.text for ln in lines)))
    return out
