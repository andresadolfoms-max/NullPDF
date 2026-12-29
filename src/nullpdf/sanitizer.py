"""Structural PDF sanitizer: purges docinfo, XMP, /Annots, /AcroForm, /EmbeddedFiles, and optional XMP attestation."""

from __future__ import annotations

from typing import Iterable
from xml.sax.saxutils import escape, quoteattr

import pikepdf

from nullpdf import __app_name__, __version__

NULLPDF_XMP_NS = "https://nullpdf.local/ns/1.0/"

_CATALOG_KEYS_TO_REMOVE = (
    "/Metadata",
    "/AcroForm",
    "/Outlines",
    "/Names",
    "/OpenAction",
    "/AA",
    "/PieceInfo",
    "/StructTreeRoot",
    "/MarkInfo",
    "/AF",
    "/Collection",
    "/Threads",
    "/URI",
    "/SpiderInfo",
)

_PAGE_KEYS_TO_REMOVE_PRESERVED = (
    "/Metadata",
    "/PieceInfo",
    "/AA",
    "/StructParents",
    "/AF",
)


def sanitize_pdf_metadata(pdf: pikepdf.Pdf) -> None:
    """Purge document-level metadata, forms, embedded files, outlines, and active actions."""
    for key in _CATALOG_KEYS_TO_REMOVE:
        if key in pdf.Root:
            del pdf.Root[key]

    # Clear docinfo entries completely and remove /Info from trailer if possible
    for key in list(pdf.docinfo.keys()):
        del pdf.docinfo[key]
    if "/Info" in pdf.trailer:
        del pdf.trailer["/Info"]


def sanitize_preserved_page(
    page: pikepdf.Page,
    strip_all_annots: bool = False,
    forbidden_terms: Iterable[str] = (),
) -> None:
    """Clean metadata/action keys from a non-redacted page copied vectorially."""
    for key in _PAGE_KEYS_TO_REMOVE_PRESERVED:
        if key in page:
            del page[key]

    if "/Annots" not in page:
        return

    if strip_all_annots:
        del page["/Annots"]
        return

    lowered = [t.lower() for t in forbidden_terms if t and len(t) >= 3]
    if not lowered:
        return

    kept = pikepdf.Array()
    removed_any = False
    for annot in page["/Annots"]:
        blob = _annot_text_blob(annot).lower()
        if any(term in blob for term in lowered):
            removed_any = True
            continue
        kept.append(annot)

    if removed_any:
        if len(kept) == 0:
            del page["/Annots"]
        else:
            page["/Annots"] = kept


def _annot_text_blob(obj: object, _seen: set[tuple[int, int]] | None = None) -> str:
    if _seen is None:
        _seen = set()
    if isinstance(obj, (pikepdf.Dictionary, pikepdf.Array)):
        og = obj.objgen
        if og != (0, 0):
            if og in _seen:
                return ""
            _seen.add(og)
    parts: list[str] = []
    if isinstance(obj, pikepdf.String):
        parts.append(str(obj))
    elif isinstance(obj, pikepdf.Dictionary):
        for k, v in obj.items():
            if k in ("/P", "/Parent", "/Next", "/Prev"):
                continue
            parts.append(_annot_text_blob(v, _seen))
    elif isinstance(obj, pikepdf.Array):
        for item in obj:
            parts.append(_annot_text_blob(item, _seen))
    return " ".join(p for p in parts if p)


def inject_attestation_xmp(
    pdf: pikepdf.Pdf,
    *,
    verified: bool,
    redacted_pages: list[int],
    policy: str,
) -> None:
    """Inject a clean, standard XMP attestation packet (only called with explicit --attest)."""
    tool_str = f"{__app_name__}/{__version__}"
    pages_str = ",".join(str(p) for p in redacted_pages) if redacted_pages else "none"
    verified_str = "true" if verified else "false"
    policy_str = policy or "default"

    xmp_xml = (
        '<?xpacket begin="\ufeff" id="W5M0MpCehiHzreSzNTczkc9d"?>'
        '<x:xmpmeta xmlns:x="adobe:ns:meta/">'
        '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        '<rdf:Description rdf:about="" '
        f'xmlns:nullpdf={quoteattr(NULLPDF_XMP_NS)} '
        f'nullpdf:tool={quoteattr(escape(tool_str))} '
        f'nullpdf:verified={quoteattr(verified_str)} '
        f'nullpdf:redacted_pages={quoteattr(pages_str)} '
        f'nullpdf:policy={quoteattr(policy_str)}/>'
        "</rdf:RDF>"
        "</x:xmpmeta>"
        '<?xpacket end="w"?>'
    ).encode("utf-8")

    pdf.Root["/Metadata"] = pdf.make_stream(
        xmp_xml,
        Type=pikepdf.Name("/Metadata"),
        Subtype=pikepdf.Name("/XML"),
    )


def save_clean_pdf(pdf: pikepdf.Pdf, out_path) -> None:
    """Save PDF cleanly without regenerating default docinfo or metadata."""
    pdf.save(
        out_path,
        fix_metadata_version=False,
        preserve_pdfa=False,
        linearize=False,
        compress_streams=True,
        object_stream_mode=pikepdf.ObjectStreamMode.disable,
        deterministic_id=True,
    )
