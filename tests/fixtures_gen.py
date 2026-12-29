"""Deterministic generator of hostile synthetic PDF fixtures (zero real PII)."""

from __future__ import annotations

import io
from pathlib import Path

import pikepdf
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas


def make_luhn_number(prefix: str) -> str:
    """Append a valid Luhn check digit to a numeric prefix."""
    digits = [int(ch) for ch in prefix]
    # Compute check digit for position len(digits)
    total = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 0:
            doubled = d * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += d
    check = (10 - (total % 10)) % 10
    return f"{prefix}{check}"


def make_cuit_mod11(prefix10: str) -> str:
    """Compute a valid Argentine CUIT/CUIL (mod 11) from 10 digits."""
    assert len(prefix10) == 10 and prefix10.isdigit()
    weights = [5, 4, 3, 2, 7, 6, 5, 4, 3, 2]
    total = sum(int(d) * w for d, w in zip(prefix10, weights))
    rem = total % 11
    if rem == 0:
        check = 0
    elif rem == 1:
        raise ValueError("Choose a prefix10 whose mod11 remainder is not 1")
    else:
        check = 11 - rem
    return f"{prefix10[:2]}-{prefix10[2:]}-{check}"


# Deterministic synthetic test values (NOT real personal data)
SYNTHETIC_EMAIL = "juan.perez@ejemplo-test.invalid"
SYNTHETIC_CARD_RAW = make_luhn_number("453201511283036")  # 16-digit valid Luhn
SYNTHETIC_CARD_FMT = " ".join(
    SYNTHETIC_CARD_RAW[i : i + 4] for i in range(0, len(SYNTHETIC_CARD_RAW), 4)
)
SYNTHETIC_PHONE = "+54 11 5555-0199"
SYNTHETIC_CUIT = make_cuit_mod11("2030405060")
SYNTHETIC_CUIT_RAW = SYNTHETIC_CUIT.replace("-", "")
SYNTHETIC_DNI = "30123456"
SAFE_UNLABELED_8_DIGITS = "87654321"

SPLIT_EMAIL_PART1 = "contacto.secreto@"
SPLIT_EMAIL_PART2 = "dominio-privado.org"
SPLIT_EMAIL_FULL = SPLIT_EMAIL_PART1 + SPLIT_EMAIL_PART2

SPLIT_FRAG_1 = "maria."
SPLIT_FRAG_2 = "gomez@"
SPLIT_FRAG_3 = "corp-test.invalid"
SPLIT_FRAG_FULL = SPLIT_FRAG_1 + SPLIT_FRAG_2 + SPLIT_FRAG_3

ROTATED_EMAIL = "rotado.secreto@ejemplo.invalid"
ROTATED_CUIT = make_cuit_mod11("2733445566")
ROTATED_SECRET = "CONFIDENCIAL-ROT90"

MAILTO_SECRET = "secreto@empresa.com"
META_SECRET_AUTHOR = "Agente Secreto X"
META_SECRET_EMAIL = "autor.oculto@interna.invalid"


def _canvas_to_bytes(draw_fn, pagesize=letter) -> bytes:
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=pagesize)
    draw_fn(c)
    c.save()
    return buf.getvalue()


def gen_pii_standard(out_path: Path) -> Path:
    """Fixture 1: standard PII (email, Luhn card, phone, CUIT, DNI with context)."""

    def draw(c: canvas.Canvas) -> None:
        c.setFont("Helvetica-Bold", 14)
        c.drawString(72, 740, "Resumen de Cuenta Sintetico (Prueba)")
        c.setFont("Helvetica", 11)
        c.drawString(72, 700, f"Correo electronico: {SYNTHETIC_EMAIL}")
        c.drawString(72, 675, f"Tarjeta corporativa: {SYNTHETIC_CARD_FMT}")
        c.drawString(72, 650, f"Telefono de contacto: {SYNTHETIC_PHONE}")
        c.drawString(72, 625, f"CUIT fiscal: {SYNTHETIC_CUIT}")
        c.drawString(72, 600, f"DNI titular: {SYNTHETIC_DNI}")
        c.drawString(72, 560, "Fecha de emision: 2026-01-15")
        c.drawString(72, 535, f"Numero de lote interno: {SAFE_UNLABELED_8_DIGITS}")
        c.drawString(72, 510, "Estado: DOCUMENTO DE PRUEBA PUBLICO")

    out_path.write_bytes(_canvas_to_bytes(draw))
    return out_path


def gen_split_email(out_path: Path) -> Path:
    """Fixture 2: email split across two visual lines and separate text fragments."""

    def draw(c: canvas.Canvas) -> None:
        c.setFont("Helvetica-Bold", 13)
        c.drawString(72, 740, "Prueba de correo fragmentado")
        c.setFont("Helvetica", 11)
        # Case A: Email broken across two visual lines
        c.drawString(72, 700, f"Escribir a {SPLIT_EMAIL_PART1}")
        c.drawString(72, 684, SPLIT_EMAIL_PART2)
        # Case B: Email broken into separate positioned text drawing operations (BT..ET)
        y = 640
        x = 72.0
        for frag in (SPLIT_FRAG_1, SPLIT_FRAG_2, SPLIT_FRAG_3):
            c.drawString(x, y, frag)
            x += c.stringWidth(frag, "Helvetica", 11)
        c.drawString(72, 590, "Texto publico que debe permanecer intacto.")

    out_path.write_bytes(_canvas_to_bytes(draw))
    return out_path


def gen_rotated_90(out_path: Path) -> Path:
    """Fixture 3: page rotated /Rotate 90 with sensitive text."""

    def draw(c: canvas.Canvas) -> None:
        c.setFont("Helvetica-Bold", 14)
        c.drawString(100, 500, f"Marca: {ROTATED_SECRET}")
        c.setFont("Helvetica", 12)
        c.drawString(100, 460, f"Email: {ROTATED_EMAIL}")
        c.drawString(100, 420, f"CUIT: {ROTATED_CUIT}")
        c.drawString(100, 200, "Contenido publico lateral")

    raw = _canvas_to_bytes(draw)
    with pikepdf.open(io.BytesIO(raw)) as pdf:
        pdf.pages[0]["/Rotate"] = 90
        pdf.save(out_path)
    return out_path


def gen_hidden_mailto(out_path: Path) -> Path:
    """Fixture 4: hidden mailto:secreto@empresa.com inside /Annots link annotation."""

    def draw(c: canvas.Canvas) -> None:
        c.setFont("Helvetica-Bold", 13)
        c.drawString(72, 740, "Soporte Corporativo")
        c.setFont("Helvetica", 12)
        c.drawString(72, 680, "Click aqui para soporte")
        c.linkURL(
            f"mailto:{MAILTO_SECRET}",
            (70, 672, 230, 696),
            relative=0,
        )
        c.drawString(72, 620, "Texto visible sin el correo electronico.")

    raw = _canvas_to_bytes(draw)
    with pikepdf.open(io.BytesIO(raw)) as pdf:
        # Also inject /Contents inside the annotation dict to make it doubly hostile
        annots = pdf.pages[0].get("/Annots")
        if annots and len(annots) > 0:
            annots[0]["/Contents"] = f"Contacto directo: {MAILTO_SECRET}"
        pdf.save(out_path)
    return out_path


def gen_metadata_leak(out_path: Path) -> Path:
    """Fixture 5: XMP metadata stream and docinfo containing secret author name."""

    def draw(c: canvas.Canvas) -> None:
        c.setFont("Helvetica-Bold", 14)
        c.drawString(72, 740, "Comunicado Publico")
        c.setFont("Helvetica", 11)
        c.drawString(72, 700, "Este documento no contiene secretos visibles en la pagina.")

    raw = _canvas_to_bytes(draw)
    xmp = (
        '<?xpacket begin="\xef\xbb\xbf" id="W5M0MpCehiHzreSzNTczkc9d"?>'
        '<x:xmpmeta xmlns:x="adobe:ns:meta/">'
        '<rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">'
        '<rdf:Description rdf:about="" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/" '
        'xmlns:xmp="http://ns.adobe.com/xap/1.0/">'
        f"<dc:creator><rdf:Seq><rdf:li>{META_SECRET_AUTHOR}</rdf:li></rdf:Seq></dc:creator>"
        f"<dc:description><rdf:Alt><rdf:li xml:lang=\"x-default\">Revisor: {META_SECRET_EMAIL}</rdf:li></rdf:Alt></dc:description>"
        f"<xmp:CreatorTool>Herramienta interna de {META_SECRET_AUTHOR}</xmp:CreatorTool>"
        "</rdf:Description>"
        "</rdf:RDF>"
        "</x:xmpmeta>"
        '<?xpacket end="w"?>'
    ).encode("utf-8")

    with pikepdf.open(io.BytesIO(raw)) as pdf:
        pdf.docinfo["/Author"] = META_SECRET_AUTHOR
        pdf.docinfo["/Title"] = f"Borrador confidencial - {META_SECRET_AUTHOR}"
        pdf.docinfo["/Creator"] = f"InternalTool ({META_SECRET_EMAIL})"
        pdf.docinfo["/Producer"] = "SecretProducer 9.9"
        pdf.docinfo["/Subject"] = META_SECRET_EMAIL
        pdf.Root["/Metadata"] = pdf.make_stream(xmp, Type=pikepdf.Name("/Metadata"), Subtype=pikepdf.Name("/XML"))
        pdf.save(out_path)
    return out_path


def gen_five_pages(out_path: Path) -> Path:
    """Fixture 6: 5-page document where ONLY page 2 contains PII."""

    def draw(c: canvas.Canvas) -> None:
        for page_num in range(1, 6):
            c.setFont("Helvetica-Bold", 14)
            c.drawString(72, 740, f"Pagina {page_num} - Informe Trimestral")
            c.setFont("Helvetica", 11)
            if page_num == 2:
                c.drawString(72, 690, f"Responsable privado: {SYNTHETIC_EMAIL}")
                c.drawString(72, 665, f"Tarjeta asignada: {SYNTHETIC_CARD_FMT}")
                c.drawString(72, 640, f"CUIT proveedor: {SYNTHETIC_CUIT}")
                c.drawString(72, 615, f"DNI firmante: {SYNTHETIC_DNI}")
            else:
                c.drawString(
                    72,
                    690,
                    f"Contenido publico seleccionable de la pagina {page_num}.",
                )
            c.showPage()

    out_path.write_bytes(_canvas_to_bytes(draw))
    return out_path


def generate_all_fixtures(dest_dir: Path) -> dict[str, Path]:
    """Generate all 6 hostile PDFs deterministically into `dest_dir`."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    return {
        "pii_standard": gen_pii_standard(dest_dir / "01_pii_standard.pdf"),
        "split_email": gen_split_email(dest_dir / "02_split_email.pdf"),
        "rotated_90": gen_rotated_90(dest_dir / "03_rotated_90.pdf"),
        "hidden_mailto": gen_hidden_mailto(dest_dir / "04_hidden_mailto.pdf"),
        "metadata_leak": gen_metadata_leak(dest_dir / "05_metadata_leak.pdf"),
        "five_pages": gen_five_pages(dest_dir / "06_five_pages.pdf"),
    }


if __name__ == "__main__":
    import sys

    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("tmp/fixtures")
    paths = generate_all_fixtures(target)
    for name, path in paths.items():
        print(f"{name}: {path}")
