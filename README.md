# NullPDF

**Censurador destructivo y verificable de PDFs — 100% local/offline, sin telemetría y Open Source.**

NullPDF elimina información sensible de documentos PDF de forma **irreversible** (destrucción selectiva híbrida por rasterización) y verifica forensemente el resultado en **3 capas** para garantizar cero fugas ocultas en texto lógico, estructura interna o streams crudos.

---

## Características principales

- **100% offline y privado:** sin OCR, sin IA/LLM en la nube, sin telemetría ni sincronización externa.
- **Destrucción selectiva híbrida:**
  - Las páginas **con** cajas de censura se rasterizan (250–300 DPI por defecto), se enmascaran de forma opaca (negro sólido o modo ahorrador de tinta) y se reconstruyen **sin capa de texto**.
  - Las páginas **sin** censuras se copian en modo vectorial intacto (preservando texto seleccionable y tamaño liviano).
- **Soporte robusto de geometría hostil:** páginas rotadas (`/Rotate 90/180/270`), `/CropBox` desplazados, emails partidos entre líneas y fragmentos `BT..ET` separados.
- **Purga estructural:** reconstruye siempre un PDF limpio (`pikepdf.Pdf.new()`), eliminando historial incremental, objetos huérfanos, `docinfo`, XMP, **todas** las anotaciones (`/Annots`: notas, comentarios y enlaces `/URI` con tokens) por defecto salvo `--keep-links`, `/AcroForm`, `/Outlines`, `/EmbeddedFiles`, `/StructTreeRoot`, `/PieceInfo`, `/OCProperties` (forzando rasterización desde el PDF original en páginas con capas OCG para mantener invisibles las capas `OFF` y destruirlas del binario) y acciones activas.
- **Privacidad por defecto:** el PDF censurado sale **100% anónimo**, sin ninguna huella ni metadato de NullPDF salvo que se pase explícitamente `--attest`.
- **Modos de endurecimiento opcionales:** `--rasterize-all` (elimina también subsets `/ToUnicode` compartidos entre páginas) y `--paranoid` (activa `--rasterize-all` + jitter aleatorio criptográfico `+2..+12 pt` en el ancho de las cajas y normalización de altura en `/Link` contra ataques de *width-matching*).
- **PDFs cifrados:** los PDFs con contraseña de propietario y apertura vacía se procesan normalmente; los protegidos con contraseña de usuario fallan de forma limpia (`exit 1`, sin traceback ni temporales residuales).
- **Recibo forense y firma Ed25519:** genera opcionalmente `recibo.json` con SHA-256 de entrada/salida y firma criptográfica Ed25519 verificable.
- **Selector visual híbrido local (`nullpdf ui`):** microservidor estrictamente en `127.0.0.1` (puerto efímero, cero llamadas externas) blindado contra DNS Rebinding, CSRF y lecturas cross-origin (`Host` exacto `127.0.0.1:<puerto>`, `Origin` + `Sec-Fetch-Site: same-origin` en `POST`, `X-NullPDF-Token` también en `/api/info` y `/api/page/*.png`, CSP con `nonce` por sesión, `CORP`/`COOP: same-origin`, `Content-Disposition` con allowlist y cierre ordenado ante `SIGINT`/`SIGTERM`).
- **Motor de reglas YAML extensible:** paquetes incluidos `global_pii.yaml` (emails, tarjetas con Luhn, teléfonos, IBAN con mod-97) y `latam_ar.yaml` (CUIT/CUIL mod-11, DNI con contexto).
- **Plugins seguros:** nunca carga código Python externo automáticamente; solo bajo el flag explícito `--plugin ruta.py`.

---

## Requisitos y stack (dependencias 100% permisivas)

NullPDF **no** utiliza dependencias AGPL como `PyMuPDF`/`fitz`. Stack principal:

- `pdfplumber` (MIT) — extracción y coordenadas exactas por carácter
- `pypdfium2` (Apache-2.0 / BSD-3) + `Pillow` (HPND) — rasterización selectiva y enmascarado
- `pikepdf` (MPL-2.0) — ensamblado limpio, purga estructural e inspección de streams
- `typer` + `rich` (MIT) — CLI
- `pyyaml` (MIT) — motor de reglas extensibles
- `cryptography` (Apache-2.0 / BSD) — firmas Ed25519 opcionales
- `fastapi` + `uvicorn` (MIT / BSD) — UI local en `127.0.0.1`
- `pytest` + `reportlab` — testing adversario con PDFs sintéticos (sin datos reales)
- `pyinstaller` — empaquetado standalone (Windows `.exe` y Linux)

---

## Instalación (desarrollo)

```bash
uv sync --dev
uv run nullpdf --version
```

---

## Uso CLI

### 1. Escanear y generar plan editable (`scan`)

```bash
uv run nullpdf scan documento.pdf -o plan.json
```

Opciones útiles:
- `--rules ruta/mi_pais.yaml` — añade/combina paquetes YAML sobre `global_pii.yaml` (repetible)
- `--terms "Nombre Secreto"` — añadir términos literales
- `--regex "EXP-\d{6}"` — añadir regex personalizada
- `--no-default-rules` — desactivar explícitamente `global_pii.yaml` (solo usar packs/términos pasados)
- `--plugin mi_detector.py` — cargar un detector Python explícito (`detect(page_text, page_num, chars)`)

### 2. Aplicar censura destructiva (`apply`)

```bash
# Anónimo por defecto (sin ninguna marca de NullPDF)
uv run nullpdf apply documento.pdf -o documento_censurado.pdf --plan plan.json

# Modo ahorrador de tinta + recibo firmado con Ed25519
uv run nullpdf apply documento.pdf -o documento_censurado.pdf \
  --plan plan.json \
  --style ink-saver \
  --receipt recibo.json \
  --sign-key clave_privada.pem

# Opcional: incluir sello XMP estándar de auditoría NullPDF
uv run nullpdf apply documento.pdf -o documento_censurado.pdf --attest

# Opcional: conservar enlaces /Link seguros en páginas no censuradas
uv run nullpdf apply documento.pdf -o documento_censurado.pdf --keep-links

# Máxima seguridad contra canales laterales (width-matching y subsets /ToUnicode)
uv run nullpdf apply documento.pdf -o documento_censurado.pdf --paranoid
```

Flags de seguridad adicionales en `apply` y `ui`:
- `--keep-links` — conserva **únicamente** enlaces `/Link` seguros (sin `mailto:` ni términos censurados) en páginas no censuradas. Por defecto se purgan **todas** las anotaciones en todas las páginas.
- `--rasterize-all` — fuerza la rasterización de todas las páginas, eliminando subsets de fuentes `/ToUnicode` compartidos.
- `--paranoid` — activa `--rasterize-all`, normaliza la altura de cajas `/Link` al texto superpuesto y añade jitter aleatorio (`+2..+12 pt`) al ancho derecho de cada caja.

> NullPDF **nunca** modifica el PDF original in-place.

### 3. Verificar forensemente en 3 capas (`verify`)

```bash
uv run nullpdf verify documento_censurado.pdf \
  --plan plan.json \
  --receipt recibo.json \
  --pubkey clave_publica.pub
```

Capas inspeccionadas:
1. **`layer1_text`**: texto lógico (`pdfplumber` + reconstrucción consciente de rotación 0/90/180/270°).
2. **`layer2_structure`**: `docinfo`, XMP, `/Annots` (`/URI`, `/Contents`, etc.), `/Outlines`, `/AcroForm`, `/Names`, `/StructTreeRoot`, `/OCProperties`, `/OCG` y `/OCMD`.
3. **`layer3_raw_streams`**: descompresión de todos los streams e inspección de bytes crudos en **UTF-8**, **UTF-16BE** y **Latin-1** (más lectura cruda del archivo en disco).

Códigos de salida:
- `0`: cero fugas detectadas (y hash/firma válidos si se especificó `--receipt` / `--pubkey`).
- `1`: fuga detectada o hash/firma inválidos.

### 4. Selector visual local (`ui`)

```bash
uv run nullpdf ui documento.pdf -o documento_censurado.pdf
```

Levanta la interfaz local en `http://127.0.0.1:<puerto-efímero>/` con blindaje anti-DNS-Rebinding (`Host` estricto), `Origin`/`Sec-Fetch-Site: same-origin` en `POST`, `X-NullPDF-Token` en todos los endpoints de datos e imágenes (cargadas vía `fetch` + `blob:`), CSP con `nonce` por sesión y `CORP`/`COOP: same-origin`:
- Clic en cualquier caja auto-detectada para omitir falsos positivos.
- Arrastrar con el mouse para dibujar cajas manuales (firmas, fotos, saldos, QR, escaneos).
- Elegir estilo (**Negro clásico** o **Ahorrador de tinta**), `--keep-links`, `--rasterize-all` o `--paranoid`.
- Advertencias visibles sobre anotaciones/enlaces detectados en el documento.
- Casilla **desmarcada por defecto**: *Incluir sello de auditoría NullPDF en metadatos*.
- Botón **Censurar y Verificar** con auditoría inmediata y descarga del PDF limpio.

---

## Reglas YAML personalizadas

Ejemplo (`rules/mi_pais.yaml`):

```yaml
name: mi_pais
version: "1.0"
description: "Reglas personalizadas"
rules:
  - id: id_fiscal
    pattern: '(?<!\d)\d{2}-\d{8}-\d(?!\d)'
    validator: mod11_ar        # validadores incluidos: luhn, mod11_ar, iban
    near_keywords: ["CUIT", "Fiscal"]
    window_chars: 30
    label: "[ID]"
    join_linebreaks: false
```

---

## Tests adversarios

Todos los PDFs de prueba se generan programáticamente con `reportlab` y `pikepdf` (cero datos reales):

```bash
uv run pytest -v
```

La suite incluye 6 PDFs hostiles (PII estándar, email partido entre líneas/fragmentos, página rotada 90°/180°/270°, `mailto:` oculto en `/Annots`, fugas en XMP/`docinfo` y documento de 5 páginas selectivo), además de tests de `/CropBox` desplazado, bytes UTF-16BE en streams, firmas Ed25519 alteradas, CLI y servidor UI local.

---

## Compilación standalone (Windows y Linux)

```bash
uv run pyinstaller --clean nullpdf.spec
```

En GitHub Actions (`.github/workflows/build.yml`) se compilan y suben como *artifacts* privados:
- `nullpdf-windows-x64.exe`
- `nullpdf-linux-x64`

---

## Licencia

Distribuido bajo la licencia **GNU Affero General Public License v3.0 (`AGPL-3.0-only`)**. Consulta [LICENSE](LICENSE).
