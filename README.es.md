# NullPDF

[English](README.md) | [Español](README.es.md)

**Censurador destructivo y verificable de PDFs — 100 % offline, sin telemetría y Open Source.**

![NullPDF Demo](assets/demo.gif)
*Censura interactiva 100 % offline (`nullpdf ui`) con detección automática de PII, dibujo de cajas manuales y verificación forense de 3 capas (`nullpdf verify`).*

## Qué es NullPDF y por qué existe

Dibujar un rectángulo negro sobre texto en un editor de PDF suele dejar intacto el texto copiable debajo, enlaces `mailto:` ocultos, historial de revisiones incrementales, metadatos XMP o capas opcionales (OCG). Subir documentos confidenciales a servicios en la nube reemplaza un riesgo de privacidad por otro.

NullPDF resuelve esto mediante un **pipeline determinista y local de 4 etapas**:

1. **Detección (`scan`):** Reconstruye líneas visuales en rotaciones 0/90/180/270°, soporta texto fragmentado o partido entre líneas, decodifica glifos PUA mediante `/ActualText` (ISO 32000, habitual en Google Docs / Skia) e inspecciona `/Annots` y metadatos.
2. **Rasterización selectiva híbrida (`apply`):** Las páginas **con** cajas de censura (o que referencien capas OCG ocultas) se renderizan con `pypdfium2` a 250–300 DPI, se enmascaran de forma opaca con `Pillow` (negro sólido o modo ahorrador de tinta con etiqueta) y se reconstruyen **sin capa de texto**. Las páginas limpias se conservan vectoriales y seleccionables (salvo que se active `--rasterize-all` o `--paranoid`).
3. **Purga estructural (`sanitizer`):** Ensambla siempre un `pikepdf.Pdf.new()` limpio, eliminando historial incremental, objetos huérfanos, `docinfo`, XMP, **todas** las anotaciones (`/Annots`: notas, comentarios y enlaces `/URI` con tokens) por defecto salvo `--keep-links`, `/AcroForm`, `/Outlines`, `/EmbeddedFiles`, `/StructTreeRoot`, `/PieceInfo`, `/OCProperties` y acciones activas.
4. **Verificación forense de 3 capas (`verify`):** Reabre el PDF resultante y audita:
   - `layer1_text`: texto lógico vía `pdfplumber` y reconstrucción consciente de rotación.
   - `layer2_structure`: `docinfo`, XMP, `/Annots`, `/Outlines`, `/AcroForm`, `/Names`, `/StructTreeRoot`, `/OCProperties`, `/OCG` y `/OCMD`.
   - `layer3_raw_streams`: streams descomprimidos y bytes crudos del archivo en UTF-8, UTF-16BE y Latin-1.

Repositorio: <https://github.com/andresadolfoms-max/NullPDF>

---

## Instalación y uso rápido

### Inicio rápido — Ejecución directa (doble clic / sin argumentos)

Descarga el ejecutable standalone correspondiente desde **GitHub Releases** (`nullpdf-windows-x64.exe` en Windows, `nullpdf-linux-x64` en Linux, junto con `SHA256SUMS.txt` para verificar su integridad). No requiere instalar Python.

- **Windows:** Haz doble clic en `nullpdf-windows-x64.exe` (o ejecuta `.\nullpdf-windows-x64.exe`).
- **Linux:** Dale permisos de ejecución (`chmod +x nullpdf-linux-x64`) y ejecuta `./nullpdf-linux-x64` sin argumentos.
- **Desde fuente:** Ejecuta `uv run nullpdf` (o `uv run nullpdf ui`).

NullPDF levanta automáticamente un servidor estrictamente local en `127.0.0.1`, abre el navegador en el **selector PDF drag-and-drop offline**, te permite revisar o dibujar cajas de censura y descargar el PDF censurado verificado. Al cerrar la ventana de consola o presionar `Ctrl+C`, el servidor se detiene y elimina todos los archivos temporales de la sesión.

### Desde fuente con `uv`

```bash
git clone https://github.com/andresadolfoms-max/NullPDF.git
cd NullPDF
uv sync --dev
uv run nullpdf --version
```

### Automatización y comandos CLI

```bash
# 1. Abrir el selector visual local directamente sobre un archivo
nullpdf ui documento.pdf -o censurado.pdf

# 2. Escanear con global_pii (base) + reglas Argentina + lista de palabras
nullpdf scan documento.pdf --rules latam_ar --terms-file palabras.txt -o plan.json

# 3. Aplicar censura destructiva (anónimo por defecto, sin marcas de NullPDF)
nullpdf apply documento.pdf -o censurado.pdf --plan plan.json

# Modo ahorrador de tinta (fondo claro, borde y etiqueta de regla)
nullpdf apply documento.pdf -o censurado.pdf --plan plan.json --style ink-saver

# Modo paranoico (rasterizar todo + jitter aleatorio de ancho +2..12 pt + altura /Link normalizada)
nullpdf apply documento.pdf -o censurado.pdf --plan plan.json --paranoid

# Sello XMP opcional + recibo forense SHA-256 firmado con Ed25519
nullpdf apply documento.pdf -o censurado.pdf --plan plan.json \
  --attest \
  --receipt recibo.json \
  --sign-key clave_privada.pem

# 4. Auditoría forense de 3 capas (+ validación opcional de firma Ed25519)
nullpdf verify censurado.pdf --plan plan.json --receipt recibo.json --pubkey clave_publica.pub
```

NullPDF **nunca** modifica el PDF original in-place.

---

## Guía de Reglas y Listas de Palabras

### Paquetes integrados

Solo `global_pii.yaml` está activo por defecto para evitar falsos positivos innecesarios. El resto viene empaquetado listo para activar con `--rules <nombre>` o desde los checkboxes de la UI:

| Pack | Alcance | Contenido principal |
| :--- | :--- | :--- |
| `global_pii` *(base)* | Global | Emails, tarjetas (`luhn`), teléfonos internacionales, IBAN (`iban`) |
| `latam_ar` | Argentina | DNI (contexto), CUIT/CUIL (`mod11_ar`), CBU/CVU (`mod10_ar`), Alias (contexto) |
| `es_eu` | España / UE | DNI/NIE (`es_dni`), CIF (`es_cif`), NSS (contexto), VAT europeo (contexto) |
| `us_pii` | Estados Unidos | SSN (`us_ssn`), ITIN (`us_itin`), ABA Routing (`aba_routing` + contexto), teléfono US |
| `br_pii` | Brasil | CPF y CNPJ (`mod11_br`) |
| `mx_pii` | México | CURP (`mx_curp`), RFC (contexto), CLABE (`mx_clabe`) |
| `dev_secrets` | Desarrollo | Claves AWS, tokens GitHub, Stripe live, JWT, cabeceras PEM, Slack/Discord y URLs con parámetros sensibles |
| `finance_general` | Finanzas | Códigos SWIFT/BIC (contexto), montos con contexto (`Saldo`, `Total`, `Importe`, `Balance`), direcciones BTC/ETH |
| `template_custom` | Plantilla | Archivo comentado listo para copiar y adaptar |

### Dónde están ubicadas las reglas

NullPDF descubre paquetes `.yaml` automáticamente sin recompilar en este orden:

1. Carpeta integrada `rules/` (dentro del repo o del binario compilado).
2. Carpeta `./rules/` junto al ejecutable `nullpdf.exe` / `nullpdf`.
3. Carpeta de configuración de usuario:
   - Windows: `%APPDATA%\NullPDF\rules\`
   - Linux: `~/.config/nullpdf/rules/`
   - (Se puede sobrescribir con la variable de entorno `NULLPDF_RULES_DIR`.)

Si un pack de usuario comparte el mismo `name` que uno integrado, el de usuario tiene prioridad. Para listar todos los packs y su ruta exacta en disco:

```bash
nullpdf rules list
```

### Cómo elegir qué paquetes usar

En CLI, `--rules` **se apila** sobre `global_pii` (repetible) y acepta nombres cortos o rutas `.yaml`:

```bash
nullpdf scan contrato.pdf --rules latam_ar --rules dev_secrets -o plan.json
nullpdf apply contrato.pdf -o limpio.pdf --rules ./mi_regla.yaml
```

En `nullpdf ui`, todos los paquetes descubiertos (integrados y de usuario) aparecen como checkboxes en el panel lateral. Por defecto solo `global_pii` está marcado.

### Listas simples de palabras sin programar (`--terms-file`)

Cualquier usuario puede censurar nombres propios, clientes o direcciones desde un `.txt` plano:

```text
# palabras.txt — una palabra o frase por línea
# Las líneas vacías y las que empiezan con # se ignoran
Juan Pérez
Proyecto Interno Orion
Av. Siempreviva 742
```

Uso con `--terms-file` (repetible) en `scan`, `apply` o `ui`:

```bash
nullpdf scan documento.pdf --terms-file palabras.txt -o plan.json
nullpdf ui documento.pdf --terms-file palabras.txt
```

Dentro de `nullpdf ui` también hay un cuadro de texto para escribir o pegar términos propios (separados por coma o salto de línea) y re-escanear al vuelo sin cerrar la interfaz.

### Cómo crear tus propias reglas YAML

Copia [`rules/template_custom.yaml`](rules/template_custom.yaml) a tu carpeta de reglas de usuario, cambia el campo `name:` y descomenta o agrega tus reglas:

```yaml
name: mi_empresa
version: "1.0"
description: "Códigos internos y expedientes"
rules:
  - id: codigo_proyecto
    description: "Códigos internos tipo PROJ-2026-042"
    pattern: '\bPROJ-\d{4}-\d{3}\b'
    validator: null        # nombre opcional de validador integrado
    near_keywords: []      # palabras de contexto opcionales
    window_chars: 30       # distancia máxima para near_keywords
    label: "[PROYECTO]"    # etiqueta en --style ink-saver
    join_linebreaks: false # unir saltos de línea si true
```

Validadores matemáticos integrados:

| Validador | Validación |
| :--- | :--- |
| `luhn` | Tarjetas de pago (13–19 dígitos, descarta secuencias uniformes) |
| `iban` | IBAN internacional (ISO 7064 mod-97-10) |
| `mod11_ar` | CUIT/CUIL argentino (11 dígitos, AFIP mod-11) |
| `mod10_ar` | CBU/CVU argentino (22 dígitos, mod-10 en ambos bloques) |
| `es_dni` | DNI / NIE español (letra módulo 23) |
| `es_cif` | CIF de persona jurídica española |
| `us_ssn` | SSN de EE. UU. (rangos válidos, descarta `000`, `666`, `9xx`) |
| `us_itin` | ITIN de EE. UU. (prefijo y rangos de grupo) |
| `aba_routing` | Número ABA Routing de EE. UU. (checksum y prefijos) |
| `mod11_br` | CPF (11 dígitos) y CNPJ (14 dígitos) de Brasil |
| `mx_clabe` | CLABE interbancaria mexicana (18 dígitos) |
| `mx_curp` | CURP mexicana (estructura oficial y dígito verificador RENAPO) |

Los plugins Python externos **nunca** se cargan automáticamente. Para ejecutar uno explícitamente:

```bash
nullpdf scan documento.pdf --plugin ruta/al/detector.py
```

El módulo debe definir `detect(page_text, page_num, chars) -> list[dict]`.

### Modo 100 % Manual (sin ninguna regla automática)

- En CLI: pasa `--manual` (alias de `--no-default-rules`) en `ui`, `scan` o `apply`:
  ```bash
  nullpdf ui escaneo.pdf --manual -o censurado.pdf
  nullpdf scan documento.pdf --manual -o plan_vacio.json
  ```
- En la UI web: pulsa **"Modo 100 % Manual (quitar todas las reglas)"** para destildar todos los paquetes y limpiar los términos propios conservando las cajas manuales ya dibujadas.

---

## Modelo de seguridad y limitaciones honestas de v1.0

### Protecciones implementadas

- **Capas ocultas OCG:** `/OCProperties` se elimina del catálogo y toda página que referencie `/OCG`/`/OCMD`/`/OC` se rasteriza forzadamente desde el PDF original con `pypdfium2` para mantener invisibles las capas `OFF` y destruirlas del binario.
- **Anotaciones en páginas preservadas:** `strip_all_annots=True` por defecto en todas las páginas (elimina notas adhesivas, comentarios y enlaces `/URI` con tokens). `--keep-links` es opt-in y conserva únicamente `/Link` seguros (sin `mailto:` ni términos prohibidos).
- **Blindaje de `nullpdf ui` (`127.0.0.1`, puerto efímero):**
  - Validación estricta de `Host` (`127.0.0.1:<puerto>`) contra DNS Rebinding.
  - Validación exacta de `Origin` y `Sec-Fetch-Site: same-origin` en peticiones `POST`.
  - Token `X-NullPDF-Token` obligatorio en `/api/info`, `/api/page/*.png` (cargadas vía `fetch()` + `blob:`), `/api/rescan` y `/api/apply`.
  - CSP con `nonce` aleatorio por sesión (`script-src 'nonce-...'`), `Cross-Origin-Resource-Policy: same-origin`, `Cross-Origin-Opener-Policy: same-origin` y sanitización de `Content-Disposition` por allowlist.
  - Cierre ordenado ante `SIGINT` y `SIGTERM`.
- **Privacidad por defecto:** cero telemetría, cero llamadas externas y cero huellas de NullPDF salvo que se indique explícitamente `--attest`.
- **Mitigación de canales laterales:** `--rasterize-all` elimina subsets `/ToUnicode` compartidos; `--paranoid` añade jitter aleatorio criptográfico (`+2..+12 pt`) en el ancho y normaliza la altura de cajas `/Link` al texto superpuesto.
- **Dependencias permisivas:** sin dependencias AGPL (prohibido `PyMuPDF`/`fitz`). Stack principal: `pdfplumber` (MIT), `pypdfium2` (Apache-2.0/BSD-3), `Pillow` (HPND), `pikepdf` (MPL-2.0), `typer`/`rich` (MIT), `pyyaml` (MIT), `cryptography` (Apache-2.0/BSD), `fastapi`/`uvicorn` (MIT/BSD).

### Limitaciones honestas de v1.0

- **Sin OCR automático:** NullPDF no ejecuta OCR sobre imágenes escaneadas. Para escaneos, usa `nullpdf ui --manual` y dibuja las cajas sobre texto, firmas, rostros, saldos o códigos QR.
- **Sin descifrado con contraseña de usuario:** los PDFs bloqueados con contraseña de apertura fallan de forma limpia (`exit 1`, sin traceback ni temporales residuales). Los PDFs con contraseña de propietario y apertura vacía sí se procesan normalmente.

---

## Desarrollo y tests

Todos los PDFs de prueba se generan programáticamente con `reportlab` y `pikepdf` (sin datos personales reales):

```bash
uv run pytest -v
uv run pyinstaller --clean --noconfirm nullpdf.spec
```

Consulta [CONTRIBUTING.md](CONTRIBUTING.md) antes de abrir un Pull Request.

---

## Licencia y autoría

Distribuido bajo licencia **GNU Affero General Public License v3.0 o posterior (`AGPL-3.0-or-later`)**. Consulta [LICENSE](LICENSE).

Copyright (C) 2026 Andrés Adolfo Moresco Skupieñ

Cualquier fork o servicio derivado en red debe mantenerse libre bajo GNU AGPLv3 y conservar la atribución de autoría.
