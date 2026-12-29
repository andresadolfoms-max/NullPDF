# NullPDF

[English](README.md) | [Español](README.es.md)

**Destructive and forensically verifiable PDF redactor — 100% offline, zero telemetry, Open Source.**

![NullPDF Demo](assets/demo.gif)
*Offline interactive redaction (`nullpdf ui`) with automatic PII detection, manual box drawing, and 3-layer forensic verification (`nullpdf verify`).*

## Why NullPDF Exists

Drawing a black rectangle over text in a PDF editor often leaves the underlying text, copyable characters, hidden `mailto:` links, incremental revision history, XMP metadata, or optional content layers intact. Sending sensitive documents to cloud redaction tools trades one privacy risk for another.

NullPDF solves this with a deterministic, strictly local **4-stage pipeline**:

1. **Detection (`scan`):** Reconstructs visual reading lines across 0/90/180/270-degree rotations, handles split/fragmented text runs, decodes PDF ISO 32000 `/ActualText` PUA glyphs (common in Google Docs / Skia exports), and inspects `/Annots` and metadata.
2. **Selective Hybrid Rasterization (`apply`):** Pages **with** redaction boxes (or referencing hidden OCG layers) are rendered upright via `pypdfium2` at 250–300 DPI, opaquely masked with `Pillow` (solid black or ink-saver label mode), and rebuilt with **zero text layer**. Unredacted clean pages stay vectorial and selectable (unless `--rasterize-all` or `--paranoid` is enabled).
3. **Structural Purge (`sanitizer`):** Reassembles into a brand-new `pikepdf.Pdf.new()`, stripping incremental updates, orphaned objects, `docinfo`, XMP, **all** `/Annots` by default (sticky notes, comments, `/URI` tokens — opt-in `--keep-links` for safe links on preserved pages), `/AcroForm`, `/Outlines`, `/EmbeddedFiles`, `/StructTreeRoot`, `/PieceInfo`, `/OCProperties`, and active actions.
4. **3-Layer Forensic Verification (`verify`):** Re-opens the output and audits:
   - `layer1_text`: `pdfplumber` logical text plus orientation-aware reconstruction.
   - `layer2_structure`: `docinfo`, XMP, `/Annots`, `/Outlines`, `/AcroForm`, `/Names`, `/StructTreeRoot`, `/OCProperties`, `/OCG`, `/OCMD`.
   - `layer3_raw_streams`: Decompressed streams and raw file bytes checked in UTF-8, UTF-16BE, and Latin-1.

Repository: <https://github.com/andresadolfoms-max/NullPDF>

---

## Installation and Quickstart

### Quickstart — Direct Launch (Double-Click / No Arguments)

Download the standalone binary for your platform from **GitHub Releases** (`nullpdf-windows-x64.exe` on Windows, `nullpdf-linux-x64` on Linux, plus `SHA256SUMS.txt` to verify integrity). No Python installation is required.

- **Windows:** Double-click `nullpdf-windows-x64.exe` (or run `.\nullpdf-windows-x64.exe`).
- **Linux:** Make it executable (`chmod +x nullpdf-linux-x64`) and run `./nullpdf-linux-x64` with no arguments.
- **From source:** Run `uv run nullpdf` (or `uv run nullpdf ui`).

NullPDF automatically starts a strictly local server on `127.0.0.1`, opens your browser to the **offline drag-and-drop PDF selector**, lets you review/draw redaction boxes, and delivers the verified redacted PDF for download. Closing the console window or pressing `Ctrl+C` stops the server and deletes all session temporary files.

### From source with `uv`

```bash
git clone https://github.com/andresadolfoms-max/NullPDF.git
cd NullPDF
uv sync --dev
uv run nullpdf --version
```

### Automation and CLI commands

```bash
# 1. Open interactive local UI directly on a specific file
nullpdf ui document.pdf -o redacted.pdf

# 2. Scan with global_pii (default) + Argentina rules + plain-text word list
nullpdf scan document.pdf --rules latam_ar --terms-file words.txt -o plan.json

# 3. Apply destructive redaction (anonymous by default — zero NullPDF metadata)
nullpdf apply document.pdf -o redacted.pdf --plan plan.json

# Ink-saver mode (light background, border, rule label)
nullpdf apply document.pdf -o redacted.pdf --plan plan.json --style ink-saver

# Paranoid mode (rasterize all pages + random +2..12pt width jitter + /Link height normalization)
nullpdf apply document.pdf -o redacted.pdf --plan plan.json --paranoid

# Optional XMP attestation + SHA-256 receipt signed with Ed25519
nullpdf apply document.pdf -o redacted.pdf --plan plan.json \
  --attest \
  --receipt receipt.json \
  --sign-key private_ed25519.pem

# 4. Forensic 3-layer verification (+ optional Ed25519 receipt validation)
nullpdf verify redacted.pdf --plan plan.json --receipt receipt.json --pubkey public_ed25519.pub
```

NullPDF **never** modifies the input PDF in-place.

---

## Rules and Word Lists Guide

### Available rule packs

Only `global_pii.yaml` is active by default to minimize false positives. All other packs are bundled and ready to stack via `--rules <name>` or UI checkboxes:

| Pack | Scope | Highlights |
| :--- | :--- | :--- |
| `global_pii` *(default)* | Global | Emails, payment cards (`luhn`), international phones, IBAN (`iban`) |
| `latam_ar` | Argentina | DNI (context), CUIT/CUIL (`mod11_ar`), CBU/CVU (`mod10_ar`), Alias (context) |
| `es_eu` | Spain & EU | DNI/NIE (`es_dni`), CIF (`es_cif`), NSS (context), EU VAT (context) |
| `us_pii` | United States | SSN (`us_ssn`), ITIN (`us_itin`), ABA Routing (`aba_routing` + context), US phone |
| `br_pii` | Brazil | CPF and CNPJ (`mod11_br`) |
| `mx_pii` | Mexico | CURP (`mx_curp`), RFC (context), CLABE (`mx_clabe`) |
| `dev_secrets` | Engineering | AWS keys, GitHub tokens, Stripe live keys, JWTs, PEM headers, Slack/Discord tokens, sensitive URL params |
| `finance_general` | Finance | SWIFT/BIC (context), contextual monetary amounts, BTC/ETH addresses |
| `template_custom` | Template | Commented starter YAML ready to copy and adapt |

### Where rules live (auto-discovery)

NullPDF discovers YAML packs automatically without recompilation in this order:

1. Bundled `rules/` directory (inside the repo or frozen binary).
2. `./rules/` next to `nullpdf.exe` / `nullpdf` (when running a standalone binary).
3. User configuration directory:
   - Windows: `%APPDATA%\NullPDF\rules\`
   - Linux: `~/.config/nullpdf/rules/`
   - (Can be overridden via the `NULLPDF_RULES_DIR` environment variable.)

User packs with the same `name` override bundled packs. Inspect every discovered pack and its exact path on disk with:

```bash
nullpdf rules list
```

### Selecting packs

In the CLI, `--rules` stacks packs on top of `global_pii` (repeatable) and accepts short names or file paths:

```bash
nullpdf scan contract.pdf --rules latam_ar --rules dev_secrets -o plan.json
nullpdf apply contract.pdf -o clean.pdf --rules ./custom_pack.yaml
```

In `nullpdf ui`, every discovered pack (bundled and user-installed) appears as a checkbox in the sidebar. By default only `global_pii` is checked.

### Plain-text word lists (`--terms-file`)

For non-technical users who want to redact names, clients, or internal labels without writing YAML or regex:

```text
# words.txt — one word or phrase per line
# Lines starting with # and blank lines are ignored
Jane Doe
Acme Internal Project
742 Evergreen Terrace
```

Pass `--terms-file` (repeatable) to `scan`, `apply`, or `ui`:

```bash
nullpdf scan document.pdf --terms-file words.txt -o plan.json
nullpdf ui document.pdf --terms-file words.txt
```

Inside `nullpdf ui`, you can also type or paste terms directly into the **custom terms** box (comma- or newline-separated) and click **Re-escanear** without restarting the server.

### Authoring custom YAML rules

Copy [`rules/template_custom.yaml`](rules/template_custom.yaml) into your user rules directory, rename `name:`, and uncomment or add rules:

```yaml
name: my_company
version: "1.0"
description: "Internal project codes and docket numbers"
rules:
  - id: internal_project_code
    description: "Project codenames like PROJ-2026-042"
    pattern: '\bPROJ-\d{4}-\d{3}\b'
    validator: null        # optional built-in validator name
    near_keywords: []      # optional context words required nearby
    window_chars: 30       # character distance for near_keywords
    label: "[PROJECT]"     # label used in --style ink-saver
    join_linebreaks: false # join across soft line breaks when true
```

Built-in mathematical validators:

| Validator | Checks |
| :--- | :--- |
| `luhn` | Payment cards (13–19 digits, rejects uniform digits) |
| `iban` | International Bank Account Numbers (ISO 7064 mod-97-10) |
| `mod11_ar` | Argentine CUIT/CUIL (11 digits, AFIP mod-11) |
| `mod10_ar` | Argentine CBU/CVU (22 digits, dual-block mod-10) |
| `es_dni` | Spanish DNI / NIE (modulo-23 letter check) |
| `es_cif` | Spanish CIF legal entity identifier |
| `us_ssn` | US SSN valid area/group/serial ranges |
| `us_itin` | US ITIN prefix and group ranges |
| `aba_routing` | US 9-digit ABA routing transit checksum and prefix |
| `mod11_br` | Brazilian CPF (11 digits) and CNPJ (14 digits) |
| `mx_clabe` | Mexican 18-digit CLABE interbank code checksum |
| `mx_curp` | Mexican 18-character CURP format and RENAPO check digit |

Custom Python detectors are **never** loaded automatically. To run one explicitly:

```bash
nullpdf scan document.pdf --plugin path/to/detector.py
```

The module must define `detect(page_text, page_num, chars) -> list[dict]`.

### 100% Manual Mode (no automatic rules)

- CLI: pass `--manual` (alias for `--no-default-rules`) to `ui`, `scan`, or `apply`:
  ```bash
  nullpdf ui scanned_document.pdf --manual -o redacted.pdf
  nullpdf scan document.pdf --manual -o empty_plan.json
  ```
- Web UI: click **"Modo 100 % Manual (quitar todas las reglas)"** to uncheck all rule packs and clear custom terms while preserving any boxes you drew manually.

---

## Security Model and v1.0 Limitations

### Security protections

- **Hidden OCG layers:** `/OCProperties` is purged and any page referencing `/OCG`/`/OCMD`/`/OC` is forcibly rasterized from the original PDF via `pypdfium2` so `OFF` layers stay invisible and are destroyed from the output binary.
- **Annotations on preserved pages:** `strip_all_annots=True` is enforced across all pages by default (removing sticky notes, comments, and `/URI` tokens). Use `--keep-links` only when you explicitly want to keep non-`mailto:` `/Link` annotations on preserved pages.
- **Local UI hardening (`127.0.0.1` ephemeral port):**
  - Strict `Host` validation (`127.0.0.1:<port>`) against DNS Rebinding.
  - Exact `Origin` and `Sec-Fetch-Site: same-origin` validation on state-changing requests.
  - Per-session `X-NullPDF-Token` required on `/api/info`, `/api/page/*.png` (loaded via `fetch()` + `blob:`), `/api/rescan`, and `/api/apply`.
  - Session CSP nonce (`script-src 'nonce-...'`), `Cross-Origin-Resource-Policy: same-origin`, `Cross-Origin-Opener-Policy: same-origin`, and allowlist-sanitized `Content-Disposition`.
  - Clean shutdown on `SIGINT` / `SIGTERM`.
- **Privacy by default:** Zero telemetry, zero external network calls, and zero NullPDF fingerprint in the output PDF unless `--attest` is explicitly passed.
- **Side-channel mitigation:** `--rasterize-all` removes shared `/ToUnicode` font subsets; `--paranoid` adds cryptographic width jitter (`+2..+12 pt`) and normalizes `/Link` box heights to match text boxes.
- **Permissive dependency stack:** Zero AGPL dependencies (no `PyMuPDF`/`fitz`). Core libraries: `pdfplumber` (MIT), `pypdfium2` (Apache-2.0/BSD-3), `Pillow` (HPND), `pikepdf` (MPL-2.0), `typer`/`rich` (MIT), `pyyaml` (MIT), `cryptography` (Apache-2.0/BSD), `fastapi`/`uvicorn` (MIT/BSD).

### Honest v1.0 limitations

- **No OCR:** NullPDF does not run OCR on scanned images or rasterized PDFs. Use `nullpdf ui --manual` to draw boxes over text, signatures, faces, balances, or QR codes on scanned pages.
- **No user-password decryption:** PDFs locked with an open (user) password fail cleanly with exit code `1` and an error message (no traceback or temporary file leak). Owner-password PDFs with an empty open password are processed normally.

---

## Development and Testing

All test PDFs are generated synthetically with `reportlab` and `pikepdf` (no real personal data):

```bash
uv run pytest -v
uv run pyinstaller --clean --noconfirm nullpdf.spec
```

See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.

---

## License and Copyright

Licensed under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)**. See [LICENSE](LICENSE).

Copyright (C) 2026 Andrés Adolfo Moresco Skupieñ

Any fork or network service derived from NullPDF must remain free/open source under AGPLv3 and preserve copyright attribution.
