# Contributing to NullPDF

Thank you for helping improve NullPDF. Contributions for new country or industry rule packs, mathematical validators, and adversarial test cases are especially welcome.

## Mandatory Rules

1. **Zero real personal data or private PDFs.** Never commit real names, IDs, cards, emails, phone numbers, tokens, or real PDF files in PRs or issues. Generate all test PDFs programmatically with `reportlab` and `pikepdf`.
2. **Permissive dependency licenses only.** Do **not** add AGPL dependencies such as `PyMuPDF`/`fitz`. (NullPDF itself is licensed under GNU AGPLv3.)
3. **Offline-first privacy.** No OCR services, cloud LLMs, telemetry, or external network requests.
4. **No unverified changes.** Every rule pack or validator change must pass `uv run pytest -v` including both **valid synthetic matches** and **invalid decoys** (false-positive checks).

## Adding a New Rule Pack

1. Copy [`rules/template_custom.yaml`](rules/template_custom.yaml) to `rules/<region_or_domain>.yaml`.
2. Set a unique lowercase `name:`, a short `description:`, and add rules using:
   - `id`: unique snake_case identifier.
   - `pattern`: regex pattern (avoid catastrophic backtracking).
   - `validator`: optional built-in validator name from `VALIDATORS` in `src/nullpdf/rules_engine.py`.
   - `near_keywords` + `window_chars`: require context keywords whenever a numeric format could match harmless numbers (e.g., batch IDs, dates, invoice counts).
   - `label`: short bracketed tag for `--style ink-saver` (e.g., `[TAX_ID]`).
   - `join_linebreaks`: `true` only when the token commonly wraps across lines (emails, URLs, long tokens).
3. If your identifier has a mathematical checksum (mod-10, mod-11, mod-97, etc.), implement a pure helper `validate_<name>(text: str) -> bool` in `src/nullpdf/rules_engine.py` and register it in `VALIDATORS`.
4. Add unit tests in `tests/test_detectors.py` covering:
   - At least one valid synthetic match loaded via short name (`build_rules(rule_specs=["<name>"])` and/or `scan_pdf`).
   - Invalid checksum or missing-context decoys asserting **zero** false positives.
5. Verify locally:
   ```bash
   uv run pytest -v
   uv run nullpdf rules list
   ```

## License Notice

By contributing to NullPDF, you agree that your contributions will be licensed under the repository's license (**GNU AGPL-3.0-or-later**).
