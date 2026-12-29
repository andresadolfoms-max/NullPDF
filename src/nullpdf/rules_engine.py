"""YAML rule pack loader and built-in mathematical validators."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

import yaml

from nullpdf import get_resource_path


def validate_luhn(text: str) -> bool:
    """Validate 13-19 digit payment card numbers using the Luhn algorithm."""
    digits = [int(ch) for ch in text if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    for idx, d in enumerate(reversed(digits)):
        if idx % 2 == 1:
            doubled = d * 2
            total += doubled - 9 if doubled > 9 else doubled
        else:
            total += d
    return total % 10 == 0


def validate_mod11_ar(text: str) -> bool:
    """Validate Argentine CUIT/CUIL (11 digits) using AFIP mod-11 check digit."""
    digits = [int(ch) for ch in text if ch.isdigit()]
    if len(digits) != 11:
        return False
    prefix = digits[0] * 10 + digits[1]
    if prefix not in {20, 23, 24, 27, 30, 33, 34}:
        return False
    weights = (5, 4, 3, 2, 7, 6, 5, 4, 3, 2)
    total = sum(d * w for d, w in zip(digits[:10], weights))
    rem = total % 11
    if rem == 0:
        expected = 0
    elif rem == 1:
        return prefix == 23 and digits[10] in (4, 9)
    else:
        expected = 11 - rem
    return digits[10] == expected


def validate_iban(text: str) -> bool:
    """Validate IBAN codes using ISO 7064 mod-97-10."""
    compact = re.sub(r"\s+", "", text).upper()
    if not (15 <= len(compact) <= 34):
        return False
    if not (compact[:2].isalpha() and compact[2:4].isdigit() and compact.isalnum()):
        return False
    rearranged = compact[4:] + compact[:4]
    numeric_parts: list[str] = []
    for ch in rearranged:
        if ch.isdigit():
            numeric_parts.append(ch)
        else:
            numeric_parts.append(str(ord(ch) - ord("A") + 10))
    rem = 0
    for ch in "".join(numeric_parts):
        rem = (rem * 10 + int(ch)) % 97
    return rem == 1


VALIDATORS: dict[str, Callable[[str], bool]] = {
    "luhn": validate_luhn,
    "mod11_ar": validate_mod11_ar,
    "iban": validate_iban,
}


@dataclass(frozen=True)
class CompiledRule:
    """A compiled detection rule loaded from YAML, --terms, or --regex."""

    rule_id: str
    regex: re.Pattern[str]
    validator: Callable[[str], bool] | None = None
    validator_name: str | None = None
    near_keywords: tuple[re.Pattern[str], ...] = field(default_factory=tuple)
    window_chars: int = 30
    label: str = "[CENSURADO]"
    join_linebreaks: bool = False
    description: str = ""
    pack: str = "custom"

    def matches_context(self, text: str, start: int, end: int) -> bool:
        """Check whether any near_keyword appears within `window_chars` of [start, end)."""
        if not self.near_keywords:
            return True
        lo = max(0, start - self.window_chars)
        hi = min(len(text), end + self.window_chars)
        window = text[lo:hi]
        return any(kw_re.search(window) for kw_re in self.near_keywords)

    def is_valid_match(self, match_text: str) -> bool:
        if self.validator is None:
            return True
        return self.validator(match_text)


def _compile_keyword_pattern(keyword: str) -> re.Pattern[str]:
    escaped = re.escape(keyword.strip())
    prefix = r"(?<!\w)"
    suffix = r"(?!\w)" if keyword.strip()[-1:].isalnum() else ""
    return re.compile(f"{prefix}{escaped}{suffix}", re.IGNORECASE)


def get_rules_dir() -> Path:
    """Return the bundled `rules/` directory path."""
    return get_resource_path("rules")


def list_bundled_rule_files() -> list[Path]:
    """List bundled YAML rule pack files sorted deterministically."""
    rules_dir = get_rules_dir()
    if not rules_dir.exists():
        return []
    return sorted(
        p for p in rules_dir.iterdir() if p.is_file() and p.suffix.lower() in {".yaml", ".yml"}
    )


def resolve_rule_spec(spec: str) -> Path:
    """Resolve a rule name (e.g. 'global_pii') or filesystem path to a YAML file."""
    path = Path(spec)
    if path.exists():
        return path
    rules_dir = get_rules_dir()
    for suffix in ("", ".yaml", ".yml"):
        candidate = rules_dir / f"{spec}{suffix}"
        if candidate.exists():
            return candidate
    raise FileNotFoundError(f"Rule pack not found: {spec}")


def load_rule_file(path: Path) -> tuple[str, list[CompiledRule]]:
    """Parse a single YAML rule file into CompiledRule instances."""
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or "rules" not in raw:
        raise ValueError(f"Invalid rule pack format in {path}")
    pack_name = str(raw.get("name", path.stem))
    compiled: list[CompiledRule] = []
    for entry in raw.get("rules") or []:
        rule_id = str(entry["id"])
        pattern_str = str(entry["pattern"])
        flag_names = entry.get("flags") or []
        flags = 0
        for name in flag_names:
            upper = str(name).upper()
            if hasattr(re, upper):
                flags |= getattr(re, upper)
        compiled_re = re.compile(pattern_str, flags)

        validator_name = entry.get("validator")
        validator_fn: Callable[[str], bool] | None = None
        if validator_name:
            vkey = str(validator_name).lower()
            if vkey not in VALIDATORS:
                raise ValueError(f"Unknown validator '{validator_name}' in rule '{rule_id}'")
            validator_fn = VALIDATORS[vkey]

        near_raw = entry.get("near_keywords") or []
        near_patterns = tuple(_compile_keyword_pattern(str(k)) for k in near_raw if str(k).strip())
        window_chars = int(entry.get("window_chars", 30))
        label = str(entry.get("label") or "[CENSURADO]")
        join_linebreaks = bool(entry.get("join_linebreaks", False))
        description = str(entry.get("description") or "")

        compiled.append(
            CompiledRule(
                rule_id=rule_id,
                regex=compiled_re,
                validator=validator_fn,
                validator_name=validator_name,
                near_keywords=near_patterns,
                window_chars=window_chars,
                label=label,
                join_linebreaks=join_linebreaks,
                description=description,
                pack=pack_name,
            )
        )
    return pack_name, compiled


BASE_RULE_PACK = "global_pii"


def build_rules(
    rule_specs: list[str] | None = None,
    terms: list[str] | None = None,
    regexes: list[str] | None = None,
    include_defaults: bool = True,
) -> tuple[list[str], list[CompiledRule]]:
    """Load YAML rule packs plus ad-hoc literal terms and regex patterns.

    When `include_defaults=True`:
      - If `rule_specs` is omitted, all bundled YAML packs are loaded.
      - If `rule_specs` is provided, `global_pii.yaml` is ALWAYS loaded first as base
        and the requested packs are stacked/combined on top (deduplicated by resolved path).
    When `include_defaults=False` (`--no-default-rules`), only explicitly specified
    packs/terms/regexes are loaded.
    """
    applied_names: list[str] = []
    rules: list[CompiledRule] = []
    loaded_paths: set[Path] = set()

    def _add_pack_path(path: Path) -> None:
        resolved = path.resolve()
        if resolved in loaded_paths:
            return
        loaded_paths.add(resolved)
        pack_name, pack_rules = load_rule_file(resolved)
        applied_names.append(pack_name)
        rules.extend(pack_rules)

    if rule_specs:
        if include_defaults:
            try:
                base_path = resolve_rule_spec(BASE_RULE_PACK)
            except FileNotFoundError:
                base_path = None
            if base_path is not None:
                _add_pack_path(base_path)
        for spec in rule_specs:
            _add_pack_path(resolve_rule_spec(spec))
    elif include_defaults:
        for path in list_bundled_rule_files():
            _add_pack_path(path)

    for idx, term in enumerate(terms or [], start=1):
        cleaned = term.strip()
        if not cleaned:
            continue
        rules.append(
            CompiledRule(
                rule_id=f"term:{cleaned[:32]}",
                regex=re.compile(re.escape(cleaned), re.IGNORECASE),
                label="[CENSURADO]",
                join_linebreaks=True,
                description=f"Literal term #{idx}",
                pack="cli_terms",
            )
        )
        if "cli_terms" not in applied_names:
            applied_names.append("cli_terms")

    for idx, pat in enumerate(regexes or [], start=1):
        if not pat:
            continue
        rules.append(
            CompiledRule(
                rule_id=f"regex:{idx}",
                regex=re.compile(pat),
                label="[CENSURADO]",
                join_linebreaks=True,
                description=f"Custom regex #{idx}",
                pack="cli_regex",
            )
        )
        if "cli_regex" not in applied_names:
            applied_names.append("cli_regex")

    return applied_names, rules
