"""YAML rule pack loader, external directory discovery, word-list loader, and mathematical validators."""

from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Literal

import yaml

from nullpdf import get_resource_path

BASE_RULE_PACK = "global_pii"
RuleOrigin = Literal["bundled", "exe_dir", "user_config", "custom"]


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


def validate_mod10_ar(text: str) -> bool:
    """Validate Argentine CBU/CVU (22 digits) using dual-block mod-10 check digits."""
    digits = [int(ch) for ch in text if ch.isdigit()]
    if len(digits) != 22 or len(set(digits)) == 1:
        return False
    w1 = (7, 1, 3, 9, 7, 1, 3)
    s1 = sum(d * w for d, w in zip(digits[:7], w1))
    if (10 - (s1 % 10)) % 10 != digits[7]:
        return False
    w2 = (3, 9, 7, 1, 3, 9, 7, 1, 3, 9, 7, 1, 3)
    s2 = sum(d * w for d, w in zip(digits[8:21], w2))
    return (10 - (s2 % 10)) % 10 == digits[21]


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


def validate_es_dni(text: str) -> bool:
    """Validate Spanish DNI (8 digits + letter) or NIE ([XYZ] + 7 digits + letter)."""
    compact = re.sub(r"[\s.\-]+", "", text).upper()
    if len(compact) != 9:
        return False
    if compact[0] in "XYZ":
        compact_num = {"X": "0", "Y": "1", "Z": "2"}[compact[0]] + compact[1:8]
    else:
        compact_num = compact[:8]
    letter = compact[8]
    if not compact_num.isdigit() or not letter.isalpha():
        return False
    num = int(compact_num)
    if num == 0:
        return False
    letters = "TRWAGMYFPDXBNJZSQVHLCKE"
    return letters[num % 23] == letter


def validate_es_cif(text: str) -> bool:
    """Validate Spanish CIF entity tax identifier."""
    compact = re.sub(r"[\s.\-]+", "", text).upper()
    if not re.match(r"^[ABCDEFGHJNPQRSUVW]\d{7}[0-9A-J]$", compact):
        return False
    org = compact[0]
    mid = [int(ch) for ch in compact[1:8]]
    ctrl = compact[8]
    even_sum = mid[1] + mid[3] + mid[5]
    odd_sum = 0
    for idx in (0, 2, 4, 6):
        doubled = mid[idx] * 2
        odd_sum += (doubled // 10) + (doubled % 10)
    ctrl_digit = (10 - ((even_sum + odd_sum) % 10)) % 10
    ctrl_letter = "JABCDEFGHI"[ctrl_digit]
    if org in "PQRSNW":
        return ctrl == ctrl_letter
    if org in "ABEH":
        return ctrl == str(ctrl_digit)
    return ctrl in (str(ctrl_digit), ctrl_letter)


def validate_us_ssn(text: str) -> bool:
    """Validate US Social Security Number ranges (excludes 000, 666, 9xx, 00 group, 0000 serial)."""
    raw = re.sub(r"\D+", "", text)
    if len(raw) != 9 or len(set(raw)) == 1:
        return False
    area, group, serial = raw[:3], raw[3:5], raw[5:]
    if area in {"000", "666"} or area.startswith("9"):
        return False
    if group == "00" or serial == "0000":
        return False
    return True


def validate_us_itin(text: str) -> bool:
    """Validate US Individual Taxpayer Identification Number (ITIN) format and group ranges."""
    raw = re.sub(r"\D+", "", text)
    if len(raw) != 9 or not raw.startswith("9"):
        return False
    group = int(raw[3:5])
    serial = raw[5:]
    if serial == "0000":
        return False
    return (50 <= group <= 65) or (70 <= group <= 88) or (90 <= group <= 92) or (94 <= group <= 99)


def validate_aba_routing(text: str) -> bool:
    """Validate 9-digit US ABA routing transit number (prefix range + weighted mod-10 checksum)."""
    raw = re.sub(r"\D+", "", text)
    if len(raw) != 9 or len(set(raw)) == 1:
        return False
    prefix = int(raw[:2])
    valid_prefix = (
        (0 <= prefix <= 12)
        or (21 <= prefix <= 32)
        or (61 <= prefix <= 72)
        or (prefix == 80)
    )
    if not valid_prefix:
        return False
    d = [int(ch) for ch in raw]
    total = 3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8])
    return total % 10 == 0


def validate_mod11_br(text: str) -> bool:
    """Validate Brazilian CPF (11 digits) or CNPJ (14 digits) using standard mod-11 check digits."""
    digits = [int(ch) for ch in text if ch.isdigit()]
    if len(set(digits)) == 1:
        return False

    if len(digits) == 11:
        s1 = sum(d * w for d, w in zip(digits[:9], range(10, 1, -1)))
        r1 = s1 % 11
        c1 = 0 if r1 < 2 else 11 - r1
        if digits[9] != c1:
            return False
        s2 = sum(d * w for d, w in zip(digits[:10], range(11, 1, -1)))
        r2 = s2 % 11
        c2 = 0 if r2 < 2 else 11 - r2
        return digits[10] == c2

    if len(digits) == 14:
        w1 = (5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)
        s1 = sum(d * w for d, w in zip(digits[:12], w1))
        r1 = s1 % 11
        c1 = 0 if r1 < 2 else 11 - r1
        if digits[12] != c1:
            return False
        w2 = (6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2)
        s2 = sum(d * w for d, w in zip(digits[:13], w2))
        r2 = s2 % 11
        c2 = 0 if r2 < 2 else 11 - r2
        return digits[13] == c2

    return False


def validate_mx_clabe(text: str) -> bool:
    """Validate Mexican 18-digit CLABE interbank code."""
    digits = [int(ch) for ch in text if ch.isdigit()]
    if len(digits) != 18 or len(set(digits)) == 1:
        return False
    weights = (3, 7, 1)
    total = sum((digits[i] * weights[i % 3]) % 10 for i in range(17))
    expected = (10 - (total % 10)) % 10
    return digits[17] == expected


_CURP_ALPHABET = "0123456789ABCDEFGHIJKLMNÑOPQRSTUVWXYZ"
_CURP_RE = re.compile(
    r"^[A-Z][AEIOUX][A-Z]{2}\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])[HM]"
    r"(?:AS|BC|BS|CC|CS|CH|CL|CM|DF|DG|GT|GR|HG|JC|MC|MN|MS|NT|NL|OC|PL|QT|QR|SP|SL|SR|TC|TS|TL|VZ|YN|ZS|NE)"
    r"[B-DF-HJ-NP-TV-Z]{3}[0-9A-Z]\d$"
)


def validate_mx_curp(text: str) -> bool:
    """Validate Mexican 18-character CURP structure and RENAPO check digit."""
    compact = re.sub(r"[\s\-]+", "", text).upper()
    if not _CURP_RE.match(compact):
        return False
    total = 0
    for idx, ch in enumerate(compact[:17]):
        pos = _CURP_ALPHABET.find(ch)
        if pos < 0:
            return False
        total += pos * (18 - idx)
    expected = (10 - (total % 10)) % 10
    return int(compact[17]) == expected


VALIDATORS: dict[str, Callable[[str], bool]] = {
    "luhn": validate_luhn,
    "iban": validate_iban,
    "mod11_ar": validate_mod11_ar,
    "mod10_ar": validate_mod10_ar,
    "es_dni": validate_es_dni,
    "es_cif": validate_es_cif,
    "us_ssn": validate_us_ssn,
    "us_itin": validate_us_itin,
    "aba_routing": validate_aba_routing,
    "mod11_br": validate_mod11_br,
    "mx_clabe": validate_mx_clabe,
    "mx_curp": validate_mx_curp,
}


@dataclass(frozen=True)
class CompiledRule:
    """A compiled detection rule loaded from YAML, --terms, --terms-file, or --regex."""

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


@dataclass(frozen=True)
class RulePackInfo:
    """Metadata describing a discovered bundled or user-supplied YAML rule pack."""

    pack_id: str
    name: str
    description: str
    path: Path
    rule_count: int
    origin: RuleOrigin
    is_base: bool = False
    is_template: bool = False


def _compile_keyword_pattern(keyword: str) -> re.Pattern[str]:
    escaped = re.escape(keyword.strip())
    prefix = r"(?<!\w)"
    suffix = r"(?!\w)" if keyword.strip()[-1:].isalnum() else ""
    return re.compile(f"{prefix}{escaped}{suffix}", re.IGNORECASE)


def get_rules_dir() -> Path:
    """Return the bundled `rules/` directory path."""
    return get_resource_path("rules")


def get_user_rules_dir() -> Path:
    """Return the external user configuration rules directory (supports NULLPDF_RULES_DIR override)."""
    env_override = os.environ.get("NULLPDF_RULES_DIR")
    if env_override:
        return Path(env_override)
    if os.name == "nt":
        appdata = os.environ.get("APPDATA")
        base = Path(appdata) if appdata else (Path.home() / "AppData" / "Roaming")
        return base / "NullPDF" / "rules"
    xdg = os.environ.get("XDG_CONFIG_HOME")
    base = Path(xdg) if xdg else (Path.home() / ".config")
    return base / "nullpdf" / "rules"


def get_exe_rules_dir() -> Path | None:
    """Return `./rules/` adjacent to a frozen executable (or distinct cwd rules dir), if present."""
    if getattr(sys, "frozen", False):
        candidate = Path(sys.executable).resolve().parent / "rules"
        return candidate if candidate.is_dir() else None
    cwd_rules = Path.cwd() / "rules"
    if not cwd_rules.is_dir():
        return None
    try:
        if cwd_rules.resolve() == get_rules_dir().resolve():
            return None
    except OSError:
        return None
    return cwd_rules


def _iter_yaml_files(directory: Path) -> list[Path]:
    if not directory.is_dir():
        return []
    return sorted(
        p for p in directory.iterdir() if p.is_file() and p.suffix.lower() in {".yaml", ".yml"}
    )


def list_bundled_rule_files() -> list[Path]:
    """List bundled YAML rule pack files sorted deterministically."""
    return _iter_yaml_files(get_rules_dir())


def _inspect_rule_file(path: Path, origin: RuleOrigin) -> RulePackInfo:
    resolved = path.resolve()
    raw = yaml.safe_load(resolved.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Invalid rule pack format in {resolved}")
    name = str(raw.get("name", resolved.stem))
    description = str(raw.get("description") or "").strip()
    rules_list = raw.get("rules") or []
    rule_count = len(rules_list) if isinstance(rules_list, list) else 0
    is_template = (name == "template_custom") or (
        resolved.stem == "template_custom" and rule_count == 0
    )
    return RulePackInfo(
        pack_id=name,
        name=name,
        description=description,
        path=resolved,
        rule_count=rule_count,
        origin=origin,
        is_base=(name == BASE_RULE_PACK),
        is_template=is_template,
    )


def resolve_rule_spec(spec: str, external_dirs: list[Path] | None = None) -> Path:
    """Resolve a rule pack short name or filesystem path.

    Search order:
      1. Direct filesystem path
      2. Explicit `external_dirs`
      3. User config directory (`%APPDATA%\\NullPDF\\rules` / `~/.config/nullpdf/rules` / `NULLPDF_RULES_DIR`)
      4. Executable-adjacent `./rules/`
      5. Bundled `rules/`
    """
    path = Path(spec)
    if path.exists() and path.is_file():
        return path

    search_dirs: list[Path] = []
    if external_dirs:
        search_dirs.extend(external_dirs)
    search_dirs.append(get_user_rules_dir())
    exe_dir = get_exe_rules_dir()
    if exe_dir is not None:
        search_dirs.append(exe_dir)
    search_dirs.append(get_rules_dir())

    for directory in search_dirs:
        if not directory.is_dir():
            continue
        for suffix in ("", ".yaml", ".yml"):
            candidate = directory / f"{spec}{suffix}"
            if candidate.exists() and candidate.is_file():
                return candidate

    raise FileNotFoundError(f"Rule pack not found: {spec}")


def discover_all_rule_packs(
    extra_specs: list[str] | None = None,
    external_dirs: list[Path] | None = None,
    include_templates: bool = True,
) -> list[RulePackInfo]:
    """Discover bundled, exe-adjacent, user-config, and extra YAML rule packs.

    Later user origins override bundled packs sharing the same `name`.
    """
    by_name: dict[str, RulePackInfo] = {}

    def _register(path: Path, origin: RuleOrigin) -> None:
        try:
            info = _inspect_rule_file(path, origin)
        except Exception:
            return
        by_name[info.name] = info

    for p in list_bundled_rule_files():
        _register(p, "bundled")

    exe_dir = get_exe_rules_dir()
    if exe_dir is not None:
        for p in _iter_yaml_files(exe_dir):
            _register(p, "exe_dir")

    user_dir = get_user_rules_dir()
    for p in _iter_yaml_files(user_dir):
        _register(p, "user_config")

    for d in external_dirs or []:
        for p in _iter_yaml_files(d):
            _register(p, "custom")

    for spec in extra_specs or []:
        try:
            resolved = resolve_rule_spec(spec, external_dirs=external_dirs)
        except FileNotFoundError:
            continue
        # Preserve original origin if already discovered at the same resolved path
        if any(item.path == resolved.resolve() for item in by_name.values()):
            continue
        _register(resolved, "custom")

    packs = list(by_name.values())
    if not include_templates:
        packs = [p for p in packs if not p.is_template]

    packs.sort(key=lambda p: (0 if p.is_base else (2 if p.is_template else 1), p.name.lower()))
    return packs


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


def load_terms_file(path: Path) -> list[str]:
    """Read a plain-text word list (one phrase per line, ignoring blanks and `#` comments)."""
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"Terms file not found: {path}")
    seen: set[str] = set()
    terms: list[str] = []
    for raw_line in path.read_text(encoding="utf-8-sig").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        key = line.lower()
        if key not in seen:
            seen.add(key)
            terms.append(line)
    return terms


def merge_terms(
    terms: list[str] | None = None,
    terms_files: list[Path] | None = None,
) -> list[str]:
    """Combine inline `--terms` with entries loaded from `--terms-file` (deduplicated)."""
    seen: set[str] = set()
    merged: list[str] = []

    def _add(val: str) -> None:
        cleaned = val.strip()
        if not cleaned:
            return
        key = cleaned.lower()
        if key not in seen:
            seen.add(key)
            merged.append(cleaned)

    for term in terms or []:
        _add(term)
    for tfile in terms_files or []:
        for line in load_terms_file(Path(tfile)):
            _add(line)
    return merged


def build_rules(
    rule_specs: list[str] | None = None,
    terms: list[str] | None = None,
    regexes: list[str] | None = None,
    include_defaults: bool = True,
) -> tuple[list[str], list[CompiledRule]]:
    """Load YAML rule packs plus ad-hoc literal terms and regex patterns.

    When `include_defaults=True`:
      - `global_pii.yaml` is ALWAYS loaded first as the sole default base pack.
      - Any requested `rule_specs` are stacked/combined on top (deduplicated by resolved path).
    When `include_defaults=False` (`--no-default-rules` / `--manual`):
      - `global_pii.yaml` is NOT loaded; only explicitly specified packs/terms/regexes are loaded.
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

    if include_defaults:
        try:
            base_path = resolve_rule_spec(BASE_RULE_PACK)
        except FileNotFoundError:
            base_path = None
        if base_path is not None:
            _add_pack_path(base_path)

    if rule_specs:
        for spec in rule_specs:
            _add_pack_path(resolve_rule_spec(spec))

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
