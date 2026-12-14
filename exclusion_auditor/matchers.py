"""Evaluation of a rule's `match` condition tree against one exclusion.

Implements the operators documented in docs/RULE-SCHEMA.md. A condition is a
dict with exactly one key: a combinator (all_of/any_of/not) or a leaf operator.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone

from .datarefs import DataResolver
from .models import NormalizedExclusion
from .paths import (
    base_name,
    file_extension,
    path_is_under,
    wildcard_depth,
)


def _resolve_list(arg, data: DataResolver) -> list:
    """A list argument may be a literal list or a `ref:<name>` string."""
    if isinstance(arg, str) and arg.startswith("ref:"):
        return data.entries(arg[len("ref:"):])
    return list(arg or [])


def _now() -> datetime:
    return datetime.now(timezone.utc)


_FRACTION = re.compile(r"(\.\d{1,6})\d*")


def parse_iso(ts: str):
    """Parse an ISO-8601 timestamp into an aware UTC datetime, or None.

    Tolerates what real exports contain: a trailing ``Z``, date-only values,
    naive timestamps (assumed UTC rather than crashing the comparison), and
    nanosecond fractions such as Falcon's ``.862286349Z``, which Python < 3.11
    rejects outright.
    """
    if not ts:
        return None
    s = str(ts).strip().replace("Z", "+00:00").replace("z", "+00:00")
    s = _FRACTION.sub(lambda m: m.group(1).ljust(7, "0"), s, count=1)
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


# Command-line regexes that constrain nothing (match any command line).
_BROAD_CMDLINE = re.compile(r"^\^?(\.[*+]|\*)*\$?$")


# --- leaf operators -------------------------------------------------------
# Every operator takes (arg, excl, data, now); `now` is the evaluation time.

def _op_pattern_kind_in(arg, excl, data, now):
    return excl.pattern_kind in _resolve_list(arg, data)


def _op_extension_in(arg, excl, data, now):
    ext = file_extension(excl.value)
    if not ext:
        return False
    wanted = [str(e).lower().lstrip(".") for e in _resolve_list(arg, data)]
    return ext in wanted


def _op_value_regex(arg, excl, data, now):
    return re.search(str(arg), excl.value, re.IGNORECASE) is not None


def _op_path_under(arg, excl, data, now):
    bases = _resolve_list(arg, data)
    return any(path_is_under(excl.value, b) for b in bases)


def _op_wildcard_at_depth_lte(arg, excl, data, now):
    depth = wildcard_depth(excl.value)
    return depth != -1 and depth <= int(arg)


_WINDOWS_VALUE = re.compile(r"^[a-zA-Z]:|\\")


def _op_process_name_in(arg, excl, data, now):
    name = base_name(excl.value)
    names = {str(n).lower() for n in _resolve_list(arg, data)}
    if name not in names:
        return False
    # An extension-less name (python, perl, bash) is a Unix executable; on a
    # Windows value it's just a folder (C:\Perl, C:\Tools\Python), not an
    # interpreter. Windows interpreters are listed with their .exe.
    if "." not in name and _WINDOWS_VALUE.search(excl.value or ""):
        return False
    return True


def _op_command_line_is_broad(arg, excl, data, now):
    """True when the exclusion places no real constraint on the command line
    (none given, or a match-anything regex like ``.*``). Argument: true/false."""
    cl = (excl.command_line or "").strip()
    broad = not cl or _BROAD_CMDLINE.match(cl) is not None
    return broad == bool(arg)


def _op_overlaps_known_path(arg, excl, data, now):
    ref = arg[len("ref:"):] if isinstance(arg, str) and arg.startswith("ref:") else "lolbins"
    bins = data.lolbins(ref)
    if base_name(excl.value) in bins["binaries"]:
        return True
    for d in bins["directories"]:
        # exclusion sits inside a sensitive dir, OR sits above one (contains it)
        if path_is_under(excl.value, d) or path_is_under(d, excl.value):
            return True
    return False


def _op_scope_equals(arg, excl, data, now):
    return excl.scope == str(arg)


def _op_field_empty(arg, excl, data, now):
    return not str(getattr(excl, str(arg), "") or "").strip()


def _op_age_days_gte(arg, excl, data, now):
    created = parse_iso(excl.created_at)
    if created is None:
        return False
    return ((now or _now()) - created).days >= int(arg)


LEAF_OPS = {
    "pattern_kind_in": _op_pattern_kind_in,
    "extension_in": _op_extension_in,
    "value_regex": _op_value_regex,
    "path_under": _op_path_under,
    "wildcard_at_depth_lte": _op_wildcard_at_depth_lte,
    "process_name_in": _op_process_name_in,
    "command_line_is_broad": _op_command_line_is_broad,
    "overlaps_known_path": _op_overlaps_known_path,
    "scope_equals": _op_scope_equals,
    "field_empty": _op_field_empty,
    "age_days_gte": _op_age_days_gte,
}

COMBINATORS = ("all_of", "any_of", "not")


def validate(condition, where: str = "match") -> None:
    """Statically check a condition tree so a typo fails at load time with a
    clear message, not mid-run (or never, inside an unreached branch)."""
    if not isinstance(condition, dict) or len(condition) != 1:
        raise ValueError(f"{where}: condition must be a single-key mapping, got: {condition!r}")
    key, arg = next(iter(condition.items()))
    if key in ("all_of", "any_of"):
        if not isinstance(arg, list) or not arg:
            raise ValueError(f"{where}.{key}: expects a non-empty list")
        for i, c in enumerate(arg):
            validate(c, f"{where}.{key}[{i}]")
    elif key == "not":
        validate(arg, f"{where}.not")
    elif key not in LEAF_OPS:
        raise ValueError(f"{where}: unknown match operator {key!r} "
                         f"(known: {', '.join(sorted(LEAF_OPS))})")
    elif key == "value_regex":
        try:
            re.compile(str(arg))
        except re.error as exc:
            raise ValueError(f"{where}.value_regex: invalid regex {arg!r}: {exc}") from None


def evaluate(condition: dict, excl: NormalizedExclusion, data: DataResolver,
             now: datetime = None) -> bool:
    if not isinstance(condition, dict) or len(condition) != 1:
        raise ValueError(f"match condition must be a single-key mapping, got: {condition!r}")
    key, arg = next(iter(condition.items()))

    if key == "all_of":
        return all(evaluate(c, excl, data, now) for c in arg)
    if key == "any_of":
        return any(evaluate(c, excl, data, now) for c in arg)
    if key == "not":
        return not evaluate(arg, excl, data, now)

    op = LEAF_OPS.get(key)
    if op is None:
        raise ValueError(f"unknown match operator: {key!r}")
    return op(arg, excl, data, now)
