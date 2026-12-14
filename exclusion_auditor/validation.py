"""Catch misspelled keys in user-written YAML (rules, suppressions, config).

A misspelled key is silently ignored by `dict.get`, and the default that takes
its place is often the dangerous one: a suppression with `value_regx:` loses
its value filter and silences the rule for EVERY exclusion; a rule with
`applies_to_type:` applies to all types. Keys that are merely unknown (custom
metadata such as `author` or `tags`) are allowed; keys that look like a typo
of a known key are rejected with a suggestion.
"""

from __future__ import annotations

import difflib
from typing import Iterable


def check_keys(mapping, known: Iterable[str], where: str) -> None:
    if not isinstance(mapping, dict):
        return
    known = list(known)
    for key in mapping:
        if key in known or not isinstance(key, str):
            continue
        close = difflib.get_close_matches(key, known, n=1, cutoff=0.8)
        if close:
            raise ValueError(f"{where}: unknown key {key!r} (did you mean {close[0]!r}?)")


def as_list(value, where: str) -> list:
    """A YAML field that should be a list but was written as a scalar
    (`applies_to_types: ml`) would otherwise be split into characters."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return list(value)
    raise ValueError(f"{where}: expected a list, got {type(value).__name__}")
