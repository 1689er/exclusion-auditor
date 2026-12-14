"""Suppression handling. A suppression silences a reviewed-and-accepted finding,
but the finding is still reported (never silently dropped) so it can be re-reviewed."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date
from typing import List, Optional

import yaml

from .validation import check_keys

SUPPRESSION_KEYS = ("rule_id", "reason", "value", "value_regex", "expires")


@dataclass
class Suppression:
    rule_id: str
    reason: str
    value: str = ""
    value_regex: str = ""
    expires: str = ""

    def is_expired(self, today: Optional[date] = None) -> bool:
        if not self.expires:
            return False
        today = today or date.today()
        try:
            return date.fromisoformat(str(self.expires)) < today
        except ValueError:
            return False

    def covers(self, rule_id: str, exclusion_value: str) -> bool:
        """Does this suppression target the finding, ignoring expiry?"""
        if self.rule_id != rule_id:
            return False
        if self.value:
            return self.value == exclusion_value
        if self.value_regex:
            return re.search(self.value_regex, exclusion_value) is not None
        return True  # rule-wide suppression

    def matches(self, rule_id: str, exclusion_value: str,
                today: Optional[date] = None) -> bool:
        return self.covers(rule_id, exclusion_value) and not self.is_expired(today)


def load_suppressions(path: str) -> List[Suppression]:
    if not path:
        return []
    with open(path, "r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh) or {}
    out = []
    check_keys(raw, ("suppressions",), path)
    for i, item in enumerate(raw.get("suppressions", []) or []):
        # A typo'd `value_regx` would leave value/value_regex empty, turning an
        # entry meant for one exclusion into a rule-wide suppression.
        check_keys(item, SUPPRESSION_KEYS, f"{path}: suppressions[{i}]")
        s = Suppression(
            rule_id=str(item.get("rule_id", "") or ""),
            reason=str(item.get("reason", "") or ""),
            value=str(item.get("value", "") or ""),
            value_regex=str(item.get("value_regex", "") or ""),
            expires=str(item.get("expires", "") or ""),
        )
        where = f"{path}: suppressions[{i}] ({s.rule_id or 'no rule_id'})"
        if not s.rule_id:
            raise ValueError(f"{where}: rule_id is required")
        if not s.reason.strip():
            raise ValueError(f"{where}: a reason is required")
        if s.value_regex:
            try:
                re.compile(s.value_regex)
            except re.error as exc:
                raise ValueError(f"{where}: invalid value_regex: {exc}") from None
        if s.expires:
            try:
                date.fromisoformat(s.expires)
            except ValueError:
                raise ValueError(f"{where}: expires {s.expires!r} is not a YYYY-MM-DD date") from None
        out.append(s)
    return out
