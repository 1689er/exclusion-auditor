"""Core data types shared across adapters, engine, and reporters."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

# Severity ladder, low to high. Used for sorting, escalation, and threshold filtering.
SEVERITIES = ["info", "low", "medium", "high", "critical"]


def severity_rank(sev: str) -> int:
    try:
        return SEVERITIES.index(sev)
    except ValueError:
        return 0


def bump_severity(sev: str, steps: int = 1) -> str:
    """Raise a severity by `steps`, capped at the top of the ladder."""
    idx = min(severity_rank(sev) + steps, len(SEVERITIES) - 1)
    return SEVERITIES[idx]


@dataclass
class NormalizedExclusion:
    """A single exclusion mapped into a vendor-agnostic shape.

    Every adapter (CrowdStrike, import, ...) produces these. The engine only
    ever sees this type, which is what keeps the rules vendor-neutral.
    """

    id: str
    platform: str
    type: str                       # ml | ioa | sensor_visibility | path | extension | process
    value: str
    pattern_kind: str = "path"      # path | wildcard | extension | process | hash
    scope: str = "global"           # "global" or "host_group:<name>"
    tenant_cid: str = ""
    created_by: str = ""
    created_at: str = ""            # ISO-8601 string, optional
    comment: str = ""
    command_line: str = ""          # process/IOA command-line constraint (regex), optional

    @classmethod
    def from_dict(cls, d: dict) -> "NormalizedExclusion":
        def s(key: str, default: str = "") -> str:
            # JSON null / blank CSV cell -> default, never the string "None".
            v = d.get(key)
            if v is None or (isinstance(v, str) and not v.strip()):
                return default
            return str(v)

        return cls(
            id=s("id"),
            platform=s("platform", "import"),
            type=s("type", "path"),
            value=s("value"),
            pattern_kind=s("pattern_kind", "path"),
            scope=s("scope", "global"),
            tenant_cid=s("tenant_cid"),
            created_by=s("created_by"),
            created_at=s("created_at"),
            comment=s("comment"),
            command_line=s("command_line"),
        )


@dataclass
class Finding:
    """One rule firing against one exclusion."""

    rule_id: str
    rule_name: str
    severity: str
    category: str
    exclusion: NormalizedExclusion
    remediation: str = ""
    mitre: str = ""
    base_severity: str = ""          # severity before any escalation
    escalated: bool = False
    escalation_note: str = ""
    suppressed: bool = False
    suppression_reason: str = ""
    suppression_expired: str = ""    # expiry date of a suppression that no longer applies
    references: list = field(default_factory=list)
