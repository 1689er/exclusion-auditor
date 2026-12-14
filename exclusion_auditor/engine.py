"""The audit engine: evaluate rules against exclusions, then apply corpus-level
analysis, scope escalation, and suppressions."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Optional

from . import matchers
from .coverage import find_redundant
from .datarefs import DataResolver
from .models import Finding, NormalizedExclusion, bump_severity, severity_rank
from .rules import Rule
from .suppressions import Suppression

# Categories that scope-escalation should raise. Hygiene/scope findings are
# governance noise and are deliberately left un-escalated.
ESCALATABLE_CATEGORIES = {"extension", "path", "process"}


class Engine:
    def __init__(self, rules: List[Rule], data: DataResolver,
                 suppressions: List[Suppression] | None = None,
                 now: Optional[datetime] = None):
        """`now` fixes the evaluation time for age rules and suppression
        expiry (config `as_of` / `--as-of`); default is the current time."""
        self.rules = rules
        self.data = data
        self.suppressions = suppressions or []
        self.now = now or datetime.now(timezone.utc)

    def run(self, exclusions: List[NormalizedExclusion]) -> List[Finding]:
        findings: List[Finding] = []
        for excl in exclusions:
            findings.extend(self._evaluate_one(excl))
        findings.extend(self._corpus_findings(exclusions))
        self._apply_escalation(findings, exclusions)
        self._apply_suppressions(findings)
        return findings

    # --- per-exclusion rules ---------------------------------------------
    def _evaluate_one(self, excl: NormalizedExclusion) -> List[Finding]:
        out = []
        for rule in self.rules:
            if not rule.enabled or not rule.applies_to(excl.type):
                continue
            if rule.requires == "corpus":
                continue  # handled in _corpus_findings
            if rule.requires == "metadata" and not excl.created_at:
                continue
            if matchers.evaluate(rule.match, excl, self.data, self.now):
                out.append(self._finding(rule, excl))
        return out

    def _finding(self, rule: Rule, excl: NormalizedExclusion) -> Finding:
        return Finding(
            rule_id=rule.id,
            rule_name=rule.name,
            severity=rule.severity,
            base_severity=rule.severity,
            category=rule.category,
            exclusion=excl,
            remediation=rule.remediation,
            mitre=rule.mitre,
            references=list(rule.references),
        )

    # --- corpus-level rules (duplicate / overlap) ------------------------
    def _corpus_findings(self, exclusions: List[NormalizedExclusion]) -> List[Finding]:
        corpus_rules = [r for r in self.rules if r.enabled and r.requires == "corpus"]
        if not corpus_rules:
            return []
        redundant = find_redundant(exclusions)   # computed once for all corpus rules
        out = []
        for rule in corpus_rules:
            for idx, red in sorted(redundant.items()):
                excl = exclusions[idx]
                if not rule.applies_to(excl.type):
                    continue
                f = self._finding(rule, excl)
                what = "Duplicate of" if red.duplicate else "Covered by broader exclusion"
                f.remediation = (f"{what} '{red.coverer.value}' ({red.coverer.id}). "
                                 + rule.remediation)
                out.append(f)
        return out

    # --- scope escalation -------------------------------------------------
    def _apply_escalation(self, findings, exclusions):
        """A scope rule (escalates: true) raises the other risk findings on the
        same exclusion one level. It is reported only alongside such a finding:
        on its own, a well-built global exclusion isn't a risk finding."""
        escalating_ids = {
            id(f.exclusion) for f in findings
            if self._rule_escalates(f.rule_id)
        }
        escalated_ids = set()
        for f in findings:
            if (id(f.exclusion) in escalating_ids
                    and f.category in ESCALATABLE_CATEGORIES):
                escalated_ids.add(id(f.exclusion))
                raised = bump_severity(f.severity, 1)
                if raised != f.severity:
                    f.severity = raised
                    f.escalated = True
                    f.escalation_note = "raised one level: applied at global scope"
        findings[:] = [f for f in findings
                       if not self._rule_escalates(f.rule_id)
                       or id(f.exclusion) in escalated_ids]

    def _rule_escalates(self, rule_id: str) -> bool:
        for r in self.rules:
            if r.id == rule_id:
                return r.escalates
        return False

    # --- suppressions -----------------------------------------------------
    def _apply_suppressions(self, findings):
        today = self.now.date()
        for f in findings:
            expired = ""
            for s in self.suppressions:
                if not s.covers(f.rule_id, f.exclusion.value):
                    continue
                if s.is_expired(today):
                    expired = expired or s.expires
                    continue
                f.suppressed = True
                f.suppression_reason = s.reason
                break
            if not f.suppressed and expired:
                # Don't let an accepted risk silently turn back into a plain
                # finding: say why it reappeared.
                f.suppression_expired = expired


def sort_findings(findings: List[Finding]) -> List[Finding]:
    """Highest severity first, then by exclusion id for stable output."""
    return sorted(
        findings,
        key=lambda f: (-severity_rank(f.severity), f.exclusion.id, f.rule_id),
    )
