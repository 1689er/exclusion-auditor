"""Regression tests for the 2026-12 audit findings: recursive `**` globs,
IOA scoring, and input robustness. Each test names the failure it locks out."""

import os
from datetime import datetime, timezone

import pytest

from exclusion_auditor.adapters import crowdstrike as cs
from exclusion_auditor.adapters.import_adapter import ImportAdapter
from exclusion_auditor.datarefs import DataResolver
from exclusion_auditor.engine import Engine
from exclusion_auditor.matchers import parse_iso
from exclusion_auditor.models import NormalizedExclusion
from exclusion_auditor.paths import path_is_under
from exclusion_auditor.rules import RuleError, load_rules
from exclusion_auditor.suppressions import load_suppressions

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NOW = datetime(2026, 12, 13, tzinfo=timezone.utc)


def _rules_for(value, typ="ml", scope="host_group:X", command_line="", pattern_kind=None):
    rules = load_rules([os.path.join(ROOT, "rules")])
    data = DataResolver(os.path.join(ROOT, "data"))
    e = NormalizedExclusion(
        id="x", platform="t", type=typ, value=value, scope=scope, comment="documented",
        pattern_kind=pattern_kind or cs.infer_pattern_kind(value),
        command_line=command_line)
    return {f.rule_id: f.severity for f in Engine(rules, data, [], now=NOW).run([e])}


# --- D1: CrowdStrike's recursive ** glob ----------------------------------

@pytest.mark.parametrize("value", [
    r"C:\Windows\**", r"C:\Users\**", r"C:\Program Files\**", r"C:\ProgramData\**",
    r"C:\**", r"C:\Users\*\**", r"C:\Windows\**\*",
])
def test_recursive_top_level_is_critical(value):
    # Used to score only medium (EXCL-PATH-003): `**` wasn't seen as "everything below".
    assert _rules_for(value).get("EXCL-PATH-001") == "critical"


@pytest.mark.parametrize("value", [
    r"C:\Users\*\AppData\**",
    r"C:\Users\**\*.ps1",
    r"C:\Users\*\Downloads\**",
])
def test_recursive_glob_over_writable_dir_is_high(value):
    assert _rules_for(value).get("EXCL-PATH-002") == "high"


def test_recursive_glob_over_system32_overlaps_lolbins():
    assert _rules_for(r"C:\Windows\**").get("EXCL-PATH-004") == "high"
    assert _rules_for(r"**\Windows\**").get("EXCL-PATH-004") == "high"


def test_recursive_value_matching_semantics():
    assert path_is_under(r"C:\Users\**", r"C:\Users\*\Downloads")
    assert path_is_under(r"C:\Users\**\x.exe", r"C:\Users\*\Downloads")
    # without ** a single * still must not cover a concrete base segment
    assert not path_is_under(r"C:\Users\*\Documents\x", r"C:\Users\Public")
    # ** can't make a value under an unrelated base
    assert not path_is_under(r"C:\Program Files\**", r"C:\Users\*\Downloads")
    # trailing ** on the base is a subtree marker, like trailing *
    assert path_is_under(r"C:\Windows\System32\x", r"C:\Windows\**")


def test_specific_vendor_path_stays_quiet():
    r = _rules_for(r"C:\Program Files\Vendor\Agent\agent.exe")
    assert not {"EXCL-PATH-001", "EXCL-PATH-002", "EXCL-PATH-004"} & set(r)


def test_unix_root_is_critical():
    assert _rules_for("/").get("EXCL-PATH-001") == "critical"


# --- D3: IOA scoring ------------------------------------------------------

def _ioa(ifn, cl=".*", scope_global=False):
    raw = {"id": "i", "ifn_regex": ifn, "cl_regex": cl, "description": "d",
           "applied_globally": scope_global, "groups": [] if scope_global else ["g"]}
    n = cs.normalize_ioa(raw)
    rules = load_rules([os.path.join(ROOT, "rules")])
    data = DataResolver(os.path.join(ROOT, "data"))
    return {f.rule_id: f.severity for f in Engine(rules, data, [], now=NOW).run([n])}


def test_canonical_vendor_ioa_is_not_flagged_as_wildcard():
    # Every real Falcon IOA starts with .*\\ - used to trip EXCL-PROC-002 (high,
    # critical when global) purely because of that prefix.
    r = _ioa(r".*\\Vendor\\Agent\\agent\.exe")
    assert "EXCL-PROC-002" not in r
    r = _ioa(r".*\\Vendor\\Agent\\agent\.exe", scope_global=True)
    assert "EXCL-PROC-002" not in r


def test_catch_all_ioa_is_critical():
    # .* (every process) used to rate only high.
    assert _ioa(r".*").get("EXCL-PROC-003") == "critical"
    assert _ioa(r".*\\.*\.exe").get("EXCL-PROC-003") == "critical"


def test_interpreter_ioa_with_broad_cmdline_is_proc001():
    r = _ioa(r".*\\powershell\.exe", cl=".*")
    assert r.get("EXCL-PROC-001") == "high"
    assert "EXCL-PROC-004" not in r


def test_interpreter_ioa_pinned_to_cmdline_is_downgraded():
    # PROC-001's own remediation says to scope by command line; doing so now
    # actually clears PROC-001 (leaving a medium review item).
    r = _ioa(r".*\\powershell\.exe", cl=r".*-File C:\\Scripts\\patch\.ps1$")
    assert "EXCL-PROC-001" not in r
    assert r.get("EXCL-PROC-004") == "medium"


def test_wildcard_ioa_still_flagged():
    assert _ioa(r".*\\Users\\.*\\agent\.exe").get("EXCL-PROC-002") == "high"


# --- input robustness -----------------------------------------------------

@pytest.mark.parametrize("ts", [
    "2021-03-02",                          # date only (CSV exports): used to crash
    "2021-03-02T10:00:00",                 # naive: used to crash
    "2021-06-08T17:47:27.862286349Z",      # Falcon nanoseconds (rejected on py<3.11)
    "2021-06-08T17:47:27.8Z",
])
def test_timestamps_parse_and_stale_rule_fires(ts):
    assert parse_iso(ts).tzinfo is not None
    rules = load_rules([os.path.join(ROOT, "rules")])
    data = DataResolver(os.path.join(ROOT, "data"))
    e = NormalizedExclusion(id="x", platform="t", type="ml", value=r"C:\V\a.exe",
                            comment="c", created_at=ts, scope="host_group:x")
    ids = {f.rule_id for f in Engine(rules, data, [], now=NOW).run([e])}
    assert "EXCL-HYG-002" in ids


def test_garbage_timestamp_is_ignored():
    assert parse_iso("not a date") is None


def test_json_nulls_are_empty_not_the_string_none(tmp_path):
    p = tmp_path / "x.json"
    p.write_text('[{"id":"n","type":"ml","value":"C:\\\\V","scope":null,'
                 '"comment":null,"created_at":null}]', encoding="utf-8")
    e = ImportAdapter({"path": str(p)}).fetch()[0]
    assert e.comment == "" and e.created_at == "" and e.scope == "global"


def test_csv_with_bom_keeps_first_column(tmp_path):
    p = tmp_path / "x.csv"
    p.write_bytes(b"\xef\xbb\xbfid,type,value\r\nc1,ml,C:\\V\r\n")
    e = ImportAdapter({"path": str(p)}).fetch()[0]
    assert e.id == "c1"


# --- rule / suppression validation ----------------------------------------

def _write(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return str(p)


def test_bad_severity_fails_at_load(tmp_path):
    p = _write(tmp_path, "r.yml", "- id: X-1\n  severity: hihg\n  match: {scope_equals: global}\n")
    with pytest.raises(RuleError, match="X-1.*severity"):
        load_rules([p])


def test_unknown_operator_fails_at_load_even_in_unreached_branch(tmp_path):
    p = _write(tmp_path, "r.yml",
               "- id: X-2\n  match:\n    any_of:\n      - scope_equals: global\n"
               "      - path_undr: ref:writable-paths\n")
    with pytest.raises(RuleError, match="path_undr"):
        load_rules([p])


def test_suppression_requires_reason_and_valid_regex(tmp_path):
    p = _write(tmp_path, "s.yml", "suppressions:\n  - rule_id: EXCL-HYG-001\n")
    with pytest.raises(ValueError, match="reason"):
        load_suppressions(p)
    p = _write(tmp_path, "s2.yml",
               "suppressions:\n  - rule_id: EXCL-HYG-001\n    reason: ok\n    value_regex: '('\n")
    with pytest.raises(ValueError, match="value_regex"):
        load_suppressions(p)
