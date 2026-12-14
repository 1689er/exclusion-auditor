"""Regression tests for the second batch of 2026-12 audit fixes: HYG-003
redundancy, SCOPE-001 noise, Unix path scoring, Markdown escaping, share
safety, and running from an installed package / another directory."""

import json
import os
import time
from datetime import datetime, timezone

import pytest

from exclusion_auditor import report
from exclusion_auditor.cli import main
from exclusion_auditor.config import Config
from exclusion_auditor.datarefs import DataResolver
from exclusion_auditor.engine import Engine
from exclusion_auditor.models import NormalizedExclusion
from exclusion_auditor.paths import covers_segments, base_segments, normalize_segments
from exclusion_auditor.rules import load_rules

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NOW = datetime(2026, 12, 13, tzinfo=timezone.utc)
RULES = load_rules([os.path.join(ROOT, "rules")])
DATA = DataResolver(os.path.join(ROOT, "data"))


def _x(id, value, type="ml", scope="global", tenant="", comment="documented",
       pattern_kind="path"):
    return NormalizedExclusion(id=id, platform="t", type=type, value=value, scope=scope,
                               tenant_cid=tenant, comment=comment, pattern_kind=pattern_kind)


def _run(*excls):
    return Engine(RULES, DATA, [], now=NOW).run(list(excls))


def _hyg003(*excls):
    return {f.exclusion.id: f.remediation for f in _run(*excls) if f.rule_id == "EXCL-HYG-003"}


def _rules_for(value, scope="host_group:X"):
    return {f.rule_id: f.severity for f in _run(_x("x", value, scope=scope))}


# --- EXCL-HYG-003 redundancy ----------------------------------------------

def test_broader_is_never_reported_as_covered_by_narrower():
    # Regression from the ** fix: overlap was used where subset was needed.
    r = _hyg003(_x("broad", r"C:\Vendor\**"), _x("narrow", r"C:\Vendor\App\**"))
    assert set(r) == {"narrow"}
    assert "Covered by broader exclusion 'C:\\Vendor\\**'" in r["narrow"]


def test_exact_duplicate_is_flagged_once():
    # Used to be skipped entirely (other.value == excl.value).
    r = _hyg003(_x("a", r"C:\Vendor\App"), _x("b", r"c:\vendor\app"))
    assert set(r) == {"b"} and r["b"].startswith("Duplicate of 'C:\\Vendor\\App' (a)")


def test_equivalent_globs_flagged_once():
    assert set(_hyg003(_x("a", r"C:\Vendor\*"), _x("b", r"C:\Vendor\**"))) == {"b"}


@pytest.mark.parametrize("outer,inner", [
    (dict(type="ml"), dict(type="ioa")),                          # different engine
    (dict(scope="host_group:A"), dict(scope="host_group:B")),     # different hosts
    (dict(scope="host_group:A"), dict(scope="global")),           # narrower scope
    (dict(tenant="C1"), dict(tenant="C2")),                       # different tenant
])
def test_not_redundant_across_type_scope_or_tenant(outer, inner):
    assert _hyg003(_x("a", r"C:\Vendor\**", **outer), _x("b", r"C:\Vendor\x.exe", **inner)) == {}


def test_global_and_superset_groups_cover():
    assert set(_hyg003(_x("a", r"C:\Vendor\**"),
                       _x("b", r"C:\Vendor\x.exe", scope="host_group:A"))) == {"b"}
    assert set(_hyg003(_x("a", r"C:\Vendor\**", scope="host_group:A,B"),
                       _x("b", r"C:\Vendor\x.exe", scope="host_group:B"))) == {"b"}


def test_near_root_never_makes_others_redundant():
    assert _hyg003(_x("a", r"C:\*"), _x("b", r"C:\Vendor\x.exe")) == {}


def test_subset_semantics():
    def covers(base, value):
        return covers_segments(base_segments(base), normalize_segments(value))
    assert covers(r"**\Vendor\**", r"C:\Vendor\bin\x.exe")
    assert covers(r"C:\Ven*", r"C:\Vendor\x.exe")
    assert not covers(r"C:\Vendor\App", r"C:\Vendor\**")
    assert not covers(r"C:\Vendor", r"**\Vendor\x.exe")      # any volume is broader


def test_redundancy_scales_to_large_tenants():
    # Used to be all-pairs with re-normalization: 3,000 exclusions took ~36 s.
    excls = [_x(str(i), rf"C:\Program Files\Vendor{i % 300}\App{i}\bin\x{i}.exe",
                scope=("global", "host_group:A")[i % 2]) for i in range(5000)]
    excls += [_x(f"p{i}", rf"C:\Program Files\Vendor{i}\**") for i in range(300)]
    start = time.time()
    r = _hyg003(*excls)
    assert time.time() - start < 15
    assert len(r) == 5000                                     # every app under a vendor tree


# --- EXCL-SCOPE-001 only alongside a risk finding ----------------------------

def test_clean_global_exclusion_has_no_findings():
    # Used to get a standalone medium "Risky exclusion applied at global scope".
    assert _run(_x("x", r"C:\Program Files\Vendor\signed.exe")) == []


def test_risky_global_exclusion_still_escalates_and_reports_scope():
    r = {f.rule_id: f for f in _run(_x("x", r"C:\Users\*\AppData\Local\Temp"))}
    assert "EXCL-SCOPE-001" in r
    assert r["EXCL-PATH-002"].escalated and r["EXCL-PATH-002"].severity == "critical"


def test_escalation_keyed_per_exclusion_not_per_id():
    # CSV imports without an id column give every row id "": one global risky
    # row must not escalate a scoped row's findings.
    risky_global = _x("", r"C:\Users\*\AppData\Local\Temp")
    scoped = _x("", r"C:\Users\*\Downloads", scope="host_group:A")
    f = [f for f in _run(risky_global, scoped) if f.exclusion is scoped]
    assert {x.rule_id: x.severity for x in f}["EXCL-PATH-002"] == "high"


# --- Unix paths ---------------------------------------------------------------

@pytest.mark.parametrize("value", [
    "/home/*/.cache/app", "/Users/*/Library/Caches/x", "/opt/vendor/*/agent"])
def test_unix_deep_wildcards_are_not_near_root(value):
    # No drive segment on Unix: these used to score depth 1 -> critical.
    assert "EXCL-PATH-001" not in _rules_for(value)


@pytest.mark.parametrize("value", ["/usr/**", "/opt/*", "/home/**", "/etc", "/Users/*"])
def test_unix_top_level_trees_are_critical(value):
    assert _rules_for(value).get("EXCL-PATH-001") == "critical"


def test_unix_system_bin_overlaps_lolbins():
    assert _rules_for("/usr/bin/*").get("EXCL-PATH-004") == "high"


@pytest.mark.parametrize("value,rule", [
    (r"**\Program Files\Java\jre\bin\java.exe", "EXCL-PATH-004"),   # not /bin
    (r"**\Vendor\dev\shm\x.exe", "EXCL-PATH-002"),                  # not /dev/shm
])
def test_unix_bases_never_match_windows_values(value, rule):
    assert rule not in _rules_for(value)


# --- Markdown -------------------------------------------------------------------

def test_markdown_escapes_pipes_in_cells():
    findings = _run(_x("i", r"**\(foo|bar).exe", type="ioa", pattern_kind="wildcard"))
    md = report.render(findings, "markdown", 1)
    row = [l for l in md.splitlines() if "foo" in l][0]
    assert r"(foo\|bar)" in row
    assert row.count("|") - row.count(r"\|") == 7             # 6 columns -> 7 bars


# --- share safety ----------------------------------------------------------------

def _leaky_setup(tmp_path):
    """A custom rule whose NAME embeds a path - the one way customer data can
    reach the sanitized report (rule names are kept as generic titles)."""
    (tmp_path / "rules").mkdir()
    (tmp_path / "rules" / "r.yml").write_text(
        "- id: CUSTOM-1\n  name: 'Exclusion of C:\\Corp\\Secret'\n"
        "  match: {scope_equals: global}\n", encoding="utf-8")
    (tmp_path / "x.json").write_text('[{"id":"1","value":"C:\\\\a"}]', encoding="utf-8")
    cfg = tmp_path / "c.yaml"
    cfg.write_text("adapter: import\nimport: {path: x.json}\nrules: {paths: [rules]}\n",
                   encoding="utf-8")
    return str(cfg)


def test_share_out_deletes_a_file_that_fails_the_check(tmp_path, capsys):
    out = tmp_path / "share.json"
    rc = main(["-c", _leaky_setup(tmp_path), "--share-out", str(out)])
    assert rc == 2
    assert not out.exists()
    assert "deleted" in capsys.readouterr().err


def test_redact_refuses_to_print_leaky_output(tmp_path, capsys):
    # JSON carries rule names (the table doesn't), so that's where a leak shows.
    rc = main(["-c", _leaky_setup(tmp_path), "--redact", "--format", "json"])
    cap = capsys.readouterr()
    assert rc == 2 and "Corp" not in cap.out


# --- running outside the repo -------------------------------------------------------

def test_paths_resolve_beside_config_and_rules_fall_back_to_bundled(tmp_path, monkeypatch):
    (tmp_path / "x.json").write_text('[{"id":"1","value":"C:\\\\*"}]', encoding="utf-8")
    (tmp_path / "c.yaml").write_text("adapter: import\nimport: {path: x.json}\n",
                                     encoding="utf-8")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)                  # no rules/ or data/ here
    cfg = Config.load(str(tmp_path / "c.yaml"))
    assert os.path.isfile(cfg.adapter_opts["path"])
    assert os.path.isdir(cfg.rules_paths[0]) and os.path.isdir(cfg.data_dir)
    assert main(["-c", str(tmp_path / "c.yaml"), "--format", "json"]) == 0
