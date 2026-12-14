"""Coverage of the bundled data lists (writable paths, LOLBins, interpreters).
Each case is a location or binary that was missing before 2026-12."""

import os
from datetime import datetime, timezone

import pytest

from exclusion_auditor.datarefs import DataResolver
from exclusion_auditor.engine import Engine
from exclusion_auditor.models import NormalizedExclusion
from exclusion_auditor.rules import load_rules

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES = load_rules([os.path.join(ROOT, "rules")])
DATA = DataResolver(os.path.join(ROOT, "data"))
NOW = datetime(2026, 12, 14, tzinfo=timezone.utc)


def _rules_for(value, type="ml"):
    e = NormalizedExclusion(id="x", platform="t", type=type, value=value,
                            scope="host_group:x", comment="documented")
    return {f.rule_id for f in Engine(RULES, DATA, [], now=NOW).run([e])}


@pytest.mark.parametrize("value", [
    r"C:\Users\*\AppData\LocalLow\Vendor\**",
    r"C:\Windows\Tasks\**",
    r"C:\Windows\Tracing\app.exe",
    r"C:\Windows\System32\spool\drivers\color\x.exe",
    r"C:\Windows\System32\Microsoft\Crypto\RSA\MachineKeys\**",
    r"C:\Windows\SysWOW64\com\dmp\**",
    "/Users/Shared/Vendor/agent",
    "/private/var/folders/**",
    "/private/tmp/x",
])
def test_default_user_writable_locations(value):
    assert "EXCL-PATH-002" in _rules_for(value)


@pytest.mark.parametrize("value", [
    r"C:\Tools\odbcconf.exe",
    r"C:\Windows\WinSxS\**",
    r"**\mavinject.exe",
])
def test_lolbin_binaries_and_dirs(value):
    assert "EXCL-PATH-004" in _rules_for(value)


@pytest.mark.parametrize("value", ["/usr/bin/osascript", "/usr/local/bin/node", "/usr/bin/perl"])
def test_unix_interpreters(value):
    assert "EXCL-PROC-001" in _rules_for(value, type="process")


@pytest.mark.parametrize("value", [r"C:\Perl", r"C:\Tools\Python", r"C:\Program Files\nodejs\node"])
def test_bare_interpreter_names_dont_match_windows_folders(value):
    # "python"/"perl"/"node" without .exe are Unix executables; on Windows
    # they're folder names, not interpreters.
    assert "EXCL-PROC-001" not in _rules_for(value)


def test_windows_interpreter_still_matches():
    assert "EXCL-PROC-001" in _rules_for(r"C:\Python312\python.exe", type="process")
