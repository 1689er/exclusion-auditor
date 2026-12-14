"""Misspelled keys in user YAML fail loudly instead of silently changing
meaning; --check-scopes probes every child tenant."""

import os

import pytest

from exclusion_auditor import precheck
from exclusion_auditor.adapters import crowdstrike as cs
from exclusion_auditor.config import Config
from exclusion_auditor.rules import RuleError, load_rules
from exclusion_auditor.suppressions import load_suppressions


def _write(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return str(p)


# --- suppressions: a typo used to widen the suppression to the whole rule ----

def test_misspelled_value_regex_is_rejected(tmp_path):
    p = _write(tmp_path, "s.yml", "suppressions:\n  - rule_id: EXCL-PATH-002\n"
               "    value_regx: '^C:\\\\Only'\n    reason: one exclusion only\n")
    with pytest.raises(ValueError, match="value_regx.*did you mean 'value_regex'"):
        load_suppressions(p)


# --- rules -----------------------------------------------------------------

def test_misspelled_rule_key_is_rejected(tmp_path):
    p = _write(tmp_path, "r.yml", "- id: X-1\n  applies_to_type: [ioa]\n"
               "  match: {scope_equals: global}\n")
    with pytest.raises(RuleError, match="applies_to_type.*applies_to_types"):
        load_rules([p])


def test_custom_metadata_keys_are_allowed(tmp_path):
    p = _write(tmp_path, "r.yml", "- id: X-2\n  author: me\n  tags: [lab]\n"
               "  match: {scope_equals: global}\n")
    assert [r.id for r in load_rules([p])] == ["X-2"]


def test_scalar_applies_to_types_is_one_type_not_characters(tmp_path):
    p = _write(tmp_path, "r.yml", "- id: X-3\n  applies_to_types: ml\n"
               "  match: {scope_equals: global}\n")
    rule = load_rules([p])[0]
    assert rule.applies_to_types == ["ml"] and rule.applies_to("ml")


# --- config ------------------------------------------------------------------

@pytest.mark.parametrize("text,bad", [
    ("adapter: import\nimport: {path: x.json}\nsuppression: s.yml\n", "suppression"),
    ("adapter: import\nimport: {path: x.json}\noutput: {min_severty: high}\n", "min_severty"),
    ("adapter: crowdstrike\ncrowdstrike: {member_cid: [C2]}\n", "member_cid"),
])
def test_misspelled_config_keys_are_rejected(tmp_path, text, bad):
    p = _write(tmp_path, "c.yaml", text)
    with pytest.raises(ValueError, match=f"'{bad}'.*did you mean"):
        Config.load(p)


# --- fake FalconPy with per-tenant scope grants ---------------------------------

class _FakeFalconPy:
    def __init__(self, denied=()):
        self.logins = []
        fake = self

        def status(cid):
            return 403 if cid in denied else 200

        class OAuth2:
            def __init__(self, member_cid=None, **_):
                self.member_cid = member_cid
                fake.logins.append(member_cid)

        class _Svc:
            def __init__(self, auth_object):
                self.cid = auth_object.member_cid

            def query_exclusions(self, **kw):
                code = status(self.cid)
                return {"status_code": code,
                        "body": {"resources": [] if code == 200 else None,
                                 "errors": [] if code == 200 else [{"message": "denied"}],
                                 "meta": {"pagination": {"total": 0}}}}

            def get_exclusions(self, **kw):
                return {"status_code": 200, "body": {"resources": []}}

            def query_host_groups(self, **kw):
                return {"status_code": 200, "body": {"resources": []}}

        self.OAuth2 = OAuth2
        self.MLExclusions = self.IOAExclusions = self.SensorVisibilityExclusions = _Svc
        self.HostGroup = _Svc


@pytest.fixture
def creds(monkeypatch):
    monkeypatch.setenv("FALCON_CLIENT_ID", "id")
    monkeypatch.setenv("FALCON_CLIENT_SECRET", "secret")


def test_check_scopes_probes_every_member_cid(tmp_path, monkeypatch, capsys, creds):
    # Used to probe only the first child: CID3's missing scope went unnoticed.
    fake = _FakeFalconPy(denied={"CID3"})
    monkeypatch.setattr(cs.CrowdStrikeAdapter, "_falconpy", staticmethod(lambda: fake))
    p = _write(tmp_path, "c.yaml",
               "adapter: crowdstrike\ncrowdstrike:\n  member_cids: [CID2, CID3]\n"
               "  exclusion_types: [ml]\n")
    assert precheck.run(p) == 1
    out = capsys.readouterr().out
    assert fake.logins == ["CID2", "CID3"]
    assert "member_cid: CID3" in out and "[FAIL]" in out


def test_scalar_member_cids_is_one_tenant(monkeypatch, creds):
    fake = _FakeFalconPy()
    monkeypatch.setattr(cs.CrowdStrikeAdapter, "_falconpy", staticmethod(lambda: fake))
    cs.CrowdStrikeAdapter({"member_cids": "CID2", "exclusion_types": "ml"}).fetch()
    assert fake.logins == ["CID2"]          # not ["C", "I", "D", "2"]
