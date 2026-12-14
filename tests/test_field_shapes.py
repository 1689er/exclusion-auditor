"""--field-shapes records field names and types only, reads only, and never
writes a value, id, path, identity or CID."""

import json

import pytest

from exclusion_auditor.adapters import crowdstrike as cs
from exclusion_auditor.cli import main
from exclusion_auditor.field_shapes import shape
from exclusion_auditor.redact import scan_for_sensitive

SECRETS = ["C:\\Corp\\Secret\\app.exe", "admin@corp.example", "SecretGroup",
           "0123456789abcdef0123456789abcdef", "CN=Corp Root"]

RECORD = {
    "id": "0123456789abcdef0123456789abcdef",
    "value": "C:\\Corp\\Secret\\app.exe",
    "created_by": "admin@corp.example",
    "groups": [{"id": "g1", "name": "SecretGroup"}],
    "certificate": {"issuer": "CN=Corp Root", "thumbprint": "deadbeef"},
    "applied_globally": False,
    "tags": ["x"],
    "comment": None,
}


class _FakeFalconPy:
    """Exposes ONLY the read methods: any create/update/delete would raise."""
    __version__ = "fake"

    def __init__(self, denied=()):
        self.logins = []
        fake = self

        class OAuth2:
            def __init__(self, member_cid=None, **_):
                fake.logins.append(member_cid)

        def query(self, **kw):
            return {"status_code": 200, "body": {"resources": ["id1", "id2"], "errors": []}}

        def get(self, **kw):
            assert kw["ids"] == ["id1", "id2"]
            return {"status_code": 200, "body": {"resources": [RECORD], "errors": []}}

        def denied_query(self, **kw):
            return {"status_code": 403, "body": {"resources": None,
                                                 "errors": [{"message": "access denied"}]}}

        def svc(read_q, read_g):
            return type("Svc", (), {"__init__": lambda self, auth_object: None,
                                    read_q: query, read_g: get})

        self.OAuth2 = OAuth2
        self.CertificateBasedExclusions = svc("cb_exclusions_query_v1", "cb_exclusions_get_v1")
        self.ApplicationAbuseExclusions = svc("app_abuse_exclusions_query_v1",
                                              "app_abuse_exclusions_get_v1")
        ioa = svc("ss_ioa_exclusions_query_v2", "ss_ioa_exclusions_get_v2")
        self.IOAExclusions = ioa
        self.MLExclusions = type("ML", (), {"__init__": lambda self, auth_object: None,
                                            "exclusions_search_v2": denied_query})


@pytest.fixture
def setup(tmp_path, monkeypatch):
    fake = _FakeFalconPy()
    monkeypatch.setattr(cs.CrowdStrikeAdapter, "_falconpy", staticmethod(lambda: fake))
    monkeypatch.setenv("FALCON_CLIENT_ID", "id")
    monkeypatch.setenv("FALCON_CLIENT_SECRET", "secret")
    cfg = tmp_path / "c.yaml"
    cfg.write_text("adapter: crowdstrike\ncrowdstrike:\n  member_cids: [CID2]\n", encoding="utf-8")
    return fake, str(cfg), tmp_path / "shapes.json"


def test_writes_field_names_and_types_only(setup):
    fake, cfg, out = setup
    assert main(["-c", cfg, "--field-shapes", str(out)]) == 0
    text = out.read_text(encoding="utf-8")
    for s in SECRETS:
        assert s not in text
    assert scan_for_sensitive(text) == []
    data = json.loads(text)["collections"]
    fields = data["certificate_based"]["fields"]
    assert "certificate.issuer: str" in fields and "groups.name: str" in fields
    assert "created_by: str" in fields
    assert data["ml_v2"]["query"] == {"status": 403, "errors": 1}    # no message text kept
    assert fake.logins == ["CID2"]                                   # bound to the child


def test_non_crowdstrike_config_is_refused(tmp_path):
    cfg = tmp_path / "c.yaml"
    cfg.write_text("adapter: import\nimport: {path: x.json}\n", encoding="utf-8")
    assert main(["-c", str(cfg), "--field-shapes", str(tmp_path / "o.json")]) == 2


def test_shape_never_includes_values():
    out = shape([RECORD])
    assert set(t for ts in out.values() for t in ts) <= {
        "str", "int", "bool", "float", "list", "dict", "null", "other", "list[str]",
        "list[dict]", "list[int]"}
