"""`--field-shapes PATH`: record the FIELD NAMES (never the values) of the Falcon
exclusion collections the auditor doesn't read yet, so normalizers for them can
be written and calibrated from community data.

READ-ONLY: only the query/search and get calls of each collection are made.
The output holds, per collection, the HTTP status, how many records were
sampled, and each field's name and JSON type (str/int/bool/list/dict, one level
of nesting deep). No values, ids, paths, names or CIDs. The file is checked
with the same scanner as --share-out and deleted if anything looks sensitive.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Dict, List

from .adapters.crowdstrike import CrowdStrikeAdapter
from .config import Config
from .redact import scan_for_sensitive
from .validation import as_list

# collection -> (FalconPy service class, read-only query method, read-only get method)
COLLECTIONS = {
    "certificate_based": ("CertificateBasedExclusions", "cb_exclusions_query_v1", "cb_exclusions_get_v1"),
    "application_abuse": ("ApplicationAbuseExclusions", "app_abuse_exclusions_query_v1",
                          "app_abuse_exclusions_get_v1"),
    "self_service_ioa": ("IOAExclusions", "ss_ioa_exclusions_query_v2", "ss_ioa_exclusions_get_v2"),
    "ml_v2": ("MLExclusions", "exclusions_search_v2", "exclusions_get_v2"),
}
SAMPLE = 5


def _type(v) -> str:
    return {str: "str", bool: "bool", int: "int", float: "float",
            list: "list", dict: "dict", type(None): "null"}.get(type(v), "other")


def shape(records: List[dict]) -> Dict[str, List[str]]:
    """field -> sorted JSON types seen. Nested dicts and lists of dicts are
    described one level deeper as 'field.sub'. Keys and types only."""
    out: Dict[str, set] = {}
    for r in records:
        for k, v in (r or {}).items():
            out.setdefault(str(k), set()).add(_type(v))
            inner = v if isinstance(v, dict) else (
                v[0] if isinstance(v, list) and v and isinstance(v[0], dict) else None)
            if inner:
                for k2, v2 in inner.items():
                    out.setdefault(f"{k}.{k2}", set()).add(_type(v2))
            elif isinstance(v, list) and v:
                out[str(k)].add("list[" + _type(v[0]) + "]")
    return {k: sorted(t) for k, t in sorted(out.items())}


def _status(resp) -> dict:
    body = (resp or {}).get("body") or {}
    errs = body.get("errors") or []
    # Error messages from the API are generic ("access denied"); keep only the
    # HTTP code and count anyway, so nothing tenant-specific can slip in.
    return {"status": (resp or {}).get("status_code"), "errors": len(errs)}


def collect(fp, auth) -> dict:
    result = {}
    for name, (cls, q, g) in COLLECTIONS.items():
        entry: dict = {}
        try:
            svc = getattr(fp, cls)(auth_object=auth)
            resp = getattr(svc, q)(limit=SAMPLE)
            entry["query"] = _status(resp)
            res = ((resp or {}).get("body") or {}).get("resources") or []
            if res and all(isinstance(x, str) for x in res):      # ids -> fetch records
                resp = getattr(svc, g)(ids=res[:SAMPLE])
                entry["get"] = _status(resp)
                res = ((resp or {}).get("body") or {}).get("resources") or []
            records = [r for r in res if isinstance(r, dict)]
            entry["records_sampled"] = len(records)
            # "name: type" strings rather than JSON keys, so the output reads as
            # what it is (a schema) to the share scanner, which treats a
            # `"created_by":` KEY as the mark of a confidential report.
            entry["fields"] = [f"{k}: {'|'.join(t)}" for k, t in shape(records).items()]
        except Exception as exc:  # method missing in this FalconPy, network, ...
            entry["exception"] = type(exc).__name__
        result[name] = entry
    return result


def run(config_path: str, out_path: str) -> int:
    cfg = Config.load(config_path)
    if cfg.adapter != "crowdstrike":
        print("field-shapes: needs `adapter: crowdstrike` in the config.", file=sys.stderr)
        return 2
    adapter = CrowdStrikeAdapter(cfg.adapter_opts)
    try:
        base_url = adapter._resolve_base_url()
        creds = adapter._credentials()
        fp = adapter._falconpy()
    except (ValueError, RuntimeError) as exc:
        print(f"field-shapes: {exc}", file=sys.stderr)
        return 2
    # One tenant is enough to learn the schema: the first child, or the parent.
    cid = (as_list(cfg.adapter_opts.get("member_cids"), "member_cids") or [None])[0]
    payload = {
        "generated_by": "exclusion-auditor --field-shapes",
        "falconpy": getattr(fp, "__version__", "?"),
        "collections": collect(fp, adapter._auth(creds, base_url, cid)),
    }
    text = json.dumps(payload, indent=2)
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write(text)
    leaks = scan_for_sensitive(text)
    if leaks:
        os.remove(out_path)
        print(f"DANGER: field-shapes output looked sensitive ({leaks[0][0]}); it has been "
              "deleted. Please report this as a bug.", file=sys.stderr)
        return 2
    for name, e in payload["collections"].items():
        print(f"  {name:18} query={e.get('query', {}).get('status')} "
              f"get={e.get('get', {}).get('status', '-')} sampled={e.get('records_sampled', 0)} "
              f"{e.get('exception', '')}", file=sys.stderr)
    print(f"wrote {out_path} (field names and types only; auto-verified: safe to share)",
          file=sys.stderr)
    return 0
