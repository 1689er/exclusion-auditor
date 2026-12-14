"""Configuration loading. Everything environment-specific lives here so users
configure the tool to their environment without touching code."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Dict, List

import yaml

from .models import SEVERITIES
from .validation import check_keys

# e.g. `member_cid:` for `member_cids:` would silently audit only the parent tenant.
ADAPTER_KEYS = {
    "import": ("path",),
    "crowdstrike": ("cloud", "base_url", "client_id_env", "client_secret_env",
                    "exclusion_types", "member_cids", "resolve_group_names"),
}
CONFIG_KEYS = ("adapter", "import", "crowdstrike", "rules", "data_dir", "data_overrides",
               "suppressions", "output", "ci", "as_of")

_PKG_DIR = os.path.dirname(os.path.abspath(__file__))


def bundled_dir(name: str) -> str:
    """The rule library ("rules") or data lists ("data") shipped with the tool:
    inside the installed package, or at the repo root in a source checkout."""
    for cand in (os.path.join(_PKG_DIR, "_" + name),
                 os.path.join(os.path.dirname(_PKG_DIR), name)):
        if os.path.isdir(cand):
            return cand
    return name


def resolve_path(p: str, config_dir: str, bundled: str = "") -> str:
    """Resolve a relative path from the config: beside the config file first,
    then the current directory (the historical behaviour, so configs written
    relative to the repo root keep working), then - for the default `rules` /
    `data` - the copy bundled with the tool."""
    if not p or os.path.isabs(p):
        return p
    beside_config = os.path.join(config_dir, p)
    if os.path.exists(beside_config):
        return beside_config
    if os.path.exists(p):
        return p
    if bundled and os.path.normpath(p) == bundled:
        return bundled_dir(bundled)
    return p


@dataclass
class Config:
    adapter: str = "import"
    adapter_opts: Dict = field(default_factory=dict)
    rules_paths: List[str] = field(default_factory=lambda: ["rules"])
    data_dir: str = "data"
    data_overrides: Dict[str, str] = field(default_factory=dict)
    suppressions_path: str = ""
    output_format: str = "table"
    min_severity: str = "info"
    ci_fail_on: str = "critical"
    as_of: str = ""                 # YYYY-MM-DD: evaluate ages/expiry as of this date

    @classmethod
    def load(cls, path: str) -> "Config":
        with open(path, "r", encoding="utf-8") as fh:
            raw = yaml.safe_load(fh) or {}
        check_keys(raw, CONFIG_KEYS, path)
        adapter = raw.get("adapter", "import")
        rules = raw.get("rules", {}) or {}
        output = raw.get("output", {}) or {}
        ci = raw.get("ci", {}) or {}
        check_keys(rules, ("paths",), f"{path}: rules")
        check_keys(output, ("format", "min_severity"), f"{path}: output")
        check_keys(ci, ("fail_on",), f"{path}: ci")
        base = os.path.dirname(os.path.abspath(path))
        adapter_opts = dict(raw.get(adapter, {}) or {})
        check_keys(adapter_opts, ADAPTER_KEYS.get(adapter, ()), f"{path}: {adapter}")
        if adapter == "import" and adapter_opts.get("path"):
            adapter_opts["path"] = resolve_path(adapter_opts["path"], base)
        cfg = cls(
            adapter=adapter,
            # the adapter's own block, e.g. raw["crowdstrike"] or raw["import"]
            adapter_opts=adapter_opts,
            rules_paths=[resolve_path(p, base, bundled="rules")
                         for p in (rules.get("paths", ["rules"]) or [])],
            data_dir=resolve_path(raw.get("data_dir", "data"), base, bundled="data"),
            data_overrides={k: resolve_path(v, base)
                            for k, v in (raw.get("data_overrides", {}) or {}).items()},
            suppressions_path=resolve_path(raw.get("suppressions", "") or "", base),
            output_format=output.get("format", "table"),
            min_severity=output.get("min_severity", "info"),
            ci_fail_on=ci.get("fail_on", "critical"),
            as_of=str(raw.get("as_of", "") or ""),
        )
        # A typo here would silently make --ci fail on everything (or nothing).
        for key, val in (("output.min_severity", cfg.min_severity),
                         ("ci.fail_on", cfg.ci_fail_on)):
            if val not in SEVERITIES:
                raise ValueError(f"{path}: {key} {val!r} must be one of {SEVERITIES}")
        return cfg
