# Configuration

The tool is driven by a single YAML config passed with `--config`. Copy one of
the examples ([`examples/demo.yaml`](../examples/demo.yaml),
[`examples/crowdstrike.yaml`](../examples/crowdstrike.yaml)) to `config.yaml`
(git-ignored) and edit. Relative paths resolve beside the config file first, then against your current
working directory; the default `rules` and `data` fall back to the copies bundled with the
tool, so an installed `exclusion-auditor` works from any directory.

A key that looks like a misspelling of a known one (`suppression:`, `min_severty:`,
`member_cid:`) is an error with a suggestion, because the silently-ignored version
usually means something worse (no suppressions, the parent tenant only, ...). The same
check applies to suppression entries: a misspelled `value_regx` would otherwise turn a
one-exclusion suppression into one for the whole rule.

Everything environment-specific lives here — you configure the tool to your
environment without editing any code.

## Keys

| Key | Default | Description |
|-----|---------|-------------|
| `adapter` | `import` | Which source to pull from: `import` or `crowdstrike`. See [ADAPTERS.md](ADAPTERS.md). |
| `<adapter>` | — | A block named after the adapter holding its options (e.g. `import:` or `crowdstrike:`). |
| `rules.paths` | `[rules]` | Files/dirs of rule YAML. Listed in order; **later definitions override earlier ones by `id`**, so your custom dir can shadow a bundled rule. |
| `data_dir` | `data` | Directory holding the `ref:` data lists (`writable-paths.yml`, `interpreters.yml`, `lolbins.yml`). |
| `data_overrides` | `{}` | Map a `ref:` name to a replacement file, e.g. `writable-paths: ./my-paths.yml`. |
| `suppressions` | — | Path to a suppressions file. See below. |
| `output.format` | `table` | `table` \| `json` \| `markdown`. |
| `output.min_severity` | `info` | Hide active findings below this. Suppressed findings are always shown. |
| `ci.fail_on` | `critical` | With `--ci`, exit non-zero when any active finding is at/above this severity. |
| `as_of` | today | `YYYY-MM-DD`. Evaluate exclusion age (stale rule) and suppression expiry as of this date, for reproducible re-runs of an exported snapshot. The bundled demo pins it. |

## CLI overrides
`--config` is required (except with `--verify-share`). Other flags:
- `--format table|json|markdown` — override `output.format`.
- `--min-severity <level>` — override `output.min_severity`.
- `--ci` — exit non-zero at/above `ci.fail_on`.
- `--as-of YYYY-MM-DD` — override `as_of`.
- `--check-scopes` — read-only pre-flight that confirms the configured API client has the
  required exclusion read scopes (and Host Groups, if name resolution is on), then exits.
  Run this before a first audit to fail fast on a missing scope.
- `--redact` — sanitize the output for safe sharing (no values, paths, identities, host
  group names, comments, or tenant IDs). See [ENTERPRISE.md](ENTERPRISE.md).
- `--share-out PATH` — write a sanitized JSON report to PATH (safe to share externally).
  Can be combined with a normal (confidential) report on stdout.
- `--summary-only` — sanitized output containing only the aggregate summary (no per-finding
  rows); the most minimal thing to share.
- `--salt-file PATH` — use a persistent salt so value tokens stay stable across runs (track
  the same exclusion over time). Created if missing; keep it private (git-ignored).
- `--field-shapes PATH` — (CrowdStrike) write the field *names and types*, never values, of
  the exclusion collections the auditor doesn't read yet, for calibration. Read-only;
  auto-verified like `--share-out`. See [SHARING.md](SHARING.md#contributing-calibration-data).
- `--verify-share PATH` — scan a file for likely-sensitive content and report whether it's
  safe to share, then exit. Run this on anything before you share it.

The default (non-sanitized) report is **CONFIDENTIAL** and is labelled as such.

## Tuning to your environment (the important part)
Three layers let you adapt without forking:

1. **Custom rules** — add a directory to `rules.paths`. Reuse a bundled rule's
   `id` to override it, or use a new `id` to add one. Format: [RULE-SCHEMA.md](RULE-SCHEMA.md).
2. **Extend data lists** — point `data_overrides` at your own
   `writable-paths.yml` / `interpreters.yml` / `lolbins.yml` to add your vendor
   paths, approved interpreters, etc.
3. **Suppressions** — silence reviewed-and-accepted findings.

## Suppressions
Each entry needs a `reason`; suppressed findings are still reported (under a
`suppressed` section) so they never silently vanish.

```yaml
suppressions:
  - rule_id: EXCL-PATH-002
    value: 'C:\Users\*\AppData\Local\Temp'   # exact match
    reason: Accepted for vendor agent; compensated by app-control. Owner j.admin.
    expires: 2026-09-01                       # optional; after this the finding re-appears
  - rule_id: EXCL-HYG-001
    value_regex: '^C:\\Program Files\\LOBApp\\.*'   # or a regex match
    reason: Owner/ticket tracked in CMDB.
```

A suppression matches when `rule_id` matches **and** (`value` exact OR
`value_regex` matches the exclusion's value). Omit both to suppress a rule
entirely. Expired suppressions stop applying: the finding comes back as active with a
`suppression expired <date> - re-review` note, so an accepted risk never silently turns
into an unexplained finding. A suppression without a `rule_id` or `reason`, with an
invalid `value_regex`, or with a non-`YYYY-MM-DD` `expires` is rejected at load. See
[`examples/suppressions.yml`](../examples/suppressions.yml).
