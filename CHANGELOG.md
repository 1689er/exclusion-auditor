# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]
### Fixed
- **Recursive `**` exclusions were under-scored.** CrowdStrike's recursive glob was not
  understood, so `C:\Windows\**`, `C:\Users\**` and `C:\Program Files\**` rated only medium
  (EXCL-PATH-003). `**` now means "zero or more segments" in path matching and EXCL-PATH-001;
  these are critical, and globs that cover writable or LOLBin directories
  (`C:\Users\*\AppData\**`, `C:\Users\**\*.ps1`, `C:\Windows\**`) fire EXCL-PATH-002/004.
  A bare Unix root (`/`) is now EXCL-PATH-001.
- **Flight Control / MSSP child CIDs audited the parent tenant.** `member_cid` was passed
  per API call, which FalconPy silently drops; every "child" audit returned the parent's
  exclusions. The adapter and `--check-scopes` now log in once per child CID.
- **IOA scoring.** Falcon's canonical `.*\\image.exe` prefix no longer counts as a wildcard,
  so ordinary IOA exclusions stop firing EXCL-PROC-002 (critical when global). IOA `cl_regex`
  is carried as `command_line`: an interpreter pinned to one command line now scores
  EXCL-PROC-004 (medium) instead of EXCL-PROC-001 (high), so following PROC-001's own
  remediation clears it.
- Timestamps that are date-only or have no time zone crashed the run; nanosecond
  timestamps were silently ignored on Python < 3.11. All now parse.
- JSON `null` fields became the literal string `"None"` (masking EXCL-HYG-001); CSV/JSON
  exports with a UTF-8 BOM lost their first column.
- Tests and the demo depended on the current date and broke once the sample data aged.

### Added
- EXCL-PROC-003 (critical): process/IOA exclusion matching any image (`.*`).
- EXCL-PROC-004 (medium): interpreter excluded for a specific command line.
- `command_line_is_broad` rule operator.
- `as_of` config key / `--as-of` flag: evaluate ages and suppression expiry as of a date.
- A finding whose suppression has expired is labelled `suppression expired <date>`.
- Rules, suppressions and config are validated at load with clear errors (bad severity,
  unknown operator, invalid regex, missing suppression reason) instead of crashing mid-run.

### Changed
- **Python 3.10+ required.** 3.9 reached end of life in October 2025 and GitHub's
  current Ubuntu runners no longer provide it; CI now tests 3.10–3.14.
- Suppressions without a `reason` (always documented as required) are now rejected.
- CodeQL actions bumped together to v4.39.6; Dependabot groups action updates so
  `codeql-action/init` and `/analyze` can't drift apart again.

## [0.1.1] - 2026-06-24
### Security
- `--check-scopes` no longer prints any credential-derived value (resolves a CodeQL
  clear-text-logging alert); it now shows only which env var supplied the credential.

## [0.1.0] - 2026-06-24
First public release.

### Added
- Vendor-agnostic risk engine for EDR/NGAV exclusions: a YAML rule library
  (extension, path, process, scope, and hygiene rules), data-driven `ref:` lists
  (writable paths, interpreters, LOLBins), scope-based escalation, and suppressions.
- **CrowdStrike Falcon adapter** (read-only): ML, IOA, and Sensor Visibility
  exclusions via FalconPy, with pagination and host-group name resolution.
- **Import adapter**: audit exclusions exported to JSON or CSV — any vendor, no credentials.
- CLI with `table` / `json` / `markdown` output, a `--ci` gate, and `--check-scopes`
  read-only scope pre-flight.
- Report separates **Risk findings** (critical/high/medium) from a compact **Hygiene**
  section so low-severity governance noise never buries real findings.
- **Enterprise-safe sharing**: `--redact`, `--share-out` (auto-verified), `--summary-only`,
  `--salt-file`, and `--verify-share` (encoding-aware). Sanitized output strips exclusion
  values, paths, admin identities, comments, host-group names, and tenant IDs, replacing
  each value with a per-run hashed token so correlation survives but values can't be recovered.
- Confidential-output guards (`.gitignore` patterns; full reports labelled CONFIDENTIAL).
- Documentation: rule schema, configuration, adapters, enterprise/data-handling, and
  safe-sharing guides.
- Community: GitHub Discussions plus issue/PR templates that request sanitized reports only.
- Test suite (engine + CrowdStrike normalization; no credentials needed), CI across
  Python 3.9–3.12, and a CodeQL workflow.

### Security
- Read-only by design — adapters only ever read exclusions; credentials come from the
  environment and are never written to disk.
- GitHub Actions pinned to commit SHAs; CodeQL static analysis on every commit.

### Calibration
Validated against a real production CrowdStrike tenant, which surfaced and fixed real
matcher gaps:
- `path_is_under` now handles CrowdStrike any-volume value prefixes (`**\…` and
  `\Device\HarddiskVolume*\…`), so writable-path and LOLBin rules fire on real Falcon values.
- IOA regex values are normalized to comparable paths, so the process rules
  (EXCL-PROC-001/002) evaluate IOA exclusions instead of silently skipping them.
- EXCL-PATH-001 no longer mis-scores an any-volume prefix as a drive-root critical.
