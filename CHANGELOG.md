# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]
### Changed
- **Python 3.10 or newer is required.** Python 3.9 reached end of life in October 2025
  (no more security fixes) and GitHub's current runners no longer provide it. CI tests
  3.10–3.15. If you're stuck on 3.9, v0.2.2 still installs there.
- CI also runs on **Windows** and **macOS** (newest Python), not only Linux, and the Windows
  job runs the runbook's own steps in Windows PowerShell 5.1 (UTF-16 `>` redirect, then
  `--verify-share` must pass the sanitized report and flag the confidential one).
- CI adds one aggregate check, **All tests passed**, that fails if any Python version's tests
  fail. Branch protection can require just that check, so the test matrix can change
  without editing the ruleset.

## [0.2.2] - 2026-12-14
Secure-operation release: documentation and tooling for running the auditor against a
production tenant, and for contributing calibration data, safely.

### Added
- **[Secure assessment runbook](docs/RUNBOOK.md)**: authorization; where to run it (managed
  device, never personal/BYOD); a dedicated read-only API client per assessment; a private,
  non-synced workspace; a pinned-release install in a virtual environment; entering the
  credentials at a prompt (PowerShell 7 / 5.1 / bash) so they never hit the screen or shell
  history; corporate proxies and TLS inspection without disabling verification; one run that
  writes both the confidential and the sanitized report; cleanup, including deleting the
  API client. Linked from the README, ENTERPRISE.md and ADAPTERS.md.
- `--field-shapes PATH`: read-only sample of the field *names and types* (never values) of
  the Falcon exclusion collections the auditor doesn't read yet (certificate-based,
  application-abuse, self-service IOA, ML v2), auto-verified and deleted if anything looks
  sensitive. SHARING.md gains a "Contributing calibration data" section.

### Fixed
- `examples/crowdstrike.yaml` pointed `suppressions:` at a file that doesn't exist, so a
  first run failed after already pulling the tenant's data. The line is now commented out.
- Docs and the example config no longer show the API secret typed on the command line.

## [0.2.1] - 2026-12-14
Rule-data and validation follow-up to 0.2.0.

### Upgrade notes
- **New findings are expected:** the writable-path, LOLBin and interpreter lists grew
  (`AppData\LocalLow`, the user-writable folders under `C:\Windows`, macOS temp folders,
  more LOLBAS binaries), so exclusions there now fire EXCL-PATH-002/004 or EXCL-PROC-001.
- **A config, rule or suppression file with a misspelled key now fails to load** with a
  "did you mean" hint. Fix the key: the misspelling was being silently ignored, sometimes
  with a broader effect than intended (e.g. a whole-rule suppression).

### Added
- **Writable paths:** `AppData\LocalLow`; the default user-writable folders under
  `C:\Windows` used for allow-listing bypasses (`Tasks`, `Tracing`, `spool\drivers\color`,
  `Crypto\RSA\MachineKeys`, `com\dmp`, ...); macOS `/private/tmp`, `/private/var/folders`,
  `/Users/Shared`, `/Users/*/Downloads`; Linux `/run/user/*`.
- **LOLBins:** `C:\Windows\WinSxS`, and 20 more LOLBAS proxy-execution binaries
  (`mavinject`, `odbcconf`, `pcalua`, `hh`, `msdt`, `csc`, `wsl`, ...).
- **Interpreters:** `perl`, `ruby`, `php`, `node`, `python`, `pwsh`, `osascript`, plus
  `wsl.exe`/`bash.exe`, `mavinject.exe`, `odbcconf.exe`, `hh.exe`.
- CI tests Python 3.15.

### Fixed
- **A misspelled key could silently widen a suppression.** `value_regx:` (for
  `value_regex:`) was ignored, leaving a suppression for the whole rule. Misspelled keys in
  suppressions, rules, config and adapter options (`member_cid:` for `member_cids:`) are now
  errors with a "did you mean" hint; unrelated extra keys (`author`, `tags`) are still allowed.
- A scalar where a list belongs (`applies_to_types: ml`, `member_cids: CID1`) was split
  into characters; it's now a one-item list.
- `--check-scopes` probes every `member_cids` tenant, not only the first: scope grants can
  differ per child.
- Extension-less interpreter names (`python`, `perl`, `bash`) only match Unix-style values,
  so Windows folders such as `C:\Perl` or `C:\Tools\Python` aren't "interpreters".

### Changed
- Packaging metadata uses the SPDX `license = "MIT"` form (setuptools >= 77). The old
  table form is deprecated and stops building after 2027-02-18.

## [0.2.0] - 2026-12-13
Calibration release from a full audit of v0.1.1.

### Upgrade notes
- **Expect more critical findings.** Recursive exclusions such as `C:\Windows\**` or
  `C:\Users\**` were scored medium and are now critical, and IOA `.*` is critical. A
  `--ci` gate that passed on 0.1.1 may now fail - on real risk it was missing before.
- **Expect fewer noisy findings.** Ordinary `.*\\image.exe` IOA exclusions no longer fire
  EXCL-PROC-002, clean global exclusions no longer get EXCL-SCOPE-001, and EXCL-HYG-003 only
  reports true duplicates/subsets.
- **Flight Control / MSSP users:** child-CID audits in 0.1.1 actually returned the parent
  tenant's exclusions. Re-run them; 0.2.0 results are the first correct ones.
- A suppression without a `reason`, with an invalid `value_regex`, or with a non-date
  `expires` is now rejected at load (the docs always required a reason).
- Relative config paths now resolve beside the config file first, then the current
  directory. Configs written relative to the repo root keep working.

### Fixed
- **EXCL-HYG-003 (redundancy) rewritten.** It now needs the same exclusion type, the same
  tenant, a scope that includes the other's hosts, and a strict superset of its paths.
  Previously an IOA exclusion could be "covered" by an ML path, a group-A exclusion by a
  group-B one, and (after the `**` fix) `C:\Vendor\**` by the narrower `C:\Vendor\App\**`.
  Exact duplicates, previously skipped, are reported once as "Duplicate of". It also
  scales: 10,000 exclusions in ~1.5 s, where 3,000 used to take ~36 s.
- **EXCL-SCOPE-001 noise.** It's now reported only alongside a risk finding it escalates;
  a clean global exclusion no longer gets a medium "Risky exclusion applied at global scope".
- Escalation is tracked per exclusion, not per id: imports without an `id` column no longer
  escalate every row's findings from one global row.
- **Unix paths** were scored one level too shallow (no drive segment), so `/home/*/x` and
  `/Users/*/Library/...` were near-root critical. Top-level trees (`/usr/**`, `/opt/*`,
  `/home/**`) are EXCL-PATH-001, `/bin`, `/usr/bin` etc. are LOLBin locations, and Unix
  data entries (`/tmp`, `/bin`) no longer match inside Windows any-volume values.
- **`pip install .` produced a tool that only worked from the repo root.** `rules/` and
  `data/` now ship inside the package; relative config paths resolve beside the config file,
  then the current directory, then (for `rules`/`data`) the bundled copy.
- Markdown report: `|` in values (IOA alternations) broke the table; cells are now escaped.
- `--share-out` deletes a file that fails its own share check instead of leaving it on
  disk; `--redact` refuses to print sanitized output that fails the check.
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
- CI tests Python 3.9–3.14. 3.9 (end of life since October 2025) runs on `ubuntu-24.04`
  because `ubuntu-latest` no longer provides it.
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
