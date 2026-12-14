# Running a secure assessment

A step-by-step guide to auditing a production Falcon tenant without the data, the
credentials, or the tool itself becoming a risk. It assumes Windows and PowerShell 7;
Windows PowerShell 5.1 and Linux/macOS differences are noted inline.

Why the care: the tool's output is a list of where your EDR is **not looking**. In an
attacker's hands that's a map. Treat the API credentials and the full report the way
you'd treat a domain admin password and a vulnerability scan.

For what the tool does and doesn't do (read-only, no telemetry, what each output
contains), see [ENTERPRISE.md](ENTERPRISE.md).

---

## 0. Before you start

- **Authorization.** Get written approval from whoever owns the Falcon tenant (and,
  for Flight Control, each child tenant). An exclusion audit is security testing.
- **Where to run it.** Only on a **managed corporate device** or an approved admin /
  jump host: patched, running your EDR, and covered by your DLP policy.
  **Never** on a personal or BYOD machine, and not on a shared host other users can log
  in to while the credentials are set.
- **Network.** From your corporate network or VPN. The only outbound connection is to
  your Falcon API cloud (`api.*.crowdstrike.com`); see step 5 for proxies.

## 1. Create a dedicated, read-only API client

Falcon console → **Support and resources → API clients and keys → Create API client**.

- Name it for this assessment (e.g. `exclusion-audit-2026-12`) so it shows up clearly
  in the audit log, and don't reuse an integration's existing client.
- Grant **Read** only on: **ML Exclusions**, **IOA Exclusions**, **Sensor Visibility
  Exclusions**, and optionally **Host Groups** (turns group IDs into names). No Write
  scopes; the tool never uses one.
- Copy the client ID and secret straight into step 4. Don't paste them into chat,
  tickets, email, or a text file.
- You'll delete this client in step 8.

## 2. Make a private, non-synced workspace

Everything the tool reads and writes lives in one folder. Pick one that is **not**
synced to the cloud: on many corporate laptops `Documents` and `Desktop` are redirected
into OneDrive. `AppData\Local` is not synced or roamed and is readable only by you.

```powershell
$work = Join-Path $env:LOCALAPPDATA "exclusion-audit"
New-Item -ItemType Directory -Force $work | Out-Null
Set-Location $work
```
Linux/macOS: `mkdir -p -m 700 ~/.local/share/exclusion-audit && cd "$_"` (or any
unsynced folder only you can read).

## 3. Install a pinned release in an isolated environment

Install a **release tag**, not whatever `main` happens to be, into its own virtual
environment so nothing else on the machine is affected. The project isn't on PyPI.

```powershell
$tag = "v0.2.2"   # the latest release: https://github.com/1689er/exclusion-auditor/releases
git clone --depth 1 --branch $tag https://github.com/1689er/exclusion-auditor.git tool
git -C tool rev-parse HEAD     # must match the commit shown for $tag on the releases page
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install ".\tool[crowdstrike]"
$ea = Join-Path $work ".venv\Scripts\exclusion-auditor.exe"
& $ea --version
```
(Linux/macOS: `.venv/bin/python -m pip ...` and `ea=$PWD/.venv/bin/exclusion-auditor`.)

- The code is small (about 2,500 lines of Python; no network code besides FalconPy); your
  security team can review the tag before use.
- `pip` installs the newest FalconPy and PyYAML. If your organization vets
  dependencies, install vetted versions explicitly, e.g.
  `.\.venv\Scripts\python.exe -m pip install "crowdstrike-falconpy==<vetted>"`.

## 4. Configure, and enter the credentials without echoing them

```powershell
Copy-Item tool\examples\crowdstrike.yaml config.yaml
notepad config.yaml       # set `cloud:`, and `member_cids:` for Flight Control
```
The config holds no secrets: only the *names* of the environment variables to read.

Enter the credentials for **this PowerShell window only**: typed at a prompt, never on
the command line, so they don't appear on screen, in a screen share, or in shell
history.

```powershell
$env:FALCON_CLIENT_ID     = Read-Host "Falcon client ID"
$env:FALCON_CLIENT_SECRET = Read-Host "Falcon client secret" -MaskInput
```
Windows PowerShell 5.1 has no `-MaskInput`:
```powershell
$s = Read-Host "Falcon client secret" -AsSecureString
$env:FALCON_CLIENT_SECRET = [System.Net.NetworkCredential]::new("", $s).Password
Remove-Variable s
```
bash/zsh:
```bash
read -rp  "Falcon client ID: " FALCON_CLIENT_ID; export FALCON_CLIENT_ID
read -rsp "Falcon client secret: " FALCON_CLIENT_SECRET; echo; export FALCON_CLIENT_SECRET
```
If your organization uses a secret manager, read the secret from it instead (e.g.
`$env:FALCON_CLIENT_SECRET = Get-Secret FalconAudit -AsPlainText` with PowerShell
SecretManagement). Don't run other tools in this window while the variables are set:
child processes inherit them.

## 5. Corporate proxy / TLS inspection (if you have one)

FalconPy uses `requests`, which honors the standard variables:
```powershell
$env:HTTPS_PROXY        = "http://proxy.corp.example:8080"
$env:REQUESTS_CA_BUNDLE = "C:\path\to\corporate-root-ca.pem"   # TLS-inspecting proxies
```
**Never disable certificate verification** to get past a proxy error; point
`REQUESTS_CA_BUNDLE` at your corporate root CA instead.

## 6. Pre-flight, then one audit run

```powershell
& $ea -c config.yaml --check-scopes
```
Every line should be `[ OK ]` (Host Groups may be `[WARN]`). This makes one tiny read
per collection and per child tenant, so a missing scope fails here, not mid-audit.

Then a single run that pulls the data once and writes both reports:
```powershell
& $ea -c config.yaml --format json --share-out audit.sanitized.json > audit.CONFIDENTIAL.json
& $ea --verify-share audit.sanitized.json
```

| File | What it is | Handling |
|------|------------|----------|
| `audit.CONFIDENTIAL.json` | full report: real paths, admin identities, comments, group names, CIDs | stays in the workspace or moves to approved storage; never emailed, pasted, or attached |
| `audit.sanitized.json` | rule ids, severities, types and hashed tokens only (auto-verified when written) | safe to share; `--verify-share` should print `SAFE` |

For a readable view, `& $ea -c config.yaml` prints the confidential table to the
screen; mind screen sharing.

## 7. Triage

Work from the confidential report in the workspace. Fix or document each exclusion;
record reviewed-and-accepted ones as suppressions (with a reason and an `expires`
date; see [CONFIGURATION.md](CONFIGURATION.md#suppressions)) so the next run stays quiet.
To share findings with another team or upstream, share only `audit.sanitized.json`;
see [SHARING.md](SHARING.md).

## 8. Clean up

```powershell
Remove-Item Env:FALCON_CLIENT_SECRET, Env:FALCON_CLIENT_ID
Remove-Item audit.CONFIDENTIAL.json      # or move it to approved storage first
```
- **Delete the API client** in the Falcon console (or disable it if you'll re-run soon).
- Close the PowerShell window.
- When you're done with the tool: `Set-Location ~; Remove-Item -Recurse $work`
  (copy out `audit.sanitized.json` first if you're sharing it).

## Re-running regularly or in CI

For a scheduled audit, run it from your pipeline with the secret injected by your CI
secret store, `--ci` to fail on findings at or above `ci.fail_on`, and
`--share-out` if the pipeline should keep an artifact: the pipeline only needs the
pass/fail and the sanitized file, never the confidential report. See
[ENTERPRISE.md](ENTERPRISE.md#cicd).
