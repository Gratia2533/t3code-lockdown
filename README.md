<p align="center">
  <img src="assets/logo.png" width="200" alt="t3code-lockdown">
</p>

<p align="center">
  <a href="t3code-lockdown"><img src="https://img.shields.io/badge/skill-t3code--lockdown-24292f?style=flat-square&labelColor=555" alt="skill: t3code-lockdown"></a>
  &nbsp;
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-24292f?style=flat-square&labelColor=555&logo=github&logoColor=white" alt="license: MIT"></a>
</p>

<p align="center">
  <strong>English</strong> | <a href="README.zh-TW.md">繁體中文</a>
</p>

# t3code-lockdown

An Agent Skill that locks T3 Code down so it stops sending usage telemetry, cannot use T3 Connect, and does not auto-update — and **refuses to falsely report "safe"** when T3 Code hasn't restarted, a check was skipped, or T3 Code updated to an unaudited version or schema.

It works with any agent that supports the standard Agent Skills layout (`SKILL.md` plus optional `references/` and `scripts/`) with zero third-party dependencies.

## Highlights

- **Standard & Strict Profiles**:
  - `standard` (default): locks `limits.telemetry=false`, `limits.connect=false`, `limits.updates={mode:"off", allowNightly:false}` plus `T3CODE_TELEMETRY_ENABLED=false` and `T3CODE_OTEL_SDK_DISABLED=true`, keeping Tailscale remote access working. On T3 Code 0.1.12+ it also locks Agent feedback off (`settings["agentFeedback.mode"]={value:"off", locked:true}`, which disables `t3 feedback`); on 0.1.15+ it also locks `limits.linkedEnvironments=false` (disabling cross-machine linked environments, which became always-on in 0.1.16).
  - `strict` (`--profile strict` / `-Profile Strict`): additionally locks `limits.webhookTasks=false`, `limits.browserCookieImport=false`, `limits.previewTunnel=false`, and `settings.enableProviderUpdateChecks={value:false, locked:true}`; on 0.1.12+ also `limits.worktreeLayoutCommands=false` (no `t3.json` `worktreeLayout` create/remove commands).
- **Version-aware policies**: audited against T3 Code **0.1.11**, **0.1.13**, and **0.1.16**. Keys that older releases do not know (T3 Code refuses to start on unknown policy keys) are listed under `introducedIn` in `baseline.json`, and retired ADMX elements under `removedIn`. `apply` lets `t3` decide: it tries the full policy with `t3 policy check` and leaves those keys out only if `t3` rejects it. `verify` decides the same way: it runs `t3 policy check` on the full profile and expects every lock when `t3` accepts it. Only when `t3` rejects it does `verify` fall back to the `introducedIn` table for the installed version, and it reports `INCOMPLETE`, never a silent pass, when that version can't be read. Both `apply` and `verify` sort every `t3 policy check` into the same three outcomes: **accepted**, **rejected** (t3 answered no), or **could not run** (timed out after 60 s, not executable, not found, killed by a signal, or no exit code). A check that could not run is never treated as a rejection. `apply` writes nothing and logs the reason with a hint, without trying the fallback. `verify` reports `INCOMPLETE` and lists the version-gated locks as unverified instead of relaxing them. Tested against real 0.1.11 and 0.1.13 servers: the fallback policy starts 0.1.11 and reaches `VERIFIED`, while the full policy makes 0.1.11 refuse to start.
- **Fail-Closed 5-State Verdict Model** (with `--json` / `-Json` output):
  - `0` = `VERIFIED` (only state allowed to claim lockdown is active)
  - `10` = `PENDING_RESTART` (disk config valid, but T3 Code not running or hasn't reloaded policy/env)
  - `20` = `DRIFT_DETECTED` (unaudited T3 Code version or new ADMX policy fields / CLI subcommands detected)
  - `30` = `INCOMPLETE` (missing `t3` binary, a `t3 policy check` that could not run, unreadable runtime info, or WSL side not yet audited)
  - `1` = `FAIL` (missing/overridden config, MDM/GPO/WSL policy conflict, `t3` rejecting the policy (`t3 policy check`), `apply` unable to write the policy (sudo/Administrator or a write error), `T3 Connect` not off, active `cloudflared`, or forbidden user setting)
- **Live Runtime & Update Drift Auditing**:
  - Auto-discovers `t3` (including `%USERPROFILE%\.t3\bin\t3.cmd` on Windows and `~/.t3/wsl-runtime/sha256-*/t3` on WSL2), pre-validates policies with `t3 policy check` before writing, verifies the running server loaded the installed policy (same fingerprint, a SHA-256 of the parsed policy content, and the same source path in `server-runtime.json`, compared case-insensitively on Windows; WSL paths such as `/mnt/c/...` and Windows paths such as `C:\...` are not translated, so run verify on the side where the server runs) & Linux/WSL `/proc/<pid>/environ`, checks `t3 status` and `cloudflared` (read-only, zero DNS lookups).
  - Compares live `t3 --version`, `t3 policy templates` ADMX schema, and `t3 --help` subcommands against [`t3code-lockdown/references/baseline.json`](t3code-lockdown/references/baseline.json), plus a `snapshot` mode for auditing future T3 Code releases.

## Design Details

- **Offline Schema Drift Detection via `t3 policy templates`**: Instead of checking version strings alone, verification extracts the installed binary's live ADMX policy XML and CLI subcommand tree and diffs them against `references/baseline.json`. Even completely offline, any new policy key, element, subcommand, or unaudited patch bump raises `DRIFT_DETECTED (20)` with an exact diff; `snapshot` dumps a ready-to-audit baseline comparison.
- **Zero-DNS, Secret-Safe Runtime Inspection**: To prevent the audit itself from leaking DNS queries to telemetry hosts, the network/process layer reads local OS state only (`ss -H -atnp` numeric output; `/proc/<pid>/environ` reads only `T3CODE_TELEMETRY_ENABLED` and `T3CODE_OTEL_SDK_DISABLED`, never tokens or other env vars). Process matching detects `cloudflared` even through wrappers (`sudo -u`, `env`, `sh -c`, `bash -lc`, and `&&`/pipe chains) without false-positiving on `grep cloudflared` or editor arguments.
- **Pre-Deploy Validation & Safe Rollback**: Because an unsupported policy key (such as `publishAgentActivity` in v0.1.11) causes T3 Code to refuse startup, `apply` pre-validates a temp file with `t3 policy check` before writing. When `apply` does not write the policy (t3 rejected it, the check could not run, `t3` is missing, or sudo/Administrator rights or the write failed), the log line says which, the existing policy is left as it was, and the report carries an `apply.policy` check (`FAIL` for a rejection or a failed write, `INCOMPLETE` when no answer came back), so the verdict never looks like a fresh write. If `t3` is unavailable, `apply` aborts policy writes by default unless `--allow-unvalidated-policy` / `-AllowUnvalidatedPolicy` is explicitly passed. Existing macOS MDM / Windows GPO conflicts are guarded, and `rollback` consumes backups step-by-step so machines can be restored cleanly. `sudo` runs as `sudo -n` by default, so a password prompt fails fast with an instruction instead of hanging an agent's shell (even one running in a pty); run `sudo -v` first or pass `--interactive-sudo` in your own terminal to type the password.
- **Self-Verifying Fail-Closed Guardrails**: All test-only environment overrides (mock `/proc`, `ps`, OS, or conflict paths) are gated behind `T3CODE_LOCKDOWN_TEST_MODE=1`. Outside test mode, stray override variables are ignored and force `INCOMPLETE (30)`; inside test mode, `safeToClaimLocked` remains `false`, ensuring test mocks can never masquerade as a live host `VERIFIED` result.
- **Zero-Dependency Portability & Dual-Platform CI**: Copying `t3code-lockdown/` requires no `jq` or third-party packages (`bash` + stdlib `python3` on Unix; native PowerShell 5.1+/7+ on Windows). Automated tests run on both `ubuntu-latest` and `windows-latest` via [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

Full workflow, Drift Triage Protocol, verification, and rollback are in [`t3code-lockdown/SKILL.md`](t3code-lockdown/SKILL.md).

## Install

Copy the `t3code-lockdown` folder into the skills directory your agent reads. Common locations include:

- Generic / multi-agent: `~/.agents/skills/t3code-lockdown`
- Claude Code: `~/.claude/skills/t3code-lockdown`
- Codex: `~/.codex/skills/t3code-lockdown`
- Cursor: the project's or the user's skills folder (the exact path depends on your Cursor version and settings)

Then start a new session, or reload skills in whatever way your agent expects.

```bash
git clone git@github.com:Gratia2533/t3code-lockdown.git
cp -R t3code-lockdown/t3code-lockdown ~/.agents/skills/t3code-lockdown
```

For HTTPS, clone `https://github.com/Gratia2533/t3code-lockdown.git` instead.

## Contents

- `t3code-lockdown/SKILL.md` — skill instructions, fail-closed verdict contract, and Drift Triage Protocol
- `t3code-lockdown/references/baseline.json` — audited T3 Code versions, profile definitions, ADMX schema & CLI subcommand baseline, and version-gated keys (`introducedIn`)
- `t3code-lockdown/scripts/lockdown.sh` — Linux / WSL2 / macOS (`apply` / `verify` / `rollback` / `snapshot`)
- `t3code-lockdown/scripts/audit_unix.py` & `audit_lib.py` — stdlib-only Python 3 audit, policy generation, and drift detection modules
- `t3code-lockdown/scripts/lockdown.ps1` & `audit_windows.ps1` — Windows PowerShell 5.1+ / 7+ (`Apply` / `Verify` / `Rollback` / `Snapshot`, `-CheckWsl`, `-Json`)
- `tests/` — automated test suite for Unix and PowerShell scripts (not needed when copying `t3code-lockdown/` into a skills folder)

Both scripts are idempotent, back up files before changing them, and never modify firewalls, hosts files, or running processes.

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

On Windows (or WSL with `powershell.exe` on PATH):

```powershell
powershell -ExecutionPolicy Bypass -File tests\test_lockdown_ps1.ps1
```

## License

Released under the [MIT License](LICENSE). Copyright (c) 2026 Gratia2533.
