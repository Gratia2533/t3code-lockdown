#!/usr/bin/env python3
"""Automated unit & integration tests for t3code-lockdown Unix scripts.

Runs completely isolated in temporary directories with mock t3 binaries and
fixture /proc and ps inputs; never modifies the real host environment.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
LOCKDOWN_SH = REPO_ROOT / "t3code-lockdown" / "scripts" / "lockdown.sh"
BASELINE_JSON = REPO_ROOT / "t3code-lockdown" / "references" / "baseline.json"


def load_baseline() -> dict:
    return json.loads(BASELINE_JSON.read_text(encoding="utf-8"))


LATEST_AUDITED = load_baseline()["auditedVersions"][-1]


def _vkey(version: str) -> tuple[int, ...]:
    return tuple(int(x) for x in version.split("-")[0].split(".")[:3])


def surfaces_for(version: str) -> tuple[dict[str, list[str]], list[str], list[str]]:
    """ADMX policies and CLI subcommands a real t3 `version` ships, per baseline `introducedIn`/`removedIn`."""
    baseline = load_baseline()
    gated = baseline.get("introducedIn", {})
    removed = baseline.get("removedIn", {})

    def has(since: str) -> bool:
        return _vkey(version) >= _vkey(since)

    admx: dict[str, list[str]] = {}
    for k, v in baseline["admxPolicies"].items():
        if not has(gated.get("admxPolicies", {}).get(k, "0.0.0")):
            continue
        rem = removed.get("admxElements", {}).get(k, {})
        admx[k] = [e for e in v if not (e in rem and has(rem[e]))]
    cli = [c for c in baseline["cliSubcommands"] if has(gated.get("cliSubcommands", {}).get(c, "0.0.0"))]
    pol = [c for c in baseline["policySubcommands"] if has(gated.get("policySubcommands", {}).get(c, "0.0.0"))]
    return admx, cli, pol


def unknown_policy_keys_for(version: str) -> list[str]:
    """Policy keys a real t3 `version` refuses (it will not start on unknown keys)."""
    gated = load_baseline().get("introducedIn", {})
    keys = [f"limits.{k}" for k, since in gated.get("policyLimits", {}).items() if _vkey(version) < _vkey(since)]
    keys += [f"settings.{k}" for k, since in gated.get("policySettings", {}).items() if _vkey(version) < _vkey(since)]
    return keys


def build_admx(policies: dict[str, list[str]]) -> str:
    blocks = []
    for name, elems in sorted(policies.items()):
        el_xml = "".join(
            f'<boolean id="{eid}" valueName="{eid}" />' for eid in sorted(elems)
        )
        elements_block = f"<elements>{el_xml}</elements>" if elems else ""
        blocks.append(f'<policy name="{name}" class="Machine">{elements_block}</policy>')
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<policyDefinitions xmlns="http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions">'
        "<policies>"
        + "".join(blocks)
        + "</policies></policyDefinitions>"
    )


def create_mock_t3(
    dest: Path,
    *,
    version: str = LATEST_AUDITED,
    fingerprint: str = "aabbcc112233",
    show_state: str = "loaded",
    connect_state: str = "off",
    running_pid: int | None = None,
    admx_policies: dict[str, list[str]] | None = None,
    cli_subcommands: list[str] | None = None,
    policy_subcommands: list[str] | None = None,
    reject_policy: bool = False,
    version_output: str | None = None,
    unknown_keys: list[str] | None = None,
    policy_check_exit: int | None = None,
    gated_check_exit: int | None = None,
) -> Path:
    ver_admx, ver_cli, ver_pol = surfaces_for(version)
    admx_xml = build_admx(admx_policies if admx_policies is not None else ver_admx)
    cli_subs = cli_subcommands if cli_subcommands is not None else ver_cli
    pol_subs = policy_subcommands if policy_subcommands is not None else ver_pol
    pid = running_pid if running_pid is not None else os.getpid()

    main_help = "USAGE\n  t3 <subcommand>\n\nSUBCOMMANDS\n" + "".join(
        f"  {s}   desc\n" for s in cli_subs
    )
    policy_help = "USAGE\n  t3 policy <subcommand>\n\nSUBCOMMANDS\n" + "".join(
        f"  {s}   desc\n" for s in pol_subs
    )

    cfg = {
        "version": version,
        "fingerprint": fingerprint,
        "show_state": show_state,
        "connect_state": connect_state,
        "pid": pid,
        "admx_xml": admx_xml,
        "main_help": main_help,
        "policy_help": policy_help,
        "reject_policy": reject_policy,
        "policy_check_exit": policy_check_exit,
        "gated_check_exit": gated_check_exit,
        "unknown_keys": unknown_keys if unknown_keys is not None else unknown_policy_keys_for(version),
        "version_output": version_output if version_output is not None else f"t3 v{version}",
    }
    cfg_path = dest.parent / f"{dest.name}.cfg.json"
    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")

    script = textwrap.dedent(
        f"""\
        #!/usr/bin/env python3
        import json, os, sys
        cfg = json.load(open({str(cfg_path)!r}, encoding="utf-8"))
        args = sys.argv[1:]
        if args == ["--version"]:
            print(cfg["version_output"])
            sys.exit(0)
        if args == ["--help"]:
            print(cfg["main_help"])
            sys.exit(0)
        if args[:2] == ["policy", "--help"]:
            print(cfg["policy_help"])
            sys.exit(0)
        if args[:2] == ["policy", "check"]:
            if cfg["policy_check_exit"] is not None:
                # Simulates a check that never ran: 124 = timed out (as timeout(1) reports), 127 = not found;
                # a negative value kills the mock with that signal.
                print("t3: policy check could not run", file=sys.stderr)
                if cfg["policy_check_exit"] < 0:
                    import signal
                    os.kill(os.getpid(), -cfg["policy_check_exit"])
                sys.exit(cfg["policy_check_exit"])
            if cfg["reject_policy"]:
                print("ERROR: ManagedPolicyFileError: rejected", file=sys.stderr)
                sys.exit(1)
            doc = json.load(open(args[2], encoding="utf-8"))
            has_unknown = any(k.split(".", 1)[1] in (doc.get(k.split(".", 1)[0]) or {{}}) for k in cfg["unknown_keys"])
            if cfg["gated_check_exit"] is not None and not has_unknown:
                print("t3: policy check could not run", file=sys.stderr)
                sys.exit(cfg["gated_check_exit"])
            for key in cfg["unknown_keys"]:
                section, name = key.split(".", 1)
                if name in (doc.get(section) or {{}}):
                    print(f"ERROR: ManagedPolicyFileError: {{name!r}} is not a setting this version can manage", file=sys.stderr)
                    sys.exit(1)
            print(f"Managed by Test ({{args[2]}}, fingerprint {{cfg['fingerprint']}}).")
            sys.exit(0)
        if args[:2] == ["policy", "show"]:
            print(f"Managed by Test (/tmp/policy.json, fingerprint {{cfg['fingerprint']}}).")
            if cfg["show_state"] == "loaded":
                print(f"The running server (pid {{cfg['pid']}}, started 2026-11-26T00:00:00Z) loaded this policy.")
            elif cfg["show_state"] == "restart":
                print("Restart T3 Code to apply the installed policy.")
            else:
                print("No running server.")
            sys.exit(0)
        if args[:2] == ["policy", "templates"]:
            out_dir = args[2]
            os.makedirs(os.path.join(out_dir, "windows"), exist_ok=True)
            with open(os.path.join(out_dir, "windows", "t3code.admx"), "w", encoding="utf-8") as fh:
                fh.write(cfg["admx_xml"])
            sys.exit(0)
        if args[:1] == ["status"]:
            print("This machine")
            print("  Service        not installed")
            print(f"  T3 Connect     {{cfg['connect_state']}}")
            print("  Local network  off")
            sys.exit(0)
        print(f"unexpected args: {{args}}", file=sys.stderr)
        sys.exit(2)
        """
    )
    dest.write_text(script, encoding="utf-8")
    dest.chmod(0o755)
    return dest


class LockdownUnixTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="t3lock-test-")
        self.root = Path(self.tmp.name)
        self.home = self.root / "home"
        self.home.mkdir()
        (self.home / ".bashrc").write_text("# user bashrc\nexport FOO=bar\n", encoding="utf-8")
        self.t3_home = self.home / ".t3"
        self.userdata = self.t3_home / "userdata"
        self.userdata.mkdir(parents=True)
        self.policy_path = self.root / "etc" / "t3code" / "policy.json"
        self.proc_root = self.root / "proc"
        self.ps_file = self.root / "ps.txt"
        self.ps_file.write_text("1 init /sbin/init\n42 bash /bin/bash\n", encoding="utf-8")
        self.win_policy = self.root / "win" / "policy.json"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _base_env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        env = os.environ.copy()
        env.update(
            {
                "HOME": str(self.home),
                "T3CODE_HOME": str(self.t3_home),
                "T3CODE_LOCKDOWN_TEST_MODE": "1",
                "T3CODE_NO_SUDO": "1",
                "T3CODE_OS_OVERRIDE": "Linux",
                "T3CODE_ASSUME_WSL": "0",
                "T3CODE_WSL_WIN_POLICY": str(self.win_policy),
                "T3CODE_PROC_ROOT": str(self.proc_root),
                "T3CODE_PS_OUTPUT_FILE": str(self.ps_file),
                "T3CODE_SKIP_LAUNCHCTL": "1",
            }
        )
        env.pop("T3_BIN", None)
        if extra:
            env.update(extra)
        return env

    def _write_live_runtime(
        self,
        *,
        version: str = LATEST_AUDITED,
        fingerprint: str = "aabbcc112233",
        proc_env: dict[str, str] | None = None,
        source: str | None = None,
    ) -> int:
        pid = os.getpid()
        rt = {
            "version": 1,
            "pid": pid,
            "serverVersion": version,
            "managedPolicy": {
                "source": source or str(self.policy_path),
                "organization": "TestOrg",
                "fingerprint": fingerprint,
            },
        }
        (self.userdata / "server-runtime.json").write_text(json.dumps(rt), encoding="utf-8")
        pid_dir = self.proc_root / str(pid)
        pid_dir.mkdir(parents=True, exist_ok=True)
        env_map = (
            proc_env
            if proc_env is not None
            else {
                "T3CODE_TELEMETRY_ENABLED": "false",
                "T3CODE_OTEL_SDK_DISABLED": "true",
            }
        )
        raw = b"".join(f"{k}={v}\x00".encode("utf-8") for k, v in env_map.items())
        (pid_dir / "environ").write_bytes(raw)
        return pid

    def _run(self, *args: str, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["bash", str(LOCKDOWN_SH), *args],
            env=self._base_env(env_extra),
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=120,
        )

    def test_standard_apply_pending_then_verified_and_idempotent(self) -> None:
        t3_bin = create_mock_t3(self.root / "t3", show_state="none")
        # 1. Fresh apply with no running server -> PENDING_RESTART (10)
        res = self._run(
            "apply",
            "--org",
            "TestOrg",
            "--policy-path",
            str(self.policy_path),
            "--t3-bin",
            str(t3_bin),
            "--json",
        )
        self.assertEqual(res.returncode, 10, res.stdout + res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["verdict"], "PENDING_RESTART")
        self.assertFalse(data["safeToClaimLocked"])
        pol = json.loads(self.policy_path.read_text(encoding="utf-8"))
        self.assertEqual(pol["limits"]["updates"], {"mode": "off", "allowNightly": False})
        self.assertEqual(pol["settings"], {"agentFeedback.mode": {"value": "off", "locked": True}})
        self.assertNotIn("worktreeLayoutCommands", pol["limits"])

        # 2. Server restarts and loads policy + env -> VERIFIED (0)
        create_mock_t3(self.root / "t3", show_state="loaded")
        self._write_live_runtime()
        res2 = self._run(
            "verify",
            "--policy-path",
            str(self.policy_path),
            "--t3-bin",
            str(t3_bin),
            "--json",
        )
        self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)
        data2 = json.loads(res2.stdout)
        self.assertEqual(data2["verdict"], "VERIFIED")
        self.assertTrue(data2["testMode"])
        # In explicit test mode, safeToClaimLocked stays False so test mocks cannot masquerade as live host verification.
        self.assertFalse(data2["safeToClaimLocked"])

        # 3. Re-running apply is idempotent and returns VERIFIED (0)
        res3 = self._run(
            "apply",
            "--org",
            "TestOrg",
            "--policy-path",
            str(self.policy_path),
            "--t3-bin",
            str(t3_bin),
            "--json",
        )
        self.assertEqual(res3.returncode, 0, res3.stdout + res3.stderr)
        data3 = json.loads(res3.stdout)
        self.assertTrue(any("unchanged" in a for a in data3["appliedActions"]))

    def test_strict_profile_locks_extra_controls(self) -> None:
        t3_bin = create_mock_t3(self.root / "t3", show_state="loaded")
        self._write_live_runtime()
        res = self._run(
            "apply",
            "--profile",
            "strict",
            "--org",
            "TestOrg",
            "--policy-path",
            str(self.policy_path),
            "--t3-bin",
            str(t3_bin),
            "--json",
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        pol = json.loads(self.policy_path.read_text(encoding="utf-8"))
        self.assertIs(pol["limits"]["webhookTasks"], False)
        self.assertIs(pol["limits"]["browserCookieImport"], False)
        self.assertIs(pol["limits"]["previewTunnel"], False)
        self.assertIs(pol["limits"]["worktreeLayoutCommands"], False)
        self.assertEqual(
            pol["settings"]["enableProviderUpdateChecks"], {"value": False, "locked": True}
        )
        self.assertEqual(pol["settings"]["agentFeedback.mode"], {"value": "off", "locked": True})

        # Standard policy fails strict verification
        self._run(
            "apply",
            "--profile",
            "standard",
            "--org",
            "TestOrg",
            "--policy-path",
            str(self.policy_path),
            "--t3-bin",
            str(t3_bin),
        )
        res_fail = self._run(
            "verify",
            "--profile",
            "strict",
            "--policy-path",
            str(self.policy_path),
            "--t3-bin",
            str(t3_bin),
            "--json",
        )
        self.assertEqual(res_fail.returncode, 1)
        self.assertEqual(json.loads(res_fail.stdout)["verdict"], "FAIL")

    def test_env_comment_and_trailing_override_caught(self) -> None:
        t3_bin = create_mock_t3(self.root / "t3", show_state="loaded")
        self._write_live_runtime()
        # Only commented flags -> must FAIL
        (self.home / ".bashrc").write_text(
            "# export T3CODE_TELEMETRY_ENABLED=false\n# export T3CODE_OTEL_SDK_DISABLED=true\n",
            encoding="utf-8",
        )
        self._run(
            "apply",
            "--policy-path",
            str(self.policy_path),
            "--t3-bin",
            str(t3_bin),
        )
        # Now append a trailing override that re-enables telemetry -> must FAIL!
        with open(self.home / ".bashrc", "a", encoding="utf-8") as fh:
            fh.write("\nexport T3CODE_TELEMETRY_ENABLED=true\n")
        res = self._run(
            "verify",
            "--policy-path",
            str(self.policy_path),
            "--t3-bin",
            str(t3_bin),
            "--json",
        )
        self.assertEqual(res.returncode, 1)
        report = json.loads(res.stdout)
        self.assertEqual(report["verdict"], "FAIL")
        self.assertFalse(report["safeToClaimLocked"])

    def test_policy_world_writable_and_symlink_fail(self) -> None:
        t3_bin = create_mock_t3(self.root / "t3", show_state="loaded")
        self._write_live_runtime()
        self._run("apply", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin))
        os.chmod(self.policy_path, 0o666)
        res = self._run("verify", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin), "--json")
        self.assertEqual(res.returncode, 1)
        self.assertEqual(json.loads(res.stdout)["verdict"], "FAIL")

        # Symlink check
        real_copy = self.root / "real_policy.json"
        real_copy.write_text(self.policy_path.read_text(encoding="utf-8"), encoding="utf-8")
        self.policy_path.unlink()
        self.policy_path.symlink_to(real_copy)
        res2 = self._run("verify", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin), "--json")
        self.assertEqual(res2.returncode, 1)
        self.assertEqual(json.loads(res2.stdout)["verdict"], "FAIL")

    def test_wsl_windows_policy_conflict_fails(self) -> None:
        t3_bin = create_mock_t3(self.root / "t3", show_state="loaded")
        self._write_live_runtime()
        self._run("apply", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin))
        self.win_policy.parent.mkdir(parents=True, exist_ok=True)
        self.win_policy.write_text("{}", encoding="utf-8")
        res = self._run(
            "verify",
            "--policy-path",
            str(self.policy_path),
            "--t3-bin",
            str(t3_bin),
            "--json",
            env_extra={"T3CODE_ASSUME_WSL": "1"},
        )
        self.assertEqual(res.returncode, 1)
        report = json.loads(res.stdout)
        self.assertTrue(any(c["id"] == "conflict.wsl_windows_policy" and c["status"] == "FAIL" for c in report["checks"]))

    def test_macos_mdm_conflict_skips_apply_and_fails_coexistence(self) -> None:
        t3_bin = create_mock_t3(self.root / "t3", show_state="loaded")
        self._write_live_runtime()
        mdm_plist = self.root / "com.t3tools.t3code.plist"
        mdm_plist.write_text("<plist/>", encoding="utf-8")
        env_extra = {
            "T3CODE_OS_OVERRIDE": "Darwin",
            "T3CODE_MACOS_MDM_PLIST": str(mdm_plist),
        }
        # apply skips writing policy file when MDM exists
        self._run("apply", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin), env_extra=env_extra)
        self.assertFalse(self.policy_path.exists())

        # If a file somehow coexists with MDM -> FAIL
        self.policy_path.parent.mkdir(parents=True, exist_ok=True)
        self.policy_path.write_text(
            json.dumps({"schemaVersion": 1, "organization": "Local", "limits": {"telemetry": False, "connect": False, "updates": {"mode": "off", "allowNightly": False}}}),
            encoding="utf-8",
        )
        res = self._run(
            "verify",
            "--policy-path",
            str(self.policy_path),
            "--t3-bin",
            str(t3_bin),
            "--json",
            env_extra=env_extra,
        )
        self.assertEqual(res.returncode, 1)
        report = json.loads(res.stdout)
        self.assertTrue(any(c["id"] == "conflict.macos_mdm" and c["status"] == "FAIL" for c in report["checks"]))

    def test_drift_version_bump_triggers_exit_20(self) -> None:
        t3_bin = create_mock_t3(self.root / "t3", version="0.1.12", show_state="loaded")
        self._write_live_runtime(version="0.1.12")
        self._run("apply", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin))
        res = self._run("verify", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin), "--json")
        self.assertEqual(res.returncode, 20, res.stdout)
        report = json.loads(res.stdout)
        self.assertEqual(report["verdict"], "DRIFT_DETECTED")
        self.assertFalse(report["safeToClaimLocked"])
        self.assertFalse(report["drift"]["schemaChanged"])
        self.assertIn("installed=0.1.12", report["drift"]["versionDrift"])

    def test_drift_new_admx_policy_and_cli_subcommand(self) -> None:
        baseline = load_baseline()
        new_admx = dict(baseline["admxPolicies"])
        new_admx["CloudTelemetry"] = ["CloudTelemetry_enabled"]
        new_cli = list(baseline["cliSubcommands"]) + ["cloud-sync"]
        t3_bin = create_mock_t3(
            self.root / "t3",
            version="0.2.0",
            admx_policies=new_admx,
            cli_subcommands=new_cli,
            show_state="loaded",
        )
        self._write_live_runtime(version="0.2.0")
        self._run("apply", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin))
        res = self._run("verify", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin), "--json")
        self.assertEqual(res.returncode, 20)
        report = json.loads(res.stdout)
        self.assertEqual(report["verdict"], "DRIFT_DETECTED")
        self.assertTrue(report["drift"]["schemaChanged"])
        self.assertIn("CloudTelemetry", report["drift"]["addedPolicies"])
        self.assertIn("cloud-sync", report["drift"]["addedCliSubcommands"])

    def test_incomplete_when_t3_binary_missing(self) -> None:
        # Without t3 binary, apply refuses to write an unvalidated policy by default.
        res_refused = self._run("apply", "--policy-path", str(self.policy_path), "--json")
        self.assertFalse(self.policy_path.exists())
        self.assertEqual(res_refused.returncode, 1)  # FAIL because policy file was not written
        self.assertTrue(any("ABORTED: t3 binary not found" in a for a in json.loads(res_refused.stdout)["appliedActions"]))

        # With explicit --allow-unvalidated-policy, policy is written, but verify still fails closed as INCOMPLETE (30).
        self._run("apply", "--policy-path", str(self.policy_path), "--allow-unvalidated-policy")
        self.assertTrue(self.policy_path.exists())
        res = self._run("verify", "--policy-path", str(self.policy_path), "--json")
        self.assertEqual(res.returncode, 30, res.stdout)
        report = json.loads(res.stdout)
        self.assertEqual(report["verdict"], "INCOMPLETE")
        self.assertFalse(report["safeToClaimLocked"])

    def test_test_overrides_ignored_and_refuse_verified_outside_test_mode(self) -> None:
        t3_bin = create_mock_t3(self.root / "t3", show_state="loaded")
        self._write_live_runtime()
        self._run("apply", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin))
        # Disable T3CODE_LOCKDOWN_TEST_MODE while leaving test override env vars set -> must NOT return VERIFIED!
        res = self._run(
            "verify",
            "--policy-path",
            str(self.policy_path),
            "--t3-bin",
            str(t3_bin),
            "--json",
            env_extra={"T3CODE_LOCKDOWN_TEST_MODE": "0"},
        )
        self.assertNotEqual(res.returncode, 0, res.stdout)
        report = json.loads(res.stdout)
        self.assertFalse(report["safeToClaimLocked"])
        self.assertFalse(report["testMode"])
        self.assertTrue(
            any(c["id"] == "audit.unexpected_test_env" and c["status"] == "INCOMPLETE" for c in report["checks"])
        )

    def test_grep_cloudflared_does_not_false_positive(self) -> None:
        t3_bin = create_mock_t3(self.root / "t3", show_state="loaded")
        self._write_live_runtime()
        self._run("apply", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin))
        # A grep, editor, or shell-wrapped grep mentioning cloudflared in its arguments should NOT trigger FAIL.
        self.ps_file.write_text(
            '101 grep grep cloudflared /var/log/syslog\n'
            '102 vim vim cloudflared.md\n'
            '103 sh sh -c "grep cloudflared /var/log/syslog"\n',
            encoding="utf-8",
        )
        res_ok = self._run("verify", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin), "--json")
        self.assertEqual(res_ok.returncode, 0, res_ok.stdout)

        # Wrappers and shell -c invoking cloudflared MUST all trigger FAIL.
        for ps_line in (
            "202 sudo sudo -u root /usr/bin/cloudflared tunnel run\n",
            "203 sh sh -c cloudflared tunnel run\n",
            '204 sh sh -c "cloudflared tunnel run"\n',
            '205 bash bash -lc "cd /tmp && /usr/bin/cloudflared tunnel run"\n',
        ):
            self.ps_file.write_text(ps_line, encoding="utf-8")
            res_fail = self._run("verify", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin), "--json")
            self.assertEqual(res_fail.returncode, 1, f"expected FAIL for {ps_line!r}: {res_fail.stdout}")
            report = json.loads(res_fail.stdout)
            self.assertTrue(
                any(c["id"] == "network.forbidden_processes" and c["status"] == "FAIL" for c in report["checks"]),
                f"expected network.forbidden_processes FAIL for {ps_line!r}",
            )

    def test_extra_startup_profile_override_caught(self) -> None:
        t3_bin = create_mock_t3(self.root / "t3", show_state="loaded")
        self._write_live_runtime()
        self._run("apply", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin))
        (self.home / ".zprofile").write_text("export T3CODE_TELEMETRY_ENABLED=true\n", encoding="utf-8")
        res = self._run("verify", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin), "--json")
        self.assertEqual(res.returncode, 1, res.stdout)
        report = json.loads(res.stdout)
        self.assertTrue(any(c["id"].startswith("env.profile:") and c["status"] == "FAIL" for c in report["checks"]))

    def test_fail_on_cloudflared_t3_connect_and_publish_activity(self) -> None:
        t3_bin = create_mock_t3(self.root / "t3", show_state="loaded", connect_state="on")
        self._write_live_runtime()
        self._run("apply", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin))
        self.ps_file.write_text("999 cloudflared /usr/bin/cloudflared tunnel run\n", encoding="utf-8")
        (self.userdata / "settings.json").write_text(json.dumps({"publishAgentActivity": True}), encoding="utf-8")

        res = self._run("verify", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin), "--json")
        self.assertEqual(res.returncode, 1)
        report = json.loads(res.stdout)
        failed_ids = {c["id"] for c in report["checks"] if c["status"] == "FAIL"}
        self.assertIn("runtime.t3_status", failed_ids)
        self.assertIn("network.forbidden_processes", failed_ids)
        self.assertIn("settings.user_file", failed_ids)

    def test_pending_restart_when_live_proc_missing_env_or_stale_fingerprint(self) -> None:
        t3_bin = create_mock_t3(self.root / "t3", fingerprint="newfp111", show_state="loaded")
        self._write_live_runtime(fingerprint="oldfp000", proc_env={})
        self._run("apply", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin))
        res = self._run("verify", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin), "--json")
        self.assertEqual(res.returncode, 10, res.stdout)
        report = json.loads(res.stdout)
        self.assertEqual(report["verdict"], "PENDING_RESTART")
        pending_ids = {c["id"] for c in report["checks"] if c["status"] == "PENDING_RESTART"}
        self.assertIn("runtime.server_json", pending_ids)
        self.assertIn("runtime.proc_environ", pending_ids)

    def test_snapshot_mode_returns_valid_json(self) -> None:
        for version in load_baseline()["auditedVersions"]:
            t3_bin = create_mock_t3(self.root / f"t3-{version}", version=version)
            res = self._run("snapshot", "--t3-bin", str(t3_bin))
            self.assertEqual(res.returncode, 0, res.stderr)
            snap = json.loads(res.stdout)
            self.assertEqual(snap["version"], version)
            self.assertFalse(snap["diffAgainstBaseline"]["detected"], snap["diffAgainstBaseline"])

    def test_older_audited_version_gets_compatible_policy(self) -> None:
        # 0.1.11 refuses agentFeedback.mode, worktreeLayoutCommands, and linkedEnvironments.
        for profile in ("standard", "strict"):
            policy_path = self.root / profile / "policy.json"
            t3_bin = create_mock_t3(self.root / f"t3-{profile}", version="0.1.11", show_state="loaded")
            self._write_live_runtime(version="0.1.11", source=str(policy_path))
            res = self._run("apply", "--profile", profile, "--policy-path", str(policy_path), "--t3-bin", str(t3_bin), "--json")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            pol = json.loads(policy_path.read_text(encoding="utf-8"))
            self.assertNotIn("worktreeLayoutCommands", pol["limits"])
            self.assertNotIn("linkedEnvironments", pol["limits"])
            self.assertNotIn("agentFeedback.mode", pol.get("settings", {}))
            report = json.loads(res.stdout)
            self.assertEqual(report["verdict"], "VERIFIED")
            gated = [c for c in report["checks"] if c["id"] == "policy.version_gated"]
            self.assertEqual(len(gated), 1)
            self.assertIn("settings.agentFeedback.mode", gated[0]["details"]["omitted"])
            self.assertIn("limits.linkedEnvironments", gated[0]["details"]["omitted"])
            self.assertTrue(any("rejected the full" in a for a in report["appliedActions"]), report["appliedActions"])

        # 0.1.13 supports agentFeedback.mode and worktreeLayoutCommands, but refuses linkedEnvironments.
        policy_13 = self.root / "standard-0113" / "policy.json"
        t3_13 = create_mock_t3(self.root / "t3-0113", version="0.1.13", show_state="loaded")
        self._write_live_runtime(version="0.1.13", source=str(policy_13))
        res13 = self._run("apply", "--profile", "standard", "--policy-path", str(policy_13), "--t3-bin", str(t3_13), "--json")
        self.assertEqual(res13.returncode, 0, res13.stdout + res13.stderr)
        pol13 = json.loads(policy_13.read_text(encoding="utf-8"))
        self.assertNotIn("linkedEnvironments", pol13["limits"])
        self.assertEqual(pol13["settings"]["agentFeedback.mode"], {"value": "off", "locked": True})

    def test_policy_written_for_old_version_fails_after_upgrade(self) -> None:
        # Policy applied under 0.1.11, then t3 upgraded to 0.1.13: the agent feedback lock is missing.
        old_bin = create_mock_t3(self.root / "t3-old", version="0.1.11", show_state="loaded")
        self._run("apply", "--policy-path", str(self.policy_path), "--t3-bin", str(old_bin))
        new_bin = create_mock_t3(self.root / "t3-new", version="0.1.13", show_state="loaded")
        self._write_live_runtime(version="0.1.13")
        res = self._run("verify", "--policy-path", str(self.policy_path), "--t3-bin", str(new_bin), "--json")
        self.assertEqual(res.returncode, 1, res.stdout)
        report = json.loads(res.stdout)
        pol_check = next(c for c in report["checks"] if c["id"] == "policy.file")
        self.assertEqual(pol_check["status"], "FAIL")
        self.assertTrue(any("agentFeedback.mode" in m for m in pol_check["details"]["mismatches"]))
        # Re-applying with the new binary fixes it.
        res2 = self._run("apply", "--policy-path", str(self.policy_path), "--t3-bin", str(new_bin), "--json")
        self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)

    def test_new_admx_policy_on_old_version_is_drift(self) -> None:
        admx, _, _ = surfaces_for("0.1.11")
        admx = dict(admx)
        admx["WorktreeLayoutCommands"] = []
        admx["SomethingNew"] = []
        t3_bin = create_mock_t3(self.root / "t3", version="0.1.11", admx_policies=admx)
        res = self._run("snapshot", "--t3-bin", str(t3_bin))
        diff = json.loads(res.stdout)["diffAgainstBaseline"]
        self.assertTrue(diff["schemaChanged"])
        self.assertIn("WorktreeLayoutCommands", diff["addedPolicies"])
        self.assertIn("SomethingNew", diff["addedPolicies"])

    def test_agent_feedback_user_setting(self) -> None:
        t3_bin = create_mock_t3(self.root / "t3", show_state="loaded")
        self._write_live_runtime()
        (self.userdata / "settings.json").write_text(json.dumps({"agentFeedback": {"mode": "auto"}}), encoding="utf-8")
        # Without a policy lock, a non-Off Agent feedback setting fails.
        res = self._run("apply", "--no-policy", "--t3-bin", str(t3_bin), "--json")
        report = json.loads(res.stdout)
        self.assertEqual(res.returncode, 1, res.stdout)
        failed = next(c for c in report["checks"] if c["id"] == "settings.user_file")
        self.assertEqual(failed["status"], "FAIL")
        self.assertEqual(failed["details"]["unsafeValues"], {"agentFeedback.mode": "auto"})
        self.assertTrue(any("Agent feedback" in m for m in report["manualChecksRequired"]))
        # With the policy lock in place, the stored value is overridden: reported, not failed.
        res2 = self._run("apply", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin), "--json")
        self.assertEqual(res2.returncode, 0, res2.stdout + res2.stderr)
        report2 = json.loads(res2.stdout)
        locked = next(c for c in report2["checks"] if c["id"] == "settings.user_values_locked")
        self.assertEqual(locked["status"], "INFO")
        self.assertIn("fingerprint confirmed", locked["message"])

    def test_noninteractive_sudo_fails_fast_instead_of_hanging(self) -> None:
        fake_sudo = self.root / "fake-sudo"
        fake_sudo.write_text(
            "#!/usr/bin/env bash\n"
            'if [ "$1" = "-n" ]; then echo "sudo: a password is required" >&2; exit 1; fi\n'
            "sleep 600\n",
            encoding="utf-8",
        )
        fake_sudo.chmod(0o755)
        t3_bin = create_mock_t3(self.root / "t3", show_state="loaded")
        res = self._run(
            "apply",
            "--policy-path",
            str(self.policy_path),
            "--t3-bin",
            str(t3_bin),
            "--json",
            env_extra={"T3CODE_NO_SUDO": "0", "T3CODE_SUDO_BIN": str(fake_sudo)},
        )
        self.assertFalse(self.policy_path.exists())
        report = json.loads(res.stdout)
        self.assertEqual(report["verdict"], "FAIL")
        self.assertTrue(any("needs sudo" in a and "--interactive-sudo" in a for a in report["appliedActions"]))

    def test_interactive_sudo_flag_uses_plain_sudo(self) -> None:
        log = self.root / "sudo-calls.txt"
        fake_sudo = self.root / "fake-sudo"
        fake_sudo.write_text(
            "#!/usr/bin/env bash\n"
            f'echo "$*" >> "{log}"\n'
            'if [ "$1" = "-n" ]; then echo "sudo: a password is required" >&2; exit 1; fi\n'
            'exec "$@"\n',
            encoding="utf-8",
        )
        fake_sudo.chmod(0o755)
        t3_bin = create_mock_t3(self.root / "t3", show_state="loaded")
        self._write_live_runtime()
        res = self._run(
            "apply", "--interactive-sudo", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin), "--json",
            env_extra={"T3CODE_NO_SUDO": "0", "T3CODE_SUDO_BIN": str(fake_sudo)},
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertTrue(self.policy_path.exists())
        calls = log.read_text(encoding="utf-8").splitlines()
        self.assertTrue(calls)
        self.assertFalse(any(c.startswith("-n") for c in calls), calls)

    def test_unknown_version_never_relaxes_silently(self) -> None:
        # t3 works but its version output cannot be parsed.
        t3_bin = create_mock_t3(self.root / "t3", show_state="loaded", version_output="t3 (development build)")
        self._write_live_runtime()
        res = self._run("apply", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin), "--json")
        # t3 accepted the full policy, so every lock is written even though the version is unknown.
        pol = json.loads(self.policy_path.read_text(encoding="utf-8"))
        self.assertEqual(pol["settings"]["agentFeedback.mode"], {"value": "off", "locked": True})
        report = json.loads(res.stdout)
        self.assertNotEqual(report["verdict"], "VERIFIED")
        # Verify asks t3 too: it accepts the full profile, so every lock is expected.
        gated = next(c for c in report["checks"] if c["id"] == "policy.version_gated")
        self.assertEqual(gated["status"], "INFO")
        self.assertTrue(gated["details"]["t3AcceptsFullProfile"])

        # The settings.json check does not depend on the version.
        (self.userdata / "settings.json").write_text(json.dumps({"agentFeedback": {"mode": "on-request"}}), encoding="utf-8")
        res2 = self._run("verify", "--no-policy", "--t3-bin", str(t3_bin), "--json")
        report2 = json.loads(res2.stdout)
        failed = next(c for c in report2["checks"] if c["id"] == "settings.user_file")
        self.assertEqual(failed["status"], "FAIL")

    def test_unknown_version_rejecting_full_profile_is_incomplete(self) -> None:
        # Version unreadable and t3 rejects the 0.1.12 keys: verify cannot tell which locks apply.
        t3_bin = create_mock_t3(self.root / "t3", version="0.1.11", show_state="loaded", version_output="t3 (development build)")
        self._write_live_runtime()
        res = self._run("apply", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin), "--json")
        report = json.loads(res.stdout)
        gated = next(c for c in report["checks"] if c["id"] == "policy.version_gated")
        self.assertEqual(gated["status"], "INCOMPLETE")
        self.assertIn("settings.agentFeedback.mode", gated["details"]["unverified"])
        self.assertNotEqual(report["verdict"], "VERIFIED")

    def _apply_report(self, t3_bin: Path, *extra: str, env_extra: dict[str, str] | None = None) -> dict:
        res = self._run("apply", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin), "--json", *extra, env_extra=env_extra)
        return json.loads(res.stdout)

    @staticmethod
    def _check(report: dict, check_id: str) -> dict | None:
        return next((c for c in report["checks"] if c["id"] == check_id), None)

    def test_apply_policy_check_that_cannot_run_says_so(self) -> None:
        cases = {124: "timed out", 126: "not executable", 127: "not found", -9: "killed by signal 9"}
        for code, word in cases.items():
            with self.subTest(exit_code=code):
                if self.policy_path.exists():
                    self.policy_path.unlink()
                t3_bin = create_mock_t3(self.root / f"t3-apply-{code}", show_state="loaded", policy_check_exit=code)
                report = self._apply_report(t3_bin)
                acts = "\n".join(report["appliedActions"])
                self.assertFalse(self.policy_path.exists(), acts)
                self.assertIn("ABORTED: 't3 policy check' could not run", acts)
                self.assertIn(word, acts)
                self.assertIn("Nothing was written", acts)
                self.assertIn("re-run apply", acts.lower())
                self.assertNotIn("rejected", acts)
                apply_check = self._check(report, "apply.policy")
                self.assertIsNotNone(apply_check)
                self.assertEqual(apply_check["status"], "INCOMPLETE")
                self.assertEqual(apply_check["details"]["applyPolicyStatus"], "not_run")
                self.assertFalse(report["safeToClaimLocked"])

    def test_apply_keeps_existing_policy_when_check_cannot_run(self) -> None:
        good = create_mock_t3(self.root / "t3good", show_state="loaded")
        self._apply_report(good)
        before = self.policy_path.read_text(encoding="utf-8")
        broken = create_mock_t3(self.root / "t3broken", show_state="loaded", policy_check_exit=127)
        report = self._apply_report(broken, "--profile", "strict")
        self.assertEqual(self.policy_path.read_text(encoding="utf-8"), before)
        self.assertEqual(self._check(report, "apply.policy")["status"], "INCOMPLETE")
        self.assertNotEqual(report["verdict"], "VERIFIED")
        self.assertEqual(self._check(report, "policy.cli_check")["status"], "INCOMPLETE")

    def test_apply_explicit_rejection_says_rejected_with_t3_message(self) -> None:
        t3_bin = create_mock_t3(self.root / "t3", show_state="loaded", reject_policy=True)
        report = self._apply_report(t3_bin)
        acts = "\n".join(report["appliedActions"])
        self.assertFalse(self.policy_path.exists())
        self.assertIn("ABORTED: t3", acts)
        self.assertIn("rejected", acts)
        self.assertIn("exit 1", acts)
        self.assertIn("ManagedPolicyFileError", acts)
        self.assertNotIn("could not run", acts)
        self.assertEqual(self._check(report, "apply.policy")["status"], "FAIL")
        self.assertEqual(report["verdict"], "FAIL")

    def test_apply_fallback_check_that_cannot_run(self) -> None:
        # 0.1.11 rejects the full policy, then the check on the version-gated policy gets no answer.
        t3_bin = create_mock_t3(self.root / "t3", version="0.1.11", show_state="loaded", gated_check_exit=124)
        report = self._apply_report(t3_bin)
        acts = "\n".join(report["appliedActions"])
        self.assertFalse(self.policy_path.exists())
        self.assertIn("rejected the full 'standard' policy (exit 1)", acts)
        self.assertIn("could not run on the version-gated policy: timed out", acts)
        self.assertEqual(self._check(report, "apply.policy")["status"], "INCOMPLETE")

    def test_apply_no_t3_is_incomplete(self) -> None:
        report = self._apply_report(self.root / "does-not-exist")
        acts = "\n".join(report["appliedActions"])
        self.assertFalse(self.policy_path.exists())
        self.assertIn("t3 binary not found", acts)
        self.assertEqual(self._check(report, "apply.policy")["status"], "INCOMPLETE")

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root ignores directory permissions")
    def test_apply_write_failure_is_reported(self) -> None:
        t3_bin = create_mock_t3(self.root / "t3", show_state="loaded")
        locked_dir = self.root / "ro"
        locked_dir.mkdir()
        locked_dir.chmod(0o555)
        try:
            res = self._run("apply", "--policy-path", str(locked_dir / "policy.json"), "--t3-bin", str(t3_bin), "--json")
            report = json.loads(res.stdout)
        finally:
            locked_dir.chmod(0o755)
        acts = "\n".join(report["appliedActions"])
        self.assertNotIn("[policy] wrote", acts)
        self.assertIn("could not write", acts)
        self.assertEqual(self._check(report, "apply.policy")["status"], "FAIL")

    def test_policy_check_that_cannot_run_is_incomplete_not_rejected(self) -> None:
        good = create_mock_t3(self.root / "t3good", version="0.1.11", show_state="loaded")
        self._write_live_runtime(version="0.1.11")
        self._run("apply", "--policy-path", str(self.policy_path), "--t3-bin", str(good))
        for code in (124, 127):
            with self.subTest(exit_code=code):
                broken = create_mock_t3(self.root / f"t3broken{code}", version="0.1.11", show_state="loaded", policy_check_exit=code)
                res = self._run("verify", "--policy-path", str(self.policy_path), "--t3-bin", str(broken), "--json")
                report = json.loads(res.stdout)
                gated = next(c for c in report["checks"] if c["id"] == "policy.version_gated")
                self.assertEqual(gated["status"], "INCOMPLETE", gated)
                self.assertIn("could not run", gated["message"])
                self.assertNotIn("rejected", gated["message"])
                self.assertFalse(gated["details"]["policyCheckRan"])
                self.assertIn("settings.agentFeedback.mode", gated["details"]["unverified"])
                self.assertNotEqual(report["verdict"], "VERIFIED")
                self.assertNotEqual(report["verdict"], "FAIL", [c for c in report["checks"] if c["status"] == "FAIL"])

    def test_policy_source_path_compare_follows_same_file(self) -> None:
        t3_bin = create_mock_t3(self.root / "t3", show_state="loaded")
        self._run("apply", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin))
        link = self.root / "policy-link.json"
        link.symlink_to(self.policy_path)
        self._write_live_runtime(source=str(link))
        res = self._run("verify", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin), "--json")
        item = next(c for c in json.loads(res.stdout)["checks"] if c["id"] == "runtime.server_json")
        self.assertEqual(item["status"], "PASS", item)

    def test_verify_follows_t3_not_version_table(self) -> None:
        # A 0.1.11 build that accepts the 0.1.12 keys: verify expects the full profile, so a gated policy is drift.
        old = create_mock_t3(self.root / "t3old", version="0.1.11", show_state="loaded")
        self._write_live_runtime()
        self._run("apply", "--policy-path", str(self.policy_path), "--t3-bin", str(old))
        self.assertNotIn("agentFeedback.mode", json.loads(self.policy_path.read_text(encoding="utf-8")).get("settings", {}))
        lenient = create_mock_t3(self.root / "t3new", version="0.1.11", show_state="loaded", unknown_keys=[])
        res = self._run("verify", "--policy-path", str(self.policy_path), "--t3-bin", str(lenient), "--json")
        report = json.loads(res.stdout)
        gated = next(c for c in report["checks"] if c["id"] == "policy.version_gated")
        self.assertEqual(gated["status"], "INFO")
        self.assertTrue(gated["details"]["t3AcceptsFullProfile"])
        self.assertEqual(report["verdict"], "FAIL", report["checks"])

    def test_server_loaded_policy_from_other_path(self) -> None:
        t3_bin = create_mock_t3(self.root / "t3", show_state="loaded")
        self._run("apply", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin))
        self._write_live_runtime(source=str(self.root / "elsewhere" / "policy.json"))
        res = self._run("verify", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin), "--json")
        report = json.loads(res.stdout)
        item = next(c for c in report["checks"] if c["id"] == "runtime.server_json")
        self.assertEqual(item["status"], "PENDING_RESTART")
        self.assertIn("elsewhere", item["message"])
        self.assertNotEqual(report["verdict"], "VERIFIED")

    def test_locked_user_value_needs_loaded_policy(self) -> None:
        t3_bin = create_mock_t3(self.root / "t3", show_state="restart")
        self._write_live_runtime()
        (self.userdata / "settings.json").write_text(json.dumps({"agentFeedback": {"mode": "auto"}}), encoding="utf-8")
        res = self._run("apply", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin), "--json")
        report = json.loads(res.stdout)
        item = next(c for c in report["checks"] if c["id"] == "settings.user_values_locked")
        self.assertEqual(item["status"], "PENDING_RESTART")
        self.assertNotEqual(report["verdict"], "VERIFIED")

    def test_rollback_steps_back_and_preserves_user_rc(self) -> None:
        t3_bin = create_mock_t3(self.root / "t3", show_state="loaded")
        self._run("apply", "--org", "OrgOne", "--policy-path", str(self.policy_path), "--t3-bin", str(t3_bin))
        # Ensure distinct timestamp for second backup
        self.policy_path.parent.mkdir(parents=True, exist_ok=True)
        (self.policy_path.parent / "policy.json.bak-20260101-000001").write_text(
            self.policy_path.read_text(encoding="utf-8"), encoding="utf-8"
        )
        self.policy_path.write_text(
            json.dumps({"schemaVersion": 1, "organization": "OrgTwo", "limits": {"telemetry": False, "connect": False, "updates": {"mode": "off", "allowNightly": False}}}),
            encoding="utf-8",
        )
        res = self._run("rollback", "--policy-path", str(self.policy_path))
        self.assertEqual(res.returncode, 0, res.stderr)
        restored = json.loads(self.policy_path.read_text(encoding="utf-8"))
        self.assertEqual(restored["organization"], "OrgOne")
        rc_text = (self.home / ".bashrc").read_text(encoding="utf-8")
        self.assertIn("export FOO=bar", rc_text)
        self.assertNotIn("t3code-lockdown", rc_text)

        # Second rollback removes policy completely
        res2 = self._run("rollback", "--policy-path", str(self.policy_path))
        self.assertEqual(res2.returncode, 0, res2.stderr)
        self.assertFalse(self.policy_path.exists())


if __name__ == "__main__":
    unittest.main()
