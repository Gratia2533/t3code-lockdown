"""Reusable inspection, policy generation, and drift primitives for t3code-lockdown (Unix).

Stdlib-only (Python 3.8+). Read-only inspection; never modifies files, firewall,
hosts, or running processes, and never issues outbound DNS or network requests.
"""

from __future__ import annotations

import copy
import glob
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from typing import Any

ADMX_NS = {"p": "http://schemas.microsoft.com/GroupPolicy/2006/07/PolicyDefinitions"}

TEST_MODE_ENV = "T3CODE_LOCKDOWN_TEST_MODE"
TEST_ONLY_ENV_VARS = (
    "T3CODE_OS_OVERRIDE",
    "T3CODE_ASSUME_WSL",
    "T3CODE_WSL_WIN_POLICY",
    "T3CODE_MACOS_MDM_PLIST",
    "T3CODE_PROC_ROOT",
    "T3CODE_PS_OUTPUT_FILE",
    "T3CODE_SKIP_LAUNCHCTL",
    "T3CODE_NO_SUDO",
    "T3CODE_SUDO_BIN",
)


def is_test_mode() -> bool:
    return os.environ.get(TEST_MODE_ENV) == "1"


def active_test_overrides() -> list[str]:
    return [k for k in TEST_ONLY_ENV_VARS if k in os.environ and os.environ.get(k, "") != ""]


def test_env(name: str, default: str | None = None) -> str | None:
    """Return a test-only env override ONLY when T3CODE_LOCKDOWN_TEST_MODE=1."""
    if is_test_mode() and name in os.environ:
        return os.environ[name]
    return default


def load_baseline(path: str) -> dict[str, Any]:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def version_key(version: str | None) -> tuple[int, int, int] | None:
    """Return (major, minor, patch) for '0.1.13' / 'v0.1.14-nightly.X'; None when unparseable.

    Pre-release suffixes are ignored on purpose: a 0.1.14 nightly already ships everything 0.1.12 added.
    """
    if not version:
        return None
    m = re.match(r"^v?(\d+)\.(\d+)\.(\d+)", version.strip())
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def version_has(introduced: str, version: str | None) -> bool:
    """True when a t3 `version` is known and is at least the version that `introduced` an item."""
    have = version_key(version)
    need = version_key(introduced)
    if have is None or need is None:
        return False
    return have >= need


def baseline_for_version(baseline: dict[str, Any], version: str | None, *, for_policy: bool) -> dict[str, Any]:
    """Return a copy of the baseline narrowed to what t3 `version` supports (see `introducedIn`).

    - for_policy=True: policy keys an older or unknown version cannot parse are dropped from every
      profile, because T3 Code refuses to start on unknown policy keys.
    - for_policy=False: CLI/ADMX surfaces an older version does not have are dropped so drift
      detection does not report them as removed. An unknown version keeps the full baseline.
    """
    narrowed = copy.deepcopy(baseline)
    gated = baseline.get("introducedIn") or {}
    if for_policy:
        for prof in narrowed.get("profiles", {}).values():
            for key, since in (gated.get("policyLimits") or {}).items():
                if not version_has(since, version):
                    prof.get("limits", {}).pop(key, None)
            for key, since in (gated.get("policySettings") or {}).items():
                if not version_has(since, version):
                    prof.get("settings", {}).pop(key, None)
        # requiredUserSettingValues are never narrowed: a value stored in settings.json means the
        # installed version has that setting, so it is always checked.
        return narrowed
    if version_key(version) is None:
        return narrowed
    for pol, since in (gated.get("admxPolicies") or {}).items():
        if not version_has(since, version):
            narrowed.get("admxPolicies", {}).pop(pol, None)
    removed = baseline.get("removedIn") or {}
    for pol, elems in (removed.get("admxElements") or {}).items():
        if pol not in narrowed.get("admxPolicies", {}):
            continue
        drop = {e for e, since in (elems or {}).items() if version_has(since, version)}
        if drop:
            narrowed["admxPolicies"][pol] = [e for e in narrowed["admxPolicies"][pol] if e not in drop]
    for field in ("cliSubcommands", "policySubcommands"):
        drop = {name for name, since in (gated.get(field) or {}).items() if not version_has(since, version)}
        if drop:
            narrowed[field] = [name for name in narrowed.get(field, []) if name not in drop]
    return narrowed


def omitted_policy_keys(baseline: dict[str, Any], profile: str, version: str | None) -> list[str]:
    """Policy keys of `profile` left out for `version` (for transparent reporting)."""
    full = baseline["profiles"][profile]
    narrowed = baseline_for_version(baseline, version, for_policy=True)["profiles"][profile]
    out = [f"limits.{k}" for k in full.get("limits", {}) if k not in narrowed.get("limits", {})]
    out += [f"settings.{k}" for k in full.get("settings", {}) if k not in narrowed.get("settings", {})]
    return out


def get_dotted(tree: Any, path: str) -> Any:
    cur = tree
    for seg in path.split("."):
        if not isinstance(cur, dict) or seg not in cur:
            return None
        cur = cur[seg]
    return cur


def build_policy_document(
    baseline: dict[str, Any], profile: str, org: str, t3_version: str | None = None, all_keys: bool = False
) -> dict[str, Any]:
    """Policy for `profile`. all_keys=True keeps every key; otherwise keys `t3_version` lacks are left out."""
    if not all_keys:
        baseline = baseline_for_version(baseline, t3_version, for_policy=True)
    profiles = baseline["profiles"]
    if profile not in profiles:
        raise ValueError(f"unknown profile: {profile}")
    spec = profiles[profile]
    doc: dict[str, Any] = {
        "schemaVersion": baseline["policySchemaVersion"],
        "organization": org,
        "limits": copy.deepcopy(spec["limits"]),
    }
    if spec.get("settings"):
        doc["settings"] = copy.deepcopy(spec["settings"])
    return doc


def _strip_shell_comment(raw: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    out = []
    for ch in raw:
        if escaped:
            out.append(ch)
            escaped = False
            continue
        if ch == "\\" and not in_single:
            out.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            out.append(ch)
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            out.append(ch)
            continue
        if ch == "#" and not in_single and not in_double:
            break
        out.append(ch)
    return "".join(out).strip()


def _unquote_value(val: str) -> str:
    val = val.strip()
    if len(val) >= 2 and ((val[0] == val[-1] == "'") or (val[0] == val[-1] == '"')):
        return val[1:-1]
    return val


def _split_semicolons(line: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    for ch in line:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and not in_single:
            buf.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            continue
        if ch == ";" and not in_single and not in_double:
            parts.append("".join(buf))
            buf = []
            continue
        buf.append(ch)
    if buf:
        parts.append("".join(buf))
    return parts


def parse_env_assignments(path: str, keys: list[str], kind: str = "rc") -> dict[str, Any]:
    """Parse effective final values for target env keys in a shell rc or KEY=VALUE file."""
    effective: dict[str, str | None] = {k: None for k in keys}
    occurrences: dict[str, list[dict[str, Any]]] = {k: [] for k in keys}
    key_set = set(keys)

    if not os.path.isfile(path):
        return {"exists": False, "effective": effective, "occurrences": occurrences}

    with open(path, encoding="utf-8", errors="replace") as fh:
        for lineno, raw_line in enumerate(fh, start=1):
            cleaned = _strip_shell_comment(raw_line)
            if not cleaned:
                continue
            parts = [cleaned] if kind == "service" else _split_semicolons(cleaned)
            for stmt in parts:
                stmt = stmt.strip()
                if not stmt:
                    continue
                if kind == "rc":
                    m_unset = re.match(r"^unset\s+(.+)$", stmt)
                    if m_unset:
                        for tok in m_unset.group(1).split():
                            if tok in key_set:
                                effective[tok] = None
                                occurrences[tok].append({"line": lineno, "op": "unset", "value": None})
                        continue
                    m_assign = re.match(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$", stmt)
                else:
                    m_assign = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", stmt)
                if not m_assign:
                    continue
                k, raw_v = m_assign.group(1), m_assign.group(2)
                if k in key_set:
                    v = _unquote_value(raw_v)
                    effective[k] = v
                    occurrences[k].append({"line": lineno, "op": "set", "value": v})

    return {"exists": True, "effective": effective, "occurrences": occurrences}


def run_cmd(cmd: list[str], timeout: int = 15) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, proc.stdout, proc.stderr
    except FileNotFoundError:
        return 127, "", f"command not found: {cmd[0]}"
    except PermissionError:
        return 126, "", f"command not executable: {cmd[0]}"
    except OSError as exc:
        return 126, "", f"command could not start: {cmd[0]}: {exc}"
    except subprocess.TimeoutExpired:
        return 124, "", f"command timed out after {timeout}s"


POLICY_CHECK_TIMEOUT = 60


def classify_policy_check(code: int | None, timeout: int = POLICY_CHECK_TIMEOUT) -> tuple[str, str]:
    """Sort a `t3 policy check` exit code into ("accepted" | "rejected" | "not_run", reason).

    "not_run" means t3 never answered, which says nothing about the policy: 124 timed out,
    126 not executable, 127 not found, a signal (negative code, or 128+N from a shell), or no
    exit code at all. Every other non-zero code is t3 refusing the policy. lockdown.sh and
    lockdown.ps1 use the same rules.
    """
    if code is None:
        return "not_run", "t3 returned no exit code"
    if code == 0:
        return "accepted", "exit 0"
    if code == 124:
        return "not_run", f"timed out after {timeout}s (exit 124)"
    if code == 126:
        return "not_run", "t3 is not executable (exit 126)"
    if code == 127:
        return "not_run", "t3 was not found or could not start (exit 127)"
    if code < 0:
        return "not_run", f"t3 was killed by signal {-code}"
    if 128 < code <= 192:
        return "not_run", f"t3 was killed by signal {code - 128} (exit {code})"
    return "rejected", f"exit {code}"


def policy_check_hint(reason: str, bin_flag: str = "--t3-bin") -> str:
    """What to do next after a `t3 policy check` that could not run."""
    if "timed out" in reason:
        return "Check that 't3 --version' answers quickly, then re-run."
    if "not executable" in reason:
        return f"Fix the t3 binary's permissions or pass {bin_flag} PATH to a working t3, then re-run."
    if "not found" in reason:
        return f"Check that the t3 binary exists and starts ('t3 --version'), or pass {bin_flag} PATH, then re-run."
    return f"Re-run; if it happens again, check that 't3 --version' works or pass {bin_flag} PATH."


def discover_t3_binary(explicit: str | None, t3_home: str, os_name: str) -> str | None:
    candidates: list[str] = []
    if explicit:
        candidates.append(explicit)
    if os.environ.get("T3_BIN"):
        candidates.append(os.environ["T3_BIN"])
    on_path = shutil.which("t3")
    if on_path:
        candidates.append(on_path)

    bin_direct = os.path.join(t3_home, "bin", "t3")
    candidates.append(bin_direct)

    for pattern in (
        os.path.join(t3_home, "wsl-runtime", "sha256-*", "t3"),
        os.path.join(t3_home, "tools", "*", "t3"),
    ):
        matches = glob.glob(pattern)
        matches.sort(key=lambda p: os.path.getmtime(p) if os.path.exists(p) else 0, reverse=True)
        candidates.extend(matches)

    if os_name == "Darwin":
        candidates.extend([
            "/Applications/T3 Code.app/Contents/Resources/bin/t3",
            os.path.expanduser("~/Applications/T3 Code.app/Contents/Resources/bin/t3"),
        ])

    for path in candidates:
        if path and os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def parse_version(raw: str) -> str | None:
    m = re.search(r"\bv?(\d+\.\d+\.\d+(?:[-+][A-Za-z0-9._-]+)?)\b", raw)
    return m.group(1) if m else None


def parse_subcommands(help_text: str) -> list[str]:
    subs: list[str] = []
    in_section = False
    for line in help_text.splitlines():
        if re.match(r"^SUBCOMMANDS\s*$", line.strip()):
            in_section = True
            continue
        if in_section:
            if not line.strip():
                continue
            if not line.startswith(" "):
                break
            m = re.match(r"^\s+([a-zA-Z0-9_-]+)\s{2,}", line)
            if m:
                subs.append(m.group(1))
    return sorted(set(subs))


def extract_admx_policies(t3_bin: str) -> tuple[dict[str, list[str]] | None, str | None]:
    with tempfile.TemporaryDirectory(prefix="t3-lockdown-tpl-") as tmpd:
        code, out, err = run_cmd([t3_bin, "policy", "templates", tmpd])
        if code != 0:
            return None, (err or out or f"exit {code}").strip()
        admx_path = os.path.join(tmpd, "windows", "t3code.admx")
        if not os.path.isfile(admx_path):
            return None, f"missing expected template file: {admx_path}"
        try:
            root = ET.parse(admx_path).getroot()
        except ET.ParseError as exc:
            return None, f"failed to parse ADMX XML: {exc}"
        policies: dict[str, list[str]] = {}
        for pol in root.findall(".//p:policy", ADMX_NS):
            name = pol.attrib.get("name")
            if not name:
                continue
            elems = sorted(
                e.attrib["id"]
                for e in pol.findall("./p:elements/*", ADMX_NS)
                if e.attrib.get("id")
            )
            policies[name] = elems
        return dict(sorted(policies.items())), None


def capture_snapshot(t3_bin: str) -> dict[str, Any]:
    ver_code, ver_out, ver_err = run_cmd([t3_bin, "--version"])
    raw_ver = (ver_out or ver_err).strip() if ver_code == 0 else ""
    help_code, help_out, help_err = run_cmd([t3_bin, "--help"])
    phelp_code, phelp_out, phelp_err = run_cmd([t3_bin, "policy", "--help"])
    admx_policies, admx_err = extract_admx_policies(t3_bin)

    return {
        "t3Binary": t3_bin,
        "rawVersion": raw_ver,
        "version": parse_version(raw_ver),
        "admxPolicies": admx_policies,
        "admxError": admx_err,
        "cliSubcommands": parse_subcommands(help_out + "\n" + help_err) if help_code == 0 else None,
        "policySubcommands": parse_subcommands(phelp_out + "\n" + phelp_err) if phelp_code == 0 else None,
    }


def deep_subset_check(actual: Any, expected: Any, prefix: str = "") -> list[str]:
    mismatches: list[str] = []
    if isinstance(expected, dict):
        if actual is None:
            actual = {}  # report each missing key by name
        if not isinstance(actual, dict):
            return [f"{prefix or 'root'}: expected object, got {type(actual).__name__}"]
        for k, v in expected.items():
            path = f"{prefix}.{k}" if prefix else k
            if k not in actual:
                mismatches.append(f"{path}: missing (expected {json.dumps(v)})")
            else:
                mismatches.extend(deep_subset_check(actual[k], v, path))
    elif actual != expected or type(actual) is not type(expected):
        mismatches.append(f"{prefix}: expected {json.dumps(expected)}, got {json.dumps(actual)}")
    return mismatches


def is_wsl() -> bool:
    override = test_env("T3CODE_ASSUME_WSL")
    if override == "1":
        return True
    if override == "0":
        return False
    try:
        with open("/proc/version", encoding="utf-8", errors="replace") as fh:
            return "microsoft" in fh.read().lower()
    except OSError:
        return False


def pid_is_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def read_proc_env_selected(pid: int, keys: list[str]) -> tuple[dict[str, str | None] | None, str | None]:
    """Read ONLY the requested env keys from /proc/<pid>/environ (never touches secrets)."""
    proc_root = test_env("T3CODE_PROC_ROOT", "/proc") or "/proc"
    env_path = os.path.join(proc_root, str(pid), "environ")
    try:
        with open(env_path, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        return None, str(exc)

    result: dict[str, str | None] = {k: None for k in keys}
    key_set = set(keys)
    for entry in raw.split(b"\x00"):
        if b"=" not in entry:
            continue
        k_b, v_b = entry.split(b"=", 1)
        k = k_b.decode("utf-8", errors="replace")
        if k in key_set:
            result[k] = v_b.decode("utf-8", errors="replace")
    return result, None


def _safe_shlex_split(text: str) -> list[str]:
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


def _args_executes_binary(args_s: str, binary_name: str, _depth: int = 0) -> bool:
    """Return True if args_s invokes binary_name as a command (including via wrappers or shell -c)."""
    if _depth > 3:
        return False
    tokens = _safe_shlex_split(args_s)
    if not tokens:
        return False
    wrapper_val_flags = {
        "sudo": {"-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-T", "-U"},
        "env": {"-u", "-C", "-S", "--chdir", "--unset"},
        "nice": {"-n"},
        "timeout": {"-k", "-s", "--kill-after", "--signal"},
        "ionice": {"-c", "-n", "-p", "-P", "-u"},
    }
    wrappers = set(wrapper_val_flags) | {"nohup", "setsid", "exec"}
    shells = {"sh", "bash", "dash", "zsh", "ksh", "ash", "fish"}
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        base = os.path.basename(tok)
        if base in wrappers:
            idx += 1
            val_flags = wrapper_val_flags.get(base, set())
            while idx < len(tokens):
                cur = tokens[idx]
                if cur == "--":
                    idx += 1
                    break
                if cur in val_flags:
                    idx += 2
                    continue
                if cur.startswith("-") or (base == "env" and "=" in cur):
                    idx += 1
                    continue
                if base == "timeout" and re.match(r"^\d+(?:\.\d+)?[smhd]?$", cur):
                    idx += 1
                    continue
                break
            continue
        if base in shells:
            idx += 1
            while idx < len(tokens):
                cur = tokens[idx]
                if cur == "--":
                    idx += 1
                    break
                if cur.startswith("-") and not cur.startswith("--") and "c" in cur[1:]:
                    idx += 1
                    if idx < len(tokens):
                        cmd_str = tokens[idx]
                        for subcmd in re.split(r"(?:&&|\|\||[;|&]|\n)+", cmd_str):
                            if _args_executes_binary(subcmd.strip(), binary_name, _depth + 1):
                                return True
                    return False
                if cur.startswith("-"):
                    idx += 1
                    continue
                break
            return False
        return base == binary_name
    return False


def inspect_forbidden_processes(forbidden: list[str]) -> tuple[list[str] | None, str | None]:
    override = test_env("T3CODE_PS_OUTPUT_FILE")
    if override:
        try:
            with open(override, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError as exc:
            return None, str(exc)
    else:
        code, out, err = run_cmd(["ps", "-eo", "pid=,comm=,args="])
        if code != 0:
            return None, (err or out or f"ps exited {code}").strip()
        lines = out.splitlines()

    hits: list[str] = []
    my_pid = str(os.getpid())
    for line in lines:
        parts = line.strip().split(None, 2)
        if len(parts) < 2:
            continue
        pid_s, comm = parts[0], parts[1]
        args_s = parts[2] if len(parts) > 2 else ""
        if pid_s == my_pid:
            continue
        comm_base = os.path.basename(comm)
        for name in forbidden:
            if comm_base == name or _args_executes_binary(args_s, name):
                hits.append(f"pid={pid_s} comm={comm_base}")
                break
    return hits, None


def inspect_server_sockets(pid: int) -> dict[str, Any]:
    """Read-only, zero-DNS numeric socket visibility for the live t3 server PID."""
    if shutil.which("ss"):
        code, out, _ = run_cmd(["ss", "-H", "-atnp"])
        if code == 0:
            estab, listen = [], []
            for line in out.splitlines():
                if f"pid={pid}," not in line and f"pid={pid})" not in line:
                    continue
                cols = line.split()
                if len(cols) >= 5:
                    state, local_addr, peer_addr = cols[0], cols[3], cols[4]
                    if state == "LISTEN":
                        listen.append(local_addr)
                    elif state == "ESTAB":
                        estab.append(f"{local_addr} -> {peer_addr}")
            return {"tool": "ss", "listen": listen, "established": estab}
    return {"tool": "none", "listen": [], "established": []}


def compute_drift(baseline: dict[str, Any], snap: dict[str, Any], running_ver: str | None) -> dict[str, Any]:
    audited_versions = list(baseline.get("auditedVersions", []))
    installed_ver = snap.get("version")
    # Compare against the surfaces this installed version is expected to have (see `introducedIn`).
    baseline = baseline_for_version(baseline, installed_ver, for_policy=False)

    version_drift: list[str] = []
    if installed_ver and installed_ver not in audited_versions:
        version_drift.append(f"installed={installed_ver}")
    if running_ver and running_ver not in audited_versions:
        version_drift.append(f"running={running_ver}")

    base_admx: dict[str, list[str]] = baseline.get("admxPolicies", {})
    live_admx = snap.get("admxPolicies")
    schema_added: dict[str, list[str]] = {}
    schema_removed: dict[str, list[str]] = {}
    elements_added: dict[str, list[str]] = {}
    elements_removed: dict[str, list[str]] = {}
    if isinstance(live_admx, dict):
        for pol, elems in live_admx.items():
            if pol not in base_admx:
                schema_added[pol] = elems
            else:
                add_e = sorted(set(elems) - set(base_admx[pol]))
                rem_e = sorted(set(base_admx[pol]) - set(elems))
                if add_e:
                    elements_added[pol] = add_e
                if rem_e:
                    elements_removed[pol] = rem_e
        for pol, elems in base_admx.items():
            if pol not in live_admx:
                schema_removed[pol] = elems

    cli_added = (
        sorted(set(snap["cliSubcommands"]) - set(baseline.get("cliSubcommands", [])))
        if isinstance(snap.get("cliSubcommands"), list)
        else []
    )
    pol_cli_added = (
        sorted(set(snap["policySubcommands"]) - set(baseline.get("policySubcommands", [])))
        if isinstance(snap.get("policySubcommands"), list)
        else []
    )

    has_schema_drift = bool(schema_added or schema_removed or elements_added or elements_removed)
    has_cli_drift = bool(cli_added or pol_cli_added)
    return {
        "auditedVersions": audited_versions,
        "installedVersion": installed_ver,
        "runningVersion": running_ver,
        "versionDrift": version_drift,
        "schemaChanged": has_schema_drift,
        "cliChanged": has_cli_drift,
        "addedPolicies": schema_added,
        "removedPolicies": schema_removed,
        "addedElements": elements_added,
        "removedElements": elements_removed,
        "addedCliSubcommands": cli_added,
        "addedPolicySubcommands": pol_cli_added,
        "detected": bool(version_drift) or has_schema_drift or has_cli_drift,
    }
