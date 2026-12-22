"""Evaluate mitigation-specific structured checks without executing shell strings."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import re
import subprocess
from typing import Any

KEY_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+\Z", re.ASCII)
PROP_RE = re.compile(r"[A-Za-z][A-Za-z0-9]*\Z", re.ASCII)
TARGET_RE = re.compile(r"[a-z][a-z0-9_]*\Z", re.ASCII)
# systemd directives whose runtime value is a bounded enum/boolean, so it maps cleanly to a
# values predicate. Numeric or list-valued directives (SystemCallFilter, MemoryMax, Environment)
# are intentionally excluded: their value does not reduce to a safe, unambiguous predicate.
SYSTEMD_PROPERTIES = frozenset({
    "ProtectSystem", "ProtectHome", "PrivateTmp", "PrivateDevices", "NoNewPrivileges",
    "ProtectKernelModules", "ProtectKernelTunables", "ProtectKernelLogs", "ProtectControlGroups",
    "ProtectClock", "ProtectHostname", "RestrictSUIDSGID", "MemoryDenyWriteExecute",
    "LockPersonality", "RestrictRealtime", "RestrictNamespaces", "DynamicUser",
    # Numeric/enum/list directives confirmed against the systemd D-Bus API and CLI rendering:
    # MemoryMax (bytes or "infinity"), Restart (enum string), WatchdogUSec (uint64 microseconds,
    # 0 = disabled), Environment (space-joined KEY=VALUE list; use a contains predicate).
    "MemoryMax", "Restart", "WatchdogUSec", "Environment",
})
SCOPE = ("Current evidence visible in this execution environment only; persistence, owning configuration, "
         "workload compatibility and CVE-specific mitigation are not established. Containers may have "
         "different or shared kernel and mount namespaces.")


def readiness(spec: Any) -> tuple[str, str]:
    if not isinstance(spec, dict):
        return "needs_review", "No structured mitigation-specific verification metadata."
    if spec.get("state") != "structured":
        return "needs_review", str(spec.get("reason") or "Verification requires review.")
    if (spec.get("review_status") not in ("unreviewed", "reviewed")
            or not isinstance(spec.get("basis"), str) or not spec["basis"].strip()
            or not isinstance(spec.get("limitations"), list)
            or not all(isinstance(item, str) and item.strip() for item in spec["limitations"])):
        return "needs_review", "Verification review, basis, or limitations metadata is invalid."
    if spec.get("aggregation") != "all":
        return "needs_review", "Verification aggregation is not supported by Guard."
    target_specs = spec.get("target_inputs")
    if not isinstance(target_specs, list):
        return "needs_review", "Target inputs metadata is invalid."
    declared: set[str] = set()
    for item in target_specs:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"]:
            return "needs_review", "Target inputs metadata is invalid."
        declared.add(item["name"])
    checks = spec.get("checks")
    if not isinstance(checks, list) or not checks or len(checks) > 128:
        return "needs_review", "Structured verification has no checks."
    seen: set[str] = set()
    for check in checks:
        if not isinstance(check, dict) or not isinstance(check.get("id"), str) or check["id"] in seen:
            return "needs_review", "Verification check IDs are missing or duplicated."
        seen.add(check["id"])
        probe = check.get("probe")
        if not isinstance(probe, dict):
            return "needs_review", "Verification probe is invalid."
        kind = probe.get("type")
        if kind == "linux_sysctl":
            valid_probe = (spec.get("scope") == "visible_kernel" and isinstance(probe.get("key"), str)
                           and len(probe["key"]) <= 255 and KEY_RE.fullmatch(probe["key"]) is not None)
        elif kind == "linux_lockdown":
            valid_probe = spec.get("scope") == "visible_kernel"
        elif kind == "uefi_secure_boot":
            valid_probe = spec.get("scope") == "firmware"
        elif kind == "linux_mount_flags":
            path, flags = probe.get("path"), probe.get("required_flags")
            valid_probe = (spec.get("scope") == "mount_namespace" and isinstance(path, str)
                           and re.fullmatch(r"/[A-Za-z0-9_./-]+", path) is not None
                           and ".." not in Path(path).parts and isinstance(flags, list) and bool(flags)
                           and all(flag in ("noexec", "nosuid", "nodev") for flag in flags)
                           and len(flags) == len(set(flags)))
        elif kind == "systemd_property":
            prop, target = probe.get("property"), probe.get("target_input")
            valid_probe = (spec.get("scope") in ("service", "process")
                           and isinstance(prop, str) and len(prop) <= 128 and PROP_RE.fullmatch(prop) is not None
                           and prop in SYSTEMD_PROPERTIES
                           and isinstance(target, str) and TARGET_RE.fullmatch(target) is not None
                           and target in declared)
        else:
            valid_probe = False
        if not valid_probe:
            return "needs_review", "Guard does not support this structured probe, scope, or target."
        if check.get("otherwise") != "unknown" or not any(isinstance(check.get(state), dict) for state in ("enabled", "disabled", "partial")):
            return "needs_review", "Verification must define an explicit status predicate and unknown outcome."
        explicit: set[str] = set()
        greater_than: list[int] = []
        for state in ("enabled", "disabled", "partial"):
            predicate = check.get(state)
            if predicate is None:
                continue
            if not isinstance(predicate, dict) or len(predicate) != 1:
                return "needs_review", "A status predicate is malformed."
            if "values" in predicate:
                values = predicate["values"]
                if not isinstance(values, list) or not values or len(values) > 1024 or not all(isinstance(v, str) and len(v) <= 128 for v in values) or len(values) != len(set(values)):
                    return "needs_review", "A values predicate is malformed."
                if explicit.intersection(values):
                    return "needs_review", "Verification status predicates overlap."
                explicit.update(values)
            elif "integer_gt" in predicate:
                if type(predicate["integer_gt"]) is not int:
                    return "needs_review", "A numeric predicate is malformed."
                greater_than.append(predicate["integer_gt"])
            elif "contains" in predicate:
                needle = predicate["contains"]
                if not isinstance(needle, str) or not 1 <= len(needle) <= 128:
                    return "needs_review", "A contains predicate is malformed."
            else:
                return "needs_review", "A status predicate is not supported by Guard."
        if len(greater_than) > 1 or (greater_than and any(v.isascii() and v.isdecimal() and len(v) <= 20 and int(v) > greater_than[0] for v in explicit)):
            return "needs_review", "Verification status predicates overlap."
    if target_specs:
        return "needs_context", "Target inputs need discovery before verification."
    return "ready", "Structured read-only verification can be evaluated."


def _matches(predicate: dict[str, Any], value: str) -> bool | None:
    if "values" in predicate:
        return value in predicate["values"]
    if "integer_gt" in predicate:
        if not value.isascii() or not value.isdecimal() or len(value) > 20:
            return None
        return int(value) > predicate["integer_gt"]
    if "contains" in predicate:
        return predicate["contains"] in value
    return None


def read_sysctl(key: str) -> tuple[str | None, str | None]:
    path = "/proc/sys/" + key.replace(".", "/")
    try:
        return Path(path).read_text(encoding="ascii").strip(), None
    except (OSError, UnicodeError) as exc:
        return None, f"{type(exc).__name__}: {exc}"


def read_lockdown() -> tuple[str | None, str | None, str]:
    path = "/sys/kernel/security/lockdown"
    try:
        raw = Path(path).read_text(encoding="ascii").strip()
    except (OSError, UnicodeError) as exc:
        return None, f"{type(exc).__name__}: {exc}", path
    modes = re.findall(r"\[(none|integrity|confidentiality)\]", raw)
    if len(modes) != 1:
        return None, "Kernel lockdown output is unrecognized.", path
    return modes[0], None, path


def read_mount_flags(target: str, required: list[str]) -> tuple[str | None, str | None, str]:
    from . import verification_engine
    try:
        resolved = str(Path(target).resolve(strict=True))
        lines = verification_engine._read_mountinfo().splitlines()
    except (OSError, UnicodeError, RuntimeError) as exc:
        return None, f"{type(exc).__name__}: {exc}", target
    mounts = []
    for line in lines:
        before, sep, _ = line.partition(" - ")
        fields = before.split()
        if not sep or len(fields) < 6:
            return None, "Mount information is incomplete or malformed.", target
        mount = verification_engine._unescape_mount(fields[4])
        if mount == "/" or resolved == mount or resolved.startswith(mount.rstrip("/") + "/"):
            mounts.append((mount, set(fields[5].split(","))))
    if not mounts:
        return None, "No matching mount was found.", target
    length = max(len(mount) for mount, _ in mounts)
    deepest = [item for item in mounts if len(item[0]) == length]
    if len(deepest) != 1:
        return None, "Multiple mounts at the same path are ambiguous.", target
    mount, flags = deepest[0]
    present = set(required) & flags
    value = "enabled" if present == set(required) else "partial" if present else "disabled"
    return value, None, f"{target} (effective mount: {mount}; flags: {','.join(sorted(flags))})"


def read_secure_boot() -> tuple[str | None, str | None, str]:
    label = "mokutil --sb-state"
    executable = next((p for p in ("/usr/bin/mokutil", "/usr/sbin/mokutil") if Path(p).is_file()), None)
    if not executable:
        return None, "Required read-only verifier mokutil is not installed.", label
    try:
        done = subprocess.run([executable, "--sb-state"], capture_output=True, text=True, timeout=5,
                              check=False, env={"LANG": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"Secure Boot verifier failed: {exc}", label
    if done.returncode != 0:
        return None, "Secure Boot state is unavailable or the verifier failed.", label
    lines = set(done.stdout.strip().splitlines())
    if "SecureBoot enabled" in lines and "SecureBoot disabled" not in lines:
        return "enabled", None, label
    if "SecureBoot disabled" in lines and "SecureBoot enabled" not in lines:
        return "disabled", None, label
    return None, "Secure Boot output is unrecognized or ambiguous.", label


def read_systemd_property(unit: str, prop: str) -> tuple[str | None, str | None]:
    from . import core
    try:
        core.validate_unit(unit)
    except core.GuardError as exc:
        return None, f"Invalid service unit: {exc}"
    if prop not in SYSTEMD_PROPERTIES:
        return None, "Property is not an allowed read-only systemd directive."
    args = ["systemctl", "show", "--no-pager", "--plain", f"--property={prop}", "--value", unit]
    try:
        done = subprocess.run(args, capture_output=True, text=True, timeout=5, check=False,
                              env={"LANG": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"systemctl property read failed: {exc}"
    if done.returncode != 0:
        return None, "systemctl could not read the property for this service."
    return done.stdout.strip(), None


def evaluate(spec: Any, environment: dict[str, Any], checked_at: str | None = None) -> dict[str, Any]:
    checked_at = checked_at or datetime.now(timezone.utc).isoformat()
    result: dict[str, Any] = {"state": "unknown", "reason": "", "scope": SCOPE, "checked_at": checked_at,
                              "evidence": [], "method": "structured_taxonomy",
                              "review_status": spec.get("review_status", "unknown") if isinstance(spec, dict) else "unknown"}
    ready, reason = readiness(spec)
    if ready == "needs_review":
        result["reason"] = reason
        return result
    if environment.get("system") != "linux":
        result["reason"] = "Linux structured probes are not available on this platform."
        return result
    targets = environment.get("targets")
    targets = targets if isinstance(targets, dict) else {}
    statuses = []
    for check in spec["checks"]:
        probe = check["probe"]
        if probe["type"] == "linux_sysctl":
            key = probe["key"]
            value, error = read_sysctl(key)
            path = "/proc/sys/" + key.replace(".", "/")
        elif probe["type"] == "linux_lockdown":
            value, error, path = read_lockdown()
        elif probe["type"] == "linux_mount_flags":
            value, error, path = read_mount_flags(probe["path"], probe["required_flags"])
        elif probe["type"] == "systemd_property":
            prop = probe["property"]
            unit = targets.get(probe["target_input"])
            if not isinstance(unit, str) or not unit:
                value, error = None, "No target service was resolved for this check."
            else:
                value, error = read_systemd_property(unit, prop)
            path = f"systemctl show -p {prop} {unit if isinstance(unit, str) and unit else '<unresolved target>'}"
        else:
            value, error, path = read_secure_boot()
        result["evidence"].append({"path": path, "value": value, "error": error, "check_id": check["id"]})
        if error is not None or value is None:
            statuses.append("unknown")
            continue
        matched, undecidable = [], False
        for state in ("enabled", "disabled", "partial"):
            if state in check:
                match = _matches(check[state], value)
                if match is None:
                    undecidable = True
                elif match:
                    matched.append(state)
        statuses.append(matched[0] if not undecidable and len(matched) == 1 else "unknown")
    if "unknown" in statuses:
        result["reason"] = "A required value is unavailable, unrecognized, or matches conflicting predicates."
    elif all(s == "enabled" for s in statuses):
        result.update(state="enabled", reason="Observed runtime values satisfy the structured known mitigation checks.")
    elif all(s == "disabled" for s in statuses):
        result.update(state="disabled", reason="Observed runtime values meet the structured disabled criteria.")
    else:
        result.update(state="partial", reason="Structured checks report a mixture of enabled, disabled, or partial states.")
    return result
