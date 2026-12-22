"""Safely interpret supported taxonomy verification patterns in bulk.

Verification strings are untrusted data, never shell input. Recognized patterns
are translated into bounded read-only probes; everything else stays unknown.
"""
from __future__ import annotations

import re
import shlex
import subprocess
from pathlib import Path
from typing import Any

SYSCTL_KEY = r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+"
SYSCTL_KEY_RE = re.compile(rf"{SYSCTL_KEY}\Z", re.ASCII)
PROC_KEY_RE = re.compile(r"/proc/sys/[A-Za-z0-9_]+(?:/[A-Za-z0-9_]+)+\Z", re.ASCII)
ASSIGNMENT_RE = re.compile(rf"({SYSCTL_KEY})=([0-9]+)\Z", re.ASCII)
PLACEHOLDER_RE = re.compile(r"<([A-Za-z][A-Za-z0-9_-]{0,40})>")
MOUNT_CLAUSE_RE = re.compile(r"mount\s*\|\s*grep\s+(['\"])(/[A-Za-z0-9_./-]+)\s*\1\s*\|\s*grep\s+(noexec|nosuid|nodev)\Z")
MOUNT_STEP_RE = re.compile(r"mount\s+-o\s+remount,((?:noexec|nosuid|nodev)(?:,(?:noexec|nosuid|nodev))*)\s+(/[A-Za-z0-9_./-]+)\Z")
SCOPE = ("Current values visible in this execution environment only; persistence, application context, "
         "privileges and CVE mitigation are not established. Container namespaces can differ from the host.")


def _result(checked_at: str, reason: str, *, state: str = "unknown",
            evidence: list[dict[str, Any]] | None = None, method: str = "taxonomy_analysis") -> dict[str, Any]:
    return {"state": state, "reason": reason, "scope": SCOPE, "checked_at": checked_at,
            "evidence": evidence or [], "method": method}


def _step_commands(recipe: dict[str, Any]) -> list[str]:
    steps = recipe.get("steps", [])
    if not isinstance(steps, list):
        return []
    return [step["command"] for step in steps if isinstance(step, dict) and isinstance(step.get("command"), str)]


def _sysctl_verify_keys(verification: str) -> list[str] | None:
    clauses = re.split(r"\s*&&\s*", verification.strip())
    keys: list[str] = []
    for clause in clauses:
        # Only pure sysctl queries and pure cat reads. No options, redirects or shell expansion.
        parts = clause.split()
        if len(parts) >= 2 and parts[0] == "sysctl" and all(SYSCTL_KEY_RE.fullmatch(key) for key in parts[1:]):
            keys.extend(parts[1:])
        elif len(parts) == 2 and parts[0] == "cat" and PROC_KEY_RE.fullmatch(parts[1]):
            keys.append(parts[1][len("/proc/sys/"):].replace("/", "."))
        else:
            return None
    return keys or None


def _sysctl_targets(recipe: dict[str, Any]) -> dict[str, str] | None:
    targets: dict[str, str] = {}
    for command in _step_commands(recipe):
        parts = command.split()
        if len(parts) < 3 or parts[:2] != ["sysctl", "-w"]:
            continue
        matches = [ASSIGNMENT_RE.fullmatch(part) for part in parts[2:]]
        if not all(matches):
            return None
        for match in matches:
            key, value = match.group(1), match.group(2)
            if len(value) > 20 or (key in targets and targets[key] != value):
                return None
            targets[key] = value
    return targets or None


def _read(path: str) -> tuple[str | None, str | None]:
    try:
        return Path(path).read_text(encoding="ascii").strip(), None
    except (OSError, UnicodeError) as exc:
        return None, f"{type(exc).__name__}: {exc}"


def _sysctl_check(recipe: dict[str, Any], verification: str, checked_at: str) -> dict[str, Any] | None:
    keys = _sysctl_verify_keys(verification)
    if keys is None:
        return None
    targets = _sysctl_targets(recipe)
    if not targets or not set(keys).issubset(targets):
        return _result(checked_at, "The verification does not identify concrete matching sysctl targets in the remediation steps.")
    evidence = []
    for key, expected in targets.items():
        path = "/proc/sys/" + key.replace(".", "/")
        value, error = _read(path)
        evidence.append({"path": path, "value": value, "expected": expected, "error": error})
    if any(item["value"] is None or item["error"] is not None for item in evidence):
        return _result(checked_at, "A required sysctl value is unavailable; the full remediation cannot be verified.", evidence=evidence, method="taxonomy_sysctl")
    if all(item["value"] == item["expected"] for item in evidence):
        return _result(checked_at, "Observed sysctl values match the taxonomy remediation targets.", state="enabled", evidence=evidence, method="taxonomy_sysctl")
    # Other values may provide equivalent or stronger protection; do not guess disabled.
    return _result(checked_at, "One or more values differ from the taxonomy targets; alternate effective configurations are not assessed.", evidence=evidence, method="taxonomy_sysctl")


def _unescape_mount(value: str) -> str:
    return re.sub(r"\\([0-7]{3})", lambda match: chr(int(match.group(1), 8)), value)


def _mount_targets(recipe: dict[str, Any], verification: str) -> dict[str, set[str]] | None:
    required: dict[str, set[str]] = {}
    for clause in re.split(r"\s*&&\s*", verification.strip()):
        match = MOUNT_CLAUSE_RE.fullmatch(clause.strip())
        if not match:
            return None
        path, flag = match.group(2), match.group(3)
        if ".." in Path(path).parts:
            return None
        required.setdefault(path, set()).add(flag)
    targets: dict[str, set[str]] = {}
    for command in _step_commands(recipe):
        match = MOUNT_STEP_RE.fullmatch(command.strip())
        if match:
            flags, path = set(match.group(1).split(",")), match.group(2)
            if ".." in Path(path).parts or path in targets:
                return None
            targets[path] = flags
    if not required or not set(required).issubset(targets):
        return None
    if any(not flags.issubset(targets[path]) for path, flags in required.items()):
        return None
    return targets


def _read_mountinfo() -> str:
    return Path("/proc/self/mountinfo").read_text(encoding="utf-8")


def _mount_check(recipe: dict[str, Any], verification: str, checked_at: str) -> dict[str, Any] | None:
    targets = _mount_targets(recipe, verification)
    if targets is None:
        return None
    try:
        lines = _read_mountinfo().splitlines()
    except (OSError, UnicodeError) as exc:
        return _result(checked_at, f"Cannot inspect this process's mount namespace: {exc}", method="taxonomy_mount")
    mounts: list[tuple[str, set[str]]] = []
    for line in lines:
        before, sep, _after = line.partition(" - ")
        fields = before.split()
        if not sep or len(fields) < 6:
            return _result(checked_at, "Mount information is incomplete or malformed.", method="taxonomy_mount")
        mounts.append((_unescape_mount(fields[4]), set(fields[5].split(","))))
    evidence: list[dict[str, Any]] = []
    states = []
    for target, flags in targets.items():
        try:
            resolved = str(Path(target).resolve(strict=True))
        except (OSError, RuntimeError) as exc:
            evidence.append({"path": target, "value": None, "error": f"Cannot resolve target: {exc}"})
            states.append("unknown")
            continue
        candidates = [(mountpoint, opts) for mountpoint, opts in mounts
                      if mountpoint == "/" or resolved == mountpoint or resolved.startswith(mountpoint.rstrip("/") + "/")]
        if not candidates:
            evidence.append({"path": target, "value": None, "error": "No matching mount found"})
            states.append("unknown")
            continue
        length = max(len(item[0]) for item in candidates)
        deepest = [item for item in candidates if len(item[0]) == length]
        if len(deepest) != 1:
            evidence.append({"path": target, "value": None, "error": "Multiple mounts at the same path; visible mount is ambiguous"})
            states.append("unknown")
            continue
        mountpoint, opts = deepest[0]
        present = sorted(flags & opts)
        missing = sorted(flags - opts)
        evidence.append({"path": target, "value": ",".join(sorted(opts)), "mountpoint": mountpoint,
                         "expected": ",".join(sorted(flags)), "error": None})
        states.append("enabled" if not missing else "partial" if present else "disabled")
    if "unknown" in states:
        state = "unknown"
    elif all(value == "enabled" for value in states):
        state = "enabled"
    elif all(value == "disabled" for value in states):
        state = "disabled"
    else:
        state = "partial"
    reason = "Effective mount flags in Guard's mount namespace; the exact recipe and persistence are not established."
    return _result(checked_at, reason, state=state, evidence=evidence, method="taxonomy_mount")


def _lockdown_check(recipe: dict[str, Any], verification: str, checked_at: str) -> dict[str, Any] | None:
    if verification.strip() != "cat /sys/kernel/security/lockdown":
        return None
    targets = set()
    for command in _step_commands(recipe):
        try:
            parts = shlex.split(command)
        except ValueError:
            continue
        if len(parts) == 3 and parts[:2] == ["grubby", "--update-kernel=ALL"] and parts[2] in ("--args=lockdown=integrity", "--args=lockdown=confidentiality"):
            targets.add(parts[2].split("=", 2)[2])
    if len(targets) != 1:
        return _result(checked_at, "Lockdown verification lacks an unambiguous target mode.")
    target = next(iter(targets))
    path = "/sys/kernel/security/lockdown"
    value, error = _read(path)
    evidence = [{"path": path, "value": value, "expected": target, "error": error}]
    if error or value is None:
        return _result(checked_at, "Kernel lockdown state is unavailable.", evidence=evidence, method="taxonomy_lockdown")
    modes = re.findall(r"\[(none|integrity|confidentiality)\]", value)
    if len(modes) != 1:
        return _result(checked_at, "Kernel lockdown output is unrecognized.", evidence=evidence, method="taxonomy_lockdown")
    mode = modes[0]
    state = ("disabled" if mode == "none" else "enabled" if mode == target or (mode == "confidentiality" and target == "integrity") else "partial")
    return _result(checked_at, f"Active kernel lockdown mode is {mode}; the boot configuration and reboot persistence are not checked.", state=state, evidence=evidence, method="taxonomy_lockdown")


def _secure_boot_check(entry: dict[str, Any], verification: str, checked_at: str) -> dict[str, Any] | None:
    if verification.strip() != "mokutil --sb-state":
        return None
    checks = entry.get("verification", {}).get("commands", [])
    if not any(isinstance(c, dict) and c.get("command") == "mokutil --sb-state" and c.get("expected") == "SecureBoot enabled" for c in checks):
        return _result(checked_at, "Secure Boot verification does not have the expected unambiguous taxonomy criterion.")
    executable = next((p for p in ("/usr/bin/mokutil", "/usr/sbin/mokutil") if Path(p).is_file()), None)
    if not executable:
        return _result(checked_at, "Required read-only verifier mokutil is not installed.", method="taxonomy_secureboot")
    try:
        done = subprocess.run([executable, "--sb-state"], capture_output=True, text=True, timeout=5,
                              check=False, env={"LANG": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
    except (OSError, subprocess.TimeoutExpired) as exc:
        return _result(checked_at, f"Secure Boot verification could not run: {exc}", method="taxonomy_secureboot")
    output = done.stdout.strip()
    evidence = [{"path": "mokutil --sb-state", "value": output[:1000], "error": done.stderr.strip()[:1000] or None}]
    if done.returncode != 0:
        return _result(checked_at, "Secure Boot state is unavailable or the verifier failed.", evidence=evidence, method="taxonomy_secureboot")
    lines = set(output.splitlines())
    if "SecureBoot enabled" in lines and "SecureBoot disabled" not in lines:
        return _result(checked_at, "Firmware reports Secure Boot enabled, but MOK enrollment and module signatures in the recipe are not verified.", state="partial", evidence=evidence, method="taxonomy_secureboot")
    if "SecureBoot disabled" in lines and "SecureBoot enabled" not in lines:
        return _result(checked_at, "Firmware reports Secure Boot disabled.", state="disabled", evidence=evidence, method="taxonomy_secureboot")
    return _result(checked_at, "Secure Boot verifier returned unrecognized or ambiguous output.", evidence=evidence, method="taxonomy_secureboot")


def check(entry: dict[str, Any] | None, recipe: dict[str, Any] | None,
          environment: dict[str, Any], checked_at: str) -> dict[str, Any]:
    if environment.get("system") != "linux":
        return _result(checked_at, "Automatic taxonomy verification currently supports Linux only.")
    if not isinstance(entry, dict) or not isinstance(recipe, dict):
        return _result(checked_at, "Taxonomy entry or remediation recipe is unavailable.")
    verification = recipe.get("verify")
    if not isinstance(verification, str) or not verification.strip():
        return _result(checked_at, "Taxonomy does not provide a remediation-specific verification command.")
    if re.search(r"\b(curl|wget|nc|ncat)\b", verification):
        return _result(checked_at, "Verification may make a network request; it is not run automatically.")
    placeholders = sorted(set(PLACEHOLDER_RE.findall(verification)))
    if placeholders:
        return _result(checked_at, "Verification requires target context not yet discovered: " + ", ".join(placeholders) + ".")
    for handler in (_sysctl_check, _mount_check, _lockdown_check):
        result = handler(recipe, verification, checked_at)
        if result is not None:
            return result
    result = _secure_boot_check(entry, verification, checked_at)
    if result is not None:
        return result
    if re.search(r"\b(podman\s+run|docker\s+run)\b", verification):
        return _result(checked_at, "Verification may start a workload; it is not run automatically.")
    return _result(checked_at, "Taxonomy verification uses syntax or semantics not yet supported by the safe checker; the command was not executed.")
