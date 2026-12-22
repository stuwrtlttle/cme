"""Optional, bounded runtime checks for selected Linux remediation recipes.

Curated checks read explicit /proc/sys files. Other recipes are passed to the
bounded taxonomy verification interpreter; no taxonomy string runs in a shell.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any

# key -> (CME, recipe, canonical entry digest, probes).
# Each probe is (absolute path, enabled values, partial values, valid values).
BINDINGS: dict[tuple[str, str], dict[str, Any]] = {
    ("CME-101", "sysctl-full-aslr"): {
        "digest": "9a0dc1fc99a8392b88ea265419b9fd1e7fa61015bdb838ba58eadf036d53405f",
        "probes": [("/proc/sys/kernel/randomize_va_space", {"2"}, {"1"}, {"0", "1", "2"})],
    },
    ("CME-107", "sysctl-modules-disabled"): {
        "digest": "91c8c87a040dc099c389194286fd756c2189d1bd60a897e1a6f1e01e75240a87",
        "probes": [("/proc/sys/kernel/modules_disabled", {"1"}, set(), {"0", "1"})],
    },
    ("CME-108", "sysctl-kptr-restrict"): {
        "digest": "449bd8a4e88f814af4b1e89b4de8f0005c8f6c0b9306a79c2ef314a7057cdb45",
        "probes": [("/proc/sys/kernel/kptr_restrict", {"1", "2"}, set(), {"0", "1", "2"})],
    },
    ("CME-110", "sysctl-kexec-disable"): {
        "digest": "85738c0552a17584f896ff719b62f82c67dc40eaf0dffa0e53742358baea8bd0",
        "probes": [("/proc/sys/kernel/kexec_load_disabled", {"1"}, set(), {"0", "1"})],
    },
    ("CME-118", "sysctl-protected-links"): {
        "digest": "9ab8aa9561328b21a5ccd83a49313ccd7ca48534567b398427d28de2f271f335",
        "probes": [
            ("/proc/sys/fs/protected_symlinks", {"1"}, set(), {"0", "1"}),
            ("/proc/sys/fs/protected_hardlinks", {"1"}, set(), {"0", "1"}),
            ("/proc/sys/fs/protected_regular", {"2"}, {"1"}, {"0", "1", "2"}),
            ("/proc/sys/fs/protected_fifos", {"2"}, {"1"}, {"0", "1", "2"}),
        ],
    },
    ("CME-603", "sysctl-bpf-hardening"): {
        "digest": "f1d24cfc719ca1e18d7660c9c30c135ec9c7398392a6ca088ebc1585f91c3c6d",
        "probes": [
            ("/proc/sys/kernel/unprivileged_bpf_disabled", {"1"}, {"2"}, {"0", "1", "2"}),
            ("/proc/sys/net/core/bpf_jit_harden", {"2"}, {"1"}, {"0", "1", "2"}),
        ],
    },
    ("CME-604", "sysctl-max-user-namespaces"): {
        "digest": "de704158b4b8eee4333f3cbffbd4057ffe2b9ddbbd3236f14e0186dbcf73075e",
        # For this numeric limit only, any nonnegative value other than zero is disabled.
        "probes": [("/proc/sys/user/max_user_namespaces", {"0"}, set(), None)],
    },
    ("CME-903", "sysctl-network-hardening"): {
        "digest": "46d846243fbfc80afc71e0ce593af288994497a6b26a5085315f539bc92fd4a0",
        "probes": [
            ("/proc/sys/net/ipv4/tcp_syncookies", {"1"}, {"2"}, {"0", "1", "2"}),
            ("/proc/sys/net/ipv4/conf/all/accept_redirects", {"0"}, set(), {"0", "1"}),
            ("/proc/sys/net/ipv4/conf/default/accept_redirects", {"0"}, set(), {"0", "1"}),
            ("/proc/sys/net/ipv6/conf/all/accept_redirects", {"0"}, set(), {"0", "1"}),
            ("/proc/sys/net/ipv6/conf/default/accept_redirects", {"0"}, set(), {"0", "1"}),
            ("/proc/sys/net/ipv4/conf/all/rp_filter", {"1"}, {"2"}, {"0", "1", "2"}),
            ("/proc/sys/net/ipv4/conf/default/rp_filter", {"1"}, {"2"}, {"0", "1", "2"}),
            ("/proc/sys/net/ipv4/ip_forward", {"0"}, set(), {"0", "1"}),
            ("/proc/sys/net/ipv4/conf/all/accept_source_route", {"0"}, set(), {"0", "1"}),
            ("/proc/sys/net/ipv4/conf/default/accept_source_route", {"0"}, set(), {"0", "1"}),
            ("/proc/sys/net/ipv6/conf/all/accept_source_route", {"0"}, set(), {"0", "1"}),
            ("/proc/sys/net/ipv6/conf/default/accept_source_route", {"0"}, set(), {"0", "1"}),
        ],
    },
}

SCOPE = ("Results reflect only the observed evidence in this execution environment; recipe ownership, "
         "persistence after reboot, individual workloads and CVE mitigation are not established. "
         "Containers may have different or shared namespaces; do not treat this as a host inventory.")


def canonical_digest(entry: dict[str, Any]) -> str:
    data = json.dumps(entry, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def read_probe(path: str) -> tuple[str | None, str | None]:
    try:
        return Path(path).read_text(encoding="ascii").strip(), None
    except (OSError, UnicodeError) as exc:
        return None, f"{type(exc).__name__}: {exc}"


def evaluate_recipe(cid: str, recipe_id: str, entry: dict[str, Any] | None,
                    environment: dict[str, Any], checked_at: str,
                    recipe: dict[str, Any] | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {"state": "unknown", "reason": "No safe remediation-specific status checker is implemented.",
                              "scope": SCOPE, "checked_at": checked_at, "evidence": []}
    binding = BINDINGS.get((cid, recipe_id))
    if not binding:
        from . import verification_engine
        return verification_engine.check(entry, recipe, environment, checked_at)
    if environment.get("system") != "linux":
        result["reason"] = "This status checker supports Linux only."
        return result
    if not isinstance(entry, dict) or canonical_digest(entry) != binding["digest"]:
        result["reason"] = "Taxonomy entry changed since this status checker was bound; review is required."
        return result
    components: list[str] = []
    for path, enabled, partial, valid in binding["probes"]:
        value, error = read_probe(path)
        evidence = {"path": path, "value": value, "error": error}
        result["evidence"].append(evidence)
        if error is not None or value is None:
            components.append("unknown")
        elif valid is None:
            # A numeric namespace limit, not an arbitrary path or command.
            if not value.isascii() or not value.isdecimal() or len(value) > 20:
                components.append("unknown")
            else:
                components.append("enabled" if int(value) == 0 else "disabled")
        elif value not in valid:
            components.append("unknown")
        elif value in enabled:
            components.append("enabled")
        elif value in partial:
            components.append("partial")
        else:
            components.append("disabled")
    if "unknown" in components:
        result["state"] = "unknown"
        result["reason"] = "At least one required runtime value is unavailable or unrecognized."
    elif all(value == "enabled" for value in components):
        result["state"] = "enabled"
        result["reason"] = "Observed runtime values meet the remediation's checked settings."
    elif all(value == "disabled" for value in components):
        result["state"] = "disabled"
        result["reason"] = "Observed runtime values do not meet the remediation's checked settings."
    else:
        result["state"] = "partial"
        result["reason"] = "Some checked settings are enabled or partially configured, but not all match."
    return result


def check_report(report: dict[str, Any], snapshot: dict[str, Any]) -> dict[str, Any]:
    checked_at = datetime.now(timezone.utc).isoformat()
    entries = {entry["cme_id"]: entry for entry in snapshot["entries"]}
    counts = {"enabled": 0, "disabled": 0, "partial": 0, "unknown": 0}
    for control in report["controls"]:
        cid = control["cme_id"]
        entry = entries.get(cid)
        taxonomy_recipes = entry.get("known_mitigations", entry.get("remediation", [])) if isinstance(entry, dict) else []
        for recipe in control["remediations"]:
            source_recipe = next((item for item in taxonomy_recipes if isinstance(item, dict) and item.get("id") == recipe["id"]), None)
            status = evaluate_recipe(cid, recipe["id"], entry, report["environment"], checked_at, source_recipe)
            recipe["status_check"] = status
            counts[status["state"]] += 1
    report["remediation_status"] = {"checked_at": checked_at, "counts": counts, "scope": SCOPE,
                                    "method": "Bounded checks interpreted from taxonomy; taxonomy strings are never executed in a shell."}
    return report
