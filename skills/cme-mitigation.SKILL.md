---
name: cme-mitigation
description: >-
  Author or improve specific known mitigations for a CME control, including
  mitigation-specific structured verification metadata. Use for
  /cme-mitigation CME-xxx or requests to add, review, or migrate known
  mitigation implementations and their checks.
---

# CME Known Mitigations

A CME ID names a broad mitigating control. `known_mitigations[]` contains specific implementations, each with its own scope, prerequisites, steps, and verification. The authoritative schema is `/Users/jwest/projects/cme/schema/cme-entry.schema.json`; do not create a parallel schema.

## Workflow

1. Read the requested `data/entries/CME-<id>.json`, the schema's `known_mitigation`, `mitigation_verification`, `mitigation_check`, and `mitigation_probe` definitions, and any existing `known_mitigations[]`. CME-101 demonstrates the structured sysctl format; entries marked `needs_review` demonstrate the explicit gap format. Preserve existing IDs and variants. If only the deprecated `remediation` field exists, migrate it to `known_mitigations` without losing data. If both exist, stop and resolve the conflict rather than merging silently.
2. **Search the internet for authoritative evidence before authoring any mitigation or its verification.** Use WebSearch/WebFetch against first-party sources — vendor and OS documentation (Red Hat, systemd, Kubernetes/OpenShift, Microsoft Learn), upstream project docs, CIS Benchmarks, DISA STIGs, and NIST — to confirm each mitigation's exact mechanism, the real configuration keys/paths/commands, the precise runtime value a verification probe will observe (including the exact property name a tool prints, e.g. `systemctl show` reporting `WatchdogUSec`, not `WatchdogSec`), and the platforms/versions it applies to. Prefer primary documentation over blogs; corroborate any blog or forum lead against a first-party source before relying on it. Record every source used in the mitigation's `references` (source, url, and section when applicable), and prefer existing CVE mapping administrator guidance where relevant. A control-level check or CVE guidance is a lead, not proof of a specific implementation's behavior on every product, version, or deployment. Do not infer a CVE-specific effect or numeric risk credit from a broad control or CWE relationship, and do not invent a config key, path, property name, or expected value you have not confirmed from documentation.
3. Identify each specific implementation and its platform, target scope, prerequisites, ordered steps, and operational effects. **Only include a mitigation whose platform correctly matches the implementation:** its `platform` value must be one the implementation genuinely runs on (schema enum: `linux | rhel | debian | kubernetes | windows | macos | any`), and every step and verification command must use tooling, paths, and configuration that actually exist on that platform. Reject or do not author platform-mismatched mitigations — for example a PowerShell cmdlet tagged `linux`, `kubectl`/`oc` tagged `linux` instead of `kubernetes`, podman/docker/crictl tagged `kubernetes` instead of `linux`, a RHEL-only tool such as `update-crypto-policies` or `fips-mode-setup` tagged generic `linux`/`debian`, or an `apt`/`dpkg` step tagged `rhel`. When a control applies to several platforms, author one correctly-tagged variant per platform rather than one mislabeled variant, and split `rhel`/`debian` when package managers or paths differ. Distinct implementations on the same OS (for example, different applications or configuration paths) may need distinct IDs and target inputs. Do not assume Fedora, RHEL, and other Linux distributions have interchangeable packages or paths without evidence; confirm package/kernel availability and workload compatibility per platform and version from the documentation gathered in step 2, never from a platform label alone.
4. **Look for and author `known_mitigations[].verification` for every variant.** Prefer concrete, mitigation-specific, read-only probes, explicit scope, required target inputs, and independently justified enabled, disabled and partial criteria. `state: structured` requires `scope`, `review_status`, `basis`, `target_inputs`, `checks`, `aggregation`, and `limitations`; each check requires an ID, typed `probe`, at least one explicit `enabled`, `disabled`, or `partial` predicate, and `otherwise: unknown`. Use each state only where its meaning is established. A `linux_sysctl` probe uses an actual sysctl key; a `systemd_property` requires a declared service target. A `command` probe must specify an argv array, `safety`, and `requires_network`; this is metadata, not permission for Guard to execute arbitrary commands. Current Guard supports bounded read-only `linux_sysctl`, `linux_lockdown`, `linux_mount_flags`, and `uefi_secure_boot` probes; other probe types need an explicit Guard implementation before they can run.
5. Derive expected states from evidence specific to the mitigation, not merely by inverting a control-level check or guessing from exit code. Ensure predicates cannot overlap; if a required source, target, scope, expected outcome, or safe probe is unavailable, use `{"state":"needs_review","reason":"..."}` instead of inventing semantics. Preserve any old `verify` string as legacy data when migrating, but do not rely on it as an unambiguous pass/fail result. Do not call a structured check independently reviewed unless an identifiable reviewer and supporting evidence justify that status; otherwise use `review_status: unreviewed` and explain the basis.
6. Capture limits explicitly: runtime versus persisted state, exact target, missing permissions or dependencies, possible alternative configurations, and what the check does **not** prove. A successful job, loaded unit setting, or broad control check alone is not proof that a particular CVE is mitigated. Unsupported/unavailable checks remain unknown, never automatically disabled or safe.
7. For each step, determine conservative `idempotent`, `requires_restart`, and `reversible` metadata. Do not claim an overwrite is reversible without preserving its prior contents; do not manufacture undo commands. Identify destructive, one-way, reboot, and compatibility impacts. Never execute mitigation steps or untrusted shell verification strings as part of authoring; test only bounded read-only probes in an authorized isolated environment.
8. Write the canonical `known_mitigations` entries; retain unrelated data. Run the complete schema validator from the repository root, not a filtered pipeline that could hide its exit status:

   ```bash
   .venv/bin/python -m src.validate
   ```

   Run relevant tests for new probe semantics, including enabled, disabled, partial, missing permissions, unexpected output, and wrong scope. Report sources, variants, review status, checks that are ready versus `needs_review`, limitations, and validation results.

## Example: mitigation-specific structured sysctl verification

```json
{
  "state": "structured",
  "scope": "visible_kernel",
  "review_status": "unreviewed",
  "basis": "Documented runtime values; independent review pending.",
  "target_inputs": [],
  "checks": [{
    "id": "kernel-randomize-va-space",
    "probe": {"type": "linux_sysctl", "key": "kernel.randomize_va_space"},
    "enabled": {"values": ["2"]},
    "partial": {"values": ["1"]},
    "disabled": {"values": ["0"]},
    "otherwise": "unknown"
  }],
  "aggregation": "all",
  "limitations": ["Runtime state does not establish persistence or every process's configuration."]
}
```

For a known mitigation whose verification cannot be established, use:

```json
{"state": "needs_review", "reason": "The service target and expected runtime outcome are not established."}
```

The source schema is authoritative if these examples differ from it. Never treat a generated check or AI-produced explanation as evidence without review.
