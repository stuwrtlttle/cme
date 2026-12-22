# CME Guard: product direction and proof-of-concept boundaries

## Intended outcome

Guard should help an operator understand the controls and mitigations relevant to a system, assess vulnerability exposure, and safely choose changes when a fix is unavailable or impractical. Both the terminal UI and noninteractive CLI should use the same underlying assessment and action engines.

The complete workflow is:

1. Inventory the execution environment and installed software; sync and compile environment-specific rules referencing the CME Taxonomy.
2. Discover applicable controls and known mitigations. Check their state with evidence and expose unknown, partial, stale and unassessed results.
3. Assess a supplied CVE or scan a host for CVEs affecting its products and packages. Join authoritative affectedness, installed versions, fixes, repository availability, control applicability and mitigation-specific evidence. A CWE mapping is a lead only.
4. Summarize CVEs by confirmed fix availability, confirmed no-fix, and unknown. For those without fixes, offer to review evidence-backed mitigation options. A mitigation can relate to multiple CVEs; do not count or apply it more than once.
5. Show current and projected risk, including vendor severity and environmental scoring only when evidence justifies metric changes. Retain the original vector; never present an unreviewed taxonomy mapping as proven scoring credit. Explain uncertainty and distinguish severity from actual risk.
6. Let the operator select changes, review scope, prerequisites, operational effects, ownership, persistence and rollback, and explicitly authorize execution. Use reviewed, typed handlers rather than executing taxonomy-provided shell commands. Capture the actual previous state, verify results, record an audit trail and support guarded rollback. No automatic changes.

## Data boundaries

- Fedora advisories apply to Fedora; Red Hat VEX and errata apply to the product and product versions named in those records. Do not substitute one for the other.
- On RHEL, VEX, installed package/product identity, version comparison, relevant streams and repository/errata metadata are all needed. A missing record or inaccessible repository is unknown, not no-fix or not-affected.
- Detect execution context. A container's package inventory and visible kernel namespaces do not establish the state of its host.
- Taxonomy platform tags identify candidates, not proof of product, workload, CVE, or action applicability. Distinguish a concrete reviewed CVE-to-mitigation relationship from a broad CWE discovery lead.
- Fleet integrations such as Satellite can deliver authorized plans later; they are not required for the local experience.

## Current slice

The prototype now inventories installed Fedora RPMs, reads enabled-repository DNF5 security advisories for available package updates, extracts CVE references as **leads**, and can join a selected CVE's recorded weaknesses to platform-filtered generated CME rules and live mitigation status. It cannot yet reliably determine all affected CVEs or all CVEs without patches. Fedora advisory prose may mention CVEs unrelated to the update, so even a text reference must not be reported as confirmed affectedness or a CVE-specific fix. Red Hat VEX is not yet integrated.

Applying changes is deliberately not implemented yet: existing taxonomy steps are unreviewed shell text, their applicability and configuration ownership are not established, and some generic undo instructions do not restore the prior state. For example, `CME-603` proposes setting `kernel.unprivileged_bpf_disabled=1` and claims a simple undo; on Linux that value can be irreversible until reboot. Treating those commands as an execution plan would violate the action guarantees above. First add a reviewed CVE/product-specific mapping and a narrowly scoped typed action with precondition checks, a durable pre-change record, verification and safe rollback; exercise it in an isolated environment before exposing live application.

## Next implementation milestones

1. Add a supported, authoritative Fedora affectedness source, RPM-aware version handling, and explicit coverage/freshness/error reporting. Then add RHEL product-aware VEX and repository/errata adapters without equating Fedora with RHEL.
2. Model explicit CVE-to-mitigation evidence, conditions, scope and review status; support service/workload context. Keep unknown separate from not applicable and not affected.
3. Add one genuinely evidence-backed, reviewed mitigation and a typed apply/verify/rollback handler, initially constrained to a disposable test environment. Only then expose an explicit operator-approved live path.
4. Add justified before/after environmental scoring, multi-CVE mitigation planning, and a prompt to review unpatched CVEs when affectedness and fix status are actually known.
