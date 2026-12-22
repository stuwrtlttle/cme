# CME Guard: application hardening design

**Status:** Revised concept for discovery and a bounded prototype; not approved or built  
**Revision:** 0.5 | December 21, 2026  
**Audience:** Product Security, RHEL, Satellite, Ansible, and their architects  
**Supersedes:** CME Guard Technical Design 0.4, December 2, 2026  
**Decision requested:** Sponsor discovery and a time-boxed prototype, not a new host agent or product commitment.

> **Relationship to earlier material:** This revision changes the product direction. The earlier [portfolio proposal](../cme-guard-portfolio-proposal.md) and earlier diagrams still describe an autonomous agent and other capabilities that are **not** part of this design. They need a separate revision or withdrawal before being circulated as the current Guard proposal.

## 1. The customer problem and the bet

RHEL already supplies security controls and tools for inspecting and managing them. The question is not whether another control can be built, but whether customers can safely use the controls they already have for **their own or third-party applications**. Our untested hypothesis is that operators need practical help deciding which existing protections to try, testing them against their actual workload, understanding failures, and maintaining the resulting configuration as the application changes.

The hypothesis is not a customer finding. Workload breakage and operational ownership may matter more than raw performance, but discovery must establish their relative importance. Neither an inventory of enabled controls nor an AI-generated dashboard is a sufficient product differentiator by itself.

**Proposed direction:** a workload-scoped, administrator-directed workflow that helps an operator evaluate and trial a small set of existing RHEL hardening options for a selected application service. It produces an understandable, reviewable change and records what was actually tested. It does not claim to calculate the application's security posture or automatically determine a safe policy.

The initial scope is a **customer-selected systemd-managed service on RHEL**, not the whole host and not an application for which every deployment can be represented by one profile. A small, hand-authored catalog of supported options provides rationale, prerequisites and known failure modes. The first prototype investigates systemd unit hardening; other mechanisms, including SELinux, are separate follow-on candidates, not an implicit part of the pilot.

### Decision boundaries

- **For Red Hat software:** security requirements and safe supported defaults belong first in the product's SDLC, packaging, test and maintenance process. If this work reveals a Red Hat-owned gap, route it to the responsible product team as an SDLC/product issue; do not use Guard as a substitute for fixing the product. Supported defaults need not cover every customer configuration, and any remaining deployment-specific choice must be explicit.
- **For customer and third-party applications:** the application owner knows the workload and accepts operational risk. Guard may help them test candidate settings; it cannot establish safe defaults on their behalf.
- **For fleet management:** investigate the existing Satellite security plugin and compliance workflows first. Satellite is the preferred fleet presentation and administrator-directed execution path **if** its team agrees the scope and interfaces are suitable. AAP and existing RHEL System Roles are other execution candidates. None is assumed to have committed a Guard integration.
- **For a non-Satellite customer:** test whether an existing local or Ansible workflow can deliver the same value without a resident agent. Size this segment and compare maintenance costs before proposing a separate implementation. Local usability is a discovery requirement, not a commitment to ship a standalone product.

## 2. Scope and non-goals

### In scope for the prototype

1. Select one service and capture the relevant effective unit configuration, existing hardening, configuration ownership and workload context, subject to the caller's permissions.
2. Present a small number of human-authored candidate settings with prerequisites, conflicts, failure modes, intended effect and limitations. Show settings already present rather than proposing redundant changes.
3. Produce a readable per-service change for administrator review. An existing authorized management path, selected by the customer, performs any change.
4. Support an operator-run test, a limited rollout and a documented recovery path; record both configuration verification and application-test results separately.
5. Record scope, evidence, versions and test coverage so that the owner can reassess the result after relevant changes.

### Explicitly out of scope

- A standing, complete host-wide control-to-CVE posture map; automated CVSS attenuation, quantified risk reduction, CVE-specific mitigation claims, or a prediction that a setting is safe or sufficient.
- A resident privileged Guard agent, action broker, new event bus, runtime detection or response, behavioral baselines, drift enforcement, or eBPF-based enforcement. Existing monitoring may inform an operator but is not a dependency or an incident verdict.
- Automatic generation or deployment of SELinux policy, seccomp profiles, fapolicyd rules or detection rules. A coarse sandbox is not equivalent to a reviewed, application-specific SELinux policy. This prototype does not turn SELinux off or change host-wide enforcement.
- Unattended, preauthorized changes; automatic remediation, service restarts or rollback; and modification of a resource owned by another automation system without its owner's agreement.
- Claims that configuration, a clean log, a running service, or passing tests prove the application is secure. Patching and vendor-supported fixes remain separate processes.

A future expansion requires a new decision and evidence. It is not implied by this prototype.

## 3. Why this is different from existing tools

| Existing path | What it already provides or may provide | Question the prototype must answer |
|---|---|---|
| OpenSCAP and existing compliance content; Satellite collection where deployed | Baseline and configuration assessment and, with Satellite, fleet workflows | Does the proposed application-specific trial and evidence add value beyond the customer's existing scan and remediation workflow? Do not build another generic posture dashboard. |
| Satellite security plugin proposal | Proposed on-premises findings and administrator-directed actions | Can the application workflow fit the plugin's scope and supported interfaces without expanding its MVP? Satellite owns its roadmap and execution permissions. |
| RHEL controls, existing diagnostics and System Roles | Mechanisms, inspection and automation the customer may already use | Does the workflow reduce the work needed to pick, test, explain and maintain a setting, compared with direct use of those tools? |
| Ansible/AAP or another configuration manager | Customer-selected change management, approvals, inventory and rollout | Can the reviewable change and verification be consumed without duplicating its execution or overriding its ownership? |
| An operator or AI-created report | A view assembled from information already available | Does curated, maintainable content plus workload-specific testing provide value beyond presentation? Generated explanations are not evidence of safety. |

These are design comparisons, not claims that any specific integration is available. Validate capabilities and ownership with the relevant teams and customer environments.

## 4. Proposed workflow

```text
Application owner chooses service and management path
    -> inspect effective configuration and ownership
    -> select a reviewed candidate, inspect intended and existing settings
    -> review proposed change, test plan and recovery plan
    -> authorized executor applies to a non-production instance or canary
    -> owner runs representative workload tests; inspect configured and running state
    -> accept, revise or recover; record results and limits
    -> re-evaluate on application, configuration or platform change
```

Each stage is independently reviewable. No central component decides that an untested setting is safe, and no output is permission to change a host. The same workflow may be presented locally or through a product-owned interface; a local read-only prototype is a way to test it, not a decision to ship another agent.

1. **Scope and inspect.** The operator selects an exact service and target environment. Capture the effective unit and drop-ins, application and platform versions where available, existing controls, configuration manager/owner, and inspection time. Record inaccessible or unknown inputs as unknown. Inspecting a unit does not reveal all workload behavior.
2. **Select and preview.** List only catalog entries supported by the observed platform and service context; distinguish unsupported, unknown and already configured. Show the exact proposed change and its inheritance or conflicts with existing unit settings. The application owner supplies workload requirements, representative tests, canary targets and recovery criteria. A candidate is a question to test, not a recommendation that it is safe.
3. **Approve and apply.** The operator approves the exact target, change, restart and test plan through the chosen executor. The prototype itself does not execute privileged changes. Confirm the target and current configuration have not changed since preview; otherwise stop and require a new review. If a configuration manager owns the service, submit the change there, rather than writing a competing drop-in.
4. **Test and verify.** Restart or reload only as required and explicitly approved by the owner. Check the effective configuration **and** that the currently running service has actually picked it up. For a restart-based change, record the post-restart service process identity and start time and, where accessible and applicable, inspect the running process's mount namespace; a unit definition alone is not runtime proof. Mark runtime verification unknown if it cannot be checked. Run the owner's representative functional and operational tests, including relevant startup, shutdown, error and scheduled paths. Review relevant logs and measured performance when applicable. Record what was exercised and what was not. Some systemd settings have no permissive or log-only mode; do not treat a lack of denials as evidence that all paths were tested.
5. **Accept or recover.** The owner chooses whether to retain, modify or remove the change. Recovery restores the previously captured, owner-approved configuration through the same management path; it requires its own authorization and any necessary restart. A failed apply or restart is not automatically reversible. If the current configuration has diverged, stop instead of overwriting another actor's work. Test recovery on a canary before broader rollout.
6. **Maintain.** Associate the result with the tested service, workload configuration, platform, dependencies and content version. Application, unit, policy, dependency or platform updates, or material workload changes, trigger reassessment or mark previous results stale. A previously successful test is historical evidence, not indefinite approval.

### Illustrative candidate: restrict service filesystem writes

A customer-owned service is selected for a trial of a catalog entry that proposes the systemd unit setting `ProtectSystem=strict`. The operator first checks the service's effective unit, expected write locations and any existing sandbox settings. The preview explains that this setting makes much of the service's filesystem view read-only, that explicit writable paths or service-managed state directories may be needed, and that the exact behavior and supported syntax must be checked for the target RHEL/systemd version.

The preview might contain the following candidate fragment, subject to the supported systemd version and the service-specific review; it deliberately supplies no guessed writable paths:

```ini
[Service]
ProtectSystem=strict
```

The application owner reviews the precise unit change, a list of required writable paths, the rollout target and the recovery procedure. A customer-authorized executor applies it to a non-production instance or canary; the owner restarts the service as planned, verifies the effective and running configuration, and exercises normal and less frequent write paths. If a needed write fails or a test is missing, the outcome is failed or inconclusive, not a safe profile. The owner may adjust the change and repeat or restore the prior configuration.

This is an example to test, not a universal default. It does not predict breakage or performance, confine every possible behavior, establish SELinux-equivalent protection, or prove any specific CVE mitigated. Avoid presenting this setting as an independent risk reduction when existing restrictions already block the same behavior; assess meaningful incremental coverage in the actual service context.

## 5. Content, evidence and state

### Catalog and curation

Prototype content is a **small, manually authored and reviewed catalog**, not automatically generated policy. Each entry specifies the option and supported platform versions; mechanism and intended restriction; prerequisites and incompatibilities; possible application effects; inspection and verification method; required tests; recovery considerations; and owner, review date and source. Catalog entries do not prescribe application-specific writable paths or assert a universally safe configuration. Unknown support or ownership blocks a proposed change.

CME may provide stable identifiers and descriptive links to relevant controls where useful. A control identifier or CWE relationship is not a demonstrated CVE mitigation. This prototype gives no automated scoring credit and does not need control-to-CVE pairs to operate. Any future vulnerability-specific claim requires separately scoped, human-reviewed evidence, named ownership, versioning, expiry and a sustainable review/update capacity; estimate that curation burden before promising coverage. Content must remain understandable and maintainable if no AI service exists.

AI could later assist with explanation or draft content, but its output is untrusted and requires the same human review. It cannot fill missing workload tests, establish a control-to-CVE relationship, approve a change, or execute commands. No AI integration is required for this prototype.

### Minimal result record

A result belongs to one service on a defined target, not an entire host or fleet. Store the minimum necessary to reproduce and review the trial:

- target and service identity; application, dependency and platform versions where known; configuration ownership; inspection timestamp and catalog version;
- observed effective settings and their provenance, unknown or inaccessible inputs, the proposed and approved change, and its management path;
- approval, execution and restart references from the executor; before/after configuration evidence and verification times;
- test plan, tests actually run, outcomes, coverage gaps, relevant failures and logs, operator decision and recovery result if attempted;
- review owner, freshness/reassessment triggers and links to source documentation. Sensitive output remains subject to the customer's access, retention and deletion policies.

Use independent states instead of one green/red result:

| Dimension | States | Meaning |
|---|---|---|
| Configuration | `observed`, `not_observed`, `unknown` | Whether the selected setting was verified in the relevant effective/running configuration. A proposed or written setting is not proof it is active. |
| Trial | `not_started`, `in_progress`, `passed`, `failed`, `inconclusive` | `passed` means the recorded tests passed for the stated scope, not that the application is secure or that all paths were exercised. |
| Freshness | `current_for_recorded_scope`, `reassessment_due`, `unknown` | A material change or unknown provenance prevents treating old evidence as current. |
| Change | `draft`, `approved`, `applied`, `apply_failed`, `recovered`, `recovery_failed`, `unknown` | Reflect the actual executor and verification evidence; a successful job by itself does not prove the intended runtime state or workload health. |

The result record and catalog are proposed contracts, not a commitment to a new database, daemon, D-Bus API, signing service or transport. Local auditability depends on the chosen execution and storage system; a compromised host cannot independently attest to its own integrity.

## 6. Deployment, disconnected operation and security boundaries

**Distribution model is a decision, not a premise.** Prototype the least infrastructure needed to compare an existing local workflow with a Satellite or Ansible-managed one. Prefer existing packaging, authorization, audit and execution mechanisms. The operator or existing management product remains responsible for identities, approvals, rollout and audit. The prototype's read-only inspection runs with the caller's existing access; inaccessible information is unknown, not a reason to add a privileged daemon.

Disconnected environments are a customer segment to validate and cost, not a blanket offline-first guarantee. For any proposed disconnected workflow, identify which catalog/version and documentation artifacts must be distributed, the supported update and revocation process, freshness limits, local test and storage requirements, and ownership and support costs. Old or missing content is explicitly stale or unavailable; no external advisory or AI service is required for the narrowly scoped pilot. Determine which disconnected use cases justify their distribution and maintenance cost before committing to them.

If content is eventually distributed as a product artifact, product owners must choose the supported provenance, signing, versioning and update mechanisms and their threat model. Do not claim anti-rollback or tamper-evidence from local files alone. No host-local mechanism can guarantee evidence integrity against a sufficiently privileged host attacker; an independently controlled destination is needed where independent audit is required.

Preview and test output, logs and AI-generated text are data, not executable instructions. Never interpolate them into privileged shell commands. Bound access to service configuration and logs, avoid collecting secrets by default, and document retention. Existing product authorization and customer configuration ownership remain authoritative; an integration must not bypass them.

## 7. Pilot, measures and go/no-go gates

### Phase 0: validate the problem and ownership

- Product Security and RHEL interview a proposed **5-10** prospective customers or design partners, including Satellite users and non-users, and observe how they harden and maintain customer-owned services. This is a planning target, not evidence that demand exists.
- Compare the workflow against direct use of systemd tooling, existing compliance content, Satellite workflows, and customer automation. Identify actual breakages, maintenance effort, support boundaries and the decision-maker who owns the workload.
- RHEL and Product Security review any Red Hat-owned gaps separately through the relevant SDLC/product process. Satellite and Ansible owners assess whether existing interfaces and execution paths could host the workflow; no team is committed by this document.
- **Gate:** agree on a sufficiently specific customer problem, target workload, owner, comparison baseline, success thresholds and a plan for non-Satellite and disconnected customers. If existing tools already meet the need, stop or contribute to them instead of building Guard.

### Phase 1: bounded prototype

- Select **one or two** representative customer-owned systemd services and a small set of manually reviewed options supported on explicitly selected RHEL releases. Confirm workload owner, management path, test plan and canary/recovery approach before making changes.
- Implement only the inspection, human-readable preview and evidence capture needed for the experiment. Use the customer's existing executor for an explicitly approved trial. Compare with a baseline operator using existing tools; do not add a resident agent or new fleet dashboard.
- Exercise successful, failing and inconclusive trials; conflicting or changed unit configuration; unsupported releases; missing permissions; service restart failure; partial rollout; and recovery or recovery failure. Test a material application or configuration change and ensure prior evidence becomes reassessment-due.
- Measure operator time and touchpoints against baseline, test coverage gaps, trial and rollback outcomes, changes that break representative workloads, support effort per catalog entry, content review/update effort, and whether the result remains understandable to its owner. For fleet and disconnected scenarios, also estimate integration, content distribution, update and support costs. Set thresholds with design partners **before** evaluating results; report sample size and do not extrapolate a small pilot into a broad safety claim.
- **Gate:** proceed only if the workflow measurably addresses the validated problem, has an accountable content and support owner, and is preferable to extending existing tooling. Otherwise stop, narrow scope, or route the learning to existing RHEL/Satellite/Ansible work.

### Phase 2: product-path decision, if warranted

Choose the owning product and supported deployment path with its team, including local/non-Satellite needs, compatibility, configuration ownership, lifecycle, accessibility, data handling, release and support costs. Any broader controls, AI assistance, fleet rollout or offline distribution require their own scope, threat model, evidence and acceptance gates. This design makes no release or delivery-date commitment.

## 8. Open decisions

| Decision | Proposed owner | Required before |
|---|---|---|
| Is the customer-application problem real and distinct from existing tools? What segment needs it? | Product Security + RHEL product management + design partners | Prototype/product investment beyond discovery |
| Which RHEL releases, systemd services and catalog entries are supportable? Who maintains content and tests? | RHEL engineering + Product Security | Bounded trial |
| Is Satellite the right fleet home, and can this fit existing plugin scope and permissions? | Satellite product and engineering | Any Satellite commitment |
| Which execution, authorization and configuration-management paths work for managed and unmanaged customers? | RHEL + Satellite/Ansible + customer operators | Host changes in each environment |
| Are disconnected workflows worth their distribution, freshness and support costs? | Product management + RHEL + customer design partners | Offline product commitment |
| How are Red Hat-owned hardening gaps tracked and resolved in the SDLC? | Product Security + responsible product teams | Disposition of each identified gap |
| What evidence and sustained curation would any future CVE-specific claim require? | CME maintainers + Product Security | Any such claim or scoring feature |

## 9. Inputs and related material

- CME Guard Technical Design, revision 0.4, December 2, 2026, supplied with this request.
- *CME Guard: positioning review*, supplied with this request. Its alternative and customer-demand assessments are hypotheses for discovery; the figures in its appendix were not independently validated for this design.
- [Earlier portfolio proposal](../cme-guard-portfolio-proposal.md), which reflects the superseded broader direction and is not a current commitment.
- CME repository: [`CME-301`](../../data/entries/CME-301.json) illustrates why a control's general description and legacy metric fields cannot substitute for evidence of a specific effect; its `evidence_state` is `unquantified`.
