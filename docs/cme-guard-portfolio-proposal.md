# CME Guard Across the Red Hat Portfolio

**Autonomous local defense with optional Lightspeed and fleet orchestration**

*Concept proposal  |  November 17, 2026  |  Product Security, RHEL, Satellite, OpenShift, Lightspeed and Ansible*


## Executive summary

Propose CME Guard as a portfolio-wide defense capability built from independently useful components. CME supplies common control semantics and evidence; product-native services detect, diagnose and act within their own scope. Customers can deploy a single component or combine them. Neither Ansible Automation Platform (AAP) nor Lightspeed is a prerequisite for local defense.

A standalone RHEL host agent does more than report: it observes controls and behavior, evaluates approved local policy, performs explicitly authorized, bounded actions, verifies outcomes and rolls back or escalates when safe. An optional OpenShift cluster component applies the same model to authorized cluster resources. Satellite adds optional on-premises RHEL fleet visibility and administrator-directed management. Lightspeed provides an optional AI-assisted experience; AAP adds coordinated automation across hosts and clusters.

This is a proposed product architecture, not a statement that Lightspeed or any existing component already implements CME Guard. OpenShift Lightspeed is described by Red Hat as an AI assistant that recommends remediation commands while human operators control execution. Any CME-aware tool integration and automated execution path require product validation.


## Product native capabilities

```text
[ Optional CME contracts: controls, evidence and actions ]
      |               |                |                |              |
      v               v                v                v              v
[ RHEL agent ]  [ OCP controller ] [ Satellite ]  [ Lightspeed ]  [ AAP fleet ]
 Host defense    Cluster defense    On-prem fleet    AI assistant   Fleet control
Optional, product-specific integrations; no component is a prerequisite.
```

- RHEL host agent: one-host posture, drift and runtime assessment plus policy-gated local containment and verified recovery, without AAP, Lightspeed or a central bus.
- Lightspeed + OpenShift or RHEL: an optional assistant for CME-aware investigation and approval. A separately authorized host executor or proposed cluster controller performs actions; a cluster controller is not a single-host agent and does not require AAP.
- Satellite: its proposed security plugin provides on-premises fleet findings and administrator-selected actions, without requiring AAP, OpenShift, cloud access or a CME Guard agent. A future adapter could exchange CME context and outcomes; neither product depends on the other.
- AAP: multi-host and cross-platform orchestration, job templates, approval, inventory, rollout controls and audit. It can use Ansible verification content without a new resident host agent.
CME Guard names the shared capability, not a mandated SKU. Optional eBPF programs can supply runtime observations or, where an appropriate supported hook exists, enforce a narrowly scoped mitigation. Existing Insights, ACS, Falco and SIEM deployments remain complementary; product owners decide packaging and support.



## How the capabilities work together

The following is a proposed integrated path. Each connection is optional: Satellite can manage hosts without CME Guard or AAP; RHEL can detect and respond locally; AAP can verify and act without the host agent; and Lightspeed is an assistant, not an execution authority.

```text
RHEL Guard -> CME-enriched evidence <-- CME control definitions
      |
      +--> Satellite: admin selects -> Satellite execution -------------+
      |                                                                 |
      +--> Lightspeed: explain -> authorized action request ------------+
      |                                                                 |
      +--> AAP / EDA: approved workflow -> fleet job -------------------+--> HOST ACTION
      |                                                                 |         |
      +--> Guard: preauthorized host-local action ----------------------+         |
                                                                                  |
                                                                                  v
                                                                                  HOST VERIFIES
                                                                                  |
                                                                                  v
                                                                                  RESULTS TO ORIGIN
```

- 1. Collect: RHEL Guard joins local package and control state with optional runtime events. It can act locally under preauthorized policy and does not depend on the other products.
- 2. Evaluate: CME definitions and verified conditions enrich a finding. The exported record identifies the asset, CVE/product scope, control state and evidence, timestamps, confidence and correlation ID.
- 3. Share by opt-in: a proposed Satellite adapter presents permitted fleet findings; Lightspeed may retrieve and explain them; AAP may consume an event. These are potential interfaces, not committed product features.
- 4. Decide and execute: an administrator or explicit policy selects one authorized executor: the host agent, Satellite execution, or AAP. Satellite’s proposed plugin remains administrator-directed; Lightspeed only requests actions.
- 5. Verify and return: the host reports action outcome, control state and verification time to the originating authorized system. Updates are deduplicated by action/correlation ID; no result alone proves exploitation or resolution.

## Example: CVE-2024-21626 container escape

Illustrative historical lab: host A runs an affected runc build and a container; the vendor fix is available but not yet installed in this scenario. The upstream flaw involved leaked file descriptors and could allow a container process to reach host filesystem resources. Red Hat identifies targeted SELinux enforcement as a mitigation in the applicable configuration. Check the vendor advisory and the installed RHEL build; upstream version strings alone do not establish RHEL exposure. [1, 2]



## CVE-2024-21626 response options

Example observation: the host sees a container-related SELinux denial and checks its local runc package. The denial is a hypothetical signal, not a signature for this CVE or proof of exploitation. Confirm the affected package, SELinux mode, container domain, labels and policy. CME-301 checks include getenforce, but enforcing mode alone does not prove this specific mitigation is effective; CME-301 is currently unquantified and receives no automatic numeric risk credit. [1, 3]


## Independent solutions

- RHEL alone: Guard records the evidence, identifies affected software using advisory data, and can run an explicitly preapproved, host-scoped containment action; otherwise it requests operator approval. It verifies the outcome locally.
- Satellite alone: the proposed plugin shows the SELinux finding and lets an administrator choose a supported host or host-group management action. It does not require the Guard agent or AAP; patching is a separate, approved Satellite workflow where supported.
- AAP alone: Ansible content can inspect the package and SELinux state across inventory, then run an approved, canaried update or other supported response. A resident Guard agent is optional.
- Lightspeed + an executor: an operator can request an explanation and action proposal if the product integration is available; a separately authorized host, Satellite or AAP workflow executes it.

## Integrated solution

Guard publishes host A’s scoped evidence. An optional Satellite adapter associates it with the host and displays the finding; Lightspeed explains the evidence and its limits. The administrator selects AAP for a canaried fleet update, or Satellite’s own execution path for a supported administrator-selected management operation. AAP returns per-host job results; Guard independently rechecks the installed vendor build and control state and sends timestamped results back. Satellite or AAP shows success, failure or stale/unknown evidence. The security plugin is not assumed to deploy the CVE fix as an MVP feature.

A permanent vendor fix is preferred. An eBPF/WagonWall mitigation is considered only if a specific program, hook, compatibility and efficacy are independently validated for this CVE and host; none is assumed to exist. Remove or reassess temporary containment after remediation.


## Delivery and acceptance

- 1. Contract: jointly define control evidence, event and action contracts and select 3–5 controls with safe, testable RHEL local actions. Define cluster resource scope separately.
- 2. Standalone RHEL pilot: demonstrate a supported eBPF signal and, where feasible, a verified WagonWall-managed mitigation with authorized host-local deployment, rollback and fix-time removal—without AAP, Lightspeed or a central broker.
- 3. Lightspeed and OpenShift pilot: demonstrate finding explanation and approved action request with a separately authorized executor; test cluster RBAC, GitOps/Operator ownership, verification and operation without AAP.
- 4. Satellite pilot: validate the proposed plugin independently and a separate, optional CME adapter; test scoped, administrator-selected actions and per-host outcomes without AAP, OpenShift, cloud or a CME Guard agent.
- 5. AAP joint pilot: connect EDA and job templates for coordinated multi-host response; test duplicate suppression, ownership conflicts and an Ansible-only verification path without the host agent.
- 6. Evaluate: measure precision, false positives, response latency, eBPF overhead, action and rollback outcomes, evidence freshness and availability. Set targets before support commitments.
Decision requested: sponsor RHEL, Satellite, OpenShift, Lightspeed, Ansible and Product Security discovery; assign contract and execution owners; and prove independent operation before choosing an integrated offer.



## eBPF detection and temporary mitigation

Detection: optional eBPF probes can observe selected kernel or workload behavior and send events to CME Guard directly or through a sensor such as Falco. They strengthen baselines and may surface behavior consistent with an unknown exploit, but an anomaly is not proof of exploitation. Probe availability, fields and overhead depend on the supported kernel and attachment point.

Enforcement: WagonWall, described here as a private tool that manages and deploys CVE-responsive eBPF programs, is a candidate mitigation provider. For an affected workload, CME Guard could select an approved program only after validating its CVE and product scope, kernel hook, target, expected effect and policy authorization. A RHEL agent could request host-local deployment without AAP; a cluster controller or AAP could coordinate within its own scope. Lightspeed could explain the plan or request approval, not execute untrusted generated code.


## Execution guardrails

- Deterministic by default: signed/versioned profiles and eBPF artifacts, allowlisted operations, scoped identities, compatibility checks, health checks, verification and rollback. The eBPF verifier alone does not establish safety or efficacy; never execute AI-generated code directly.
- Policy tiers: preapproved low-risk actions may run automatically after opt-in; disruptive or uncertain actions require approval. Refuse an unauthorized or unverified deployment; specify explicitly whether traffic is allowed or blocked if an enforcement program fails.
- Baseline and trust: protect and version evidence and policy; review material baseline changes; never learn active incidents into a baseline automatically. Mark unavailable or stale data unknown and retain an audit trail.

## Lightspeed and integration decisions

Lightspeed and OpenShift: the assistant can explain a CME finding, gather context and present an action plan. A proposed cluster controller or existing authorized integration—not the language model itself—would receive approved requests, apply narrowly scoped Kubernetes API changes and verify the result. Preserve RBAC, admission and audit; respect Operators and GitOps ownership to avoid fighting reconcilers. Validate supported integration points with product teams.

Lightspeed is the optional interaction and reasoning layer, not a replacement for a deterministic guard or AAP. RHEL and OpenShift integrations should expose finding retrieval, evidence, proposed plans, approvals and status through supported product interfaces; whether a given Lightspeed offering supports those integrations, approvals, execution, disconnected deployment and model access must be validated. A customer can run the local agent without an LLM or network connection when its required local inputs are available.

eBPF and Falco are optional integrations, not prerequisites. Falco can use an eBPF probe for detection; a separate supported enforcement hook and authorized loader are needed for blocking. Validate each RHEL/OCP version, hook, privileges, SELinux interaction and vendor support. Canary programs and measure overhead before rollout; coordinate attachment ownership and detect failed or missing programs.

Lifecycle: inspect the actually attached program and target, verify behavior and record signed artifact identity, provenance, expiry and health. Recheck after updates or restarts; remove or revalidate when the permanent fix arrives. A loaded program is not automatically an effective CME or scoring credit: establish the mitigation-to-control mapping and efficacy for the specific CVE and environment. WagonWall interfaces and lifecycle behavior require confirmation with its owners.

An enforcement MCP could invoke approved AAP templates where AAP is deployed, or request an authorized local or cluster action through an adapter. It must not bypass the executing product’s approval, authorization or audit path. These integrations are proposed, not asserted existing enforcement-mcp features.

Event transport remains optional and product-neutral: local logging and bounded spooling for a single host; a customer-selected durable broker or managed source for fleet and cluster integration. Do not assume Lightspeed itself is an event bus. Define deduplication, delivery failure, retention, tenancy and operations ownership before scaling.



## Satellite security plugin alignment

The Satellite Security Plugin Feature proposal describes an on-premises Satellite workflow for RHEL fleet security. Its planned MVP collects and presents SELinux, fapolicyd and AIDE findings; the administrator selects hosts or host groups and determines the corrective action. AAP, OpenShift, cloud services and CME Guard are not prerequisites. Packaging and implementation remain open; Satellite Remote Execution and RHEL System Roles are candidates, not assumed dependencies.

MVP actions are deliberately bounded: SELinux file/directory and port labeling and Boolean management; adding binaries at custom paths to fapolicyd trust; and configuring the objects AIDE measures. No automatic recommendation or selection of a corrective action is committed. Action Pack release scope is undecided; AI-assisted diagnosis is not committed for the MVP. Any mapping between Action Packs and CME Guard runbooks is a future integration decision.

A later, optional CME adapter could map a finding to relevant controls, attach scoped and timestamped evidence, and return action results to the authorized Satellite view. It must not treat a denial as a service failure, a successful execution as resolution, or the absence of events as proof that a host is healthy. Configuration verification is distinct from formal compliance reporting. A quiet or missing source is unknown or stale, not clean.

Example: an administrator reviews a fapolicyd denial, validates the binary and target hosts, then chooses whether to authorize a supported trust update. Satellite reports each host’s execution result; the operator confirms the intended state and investigates partial failures. CME context may inform the decision, but neither CME Guard nor Satellite automatically adds trust, weakens SELinux, or accepts an AIDE integrity change as safe.


## Deployment and data safeguards

Respect Satellite organizations, host visibility and execution permissions. Collection settings must support Off, Time-bound and Continuous, independently of data purge. After module data and settings are purged, Satellite retains only the fact that the purge occurred. Any CME adapter requires explicit opt-in and coordinated access, retention, purge and data-sharing rules; a Satellite setting must not silently override an independent host agent. Findings may contain sensitive data and must remain on premises when customers require it.

Validate managed RHEL 9, 10 and 11, mixed fleets and bootc operations by release, including unavailable hosts, delayed reports and partial failures. Hourly processing is a PoC assumption, not a production freshness promise. Satellite 6.22 and November 2027 are proposed targets pending prioritization. Falco/EDA, a vulnerability adapter and event-bus integration are future options, not committed Satellite MVP capabilities.

CME Guard’s separately deployed host agent may still perform preauthorized local automation under customer policy. Satellite’s MVP remains administrator-directed; using one does not silently enable, disable, or require the other.


## References

- Satellite Security Plugin Feature, stakeholder proposal, October 26, 2026 (provided separately). Satellite 6.22 / November 2027 is a proposed target, not a commitment.
- [Red Hat OpenShift Lightspeed product overview](https://www.redhat.com/en/technologies/cloud-computing/openshift/lightspeed)
- [Red Hat Ansible Automation Platform documentation](https://docs.redhat.com/en/documentation/red_hat_ansible_automation_platform)
- [Falco kernel-event and eBPF probe documentation](https://falco.org/docs/concepts/event-sources/kernel/)
- [Linux kernel documentation: LSM BPF programs](https://docs.kernel.org/bpf/prog_lsm.html)
- [enforcement-mcp project](https://github.com/Amy-Ra-lph/enforcement-mcp)
- [falco-mitre-ics-enforce project — support status unverified](https://github.com/nmartins0611/falco-mitre-ics-enforce)
- [[1] Red Hat CVE-2024-21626 record and mitigation](https://access.redhat.com/security/cve/CVE-2024-21626)
- [[2] Upstream runc security advisory GHSA-xr7r-f8xq-vfvv](https://github.com/opencontainers/runc/security/advisories/GHSA-xr7r-f8xq-vfvv)
- [[3] CME-301, SELinux Enforcing Mode (unquantified in this taxonomy revision)](https://github.com/stuwrtlttle/cme/blob/3130a1d53bd6a194e5c306f3c13f0e4c532fc2af/data/entries/CME-301.json)

