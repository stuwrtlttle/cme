# CME Guard Technical Design

**Status:** Proposed architecture, not an implemented product  
**Revision:** 0.1 | November 23, 2026  
**Audience:** Product Security, RHEL, Satellite, Ansible, OpenShift, Lightspeed and engineering teams  
**Parent:** [CME Guard portfolio proposal](../cme-guard-portfolio-proposal.md)

## 1. Executive summary

CME Guard turns verified defensive controls into operational, host-scoped security decisions. A standalone RHEL deployment collects control evidence and optional runtime signals, detects drift or suspicious behavior, and can execute explicitly authorized local actions. It records the outcome and re-verifies the relevant state. A host does not need Satellite, Ansible Automation Platform (AAP), OpenShift, Lightspeed, an external event bus, or an LLM to perform its configured local functions.

Optional adapters exchange findings and outcomes with product-native workflows: Satellite provides on-premises fleet visibility and administrator-directed management; AAP coordinates authorized actions across inventory; Lightspeed helps investigate and request, but does not authorize or execute, actions; and an OpenShift component can manage its own cluster-scoped controls. Each product retains a useful standalone mode. The proposed integration must not expand Satellite's stated MVP commitments.

The first deliverable is a RHEL host prototype and shared contracts—not a new cross-product control plane. The central engineering decision is to keep **evidence collection, mitigation assessment, and privileged execution separate**. No raw command supplied by CME, a model, a remote event, or an administrator's free text is automatically executed.

### Design principles

- **Composability:** product integrations are optional and do not own another product's core workflow.
- **Evidence, not inference:** a configured control, detection event, and successful action are separate facts; none alone proves a CVE is mitigated or exploited.
- **Fail safe:** refuse an unauthorized or unverified action; separately define the fail-open/fail-closed behavior of any already deployed enforcement.
- **Offline first:** signed local content and local evidence support disconnected RHEL operations. Missing advisory data yields unknown exposure, not an unaffected result.
- **Customer control:** least privilege, explicit approval or narrowly scoped opt-in, auditable decisions, and no automatic acceptance of a new security baseline.

## 2. System architecture

![Architecture diagram: standalone RHEL host and optional product integrations](cme-guard-architecture.png)

*Blue paths carry evidence and outcomes; orange paths carry requests for separately authorized actions. The optional product lane depicts a possible integrated route, not a mandatory shared event bus. Satellite and AAP may also operate without Guard.*

### 2.1 Components and ownership

| Component | Proposed responsibility | Dependency boundary |
|---|---|---|
| CME taxonomy and content | Curated control identity, applicability, evidence maturity, verified profiles and action bindings. Product Security owns mapping and release review. | Host consumes a signed local snapshot. The CME MCP server is optional at runtime. |
| RHEL Guard daemon | Collection, normalization, baseline evaluation, local evidence, finding creation, CLI/local API and optional export. | Requires only the RHEL host, approved local content and configured data sources. |
| Privileged action broker | Enforces local authorization and runs preapproved action handlers; captures result, rollback and verification. | A separate service and trust boundary; no general-purpose shell or LLM execution. |
| Optional telemetry and mitigation providers | Falco or other supported sensors report events; an approved eBPF loader or private WagonWall adapter may install an independently validated mitigation. | Neither Falco nor WagonWall is needed for core posture. Adapter APIs and product support remain to be validated. |
| Satellite adapter | Optional, future exchange of permitted host evidence and per-host outcomes with the proposed security plugin. | Satellite's on-premises core workflow remains administrator-directed and works without Guard, AAP, OpenShift or cloud. |
| AAP / EDA adapter | Translate authorized events and action requests into supported AAP job/workflow templates and return results. | AAP can verify and manage hosts using Ansible without the Guard agent. EDA and a central broker are optional. |
| Lightspeed adapter | Request scoped evidence and present explanations or action requests through a supported product interface. | No direct mutation authority, required model, internet access or assumed existing tool integration. |
| OpenShift adapter | Optional cluster-scoped evidence and approved Kubernetes API actions, respecting RBAC, admission, GitOps and Operator ownership. | Separate from the host agent; no AAP dependency. Product-specific support is to be determined. |

### 2.2 Execution sequence

1. A local collector observes package identity, a control state, or a configured runtime event. The daemon identifies the asset and applicable content revision.
2. The evaluator stores an observation, compares it with approved expectations, and emits a finding when a rule is satisfied. It records source, time, scope, confidence and limitations; vulnerability applicability is computed separately.
3. If a preauthorized policy matches, Guard submits a typed action request to the local broker. Otherwise it records a proposed action for an operator. Independent, optional exports deliver the finding to permitted adapters.
4. An operator may instead select a Satellite action or an AAP workflow. Where the integration targets a broker-managed host resource, the adapter submits a scoped request to that host's broker. Satellite's own native, administrator-selected execution path can also work without Guard.
5. The chosen executor records an action receipt. Guard or another authorized verifier rechecks relevant state, timestamps the result, and returns evidence to the originating system. A successful job is not automatically a resolved security finding.
6. When a permanent fix is available, the operator uses an approved vendor update workflow. Guard re-evaluates affected versions and temporary mitigations; any eBPF program is removed or revalidated according to its approved lifecycle.

## 3. Existing CME baseline and required changes

The repository currently provides the CME entry schema, platform-tagged `verification.commands`, `cve_affected`, typed relationships and evidence maturity; its MCP server offers entry, verification, coverage and attenuation queries. Its server uses Python 3.11+ and SQLite or PostgreSQL as configured. **It does not currently implement this host agent, monitoring profiles, signed content distribution, action broker, event contracts, or the proposed adapters.**

The current verification schema contains a command string and human-readable expected text. Many entries contain shell syntax, free-text expectations, platform alternatives or placeholders. They are useful authoring evidence, **not a safe executable policy language**. The agent must not run the whole taxonomy or interpret `expected` with a generic substring rule.

| Existing data | Initial design use | Required work |
|---|---|---|
| `verification.commands` | Source for reviewed, platform-scoped checks. | Compile an allowlisted typed check with explicit applicability, executable/arguments, parser, privilege and tests. Preserve the original command for review only. |
| `cve_affected` | Product applicability evidence. | Join against vendor advisory/errata and RPM version semantics; a product match alone does not prove a particular CVE or runtime is affected. |
| `relationships`, `evidence_state` | Bound the assessment and display evidence maturity. | Record CVE-specific rationale and conditions; unknown and unquantified effects receive no automatic numeric credit. |
| MCP tools | Optional query and authoring integration. | Export immutable, versioned and signed snapshots; do not treat remote tool output as execution authority. |
| CME-301 | Pilot SELinux mode observation. | `getenforce` confirms mode only; separately assess policy, domain and labels before claiming CVE-specific protection. This entry is currently unquantified. |
| CME-303, CME-1004, CME-906 | Candidate SELinux Boolean, AIDE and application-rate-limit profiles. | Review checks and runtime evidence per platform and deployment; do not assume an entry covers every variant. |
| fapolicyd | Satellite-aligned observation candidate. | No fapolicyd-named entry was found in this repository at design time; perform a coverage assessment and curate a mapping before asserting a CME ID. |

### 3.1 Content model

Keep `verification` unchanged for backward compatibility. Add a separately versioned **Guard profile bundle** keyed by `cme_id` and taxonomy revision. A profile contains:

- applicability: RHEL release/architecture, product, package and workload predicates;
- approved checks: stable `check_id`, structured `argv`, timeout, output cap, parser, required permissions and tests;
- signals: source and required fields, workload scope, collection mode, baselining and limitations;
- assessment: required evidence, freshness and combination logic, with explicit unknown outcomes;
- actions: handler ID, parameter schema, effect, approval tier, preconditions, verification and rollback references;
- release metadata: content version, signing key ID, digest, creation/expiry, compatibility and revocation status.

A profile bundle is data. It cannot add arbitrary executables, grant privileges, change the broker allowlist, or bypass host policy. RPM/package signatures protect the distributed product; independent signed profile and action-artifact validation protects updates outside an RPM lifecycle. Key rotation, revocation, anti-rollback and offline distribution require a security design review.

## 4. Data contracts and local interfaces

### 4.1 Observation and finding

Use CloudEvents 1.0 as an **optional integration envelope**, with `source`, `id`, `type`, `specversion`, `time`, `subject` and `datacontenttype`. `source` plus `id` is the event-deduplication key. Guard requires `time` for its own emitted events even though consumers must still tolerate clock skew. The versioned `data` object carries Guard semantics; integrations that do not use CloudEvents can translate at their adapter boundary.

```json
{
  "specversion": "1.0",
  "id": "8d0dbd8d-d801-4b7f-8d39-1a59598854db",
  "source": "urn:cme-guard:asset:host-a",
  "type": "org.cme.guard.observation.v1",
  "subject": "control/CME-301",
  "time": "2026-11-23T12:00:00Z",
  "datacontenttype": "application/json",
  "data": {
    "asset_id": "host-a",
    "control_id": "CME-301",
    "content_revision": "example-bundle-1",
    "check_id": "selinux.enforcing.rhel",
    "applicability": "applicable",
    "control_state": "active",
    "freshness": "fresh",
    "observed_at": "2026-11-23T12:00:00Z",
    "expires_at": "2026-11-23T12:05:00Z",
    "source_kind": "local-check",
    "evidence_ref": "urn:cme-guard:evidence:example-1",
    "limitations": ["Mode alone does not establish workload confinement."]
  }
}
```

This is illustrative, not an existing API. An event ID is immutable across retries; a new observation gets a new ID. A finding additionally contains signal references, affected asset/workload, severity or priority where defined, confidence rationale, evidence limitations, an optional CVE and separate vulnerability applicability. Do not put secrets, unbounded command output, or raw untrusted event text into identifiers or shell arguments.

### 4.2 State semantics

- **Control applicability:** `applicable`, `not_applicable`, `unknown`.
- **Control state:** `active`, `inactive`, `unknown`; only a validated check may assert active/inactive.
- **Freshness:** `fresh`, `stale`, `unavailable`; an old observation remains historical evidence and is not a fresh result.
- **Vulnerability applicability:** `affected`, `not_affected`, `unknown`; use vendor product/version data and the actual installed RPM NEVRA, including Red Hat backports.
- **Finding:** `open`, `investigating`, `resolved`, `unknown`. Resolution requires an explicit rule or authorized acknowledgment with evidence; silence, disabled collection, a successful job, or an unobserved event is not resolution.
- **Action:** `requested`, `awaiting_approval`, `authorized`, `running`, `succeeded`, `failed`, `verification_failed`, `rolled_back`, `unknown`. Execution and verification are separate outcomes.

These are proposed Guard contract values, not claims about current CME or Satellite API enums. Source-specific raw states remain available through authorized evidence references.

### 4.3 Local API and CLI

The proposed `cme-guardd` exposes HTTP/JSON over `/run/cme-guard/guard.sock`; no TCP listener is enabled by default. A packaged `cme-guard` CLI is a client of the same versioned API. Example operations:

| Method | Proposed path | Permission / effect |
|---|---|---|
| GET | `/v1/health` | Read collector, queue, freshness and broker health. |
| GET | `/v1/controls` and `/v1/findings` | Return scoped observations and findings, not raw unrestricted logs. |
| GET | `/v1/actions/{id}` | Return action and verification status. |
| POST | `/v1/action-requests` | Submit typed `action_id`, resource scope, parameters, evidence reference and idempotency key; does not itself authorize mutation. |
| POST | `/v1/approvals/{id}` | Approve only when the caller has the required local or delegated authority; the broker independently checks policy. |

Socket filesystem permissions and peer credentials are checked on every request. Separate read, request and approve/execute privileges; distinguish host administrators from an unprivileged observer. Define stable error codes for invalid input, unauthenticated/forbidden, unsupported capability, stale evidence, conflict, unavailable dependency and internal error. Pagination, rate limits and schema version negotiation are required before remote exposure.

## 5. RHEL runtime specification

### 5.1 Package and service layout

**Proposed implementation choice:** a compiled Rust daemon, an isolated privileged broker, a CLI, and a reviewed profile bundle delivered as signed RPMs. The exact supported RHEL toolchain and crate versions must be pinned in the build and SBOM after engineering and product-security review; this is not an assertion that the packages exist today.

| Item | Proposed install / runtime contract |
|---|---|
| Host targets | RHEL 9 and 10 are initial validation targets. RHEL 11 and bootc are proposed matrix items, contingent on product availability and tested operations. RHEL 8 is out of the initial pilot. Architecture support is per tested RPM, not implied by a CME entry. |
| Service units | `cme-guard.service` runs the unprivileged collector/evaluator; `cme-guard-broker.service` handles minimal privileged operations. Separate Unix sockets, identities, lifecycle and audit. |
| Runtime libraries | RHEL-provided systemd, RPM and SQLite libraries and the approved system cryptographic provider, at versions shipped for each supported product stream. No separately installed Python interpreter, model or database server is required on the host. |
| Build dependencies | Supported Rust toolchain, locked and reviewed Rust dependencies, system library development headers and reproducible RPM build environment. Exact versions, static/dynamic linking and CVE maintenance are release gates. |
| Configuration | `/etc/cme-guard/` for administrator policy; `/usr/share/cme-guard/` for signed content; `/var/lib/cme-guard/` for bounded state; `/run/cme-guard/` for sockets and ephemeral locks. All paths are proposed. |
| Local store | SQLite on a local filesystem with transactional updates; schema migrations and rollback are versioned. A broker or external database is not required. |
| Optional inputs | journald/audit sources, SELinux userspace, fapolicyd, AIDE, Falco/eBPF and application telemetry only where installed, authorized and supported. Missing sources are unavailable/unknown. |
| Optional egress | An opt-in adapter sends events over a supported transport using authenticated TLS and scoped credentials. No network listener or external destination is on by default. |

### 5.1.1 Build and integration dependency detail

These are proposed dependencies for the Rust implementation, **not packages already selected or supported**. Pin exact versions in `Cargo.lock`, publish an SBOM, and build against the supported toolchain and library versions for each RHEL release after product review.

| Dependency | Proposed use / minimum contract | Required? |
|---|---|---|
| `serde` and `serde_json` | Parse and validate versioned local JSON contracts; strict input limits and deny unknown security-sensitive fields. | Host core |
| `rusqlite` and the RHEL SQLite library | Transactional local state and bounded outbox; use supported system SQLite or explicitly approved vendoring. Test crash recovery and database migrations. | Host core |
| `tracing` or equivalent | Structured, bounded diagnostics with redaction. Audit records are a separate security interface. | Host core |
| Rust HTTP/UDS library, to be selected | HTTP/JSON over Unix sockets with peer-credential checks; remote HTTP listener disabled. Pin the actual implementation after security review. | Host core |
| RPM query/comparison interface | Obtain installed NEVRA using a reviewed RPM API or fixed `rpm` query; use RPM/vendor advisory semantics, not lexical version comparison. Vulnerability intelligence is a separate signed input. | RPM inventory; advisory feed optional |
| RHEL `systemd`, SELinux and crypto interfaces | Unit supervision, journald where permitted, SELinux state and policy inspection, and an approved system TLS/signature provider. Feature-detect and test product-provided ABI versions. | `systemd` core; SELinux/crypto per enabled feature |
| CloudEvents spec 1.0.2; `specversion` value `1.0` | Integration envelope with required `id`, `source`, `type`, `specversion`; Guard also requires `time` on emitted events. Adapter maps it to a destination's supported format. | Optional export |
| Falco, kernel eBPF features and an approved loader / `libbpf` | Sensor or reviewed enforcement artifacts only. Determine needed hooks, capabilities and BTF/CO-RE requirements for each program; do not assume all RHEL kernels support every hook. | Optional profiles |
| AAP/EDA, Satellite plugin, OpenShift API, Lightspeed and WagonWall | Adapter-specific contracts, permissions and independently supported versions to be negotiated with product owners. No API version, SDK, event source or support status is assumed here. | Optional integrations |
| Existing CME MCP server (`mcp[cli]`, `psycopg`, `psycopg-pool`, `jinja2`) | Existing repository service requires Python 3.11+ and its configured backend. Guard consumes signed snapshots; it does not need that server or its Python/PostgreSQL dependencies on the host. | Optional content administration |

`cme-guardd` must not require a blanket root or `CAP_SYS_ADMIN` grant. Determine the minimum read and action privileges and a narrowly scoped SELinux domain per collector/broker during RHEL review. The broker validates peer identity, action ID, executable identity, parameter types and resource scope. Use systemd sandboxing where compatible; explicitly test the restrictions rather than assuming a unit file provides isolation.

### 5.2 Collection and baseline behavior

1. Discover the host's RHEL release, architecture, installed RPMs, tool availability, enabled collectors and permitted workload scopes.
2. Select only compatible, signed and locally enabled profiles. Execute reviewed checks with fixed argument arrays—not an interpolated shell. Enforce per-check timeouts, bounded stdout/stderr and explicit parser exit states.
3. Normalize events with provenance. Validate and bound inputs from journald, audit, Falco, application logs and adapters; preserve source timestamp and collection timestamp.
4. Compare observations to an administrator-approved baseline per host, workload and control. A baseline is a distribution or explicit invariant, not a single global threshold. Keep the baseline version and training interval with the decision.
5. Quarantine incident windows and require review of material baseline changes. Cold-start, missing inputs, event loss, insufficient samples and incompatible profiles produce `unknown` or `stale`, never a healthy result.
6. Re-evaluate controls after configuration, package or content updates. A signal that resembles an unknown exploit is a hypothesis; detection is neither CVE attribution nor proof of compromise.

### 5.3 Prototype defaults and capacity targets

These are **engineering starting values, not support commitments or measured performance**. They must be exposed to administrators and revised after representative tests.

| Parameter | Initial value | Behavior / gate |
|---|---:|---|
| Periodic control checks | 5 minutes | Jitter schedules; skip a busy check rather than overlap it. Event-driven checks supplement polling when configured. |
| Freshness | Profile-specific; default 2 check intervals | Failed or overdue observations become stale/unknown. Never equate freshness with mitigation efficacy. |
| Check execution | 30-second timeout; 64 KiB combined captured output | Kill timed-out child process groups; record truncation and failure. Individual reviewed checks may be stricter. |
| Baseline | 14 days proposed; disabled until enough approved samples | Minimum sample count and thresholds are profile-specific and must be validated; cold-start emits unknown rather than alert suppression. |
| Outbox | 64 MiB maximum; 7-day maximum retention | Best-effort at-least-once delivery only while records are retained. Full/expired queues raise visible data-loss health signals. |
| Retry | Exponential backoff from 5 seconds to 5 minutes, with jitter | Preserve event ID across retries and deduplicate at the destination. Permanent authorization/schema failures are quarantined and reported. |
| Resource evaluation target | p95 resident memory <= 128 MiB and average CPU <= 2% of one core in the agreed test workload | Measure both idle and burst scenarios, including any separately deployed sensor/broker; results may revise the targets. |

These bounds exclude OS logs and external sensor or controller storage. Benchmark on representative RHEL versions and workload classes before promising performance or scale.

## 6. Actions, authorization and conflict handling

### 6.1 Typed action contract

Every action is selected by a preinstalled, signed manifest and a compiled or separately reviewed handler. A request binds an `action_id` and manifest revision, issuer, target asset/workload, resource key, validated parameters, reason/evidence ID, expiry, approval scope and idempotency key. A manifest identifies:

- the compatible OS, product, workloads and necessary privilege;
- allowed parameters and resource scope; preconditions and expected security impact;
- `read_only`, `approval_required`, or `preauthorized` policy tier;
- dry-run support, timeout, postcondition, health checks, rollback handler and irreversibility;
- required verification, evidence retention and behavior when action or verification fails.

`preauthorized` requires explicit customer opt-in to the exact action and scope. Broad, disruptive, uncertain or irreversible actions require approval or are unavailable. Approval is bound to the request digest, scope and expiry. Neither a model response nor receipt of a security event is authorization. Satellite's proposed plugin remains administrator-directed even if a separate host agent has independently preauthorized actions.

### 6.2 Local transaction and fleet ownership

For each broker-managed resource, the broker serializes requests using a host-local durable action record and lock. It checks the idempotency key, evidence freshness, current policy and preconditions again immediately before mutation. It records the result, performs postcondition and health checks, and attempts the reviewed rollback where defined. If rollback or verification fails, it records an unresolved state and escalates; it never reports success from an exit code alone.

A Satellite or AAP workflow that elects to manage a Guard-owned resource must call the broker or another mutually agreed, enforced ownership mechanism. Locks and fencing protect **only cooperating executors**; native Satellite jobs, AAP playbooks, administrators or controllers that bypass the broker cannot be globally serialized by Guard. Where all actors cannot participate, assign non-overlapping resource ownership and disable conflicting automated actions; do not claim distributed exactly-once execution. In disconnected operation, the host applies only locally authorized policy and reconciles records when connectivity returns.

### 6.3 eBPF and WagonWall

Support eBPF in two distinct roles:

- **Observation:** approved probes or Falco may produce events for a profile. Sensor coverage, lost events, performance, privileges and required kernel features are explicit. A tracepoint or event does not itself block an operation.
- **Enforcement:** only a compatible, supported hook with a separately authorized loader and a reviewed, signed BPF object may perform blocking. Validate kernel/release, architecture, BTF or other required features, target workload, signature, policy and selected fail-open/fail-closed behavior. Canary and measure overhead; inspect the actual attached program and scope after deployment.

A private WagonWall integration is a **candidate provider described by its owners**, not an established API dependency. The adapter must supply artifact provenance, supported CVEs/product versions, mechanism, parameters, expiry, status and detach/rollback semantics before use. Never generate or load arbitrary BPF code from an LLM or event. Recheck attachments after restart, kernel update or ownership change, and remove or reassess the program after a vendor fix. No enforcement mechanism implies automatic CVSS credit.

## 7. Integration specifications

### 7.1 Satellite

The stakeholder's proposed Satellite security plugin is an on-premises, administrator-directed fleet workflow for SELinux, fapolicyd and AIDE findings. Its MVP includes selected SELinux file/port labels and Booleans, trust of binaries at custom paths, and AIDE integrity-object configuration. Automatic recommendations, Falco/EDA integration and CVE adapter support are not committed MVP capabilities. Satellite 6.22 / November 2027 is a proposed target, not a commitment.

A future Guard adapter should exchange only customer-authorized fields: asset/organization mapping, observation and finding IDs, CME ID, source and collection times, status/freshness, action ID and per-host outcome. Establish ownership for ingest, schema, authentication, deduplication, delivery and replay with the Satellite team; no existing plugin API is assumed. Satellite's collection settings (`Off`, `Time-bound`, `Continuous`) remain separate from purge. Any copies made by Guard or another adapter need explicit retention and purge rules and must not silently change independent host-agent settings. Respect host visibility, organization and execution permissions and on-premises/no-cloud requirements.

Satellite may perform its own supported remote execution without the Guard agent or AAP. Its plugin must not be represented as autonomous or assumed to patch a CVE as part of the security MVP. Host results and formal compliance verification are separate concerns.

### 7.2 Ansible Automation Platform

An optional gateway maps approved Guard events or requests to a configured Event-Driven Ansible source and AAP job/workflow template; it validates and filters payloads and translates identity and authorization. The template receives a fixed, allowlisted inventory/host scope and typed inputs. AAP retains RBAC, approvals, job execution, canary/rollout policy and audit. The gateway records per-host job IDs and outcomes, and sends results back only to authorized consumers.

Ansible content can also query control and package state and perform approved actions without a Guard agent. Validate the deployed AAP/EDA versions, source plugins and API contracts with their maintainers; no specific webhook, MCP tool or approval capability is assumed without integration testing. Do not give a host agent unrestricted AAP credentials.

### 7.3 Lightspeed and OpenShift

Expose optional, read-scoped finding and evidence retrieval plus typed proposal/approval requests through product-supported interfaces. An LLM may summarize or recommend; the responsible execution system verifies identity, approval, current policy and parameters. Retrieved logs and model output are untrusted data and cannot override instructions or authorize a command.

An optional cluster component uses a dedicated service account with narrowly scoped RBAC, respects admission policy and defers to Operators/GitOps owners. Cluster and host resource ownership must be distinct. Validate all product interfaces, model connectivity and disconnected options separately; Lightspeed is not the event bus or an AAP prerequisite.

## 8. Security, privacy and failure behavior

| Condition / threat | Required design response |
|---|---|
| Forged event, content or approval | Authenticate producers, validate signatures and schema, authorize scope, bind approval to request digest and reject replay/expired requests. |
| Malicious text / prompt injection | Treat events, advisory text, command output and LLM responses as data. Never execute generated text or interpolate it into a shell. |
| Missing source or permission | Set source health unavailable and related state unknown; never silently claim protection or a clean host. |
| Queue full or network down | Continue local operations, bound disk use, expose oldest undelivered event and loss counters; retry retained records. Never promise delivery of expired or dropped records. |
| Broker crash mid-action | Persist state transitions before/after execution. On restart, mark unfinished work unknown, inspect actual state, and require safe recovery; do not blindly replay non-idempotent actions. |
| Expired content / wrong kernel | Block new use of an unapproved profile or BPF artifact, surface stale state and follow the explicitly configured behavior of any already installed enforcement. |
| Compromised host | Local evidence and the local broker can be tampered with by a sufficiently privileged attacker. Protect credentials and optionally forward evidence to a separate trust domain; do not claim host-local attestation is independent proof. |
| Sensitive data / purge | Minimize collection, filter/redact where possible, encrypt in transit, restrict access, and define retention, opt-in export and purge across each independent store. Document what cannot be purged from immutable audit records. |
| Clock skew / duplicate events | Record observation and ingestion times, detect skew, preserve IDs across retries and deduplicate per producer. Use monotonic time for local timeout decisions. |

No blanket claim of FIPS validation is made. If required, cryptography must use a product-approved, correctly configured validated provider and policy for the deployed RHEL environment; algorithms and certification scope require review.

## 9. CVE-2024-21626 walkthrough

Use a **historical lab** with a RHEL host running an affected runc build and an available vendor fix intentionally not yet installed. The flaw involved leaked file descriptors and container access to host resources. A hypothetical SELinux denial is a signal to investigate, not a CVE-specific signature or proof of exploitation.

1. Guard records installed RPM NEVRA, a timestamped SELinux enforcing-mode check and the relevant workload context. Vendor advisory data determines whether that product/build is affected; the upstream version alone is insufficient for RHEL backports.
2. CME-301 indicates a candidate control, but `getenforce` does not establish the necessary container policy, domain and labels. Its current entry is `unquantified`; no automatic CVSS adjustment is credited.
3. **Standalone:** Guard can store evidence and request approval, or perform an explicitly preauthorized, tested host-scoped action. Satellite alone can display supported SELinux findings and perform selected administrative actions; AAP alone can verify and coordinate a canaried update.
4. **Integrated:** with approved adapters, Guard shares the scoped finding; Satellite displays it, Lightspeed can explain it, and an operator chooses an approved AAP update or a separate supported Satellite action. Job execution and host verification produce distinct per-host records.
5. Verify the vendor-fixed RPM and workload/control state. A CVE-specific WagonWall/eBPF mitigation is hypothetical unless an independently validated compatible artifact exists. Prefer the permanent fix and remove or reassess temporary mitigation afterward.

## 10. Delivery plan and acceptance

1. **Contract and design gate:** finalize schemas, status semantics, signing, policy and threat model. Review CME-301, CME-303 and CME-1004; assess fapolicyd coverage instead of inventing a CME ID. Define product owners and a supported RHEL version matrix.
2. **Standalone RHEL pilot:** package daemon, broker and local CLI; verify approved profiles and unknown/stale behavior; execute one safe preauthorized action and one approval-required action with rollback tests. Demonstrate operation without a network, AAP, Satellite, OpenShift or an LLM.
3. **Runtime pilot:** add one supported optional Falco/eBPF observation; demonstrate event-loss reporting. Evaluate one independently supplied WagonWall artifact only if its owner supplies a CVE-specific compatibility and efficacy package.
4. **Product adapters:** prototype a read-only Satellite evidence mapping first; separately test the administrator-directed plugin workflow and per-host outcomes. Add AAP job integration and Lightspeed/OpenShift interfaces only after each team confirms supported APIs and ownership.
5. **Hardening and release gate:** run QE and Product Security review, performance and data-retention tests, documentation and package/signing review. Product teams decide packaging, support and release commitments.

### Acceptance tests

- Verify controls on supported RHEL targets; missing tools, permission errors and stale evidence yield unknown/stale rather than active.
- A raw CME shell command, malicious event field, unsigned bundle or generated LLM output cannot trigger execution.
- Preauthorized local action succeeds and verifies; denied approval, expired evidence, wrong scope, duplicate request, failed verification and interrupted action follow the documented safe path.
- Replaying an event is idempotent while retained; queue exhaustion and dropped events are visible, and non-idempotent actions are not automatically replayed after a crash.
- Demonstrate host-only operation and AAP-only verification without the host agent. Satellite core workflow remains usable without Guard, AAP, OpenShift or cloud.
- For integrated workflows, verify per-host results, partial failures, authorization, retention/purge behavior, disconnection and conflict handling. Confirm that non-cooperating executors are not falsely described as fenced.
- Verify CVE-2024-21626 against a vendor-specific lab artifact; CME-301 enforcing mode alone does not grant numeric mitigation credit.
- Confirm eBPF compatibility, loader privilege, attach/detach, event loss, overhead and configured failure behavior for every supported kernel/profile pair.

## 11. Open decisions

| Decision | Proposed owner / gate |
|---|---|
| RHEL packaging, service identities, SELinux policy and exact build dependencies | RHEL engineering and Product Security; before host prototype release. |
| Signed-content format, key rotation, revocation and offline anti-rollback | Product Security and supply-chain owners; before automated content updates. |
| CME vulnerability-mapping evidence standard and scoring conformance | CME maintainers and Product Security; before any numeric credit. |
| Satellite adapter contract, collection/purge ownership and MVP boundary | Satellite team; no implied delivery or target-date commitment. |
| AAP/EDA version matrix, event source, inventory binding and service identity | Ansible team; before fleet integration. |
| Lightspeed API, permissions, model access and deployment support | Lightspeed and OpenShift/RHEL teams; before assistant integration. |
| WagonWall interface, artifact verification and support matrix | WagonWall owners and RHEL kernel/security teams; before eBPF enforcement pilot. |
| Scale, latency, resource targets and retention | QE, operations and customer design partners; validated against representative environments. |

## References

- [Portfolio proposal](../cme-guard-portfolio-proposal.md) and *Satellite Security Plugin Feature* stakeholder proposal, October 26, 2026 (provided separately).
- CME repository: `schema/cme-entry.schema.json`, `src/server.py`, `data/entries/CME-301.json`, `data/entries/CME-303.json`, `data/entries/CME-1004.json`, `data/entries/CME-906.json` and `pyproject.toml`.
- [CloudEvents 1.0.2 specification](https://github.com/cloudevents/spec/blob/v1.0.2/cloudevents/spec.md).
- [Falco kernel event sources and eBPF probes](https://falco.org/docs/concepts/event-sources/kernel/).
- [Linux kernel LSM BPF programs](https://docs.kernel.org/bpf/prog_lsm.html).
- [Red Hat CVE-2024-21626 record](https://access.redhat.com/security/cve/CVE-2024-21626) and [upstream runc advisory](https://github.com/opencontainers/runc/security/advisories/GHSA-xr7r-f8xq-vfvv).

