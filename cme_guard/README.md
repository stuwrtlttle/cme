# CME Guard: environment-specific known mitigation rules

A CME names a broad mitigating control. A **known mitigation** is a specific implementation. Guard's `sync` reads the CME Taxonomy, selects platform-relevant known mitigations, and compiles local rules that reference their CME, mitigation ID and source content digest. The resulting rule file is **not a copy of the full taxonomy**.

The [product roadmap](ROADMAP.md) records the complete intended workflow, including CVE affectedness, fix status, risk assessment and explicitly authorized mitigation actions. The current implementation is an unsupported proof of concept. Platform metadata is an initial filter, not proof that a control applies to an installed workload. Guard never applies mitigation steps or executes arbitrary taxonomy shell strings. Some source commands contain placeholders, overwrite files, reboot systems, or may erase data; review them before acting.

## Sync and inventory

```bash
# Generate rules from the public taxonomy for the current environment.
python3 -m cme_guard sync

# Compact list of known mitigations with actionable source steps.
python3 -m cme_guard inventory

# Inspect every generated rule's supported status check in one pass.
python3 -m cme_guard inventory --status

# Details, additional platform-matched controls, or structured output.
python3 -m cme_guard inventory --cme CME-101 --status
python3 -m cme_guard inventory --details
python3 -m cme_guard inventory --all
python3 -m cme_guard inventory --status --json
```

The default summary hides platform-matched controls without mitigation steps. `--all` includes them; `--cme` can explicitly select one. `--json` includes full information for the selected controls. `python3 -m cme_guard` with no arguments is equivalent to `inventory`.

Rules are saved at `$XDG_DATA_HOME/cme-guard/rules.json`, or `~/.local/share/cme-guard/rules.json` if `XDG_DATA_HOME` is unset. Existing `taxonomy.json` snapshots are **not deleted or modified**; sync must run again to generate the new artifact. For an offline checkout or alternate path:

```bash
python3 -m cme_guard sync --source /path/to/cme/data/entries --state /path/to/rules.json
python3 -m cme_guard inventory --state /path/to/rules.json
```

The public API must be updated before a default online sync can see newly authored verification metadata. Until then, use `--source data/entries` from this checkout to try the new metadata; legacy public entries are accepted but compile to `needs_review` rather than guessed checks. `--source` may also be an HTTPS API base implementing `entries.json` and `CME-<id>.json` endpoints.

## Interactive terminal UI

Run `cme-guard tui` (or `python3 -m cme_guard tui`) in an interactive terminal. It opens the same generated rules used by `inventory`; if they do not exist yet, press **s** to sync. To use an offline checkout or a different rules file:

```bash
cme-guard tui --source data/entries --state /path/to/rules.json
```

| Key | Action |
| --- | --- |
| Up/Down, j/k, Page Up/Down | Navigate or scroll details |
| Enter or Right | Expand a control; open a mitigation |
| d | Show details for the selected control or mitigation |
| Esc, Backspace or b | Return from details |
| c | Check all known mitigation statuses using supported read-only probes |
| s | Sync and regenerate rules using the configured source |
| a | Toggle controls without known mitigation commands |
| v | Open the Fedora advisory CVE-leads view (scans on first use); press v again to return |
| r | Rescan from the CVE-leads view |
| g | Find weakness-based mitigation leads for the selected CVE |
| q | Quit |

Checks and sync run in the background, so the browser remains responsive. Only one operation runs at a time. Statuses are held in memory and start as **NOT CHECKED** each time the UI is opened or rules are resynced; **UNKNOWN** means a check could not determine the state. The details show the status reason, evidence, source and proposed commands. Those commands are untrusted and are never executed by the UI. Status checks have the same scope and limitations as `inventory --status`; they do not establish CVE-specific risk reduction. The older CVE `assess` experiment remains a separate CLI command and does not yet consume these generated rules.

## Fedora advisory CVE leads

```bash
# Refresh Fedora DNF metadata and inspect security-update advisory CVE leads.
cme-guard vulnerabilities
cme-guard vulnerabilities --json

# Join one CVE's recorded weaknesses to generated rules and check their status.
# Sync again first if the rules were generated before weakness links were added.
cme-guard sync --source data/entries
cme-guard vulnerabilities --cve CVE-2024-21626
```

The scan uses installed RPM identities and DNF5's update advisory view for **enabled Fedora repositories**. It counts distinct CVE references, not confirmed affected CVEs. A CVE in advisory prose or a Bugzilla title is a weaker `text_lead`, because it may refer to an unrelated issue; even a structured reference does not establish local affectedness or whether a specific update fixes that CVE. Advisory update package candidates and installed package versions are available in JSON or in the UI's CVE detail view. A failed repository query fails the scan rather than returning zero findings; advisories whose details are missing are counted separately.

The UI's **g** action fetches the selected published CVE record and uses its CWEs to find generated-rule mitigation leads, including current structured status evidence. It also shows published base CVSS when provided, labeled as severity context rather than effective risk. It does **not** establish that a lead mitigates that CVE, calculate a reduction in risk, or apply changes. The results are not a complete CVE inventory and cannot identify CVEs without fixes. Red Hat VEX and RHEL affectedness are not yet integrated; Fedora package/advisory data must not be treated as RHEL data. On systems or in containers without available updates, no leads may be shown even when other CVEs exist.

## Rule generation and limits

Sync detects the operating system, distribution, release and architecture, reads the taxonomy transiently, and writes only the environment-filtered controls, known mitigation steps, rule generation results, mitigation-specific verification and provenance required by Guard. Each rule is identified by CME/mitigation ID and has a source entry digest. The artifact also records the source and an overall digest; the digest detects accidental modification, **not authenticity**. The upstream API has per-entry files and cannot guarantee an atomic taxonomy release during sync. Guard requires a new sync when the recorded OS, release, architecture, or platform tags change.

The platform filter requires a nonempty verification command explicitly tagged for the operating system. Linux matches `linux`; RHEL- or Debian-family systems also match the relevant distribution tag. A control with only an `any`-tagged verification is excluded by this conservative filter. Matching mitigation variants use the environment tags or `any`. As a result, a Fedora system may omit a relevant control or variant labeled only `rhel`; this is a metadata limitation, not evidence the control is irrelevant. Preconditions, installed applications, service ownership and workload compatibility are not established during sync.

Each known mitigation's `verification.state` is either `structured` or `needs_review`. A structured record specifies scope, target inputs, typed probes, explicit outcome predicates, aggregation, review status and limitations. Guard compiles currently supported read-only probes (`linux_sysctl`, `linux_lockdown`, `linux_mount_flags`, and `uefi_secure_boot`) into checkable rules. Other probe types, unresolved targets, and `needs_review` entries remain explicit gaps. Structured metadata in the initial migration is **unreviewed**, not an independent assurance or CVE mapping.

`inventory --status` evaluates all displayed generated rules in one pass. Each returns `enabled`, `disabled`, `partial`, or `unknown`; unavailable data, overlapping criteria, unsupported probes and missing target context remain unknown. A status reflects only the defined current runtime evidence, not whether the exact recipe was applied, whether it persists after reboot, or whether it protects a specific workload. In containers, kernel and mount namespaces may differ from the host. For Secure Boot, Guard executes only the fixed read-only `mokutil --sb-state` argv when available; it does not verify MOK enrollment or module signatures, so an enabled firmware state is only partial for that known mitigation.

## Fedora container

The test image contains Fedora, systemd, Python, the current checkout's entry data, and an inert demo service. From the repository root:

```bash
# Start the Podman VM on macOS if necessary.
podman machine start
podman build -f cme_guard/fedora/Containerfile -t cme-guard-poc-fedora:inventory .
podman run -d --rm --name cme-guard-inventory --systemd=always \
  -v cme-guard-data:/root/.local/share/cme-guard \
  -v "$(pwd)/cme_guard:/app/cme_guard:ro" \
  localhost/cme-guard-poc-fedora:inventory
podman exec -it -w /app cme-guard-inventory bash
```

Inside the container, until the public taxonomy is updated:

```bash
cme-guard sync --source data/entries
cme-guard inventory
cme-guard inventory --status
cme-guard tui --source data/entries
```

The named volume persists generated rules. The source bind mount makes later `cme_guard` code changes visible on the next invocation, but taxonomy entries in the image are not live-mounted; rebuild the image when those entries change. Container status reflects the container's visible namespaces, not a complete host assessment. Type `exit`, then `podman stop cme-guard-inventory` when finished.

## Validation and compatibility

```bash
.venv/bin/python -m src.validate
.venv/bin/python -m unittest discover -s tests -q
```

The schema accepts the deprecated `remediation` input alias for older sources, but new taxonomy entries use `known_mitigations`; both fields together are rejected. The MCP tool `get_known_mitigations` returns the new field; `get_remediation_commands` remains a deprecated compatibility alias. Earlier Guard `posture`, `inspect`, and `assess` experiments remain separate; the new advisory CVE-lead workflow consumes generated rules.
