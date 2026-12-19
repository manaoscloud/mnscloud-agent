# Agent Module Skill

Use this contract when changing the `agent/` module.

## Source Of Truth

- Runtime: `main.ts`
- Installer: `scripts/install-agent.sh`
- Update command: `scripts/update-agent.sh`
- Release manifest: `releases/manifest.json`
- Release helper: `scripts/release-agent.sh`
- Uninstall command: `scripts/uninstall-agent.sh`
- Generated systemd unit: `mnscloud-agent.service`
- Windows installer: `scripts/install-agent-windows.ps1`
- Windows update command: `scripts/update-agent-windows.ps1`
- Windows uninstall command: `scripts/uninstall-agent-windows.ps1`
- Generated Windows services: `MNSCloudAgent` and `MNSCloudAgentHelper` (native MSI package)
- Documentation: `agent.md`
- API runtime: `mnscloud-api/routes/agentRoute.ts`, `mnscloud-api/controllers/agentController.ts`,
  `mnscloud-api/services/agentRuntimeService.ts`
- Monitoring model: `MonitoringAgent`, `MonitoringAgentCapability`, `MonitoringAgentAssignment`

## Supported Systems

The Linux installer preserves an existing stable Deno version >= 2.8.1 when no
`MNSCLOUD_DENO_VERSION` override is supplied. The host runtime may be shared with other services
that require a newer version. Install a missing/older runtime through `mnscloud-runtime-kit`; never
silently downgrade a compatible host runtime during Agent install, update or rollback. An explicit
version override remains an operator decision and must respect the other services on that host. Run
`bash scripts/test-deno-selection.sh` when changing this lifecycle behavior.

- Linux: Debian 12/13, Ubuntu 22.04/24.04 LTS, RHEL 9/10, Rocky Linux 9/10, AlmaLinux 9/10.
- Windows support is a preview. The service is native and packaged by WiX. Verified on real hosts
  with Agent 1.0.234 or newer: Windows Server 2022 and 2025 (WN program, 2026-12), Windows 10 Pro
  22H2 (build 19045), and Windows 11 Pro 26H2 (build 26300). Windows 10 Pro and Windows 11 Pro
  verification was completed 2026-12-19. Verification covered install, telemetry, Event Log, default
  rules, Cyber inventory/posture/Defender/Windows Update simulation, CrowdSec with the Windows Firewall
  bouncer, and self-update; on Windows 11, Smart App Control was off or in evaluation mode. Windows
  Server 2019 and Windows 10/11 Enterprise are listed but not yet verified.
- Other systems are experimental and must be documented as best-effort only.

## Required Naming

- Product: `mnscloud-agent`
- Directory: `mnscloud-agent`
- Service: `mnscloud-agent`
- Local configuration: `agent.conf`

Never create technology-specific names, routes, modes, or installers. This module contract is always
generic.

Lifecycle script names must stay symmetric:

- `install-agent`
- `update-agent`
- `uninstall-agent`

Production lifecycle refs must be Git tags. `main` is a development integration branch and must not
be advertised to the application as a production update.

## Language Policy

All files inside `mnscloud-agent/` must use English only for documentation, installer messages, code
comments, examples, commit-facing text, and runtime output. Do not add Portuguese text to this
repository.

## Model

There is a single Agent runtime. Do not create parallel execution modes in the product. Specific
resources are represented by:

- `capabilities`: example `security.crowdsec.manage`, `voip.asterisk.manage`
- `assignments`: example `voip.pabx.server`, `realtime.webrtc.server`
- `jobs`: example `cyber.security`, `recording.upload`, `pabx.command`, `realtime.webrtc.edge`,
  `voip.sbc.runtime`

Do not add direct resource, mode, or privilege coupling to the Agent's primary identity.

## Security

- Communication is outbound-only over HTTPS.
- This repository is public by design and consumes the MNSCloud API contract.
- The installer does not define tenant, resource, or function ownership.
- Enrollment generated from an existing Agent must preserve that Agent as the canonical identity.
  The installer may send a local UUID, but it must persist the Agent UUID returned by the API
  response.
- Installer/update runs without a new enrollment token must validate the existing local `agent.uuid`
  and `agent.token` against the API before installing or starting the service. Deleted or invalid
  Agent identities must fail closed and require local uninstall plus a new generated install
  command.
- The Agent declares local capabilities; the API decides delivery by capability and assignment.
- `pabx.command` is a typed allowlist, never a remote shell. Runtime diagnostics may run only fixed
  local CLI queries derived from API-owned resource identifiers; their output must be bounded and
  redacted before completion.
- PABX extension diagnostics use the typed `extension.registration.status` and
  `trunk.registration.list` and `extension.registration.list` command types. They inspect one trunk,
  all active trunks, one extension, or all active extensions of an assigned PABX account
  respectively; payloads contain only API-owned extension identifiers, usernames, and domains. Do
  not add a generic command or shell payload as a shortcut.
- Linux install/reinstall must explicitly restart `mnscloud-agent` after rewriting runtime files,
  `agent.conf`, or the systemd unit, then synchronize installed capabilities with the API. Do not
  turn capability refresh into a manual operator restart step.
- The Agent token lives at `/var/lib/mnscloud/agent/agent.token`.
- On Windows, the Agent token lives at `C:\ProgramData\MNSCloud\Agent\agent.token`.
- Permanent storage credentials stay only in the API.
- Jobs use temporary authorization, preferably signed URLs.
- Local commands must be typed and allowlisted in the runtime.
- Do not commit secrets, customer data, production IPs, tenant-specific values, private business
  rules, static master tokens, or API bypasses.

## Release And Update Contract

- `VERSION` is the installed semantic version without the `v` prefix.
- Git tags use `vX.Y.Z`.
- `releases/manifest.json` is the canonical source for application update discovery.
- The application/API should compare heartbeat `version` and `updateChannel` against the manifest
  channel and return the target `ref`.
- `scripts/update-agent.sh --ref vX.Y.Z` is the production update command.
- Omitted `--ref` must fail closed; implicit branch updates are not supported.
- Remote App/API/Agent updates must queue `runtime.update` jobs with an explicit `product`, product
  capability, and `targetRef`; they are supported only by Agent `1.0.6` or newer.
- App/API updates are product rollout operations owned by the API/control plane. Browser UI must
  request the runtime product fleet and queue the product rollout; it must not infer cluster
  membership or expose App/API update actions as ordinary per-row agent buttons. The rollout may
  create one or many `runtime.update` jobs depending on the eligible online agents reported in
  `MonitoringAgentRuntime`.
- Agents older than `1.0.6` require one manual tagged update before remote updates can be offered in
  the App.
- Operator-visible releases are published by the repository `Auto Release` GitHub Actions workflow
  after validated changes are committed and pushed to `main`.
- Do not mark a new release as available until the matching release commit, Git tag, and GitHub
  Release exist on GitHub.
- `scripts/release-agent.sh --version X.Y.Z --channel stable --publish` is the canonical release
  engine used by Actions and is reserved for break-glass maintainer use.
- Do not copy release logic into this repository; the release script must use the shared
  `mnscloud-runtime-kit/lib/release.sh` helper.

## Checklist

- Update documentation when changing the Agent contract.
- Run a residue search for obsolete names.
- Check that `mnscloud-agent/` contains no Portuguese text.
- Keep Nginx edge functionality capability-based with `nginx-edge.manage`; do not create a separate
  edge-specific agent runtime.
- Keep Certbot functionality capability-based with `certbot.manage`; private keys remain local to
  the edge host.
- Keep WebRTC edge functionality capability-based with `realtime.webrtc.manage`; the Agent may run
  only the configured local sync command for `realtime.webrtc.sync` jobs. The effective capability
  must be derived from `[realtime.webrtc.edge].sync_command` being executable, not from stale static
  state.
- Keep FreeSWITCH PABX runtime synchronization capability-based with `voip.freeswitch.manage`; a
  `pabx.command` with `runtime.sync` may execute only `[voip.freeswitch.runtime].sync_command`,
  never a remote ESL command or arbitrary shell payload.
- Keep Kamailio Softswitch runtime synchronization capability-based with `voip.softswitch.manage`;
  it requires only `[voip.softswitch.runtime].sync_command` and the Agent may run it only for
  `voip.softswitch.sync`. For `subscriber.registration.status` or `subscriber.registration.list`,
  the Agent validates the dedicated `[voip.softswitch.runtime].subscriber_status_command` at
  execution time. The status command receives only a bounded structured subscriber list and must not
  accept arbitrary shell input. The local reconciler applies or removes UAC registrations and never
  logs registration credentials. A master Softswitch server bootstrap is platform-scoped; never
  manufacture a tenant UUID merely to queue its `voip.softswitch.sync` job.
- Keep TURN/STUN edge functionality capability-based with `realtime.turn.manage`; the Agent may run
  only typed TURN jobs once the API/control plane owns the corresponding contract. The effective
  capability must be derived from `[turn_edge].sync_command` being executable, not from stale static
  state.
- Keep realtime/media responsibilities out of the generic Nginx edge capability. SIP/WSS, RTP/SRTP,
  TURN/STUN, SFU/video media, rtpengine control, and PABX exposure require WebRTC/media-specific
  capabilities and typed jobs.
- Keep Linux and Windows capabilities separate. Linux jobs must not assume Windows paths/services,
  and Windows jobs must not assume systemd, nftables, `/etc`, `/var`, or POSIX shells.
- Linux Cyber Security must install CrowdSec through the official CrowdSec package repository on
  Debian/RHEL package families, using `apt` for Debian 12/13 and `dnf`/RPM for RHEL, Rocky Linux,
  and AlmaLinux 9/10.
- Windows Cyber Security must use CrowdSec for Windows plus the CrowdSec Windows Firewall
  remediation component.
- Validate `scripts/install-agent.sh` with `bash -n`.
- Validate `scripts/update-agent.sh` with `bash -n`.
- Validate `scripts/release-agent.sh` with `bash -n`.
- Validate `scripts/uninstall-agent.sh` with `bash -n`.
- Validate PowerShell installers with PowerShell parser checks when PowerShell is available.
- Validate `main.ts` with `deno check`.
- Validate related API services with `deno check` when changing the API contract.
- Validate frontend with `npm --prefix mnscloud-app run build` when changing UI.

## Contribution Governance

- External contributions must be submitted through Pull Requests.
- Follow `CONTRIBUTING.md`, `SECURITY.md`, `AGENTS.md`, and this `SKILL.md` before proposing
  changes.
- Do not add secrets, customer data, private infrastructure details, production domains/IPs, or
  hidden bypass logic.
- MNSCloud may choose to pay, sponsor, contract, or hire contributors when work demonstrates strong
  value, but paid work requires explicit written agreement and is never implied by opening a Pull
  Request.
- Keep security-sensitive decisions, tenant scope, billing, authorization, routing ownership, and
  secret resolution in the MNSCloud API/control plane.

## Host metric collection

Preserve the Agent's configured API origin and canonical identity. Host observations are optional
heartbeat data, not an authorization source. Keep collection bounded and typed on Linux and Windows,
never expose generic remote commands, and leave owner resolution, validation, metric definitions and
retention in DB/API. Changes to host telemetry require parser tests plus API/SQL scope and ingestion
tests.

Linux host counters are read by bounded local `cat` commands with fixed `/proc/stat` and
`/proc/meminfo` paths. Keep the existing service permission flags: direct Deno reads of these
pseudo-files require broader permission and must not be used here. CI also starts a collector
subprocess with the exact service permission flags on Linux and Windows.

## Resource telemetry visualization

The Agent monitoring panel is available as a shared dialog and full page, with a paginated fleet
overview. API/DB enforce effective master authority or tenant Agent read permission and persisted
ownership; resource names are private scoped data. Network counter deltas provide receive/send bits
per second, packets per second, errors/drops per second and optional Linux interface link state.
Warmup, counter reset, interface recreation and gaps over five minutes omit rates instead of
fabricating zero. The Linux collector reads fixed local commands only, excludes loopback, and bounds
discovery to 32 interfaces and 32 local filesystem mounts. The first version adds resource
observations on Linux; other platforms retain their existing host CPU/memory/system-disk
measurements and report no resource series. Link capacity, active latency/loss probes, SNMP, disk
I/O throughput and alert rules are not implemented by this collector. Link state is optional when
`ip` is missing or the OS reports unknown. Filesystem observations are space usage, not block I/O.

Canonical SQL owns twelve resource metric seeds and four new procedures. Existing production DBs
receive it only through a released `mnscloud-db` tag and the Agent reconcile
(`scripts/ops/promote.sh schema <tag>` in the workspace), never by running
`scripts/update-schema.py` by hand. DB must precede API and Agent; the App follows after endpoint
validation. Catalog promotion never applies SQL. There is no separate persistent migration
definition.

Per-Agent active network/filesystem resources are capped at 64. New resource names beyond the cap
require administrator review; resources are not automatically deleted. Ingestion is serialized on
the Agent row and throttled to 30 seconds per resource. History accepts only 1,24,168 hours, groups
on read into approximately 120 buckets per series and returns at most 2048 points for one owned
resource. A seven-day filter bounds reads. Cleanup remains bounded per resource on ingestion;
disconnected resources do not trigger cleanup. A global retention worker and persistent rollups
remain future work; do not claim unlimited scale or offline-resource cleanup.

Fleet pages contain at most 25 Agents; the App requests 12 in one SQL-backed request. Latest host
observations older than three minutes are visibly stale; samples older than 15 minutes are omitted
in the fleet view. Interface sums use recent observations and may count traffic on both physical and
virtual interfaces. Network/detail history supports both directions on one scale, missing intervals
stay gaps, and a measurement table is available for accessibility. Read polling pauses in hidden
tabs, stops on component destruction and backs off after failures. No SSH or runtime jobs are sent
when opening a visualization. Raw measurements remain authoritative; displayed bucket averages are
not claimed as instantaneous values.

## Bounded resource lifecycle

Follow `agent.md` under "Resident resource budget and validation". Runtime helpers `bounded-io.ts`,
`scheduler.ts`, and `self-update-outcome.ts` must ship with `main.ts` on Linux and Windows.
Subprocess output must use bounded BYOB readers; do not restore repeated read-all `output()` calls
in the resident runtime. Transfers must remain streaming with byte budgets, deadlines and cleanup.
Preserve independent serial heartbeat/job lanes and single-flight heartbeat behavior. Run
`deno test --allow-all bounded-io_test.ts
host-metrics_test.ts host-resources_test.ts` and both
platform CI jobs. New local resource observations must not expose secrets or silently expand the
API/SQL contract. A development soak is required before production promotion; do not claim a short
accelerated benchmark completes the 24–72-hour validation.

Run `python3 scripts/test-runtime-package.py` to validate the imported runtime files actually
declared by each installer before release.

## Database schema release checkout

A leased `database.schema.reconcile` job with an explicit `dbReleaseTag` selects a detached worktree
of the canonical `manaoscloud/mnscloud-db` origin. Tags must be `vX.Y.Z`; moved tags, dirty release
worktrees and schema digest mismatches fail closed before any schema script executes. The existing
installation checkout is preserved. Inspect, plan, apply and verify use the same approved release
source. Schema convergence remains the specialized schema capability, never generic
`runtime.update`. Completion still requires the API-recorded applied revision. An omitted tag
retains the installed-checkout contract for existing jobs.

The shared Linux/Windows runtime package includes `schema-release.ts`; execution is Linux DB hosts
only. Validate with `deno test --allow-all schema-release_test.ts` and
`python3 scripts/test-runtime-package.py`. Install/update and Agent rollback continue through the
existing tagged lifecycle; rolling back Agent code does not roll back an applied database schema.
Release worktrees are retained for reviewed plans and diagnostics, without storing migration
credentials in them.

Workers DNS enablement uses the existing `runtime.reconcile` executor with the fixed
`mnscloud-workers` / `workers.handlers` registry entry. Do not add a generic shell or env-write job.
Validate `runtime-reconcile_test.ts` when changing registry/capability behavior.

PABX runtime mutations require `voip.pabx.reconcile.v2` and a fenced renewable lease. Keep
`pabx-state.ts` in both platform installers; run `pabx-state_test.ts`. Configuration application,
SIP registration and carrier removal confirmation are distinct facts. Never restore the obsolete
`UNREGED` retirement wait or an unconditional gateway replacement loop.

Historical SSH log access uses diagnostics `log-query` with fixed sources, literal filters and
bounded continuation pages. Preserve pre-match masking, explicit incomplete-result statuses,
line-boundary cursor checks, race-resistant file opens, and exact sudo rules. Do not replace this
with an arbitrary path, regex, shell, unbounded subprocess, or raw log download. Run the diagnostic
contract and disposable-container lifecycle tests; the collector is independent of the resident
Agent resource soak contract.

Audio metadata diagnostics use `audio-stat` for one validated relative audio path under fixed
recording/media roots. Preserve metadata-only output, descriptor-based no-symlink opens and exact
sudo dispatch. Never add file contents, hashes, directory listings or caller-selected roots. This
short-lived collector is independent of the resident Agent soak contract; validate its security and
disposable-container lifecycle suites before the normal DEV/PROD rollout.
