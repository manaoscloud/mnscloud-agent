# mnscloud-agent

Linux installs and updates preserve an existing stable Deno >= 2.8.1 by default, including newer
runtimes required by other services on the same host. Missing or older runtimes are installed
through `mnscloud-runtime-kit`. Only an explicit `MNSCLOUD_DENO_VERSION` override requests
replacement of a compatible runtime; verify the other host services before choosing a lower version.

Standalone native MNSCloud Agent.

The Agent runs as a native service and communicates with the MNSCloud API through outbound HTTPS.
Linux hosts use `systemd`; Windows hosts use a native MSI-installed service; Macs use a launchd
daemon. There is a single runtime: the Agent only runs work allowed by local capabilities declared
in `agent.conf`, API assignments, and typed jobs.

PABX diagnostics are typed read-only jobs, never browser-provided shell commands. The
`trunk.registration.status`, `trunk.registration.list`, `extension.registration.status` and
`extension.registration.list` jobs inspect the runtime registration state for one extension or for
the extensions of an assigned PABX account. The API owns authorization, tenant scope, target
resolution, and the bounded payload; the Agent only performs the fixed local engine query.

Trunk registration jobs also return `insight` (single trunk) or `lastFailure` (each trunk of a
list): the last SIP failure code the engine logged for that trunk
(`/var/log/freeswitch/freeswitch.log` or `/var/log/asterisk/messages`, last 1 MiB), the runtime
destination/contact, and the local SIP binding. When a single trunk is not registered, the Agent
sends one unauthenticated `REGISTER` (`Expires: 0`, no credentials, UDP or TCP) to the runtime
destination to report whether the registrar answers this host and which realm it announces; it never
sends credentials and cannot create or change a provider binding.

## Contract

- Product/runtime: `mnscloud-agent`
- Project directory: `agent/`
- Linux installer: `scripts/install-agent.sh`
- Linux validator: `scripts/validate-agent.sh`
- Windows installer: `scripts/install-agent-windows.ps1`
- Linux uninstaller: `scripts/uninstall-agent.sh`
- Windows uninstaller: `scripts/uninstall-agent-windows.ps1`
- macOS installer/updater/uninstaller: `scripts/install-agent-macos.sh`,
  `scripts/update-agent-macos.sh`, `scripts/uninstall-agent-macos.sh` (bash 3.2; contract in
  `docs/macos-agent.md`)
- macOS service: launchd daemon `cloud.manaos.mnscloud.agent`
- Linux service: `mnscloud-agent.service`
- Windows services: `MNSCloudAgent` and `MNSCloudAgentHelper` (native MSI package)
- Linux configuration: `/etc/mnscloud/agent/agent.conf`
- Windows configuration: `C:\ProgramData\MNSCloud\Agent\agent.conf`
- Linux state: `/var/lib/mnscloud/agent`
- Windows state: `C:\ProgramData\MNSCloud\Agent`

## Supported Systems

Supported Linux systems:

- Debian 12/13
- Ubuntu 22.04/24.04 LTS
- RHEL 9/10
- Rocky Linux 9/10
- AlmaLinux 9/10

Windows support is a preview. Verified on real hosts with Agent 1.0.234 or newer: Windows Server
2022 and 2025 (WN program, 2026-12), Windows 10 Pro 22H2 (build 19045), and Windows 11 Pro 26H2
(build 26300). Windows 10 Pro and Windows 11 Pro verification was completed 2026-12-19. Verification
covered install, telemetry, Event Log, default rules, Cyber inventory/posture/Defender/Windows
Update simulation, CrowdSec with the Windows Firewall bouncer, and self-update; on Windows 11,
Smart App Control was off or in evaluation mode. Windows Server 2019 and Windows 10/11 Enterprise
are listed but not yet verified.

Supported macOS systems (Cyber Security inventory and hardening checks only):

- macOS 13 Ventura or newer, Apple silicon and Intel

Other Linux distributions or Windows editions are experimental. They may work when the required
runtime tools are available, but they are not guaranteed to be 100% compatible.

## Repository Access

Install GitHub CLI if needed: [cli/cli installation](https://github.com/cli/cli#installation).

Authenticate GitHub CLI:

```bash
gh auth login
```

Clone the private repository:

```bash
sudo install -d -m 0755 /opt/mnscloud
cd /opt/mnscloud
gh repo clone manaoscloud/mnscloud-agent
cd /opt/mnscloud/mnscloud-agent
```

## Linux Installation

Create a short-lived enrollment from the MNSCloud App before running the installer:

1. Open `Monitoring > Agents`.
2. Click `Add agent`.
3. Fill the agent name/host information and save.
4. Copy the generated Linux install command. It already contains the real `--api-base` and
   `--enrollment-token`.

The command will look similar to this, but do not copy this example literally:

```bash
sudo bash scripts/install-agent.sh \
  --api-base "https://api.example.com" \
  --enrollment-token "<short-lived-enrollment-token>"
```

`--api-base` is the MNSCloud API/control-plane origin used by the Agent. The MNSCloud App generates
it from the current browser origin, which is correct when the App and API are served by the same
gateway/domain. `--enrollment-token` is not typed manually from memory; it is generated by the API
and shown by the app only once.

The installer first resolves the latest approved `stable` Agent release from the MNSCloud runtime
registry and switches to that immutable tag before installing. This keeps fresh hosts from
installing an older repository checkout. Then it prepares Deno, creates or reuses
`/var/lib/mnscloud/agent/agent.uuid`, writes `agent.conf`, installs the systemd unit, restarts
`mnscloud-agent`, and synchronizes the installed capabilities with the API. The capability sync
retries briefly before failing so a valid fresh enrollment is not reported as failed during a short
API/gateway propagation window. Re-running the installer after another local runtime is installed
must publish the new effective capabilities automatically; a separate manual service restart is not
part of the normal install flow. If the enrollment command was generated from an existing offline
Agent, the API returns that canonical Agent UUID and the installer overwrites the local UUID before
starting the service.

The preferred flow is enrollment-based: MNSCloud creates a short-lived enrollment token, the
installer consumes it, and the API returns the long-lived Agent runtime token directly to the
server. The browser never receives the runtime token. The token is stored in
`/var/lib/mnscloud/agent/agent.token`.

Right after boot, `unattended-upgrades`/apt-daily often hold the dpkg or apt lists lock. The Linux
installer waits for those locks before any apt/dpkg command (up to 600s, override with
`MNSCLOUD_APT_LOCK_TIMEOUT`) and logs progress every 30s, instead of failing with exit 100.

## Windows Installation

Run from an elevated PowerShell session:

```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force
.\scripts\install-agent-windows.ps1 `
  -ApiBase "https://api.example.com" `
  -EnrollmentToken "<short-lived-enrollment-token>" `
  -InstallLabel "windows-server-01"
```

The Windows bootstrap downloads and verifies the MSI, which creates or reuses
`C:\ProgramData\MNSCloud\Agent\agent.uuid`, writes `agent.conf`, registers native services, and
starts them. If the enrollment command was generated from an existing offline Agent, the API returns
that canonical Agent UUID and the installer overwrites the local UUID before starting the service.

The enrollment token is consumed during installation. The runtime token is stored directly on the
server at `C:\ProgramData\MNSCloud\Agent\agent.token`.

Long-running jobs report progress back to the platform, including stage, percentage, and error
details. Operators should use the MNSCloud UI job details view as the primary troubleshooting
surface instead of querying the database.

## Updating

Production Agent updates are driven by explicit Git tags/releases. The `main` branch is protected
development integration source and is not a production update target. CI binds a release candidate
to the exact validated source SHA; only a successful CI may be promoted by `Auto Release` to a
dedicated `release/mnscloud-agent-vX.Y.Z` provenance branch and immutable Git tag. The MNSCloud
API/application should read `releases/manifest.json`, select the operator-approved channel, compare
that channel with the version reported by the Agent heartbeat, and send/update using the manifest
`ref`.

Use the latest-release helper when this repository has a newer homologated Agent version. The helper
resolves the approved release ref from the MNSCloud API release registry and then delegates to the
explicit tagged updater. The command is copy/paste ready; it reads the existing Agent configuration
when present and falls back to the development edge release registry when the configuration is not
available:

```bash
cd /opt/mnscloud/mnscloud-agent
sudo bash scripts/update-latest-agent.sh
```

Inspect the latest approved update command without applying it:

```bash
cd /opt/mnscloud/mnscloud-agent
sudo bash scripts/update-latest-agent.sh --print-command
```

Windows update:

```powershell
.\scripts\update-agent-windows.ps1 -Ref "<release-tag>" -SignerThumbprint "<thumbprint>"
```

The update command downloads and verifies the explicit release MSI, preserves the existing Agent
UUID/token, reuses the current API base URL and local install label from
`C:\ProgramData\MNSCloud\Agent\agent.conf`, validates the existing Agent identity against the
MNSCloud API, then restarts the `MNSCloudAgent` service wrapper. If the Agent was deleted or its
token is no longer valid in MNSCloud, update stops before reactivating the local service. In that
case, uninstall locally and generate a new install command from the application.

The update command fails closed when the release ref is omitted. Production and automation must
never update from an implicit branch checkout.

Validate an installed Linux Agent before installing a runtime that depends on it:

```bash
sudo bash scripts/validate-agent.sh \
  --require-active \
  --require-enrolled \
  --require-job voip.sbc.runtime
```

Runtime installers should call `scripts/validate-agent.sh` instead of duplicating local checks for
`mnscloud-agent.service`, Agent UUID/token files, job compatibility, or optional heartbeat
validation. This keeps Agent prerequisite behavior consistent across SBC, WebRTC, TURN/STUN, media,
PABX, and future managed runtimes.

## Restricted SSH diagnostics

Every Linux install/update also converges the restricted `mns-diagnostics` SSH account from
[diagnostics/](diagnostics/) through `scripts/install-diagnostics.sh` (install with the approved
public key when missing, in-place update otherwise, no change when current). Failures never block
the Agent. Contract and allowlist: [docs/ssh-diagnostics.md](docs/ssh-diagnostics.md).

## Security inventory

When the platform enables it for the Agent, the Agent keeps a read-only software inventory (OS,
packages or Windows programs and KBs, listening ports, reboot pending) under a resource cap
(`mnscloud-security.slice` on Linux, Idle priority on Windows), at most once per 24 h plus package
changes. The heartbeat carries only its hash. See
[docs/security-inventory.md](docs/security-inventory.md).

## Cyber Security edge profiles

Cyber Security remains the control plane for SIP scanner detection and temporary blocking. The API
runtime rate limiter is only an availability guard; it must not be used as the firewall decision
point for SIP traffic.

- `pabx-edge`: SSH, HTTP management, Asterisk, and FreeSWITCH.
- `softswitch-edge`: SSH, HTTP management, Kamailio, and OpenSIPS.
- `sbc-edge`: SSH, HTTP management, and OpenSIPS.

For a strict profile that includes Kamailio or OpenSIPS, the Agent writes a managed CrowdSec parser
for structured `MNSCloud SIP edge denied` logs. Repeated denials from the same source IP are grouped
into a CrowdSec decision and enforced by the configured bouncer/firewall. On hosts with CrowdSec
enabled, validate the generated policy with `sudo crowdsec -t`, inspect parser metrics with
`sudo cscli metrics`, and inspect active decisions with `sudo cscli decisions list`.

Remote updates from the MNSCloud App use explicit release refs. The API queues a `runtime.update`
job with `product`, capability, and `targetRef`. Agent self-updates are scheduled outside the
running service process; API/App runtime updates run through their local release update scripts.
Remote updates are supported only by Agents that declare `mnscloud.agent.update`. Older Agents must
be manually updated once with an explicit approved release ref.

Installed runtimes include `/opt/mnscloud/agent/VERSION` and `/opt/mnscloud/agent/build.json`.
Heartbeats report the installed version, build reference, build date, and update channel so the
MNSCloud application can show whether each server is running the current Agent release.

## Release Discovery Contract

Canonical release metadata lives in [`releases/manifest.json`](./releases/manifest.json).

The MNSCloud API/application must use this contract:

- Treat `main` as development only.
- Treat `channels.<channel>.ref` as the production update target.
- Compare `channels.<channel>.version` with the Agent heartbeat `version`.
- Use Agent heartbeat `updateChannel` to select the default channel.
- Use `minimumVersion` to mark versions that are too old for automatic update.
- Keep automatic update disabled unless policy explicitly enables it for the environment, tenant, or
  security profile.

The Agent heartbeat already reports:

```json
{
  "version": "1.0.4",
  "buildRef": "abc123def456",
  "buildDate": "2026-05-31T19:36:01Z",
  "updateChannel": "stable",
  "runtimeVersions": [
    {
      "product": "mnscloud-api",
      "version": "1.3.9",
      "buildRef": "2cf55f72d63d",
      "buildDate": "2026-06-02T20:41:00Z",
      "updateChannel": "stable"
    }
  ]
}
```

`runtimeVersions` is host inventory, not an update request. The API uses it to compare API/App
installed versions against the latest published releases before showing an update action. API/App
update capabilities are derived before each heartbeat from executable local update scripts under
`/opt/mnscloud/mnscloud-api` and `/opt/mnscloud/mnscloud-app`. Asterisk and FreeSWITCH management
capabilities are also derived from the configured local CLI commands being available. Hosts that
install those runtimes after the Agent automatically publish the current inventory and capabilities
on the next Agent start/heartbeat.

Expected API-side response shape for update checks:

```json
{
  "upToDate": false,
  "currentVersion": "1.0.1",
  "targetVersion": "<latest-version>",
  "targetRef": "<latest-release-ref>",
  "channel": "stable",
  "autoUpdate": false,
  "updateCommand": "sudo bash scripts/update-agent.sh --ref <latest-release-ref>"
}
```

## Maintainer Release Flow

Production Agent releases are published by GitHub Actions. Maintainers and AI coding agents should
update code, validate, commit, and push to `main`; the repository `Auto Release` workflow increments
the patch version, updates `VERSION` and `releases/manifest.json`, creates the release commit, tags
it, and publishes the GitHub Release.

The release is operator-visible only after the matching Git tag and GitHub Release exist on GitHub.
The local `scripts/release-agent.sh` script remains the canonical release engine used by Actions and
should be run manually only as a break-glass maintainer operation.

Manual tagged update equivalent when the release helper is unavailable. Do not execute the
placeholder literally; replace `<release-tag>` with a real approved tag:

```text
cd /opt/mnscloud/mnscloud-agent
git fetch --all --tags --prune
git checkout <release-tag>
sudo bash scripts/install-agent.sh
sudo systemctl restart mnscloud-agent.service
sudo systemctl status mnscloud-agent.service --no-pager
```

The installer does not automatically pull code on every run. Updates are explicit so production
servers do not execute new public code unless the operator intentionally requests it.

When `install-agent.sh` or `update-agent.sh` runs without a new enrollment token, it must validate
the existing local UUID/token with `POST /api/v1/agent/heartbeat` before installing or starting the
service. This prevents a host from silently reusing an Agent identity that was deleted in the
control plane.

## Uninstalling

Use the explicit uninstall command before moving a host to a different Agent record, replacing a
server, or wiping local Agent credentials:

```bash
cd /opt/mnscloud/mnscloud-agent
sudo bash scripts/uninstall-agent.sh
```

The Linux uninstaller stops and disables `mnscloud-agent.service`, removes the systemd unit, reloads
systemd, and deletes:

```text
/opt/mnscloud/agent
/etc/mnscloud/agent
/var/lib/mnscloud/agent
/var/log/mnscloud/agent
```

It preserves the repository checkout at `/opt/mnscloud/mnscloud-agent` by default so the operator
can reinstall or inspect the scripts. To also remove the checkout, run:

```bash
sudo bash scripts/uninstall-agent.sh --remove-repository
```

Windows uninstall:

```powershell
.\scripts\uninstall-agent-windows.ps1
```

The Windows uninstaller stops and deletes `MNSCloudAgent`, removes the installed runtime under
`C:\Program Files\MNSCloud\Agent`, and removes local Agent configuration, UUID, and token files
under `C:\ProgramData\MNSCloud\Agent`.

Uninstalling a host does not delete the Agent record in MNSCloud. Delete or deactivate the record in
the application when that identity should no longer be used.

## Security

- Communication is always outbound to the API.
- There is one Agent runtime; limits are enforced through OS permissions, capabilities, assignments,
  and jobs.
- Capabilities are declared by the host and synchronized on heartbeat. API/App/OpenVault update
  capabilities and realtime runtime capabilities are also derived from executable local runtime
  commands before each heartbeat, so hosts publish the effective capability only when the local
  runtime command exists and is executable.
- Linux install/reinstall explicitly restarts `mnscloud-agent` after rewriting runtime files,
  `agent.conf`, and the systemd unit. Runtime installers may re-run `install-agent.sh` to refresh
  capabilities without requiring an extra operator restart.
- FreeSWITCH hosts with `voip.freeswitch.manage` report live SIP registrations in heartbeat payloads
  so dashboards count registered extensions, not merely configured extensions.
- FreeSWITCH PABX runtime synchronization is Agent-only. A host advertises `voip.freeswitch.manage`
  only when both `fs_cli` and `[voip.freeswitch.runtime].sync_command` are available. A typed
  `pabx.command` with `runtime.sync` retrieves the authorized Sofia configuration, replaces it
  atomically, reloads FreeSWITCH, and verifies the affected gateway. A registering-trunk removal
  uses the distinct typed `trunk.unregister` command: the Agent waits for Sofia to reach `UNREGED`
  before authorizing local gateway removal. RabbitMQ/ESL control is not a fallback path for this
  flow.
- Nginx edge and Certbot can be enabled on the public edge host through `nginx-edge.manage` and
  `certbot.manage` capabilities.
- WebRTC edge sync is enabled on `mnscloud-kamailio-webrtc` hosts when
  `[realtime.webrtc.edge].sync_command` points to an executable local runtime script.
- SBC runtime sync is enabled on `mnscloud-opensips-sbc` hosts when
  `[voip.sbc.runtime].sync_command` points to an executable local runtime script and the agent
  reports `voip.sbc.manage`. When enabled, the Agent also reports
  `[voip.sbc.runtime].node_uuid_file` and whether `[voip.sbc.runtime].runtime_config_file` exists,
  so the API can bind the host to its `voip.sbc.server` assignment and queue the initial
  `voip.sbc.runtime` job when needed.
- Softswitch runtime sync and subscriber diagnostics are Agent-only. A Kamailio host advertises
  `voip.softswitch.manage` when `[voip.softswitch.runtime].sync_command` is executable. Subscriber
  diagnostics validate `[voip.softswitch.runtime].subscriber_status_command` only when that
  read-only diagnostic is requested, so an unavailable diagnostic never blocks provisioning or
  synchronization. Its heartbeat includes the node UUID, sanitized runtime-state presence, and a
  bounded Softswitch runtime inventory with engine version, OS distribution, kernel, architecture,
  service state, and Kamailio UAC RPC availability. The API stores that sanitized observation in the
  central Monitoring resource inventory, keeps metric/event history there, maintains the
  `voip.softswitch.server` assignment, and queues a platform-scoped `voip.softswitch.sync` bootstrap
  job without inventing a tenant scope for the server. The Agent invokes the local reconciliation
  script; Kamailio's UAC module owns registration renewal between synchronizations.
- TURN/STUN edge management is enabled on `mnscloud-turn` hosts when `[turn_edge].sync_command`
  points to an executable local runtime script.
- Realtime media edge management is enabled on `mnscloud-media` hosts when
  `[realtime_media_edge].sync_command` points to an executable local runtime script.
- Theme domain web and certificate actions are delivered to the edge host as Agent Runtime jobs, not
  generic worker containers.
- WebRTC domain provisioning is delivered as a typed `realtime.webrtc.sync` job. The Agent runs only
  the configured local sync command, never an arbitrary command from the API payload.
- WebRTC realtime duties stay capability-scoped to WebRTC edge hosts. The Agent must not deliver
  SIP/WSS, RTP/SRTP, TURN/STUN, SFU/video media, rtpengine control, or PABX exposure jobs to the
  generic Nginx HTTP edge unless a future dedicated realtime capability explicitly defines that
  contract.
- Windows cyber security uses Windows-specific capabilities and jobs. It does not receive Linux-only
  nftables/systemd jobs.
- Permanent storage credentials stay only in the API.
- Jobs use temporary authorization, such as signed URLs.
- Local files can only be read or written inside configured roots.
- Local recordings may be removed only after upload is confirmed.

See [agent.md](./agent.md) for the full design and [SKILL.md](./SKILL.md) for the technical
evolution contract.

## Host CPU, memory and disk observations

The Agent can attach `hostMetrics` to its existing authenticated heartbeat.
`[agent].host_metrics_enabled` defaults to `true`; `host_metrics_interval_ms` defaults to 60000 and
is clamped to at least 30000. Older config files use these defaults without changing the configured
`api_base`, identity or tenant.

Linux samples aggregate CPU counters from `/proc/stat` (first usage sample is null), physical
`MemTotal`/`MemAvailable`, and available blocks on `/`. Windows uses fixed CIM queries for total
CPU, visible/available physical memory and the OS system drive. This is host-level telemetry, not
container limits or an inventory of every mounted filesystem. Bytes are bytes; CPU is a percentage.
Collection failure skips that observation while keeping heartbeat/job polling active.

The API derives resource ownership from the authenticated Agent. No tenant UUID, resource UUID,
credentials, mount paths or command payload is accepted from this observation. Canonical SQL defines
seven metric keys, a minimum 30-second ingestion spacing and seven-day history with bounded cleanup.
The API exposes latest values through `GET /api/v1/monitoring/agents/:uuid/metrics` with
master/tenant read checks. Deploy SQL and API support before upgrading Agents. An older API safely
ignores the optional field; it cannot persist telemetry until upgraded.

Validation: `deno test --allow-all host-metrics_test.ts` exercises CPU deltas, reset handling, Linux
memory/filesystem parsing and local collection on Linux. Windows CIM collection needs a Windows host
for runtime validation.

Windows CIM collection has a 15-second deadline to accommodate cold provider startup. A timeout
omits that observation and leaves heartbeat active.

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
receive it only through a released `mnscloud-db` tag and the Agent reconcile, never by running
`scripts/update-schema.py` by hand. DB must precede API and Agent; the App follows after endpoint
validation. Catalog promotion never applies SQL. There is no separate persistent migration
definition.

Per-Agent active host resources (network, filesystem and Windows role resources) are capped at 256.
New resource names beyond the cap require administrator review; resources are not automatically
deleted. Ingestion is serialized on the Agent row and throttled to 30 seconds per resource. History
accepts only 1,24,168 hours, groups on read into approximately 120 buckets per series and returns at
most 2048 points for one owned resource. A seven-day filter bounds reads. Cleanup remains bounded
per resource on ingestion; disconnected resources do not trigger cleanup. A global retention worker
and persistent rollups remain future work; do not claim unlimited scale or offline-resource cleanup.

Fleet pages contain at most 25 Agents; the App requests 12 in one SQL-backed request. Latest host
observations older than three minutes are visibly stale; samples older than 15 minutes are omitted
in the fleet view. Interface sums use recent observations and may count traffic on both physical and
virtual interfaces. Network/detail history supports both directions on one scale, missing intervals
stay gaps, and a measurement table is available for accessibility. Read polling pauses in hidden
tabs, stops on component destruction and backs off after failures. No SSH or runtime jobs are sent
when opening a visualization. Raw measurements remain authoritative; displayed bucket averages are
not claimed as instantaneous values.

## Per-module database principals

Each module host connects to MariaDB with its own account (mnscloud-db `docs/db-patterns.md` →
Per-module database principals). `database.principal` jobs carry only a lease and a step:

- `create` / `revoke` (also the `legacy` retirement of a pre-principal account) run on the DB host
  (`mnscloud.database.principal.v1`, advertised when the schema-release executor and
  `/etc/mnscloud/db.env` exist) with `scripts/database-principal.py` of the applied DB release
  (immutable verified release worktree, like the Authentication principal).
- `deliver` runs on the module host (`mnscloud.module.database.credential.v1`, advertised when
  `python3` and an adapter of a supported module exist: `api` → `/opt/mnscloud/mnscloud-api`,
  `workers` → `/opt/mnscloud/mnscloud-workers`, `asterisk-realtime` →
  `/opt/mnscloud/mnscloud-asterisk`) with that checkout's `scripts/apply-database-credential.py`,
  which switches the credential, restarts the module and proves database health or restores the
  previous file.

Material arrives over the authenticated Agent channel and goes to the adapter on stdin only; adapter
output is never logged or forwarded, only fixed result codes. After a successful step the Agent
never reports a failure (that would retire an account already in use, e.g. when an API node restarts
its own API): it retries the success report and otherwise lets the lease expire so the idempotent
adapter runs again.

## Authentication installation lifecycle

The Agent remains installed/enrolled before Authentication bootstrap. Installing or removing that
module never replaces Agent identity. The DB host advertises
`mnscloud.database.authentication.principal.v1` when its schema-release executor and private DB
environment exist. It resolves the adapter from the control plane's recorded applied DB tag/schema
digest using an immutable verified release worktree, preserving the DB base checkout.
`authentication.database.principal` jobs carry identifiers/leases only; the Agent fetches material
over its authenticated channel and passes it through stdin to the fixed adapter. Sensitive stdout is
captured only for the authenticated result callback, never logged.

Installed Authentication hosts advertise `mnscloud.authentication.lifecycle.v1` and execute
`authentication.server.lifecycle` through the fixed release-owned lifecycle adapter. Rotation and
uninstall are authorized in the control plane and fenced by host leases; no payload selects a shell
command or filesystem path. The module preserves Agent configuration, identity and service.
