# MNSCloud Agent

## Overview

`mnscloud-agent` is the platform's standalone local Agent. It is not named after PABX, firewall,
Docker, or any other specific function; those behaviors are represented as capabilities and jobs.
There is a single runtime. Its effective limits come from operating system permissions,
`agent.conf`, synchronized capabilities, and API assignments.

## Windows package

Windows is a native MSI-installed service pair (`MNSCloudAgent` and `MNSCloudAgentHelper`). It is
still preview support until a signed release is verified on real hosts; see `docs/windows-agent.md`.

## Architecture

1. The installer creates the local `agent.conf`.
2. The installer creates or reuses the local `agent.uuid`.
3. The installer can consume a short-lived MNSCloud enrollment token.
4. The API validates the enrollment, creates or activates the Agent identity, and returns the
   canonical Agent UUID and runtime token directly to the installer.
5. The installer writes the service/config, restarts the local Agent service, and synchronizes
   installed capabilities with the API.
6. The Agent sends heartbeat requests to `POST /api/v1/agent/heartbeat`.
7. Heartbeat synchronizes host-declared capabilities.
8. The API returns jobs through `POST /api/v1/agent/jobs/lease` according to capabilities and
   assignments.
9. The Agent runs the job locally and reports success or failure.

## Agent journal shipping

On Linux hosts with `journalctl`, the Agent declares `mnscloud.logs.journal.ship.v1`. It polls
`GET /api/v1/agent/logs/journal-config` every 60 seconds (with small jitter) and applies a new
configuration only when its `revision` changes. The API response is the complete pull contract. Each
source contains exactly `sourceUUID`, `sourceAddress`, `nodeAddress`, `nodePort`, `caPem`,
`caFingerprint`, `minPriority`, `unitsAllow`, `unitsDeny`, `rateLimit`, and `sourceRevision`, plus
the top-level `revision`. Missing or unavailable configuration leaves journal shipping stopped.

For each configured source the Agent follows journald JSON with a persisted cursor, masks secrets,
applies the filters and token-bucket limit, then sends RFC5424 octet-counted messages over TLS. The
server CA is verified and pinned by the delivered fingerprint; the payload cannot choose arbitrary
commands, units, destinations or tenants. Journal shipping is stopped when the configuration is
empty or revoked. Shipper counters remain internal Agent diagnostics and are not part of the
heartbeat contract.

## Windows Event Log telemetry

On Windows, the Agent declares `windows.eventlog.read` when the native helper is available and polls
the helper every 60 seconds. The interval can be set with `MNSCLOUD_AGENT_EVENTLOG_INTERVAL_SECONDS`
or `eventlog_interval_seconds` in `[agent]`, bounded to 60 through 3600 seconds. The helper reads
only the bounded System and Application filters and aggregates Security failed-logon events; it
never performs full Event Log ingestion.

Bookmarks are stored in `C:\ProgramData\MNSCloud\Agent\eventlog-state.json`. A batch advances
bookmarks only after a successful API response, except HTTP 400, which drops the invalid batch and
advances so it cannot block future collection. HTTP 404, 429, 5xx, and network failures retain the
previous bookmarks for a later retry. Event message bodies are logged only at debug level.

## Windows server-role telemetry

Windows Agents collect bounded, read-only role observations at most every five minutes through the
SYSTEM helper. The collection covers IIS sites and application pools, local SQL Server instances and
databases, DHCP scopes, Hyper-V VMs, LocalMachine\\My certificates, enabled non-Microsoft scheduled
tasks, and AD DS replication failures. Each successful fresh collection is normalized into host
resources and numeric metric samples for the next heartbeat; unavailable roles are omitted and do
not interrupt ordinary host telemetry.

## Secure Enrollment

The preferred activation flow is enrollment-based. The MNSCloud API creates a single-use enrollment
token with a short TTL. The app may display an install command containing that temporary enrollment
token, but it never receives the long-lived Agent runtime token.

The installer consumes the enrollment through:

```text
POST /api/v1/agent/enroll
```

If the enrollment is valid, the API returns the runtime token only to the server-side installer.
When the enrollment was generated from an existing offline Agent, the API also returns that existing
Agent UUID; the installer writes the canonical UUID to `/var/lib/mnscloud/agent/agent.uuid`, writes
the token to `/var/lib/mnscloud/agent/agent.token`, and starts the service. Enrollment creation and
consumption are recorded as tenant and global activity logs by the API.

The generated command will look similar to this, but do not copy this example literally:

```bash
sudo bash scripts/install-agent.sh \
  --api-base https://api.example.com \
  --enrollment-token '<short-lived-enrollment-token>'
```

Operational flow:

1. Generate the enrollment in `Monitoring > Agents` in the MNSCloud App.
2. Copy the generated install command.
3. Run that command on the target server.
4. Confirm the Agent appears online in the App.

Linux install and reinstall are idempotent. After rewriting `agent.conf`, runtime files, or the
systemd unit, `install-agent.sh` must explicitly restart `mnscloud-agent` and sync capabilities with
the API. The installer may retry the capability sync for a short period after a fresh enrollment,
but it must still fail if the API keeps rejecting the stored Agent identity. Runtime installers can
re-run `install-agent.sh` after enabling local capabilities such as WebRTC, TURN/STUN, Asterisk, or
FreeSWITCH; operators must not need a separate manual restart in the normal install flow.

The MNSCloud App builds `--api-base` from the current browser origin. In production this should be
the same public origin that serves `/api/v1`. In local development, do not use a `localhost` command
on a remote server unless that server can actually reach that address.

The Agent name shown in the MNSCloud App is the canonical name stored in the enrollment record. The
installer's local label is reported separately as `installationName` and should not overwrite the
App-side Agent name.

Do not register the local UUID manually for new installs. The installer sends the UUID while
consuming the enrollment, and the API links the Agent automatically. If the enrollment targets an
existing Agent record, the API response wins and the installer replaces the local UUID with that
canonical Agent UUID.

When the installer or updater runs without a new enrollment token, it is not allowed to trust local
files alone. It must validate the existing `agent.uuid`/`agent.token` pair with:

```text
POST /api/v1/agent/heartbeat
```

If the API rejects the identity, installation or update must fail before starting the local service.
This protects deleted or deactivated Agent identities from being silently revived by a server that
still has old local state.

## Remote Updates

Remote updates are release-tag based. The control plane must never ask the Agent to update from an
implicit branch. The API queues a `runtime.update` job with a `product`, capability, and `targetRef`
such as `v1.0.6`; the Agent validates the ref format and runs only the local updater mapped to that
declared product.

Remote update support starts at Agent `1.0.6`. Hosts running an older Agent must be manually updated
once before the App can queue remote updates for them. The Agent self-updates are scheduled outside
the currently running process, while API/App runtime updates are executed synchronously by the host
Agent. Final state is confirmed by the next heartbeat or runtime validation.

The Agent derives `mnscloud.api.update` and `mnscloud.app.update` before each heartbeat from
executable local update scripts under `/opt/mnscloud/mnscloud-api` and `/opt/mnscloud/mnscloud-app`.
When either capability is active, the heartbeat also reports the installed local runtime version for
that product. The API compares this host inventory against the published release manifest before
exposing an update action in the App. A release alone is not enough to mark API/App as updateable.

On hosts with `mnscloud.webapps.update` the heartbeat also carries `webapps`: one entry per enabled
app from the read-only `scripts/status-webapps.sh --json` of `mnscloud-webapps` (app, base path,
source/ref, installed and resolved release, last sync status/time and a one-line error). The Agent
validates the fields and never sends configuration values beyond them. A `runtime.update` job for
`mnscloud-webapps` may carry `app` (and optional `appRef`) to update a single app.

## Disk guard and housekeeping

Before a Linux `runtime.update` the Agent checks the free space of the product's filesystem and
requires at least 1 GiB. When it is short, the housekeeping script of the installed release runs
first; if the space is still short, the job fails with `INSUFFICIENT_DISK` (free and required bytes)
before the updater touches the running version. After a successful update, and once a day (24 h plus
up to 2 h jitter, state in `/var/lib/mnscloud/agent/housekeeping.json`), the Agent runs
`scripts/housekeeping.sh --apply` of every installed runtime product that ships it (10 minute limit,
JSON summary lines in the job result and the Agent log); products without the script are skipped.
Retention rules belong to each product, never to the Agent. On DB hosts the same daily cycle also
expires old schema release worktrees and reconcile directories (newest 5 and 10 kept, younger than 3
days kept) without waiting for a new reconcile. Updates and housekeeping of one product never
overlap. Runtime packages (`/var/lib/mnscloud/agent/runtime-packages`) are removed after each
update. The App update fetches only its target tag (older App release tags carry a browser tarball
each), checks it out and runs the target's updater, passing the running commit in
`MNSCLOUD_APP_PREVIOUS_COMMIT` for the updater's rollback. Runtime reconcile and schema reconcile
jobs hold the same per-product lock as housekeeping.

## Database Table Maintenance

On Linux database hosts the Agent declares `mnscloud.database.table.maintenance.v1` when the
host-local migration env `/etc/mnscloud/db-migration.env` and the `mariadb` client exist. A Master
queues `database.table.maintenance` jobs through `POST /api/v1/system/database/maintenance/jobs`:

- `inspect` reports, per allowlisted table, rows, data/index size, reclaimable space (`DATA_FREE`),
  `.ibd` file size and the free disk of the MariaDB data directory.
- `optimize` rebuilds each allowlisted table online (`OPTIMIZE TABLE`, InnoDB recreate + analyze) so
  space freed by retention purges returns to the filesystem. A table is skipped when free disk is
  below 1.2x its file size; the job fails when nothing could be rebuilt.

Only the fixed table allowlist in `database-maintenance.ts` can be touched; the job payload can only
narrow it. The credential is read on the host and passed to `mariadb` through the child environment,
never argv, logs or job results. An expired lease fails the job; rebuilds are never retried
automatically.

## Runtime Configuration Reconcile

The Agent declares `mnscloud.runtime.reconcile.v1` on Linux when `python3` exists and at least one
registered module (`runtime-reconcile.ts`) is installed:

| Product                                                                                         | Resource                                                                                                                                    | Env file                            |
| ----------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------- |
| `mnscloud-api`                                                                                  | `api.access_gateways` (access gateway edge sources, denylist, DEV lab targets, OpenVault address), `api.process_role` (`MNSCLOUD_API_ROLE`) | `/etc/mnscloud/api.env`             |
| `mnscloud-db`                                                                                   | `mariadb.server`                                                                                                                            | `/etc/mnscloud/db-migration.env`    |
| `mnscloud-workers`                                                                              | `workers.handlers`                                                                                                                          | `/etc/mnscloud/workers.env`         |
| `mnscloud-webapps`                                                                              | `webapps.apps` (enabled apps), `webapps.listener` (listen address and allowed clients)                                                      | `/etc/mnscloud/webapps/webapps.env` |
| `mnscloud-nginx`                                                                                | `nginx.webapps` (published webapps paths), `nginx.access_gateways` (private access gateway relays and pinned certificates)                  | `/etc/mnscloud/nginx.env`           |
| A Master queues `runtime.reconcile` jobs                                                        |                                                                                                                                             |                                     |
| through `POST /api/v1/system/runtime/reconcile-jobs` with a product, an explicit module release |                                                                                                                                             |                                     |
| tag, a logical resource (for example `mariadb.server`) and a stage:                             |                                                                                                                                             |                                     |

- `inspect` reports managed values, the last applied baseline and the running values;
- `plan` runs a three-way comparison and records a plan digest (`blocked` on conflicts unless the
  `adopt-desired` resolution is given);
- `apply` is accepted only with the digest of a successful unblocked plan; the adapter re-checks the
  file, writes atomically, restarts once, verifies live values and rolls back on failure.

The Agent prepares a clean detached checkout of the exact module tag from the canonical origin and
runs the module-owned adapter (`scripts/reconcile-runtime-config.py`) with discrete arguments. The
job never supplies paths or commands; the release owns files, fields, validators and services. Only
non-secret fields are managed. The completion acknowledgement is retried because an apply may
restart the database behind the API. An expired lease fails the job; applies are never retried
automatically. See `docs/agent-managed-reconciliation.md` in the workspace and
`docs/runtime-reconcile.md` in mnscloud-db.

Nginx edge jobs re-read `/etc/mnscloud/nginx.env` before rendering a ThemeDomain. When that env
declares `MNSCLOUD_ENABLE_WEBAPPS_PROXY`, it is authoritative: ThemeDomains publish exactly the edge
webapps paths (the agent.conf `webapps_paths` list applies only to hosts without the flag). After a
successful `nginx.webapps` apply the Agent re-renders every existing ThemeDomain server block (one
`nginx -t`, all files restored on failure) and lists them as `themeDomains` in the job result, so a
published or unpublished path takes effect on every domain without an API call.

## Local Uninstall

Agent lifecycle scripts are intentionally symmetric:

- `scripts/install-agent.sh`
- `scripts/validate-agent.sh`
- `scripts/update-agent.sh`
- `scripts/uninstall-agent.sh`

Windows uses the same lifecycle naming with PowerShell scripts:

- `scripts/install-agent-windows.ps1`
- `scripts/update-agent-windows.ps1`
- `scripts/uninstall-agent-windows.ps1`

The Linux uninstaller removes the local systemd service, runtime files, configuration, state, and
logs:

```text
/etc/systemd/system/mnscloud-agent.service
/opt/mnscloud/agent
/etc/mnscloud/agent
/var/lib/mnscloud/agent
/var/log/mnscloud/agent
```

The repository checkout is preserved by default so an operator can reinstall or inspect scripts
after cleanup. Passing `--remove-repository` also removes `/opt/mnscloud/mnscloud-agent`.

The Windows uninstaller removes the `MNSCloudAgent` service, `C:\Program Files\MNSCloud\Agent`, and
`C:\ProgramData\MNSCloud\Agent`, including the local UUID and runtime token.

Local uninstall does not delete the Agent record in the MNSCloud API. Operators must delete or
deactivate that record in the App when the identity should no longer be used.

`scripts/validate-agent.sh` is the shared prerequisite contract for managed runtime installers.
Installers must call it instead of embedding their own checks when they require the Agent to be
installed, enrolled, active, or capable of a typed job such as `realtime.webrtc.edge` or
`voip.sbc.runtime`. The validator checks local systemd state, Agent identity files, installed
runtime support, optional capabilities, and optional API heartbeat validation.

## Configuration

Canonical Linux local file:

```text
/etc/mnscloud/agent/agent.conf
```

Canonical Windows local file:

```text
C:\ProgramData\MNSCloud\Agent\agent.conf
```

Linux format:

```ini
[agent]
name = server-01-local-label
hostname = server-01.local
api_base = https://api.example.com
poll_interval_ms = 15000
job_wait_seconds = 20
heartbeat_interval_ms = 60000
cyber_security_sync_interval_ms = 60000

[identity]
agent_uuid_file = /var/lib/mnscloud/agent/agent.uuid
agent_token_file = /var/lib/mnscloud/agent/agent.token

[capabilities]
linux.status = true
linux.package.install = true
linux.service.manage = true
linux.file.manage = true
mnscloud.agent.update = true
mnscloud.api.update = false
mnscloud.app.update = false
security.nftables.manage = true
security.crowdsec.manage = true
security.logs.read = true
voip.asterisk.manage = false
voip.freeswitch.manage = false
realtime.webrtc.manage = false
realtime.turn.manage = false
realtime.media.manage = false
docker.manage = false
shell.exec = false

[recordings]
roots = /var/lib/freeswitch/recordings,/var/spool/asterisk/monitor
mounts =
delete_after_upload = true

[media_files]
roots = /var/lib/mnscloud/files
mounts =

[nginx.edge]
config_dir = /etc/nginx/mnscloud/theme-domains
acme_root = /var/www/certbot
ssl_live_dir = /etc/letsencrypt/live
ssl_archive_dir = /etc/letsencrypt/archive
ssl_renewal_dir = /etc/letsencrypt/renewal
app_upstream = $app_upstream
api_upstream = $api_upstream
webapps_enabled = false
webapps_upstream = $webapps_upstream
webapps_paths = /phoneweb/,/pulse/,/customer-portal/,/pos/,/conversations-app/
test_command = nginx -t
reload_command = systemctl reload nginx

[certbot]
command = certbot
default_email =

# On Nginx edge hosts, ThemeDomain rendering also reads /etc/mnscloud/nginx.env.
# If MNSCLOUD_ENABLE_WEBAPPS_PROXY=true is configured there, generated
# ThemeDomain HTTP/HTTPS server blocks include the WebApps locations even when
# older agent config files still contain webapps_enabled = false. Paths set
# there (MNSCLOUD_PHONEWEB_PATH, MNSCLOUD_PULSE_PATH,
# MNSCLOUD_CUSTOMER_PORTAL_PATH, MNSCLOUD_POS_PATH, MNSCLOUD_CONVERSATIONS_APP_PATH, MNSCLOUD_WEBAPPS_PATHS) are always added to
# webapps_paths, so every ThemeDomain gets the same webapps locations as the
# edge template and /phoneweb/, /pulse/, /customer-portal/, /pos/ and /conversations-app/ never fall
# through to the main Angular app.
#
# ThemeDomain frontend CSP must keep Flutter Web runtime support for WebApps:
# WebAssembly evaluation and CanvasKit loaded from https://www.gstatic.com are
# required by current PhoneWeb/Pulse builds. Keep this explicit instead of
# opening script-src broadly.

[realtime.webrtc.edge]
sync_command = /opt/mnscloud/kamailio-webrtc/scripts/update-kamailio-webrtc.sh

[voip.sbc.runtime]
sync_command = /opt/mnscloud/mnscloud-opensips-sbc/scripts/sync-and-reload-opensips-sbc.sh
node_uuid_file = /etc/mnscloud/sbc/node.uuid
runtime_config_file = /etc/mnscloud/sbc/runtime/config.json

[voip.freeswitch.runtime]
sync_command = /opt/mnscloud/mnscloud-freeswitch/scripts/sync-freeswitch-runtime.sh

[voip.softswitch.runtime]
sync_command = /opt/mnscloud/mnscloud-kamailio-softswitch/scripts/sync-kamailio-softswitch-runtime.sh
node_uuid_file = /etc/mnscloud/softswitch/node.uuid
runtime_config_file = /etc/mnscloud/softswitch/runtime/registrations.json

[turn_edge]
sync_command = /opt/mnscloud/turn/scripts/update-turn.sh

[realtime_media_edge]
sync_command = /opt/mnscloud/media/scripts/update-media.sh

[commands]
asterisk_cli = asterisk
freeswitch_cli = fs_cli
asterisk_ami_host = 127.0.0.1
asterisk_ami_port = 5038
asterisk_ami_username =
asterisk_ami_secret =
freeswitch_esl_host = 127.0.0.1
freeswitch_esl_port = 8021
freeswitch_esl_password =
timeout_ms = 15000
```

Job lease long-poll: the job lane sends `waitSeconds` (`job_wait_seconds`, default 20, `0` disables,
capped at 20 and 10 s under `request_timeout_ms`) to `POST /agent/jobs/lease`. With nothing to lease
the API keeps the request open, probes every 2 s, and leases as soon as on-demand runtime work
(PABX, SBC or Softswitch command jobs, such as a runtime status asked in the App) is queued, so it
starts within about 2 s instead of waiting up to `poll_interval_ms`. When the API echoes
`waitSeconds > 0` the next lease follows after 1 s; an API without long-poll answers at once and the
lane keeps `poll_interval_ms`.

Windows support is a preview. Install, update, and uninstall scripts exist, and the service wrapper
is a native MSI service pair. Verified on real hosts with Agent 1.0.234 or newer: Windows Server
2022 and 2025 (WN program, 2026-12), Windows 10 Pro 22H2 (build 19045), and Windows 11 Pro 26H2
(build 26300). Windows 10 Pro and Windows 11 Pro verification was completed 2026-12-19. Verification
covered install, telemetry, Event Log, default rules, Cyber inventory/posture/Defender/Windows
Update simulation, CrowdSec with the Windows Firewall bouncer, and self-update; Windows 11 also used
Smart App Control off or in evaluation mode. Windows Server 2019 and Windows 10/11 Enterprise are
listed but not yet verified.

Windows hosts use these implemented capabilities:

```ini
[capabilities]
windows.package.install = true
windows.service.manage = true
mnscloud.agent.update = true
security.crowdsec.manage = true
security.windows.firewall.manage = true
security.windows.defender.manage = false
shell.exec = false
```

Do not use `.env` for the Agent. Identity and state live under `/var/lib/mnscloud/agent` on Linux
and `C:\ProgramData\MNSCloud\Agent` on Windows.

## Database

Canonical model:

- `MonitoringAgent`: identity, token, hostname, version, status, heartbeat, and tenant.
- `MonitoringAgentCapability`: capabilities declared by the Agent, such as `linux.status`,
  `security.crowdsec.manage`, and `voip.asterisk.manage`.
- `MonitoringAgentAssignment`: resources assigned to the Agent, such as `voip.pabx.server` or future
  cyber security resources.

Do not add type, mode, privilege, or resource columns directly to `MonitoringAgent`. Relationships
must stay capability-based and assignment-based.

## Supported Systems

Supported Linux systems:

- Debian 12/13
- Ubuntu 22.04/24.04 LTS
- RHEL 9/10
- Rocky Linux 9/10
- AlmaLinux 9/10

Supported Windows systems:

- Windows Server 2022/2025 (verified on real hosts in the WN program, 2026-12)
- Windows 10 Pro 22H2 (build 19045; verified 2026-12-19)
- Windows 11 Pro 26H2 (build 26300; verified 2026-12-19 with Smart App Control off or in evaluation
  mode)
- Windows Server 2019 and Windows 10/11 Enterprise (listed, not yet verified)

Other Linux distributions or Windows editions are experimental. They may work when the required
runtime tools are available, but they are not guaranteed to be 100% compatible.

## API

Canonical endpoints:

- `POST /api/v1/agent/heartbeat`
- `POST /api/v1/agent/jobs/lease`
- `POST /api/v1/agent/jobs/:uuid/progress`
- `POST /api/v1/agent/jobs/:uuid/complete`
- `POST /api/v1/agent/jobs/:uuid/fail`

Canonical headers:

- `Authorization: Bearer <token>`
- `X-MNSCloud-Agent-UUID: <uuid>`

Do not create technology-specific Agent endpoints. PABX, cyber security, and future functions must
use the same lease/progress/complete/fail flow with `jobType` and typed payloads.

## Language Policy

All public Agent repository content must be written in English: documentation, installer messages,
code comments, examples, commit-facing text, and user-facing runtime output. Keep Portuguese only in
external discussions, not inside this repository.

## Capabilities

Capabilities are stable, granular names. Examples:

- `linux.status`
- `linux.package.install`
- `linux.service.manage`
- `linux.file.manage`
- `mnscloud.agent.update`
- `mnscloud.api.update`
- `mnscloud.app.update`
- `security.nftables.manage`
- `security.crowdsec.manage`
- `security.logs.read`
- `nginx-edge.manage`
- `certbot.manage`
- `voip.asterisk.manage`
- `voip.freeswitch.manage`
- `docker.manage`
- `shell.exec`
- `windows.package.install`
- `windows.service.manage`
- `mnscloud.agent.update`
- `security.crowdsec.manage`
- `security.windows.firewall.manage`
- `security.windows.defender.manage`

The Agent declares capabilities in heartbeat requests. The API uses capabilities together with
assignments to decide which jobs may be delivered.

## PABX

For PABX, the assignment remains `voip.pabx.server`, but the capability is engine-specific:

- Asterisk: `voip.asterisk.manage`
- FreeSWITCH: `voip.freeswitch.manage`

With a compatible assignment and capability, the Agent can:

- sync recording uploads;
- remove local recordings after confirmed upload;
- sync offline media files;
- report SIP extension presence (FreeSWITCH and Asterisk) on the heartbeat for the extension list,
  dashboard and runtime status;
- report sanitized Softswitch runtime inventory from Kamailio hosts for the API to store in the
  central Monitoring resource inventory, including engine version, OS distribution, kernel,
  architecture, systemd service state, and UAC RPC method availability;
- run typed local commands allowed by jobs;
- use local AMI/ESL when configured, or local CLI as fallback.

Extension presence is read once per heartbeat, never per page view: FreeSWITCH with
`fs_cli -x "show registrations as json"`, Asterisk with `asterisk -rx "pjsip show contacts"` (the
AOR `<extension>@<domain>` identifies the extension; the contact URI only gives the device address).
`show registrations` has no SIP User-Agent, so the FreeSWITCH read adds
`fs_cli -x "sofia xmlstatus profile <profile> reg"` for each profile in the registration URLs and
fills `userAgent` (the phone or softphone) by user, realm and network IP
(`pabx-freeswitch-user-agent.ts`); a failed read only leaves the User-Agent empty. The extension
runtime diagnostic returns the same `userAgent` per extension. It is sent as `pabxPresence`
(`pabx-presence.ts`): `engines` lists only the engines read successfully, so a failed read never
turns extensions offline; `registrations` and `removed` carry only the changes since the last report
the API applied, and a complete report (`full: true`) goes on start, every 10 minutes, after a
failed or rejected heartbeat and when the API answers `needsFull`. The API owns matching to tenant
extensions and the online/offline/never state; the Agent only reports what the local runtime
exposes.

Between heartbeats, engine events bring the change within seconds (`pabx-events.ts`): Asterisk AMI
`ContactStatus` (class `system`, the `mnscloud` account of `/etc/asterisk/manager.conf`) and
FreeSWITCH ESL `sofia::register|unregister|expire` (password from `freeswitch_esl_password`,
`/etc/mnscloud/pabx/freeswitch-esl.secret` or `event_socket.conf.xml`). For AMI the local
`manager.conf` wins (it is what Asterisk enforces); `asterisk_ami_*` is used only without it. A
refused AMI login logs the AMI `Message`, never the secret. An event is only a wake signal: the
Agent reads the engine (at most once every 5 s, coalesced) and posts the changes to
`POST /agent/pabx/presence`; lost events are covered by the heartbeat. The connection retries with
backoff and logs one line per new problem.

## Cyber Security

Cyber security uses the same runtime. Jobs such as nftables and CrowdSec installation/configuration
must require explicit capabilities (`security.nftables.manage`, `security.crowdsec.manage`) and
suitable assignments.

Implemented cyber security jobs:

- `cyber.security.status`: reports nftables, CrowdSec, firewall bouncer, OS, kernel, and server
  network status.
- `cyber.security.install`: installs and enables `nftables`, `crowdsec`, and the CrowdSec firewall
  bouncer on supported Linux systems. Debian uses the nftables bouncer package when available;
  RHEL-compatible systems use the official RPM bouncer package. It also installs the default
  CrowdSec collections `crowdsecurity/linux` and `crowdsecurity/sshd`, unless a job payload supplies
  a different `collections` array. The Linux installer configures the CrowdSec Local API on
  `127.0.0.1:7422`, updates local API credentials, and points the firewall bouncer to the same
  loopback endpoint to avoid conflicts with application services that already use port `8080`.
- `cyber.security.profile.apply`: installs the selected CrowdSec collections, writes
  MNSCloud-managed log acquisition, validates local policy artifacts with `crowdsec -t`, and reloads
  CrowdSec. The Linux agent translates profile `mode` and `level` into local CrowdSec policy files
  instead of editing Hub content directly:
  - `mode=monitor` writes a selected-service profile with no decisions and `on_success: break`.
  - `mode=enforce` writes a selected-service ban profile using `defaultDecisionDuration`.
  - `level=strict` writes additional MNSCloud scenarios for Asterisk and FreeSWITCH slow SIP
    enumeration/bruteforce detection.
  - `basic`, `balanced`, and unsupported services rely on the official CrowdSec Hub collections
    without extra local scenarios.

The Linux install job is intentionally conservative. It does not flush existing firewall rules, does
not open inbound ports, and configures the CrowdSec firewall bouncer using a local bouncer API key.

Windows cyber security uses CrowdSec for Windows and the CrowdSec Windows Firewall remediation
component. Windows jobs must require Windows capabilities such as `windows.package.install`,
`windows.service.manage`, `security.crowdsec.manage`, and `security.windows.firewall.manage`.

Implemented Windows cyber security behavior:

- `cyber.security.status`: reports Windows Firewall, CrowdSec service, CrowdSec Windows Firewall
  bouncer, OS, host IP, alerts, and decisions.
- `cyber.security.install`: downloads the pinned official CrowdSec 1.8.3 MSI, Windows Firewall
  bouncer 0.0.6 MSI, and .NET Runtime 10.0.16 win-x64 installer when needed, verifies hashes and
  sizes, enables Windows Firewall profiles, starts CrowdSec services, and installs the
  `crowdsecurity/windows` collection by default. Chocolatey is not used.

The pinned SHA-256 values are `decc7a065720934de3c27ae795b52cfe055ba37a637892d8f07a799284c5e374` for
CrowdSec and `7e5696a6d6d1ec1e33ed953b809792f5d46ea0785a8ea8cb04afccc36fbcb3cd` for the bouncer. The
.NET installer uses SHA-512
`dd733763df4cbcf638d7ab5abc36f401823b0e7d00d29debaab2317955b3e1c80eec85cf8cad40924212c104908dfaaa2b7c714615985180aaca6d6c791d7890`.

- `cyber.security.profile.apply`: installs configured CrowdSec collections and restarts CrowdSec
  services.

Before enabling firewall protection, the Agent snapshots profile states and creates missing inbound
allow rules only for listening RDP, WinRM, and SSH management ports in the `MNSCloud management`
group. It probes the API within 120 seconds after the change; a failed probe restores the snapshot,
stops the bouncer, and reports `rolled_back`.

Reference:

- CrowdSec Linux installation: <https://docs.crowdsec.net/u/getting_started/installation/linux/>
- CrowdSec Windows installation: <https://docs.crowdsec.net/u/getting_started/installation/windows>
- CrowdSec Windows Firewall remediation component:
  <https://docs.crowdsec.net/u/bouncers/windows_firewall/>

Long-running cyber security jobs report progress before and after each major step so the platform
can display the current stage, percentage, and failure details without requiring direct database
access.

Security inventory (Essential profile): the heartbeat always sends
`securityInventory: {supported, hash, collectedAt}`; when the answer says `enabled`, the Agent
collects a read-only inventory in its own lane (24 h + jitter, package database changes, resource
capped by `mnscloud-security.slice`) and sends it to `POST /api/v1/agent/inventory` only when the
answer says `needsFull`. Contract, limits and verification:
[docs/security-inventory.md](docs/security-inventory.md).

## Nginx Edge And Certbot

The Agent can manage public edge Nginx configuration and certificates when it is installed on the
Nginx edge host and declares these capabilities:

- `nginx-edge.manage`
- `certbot.manage`

The edge host keeps certificate private keys local under `/etc/letsencrypt`. Nginx reads
certificates directly from local files; certificates are not copied through the API or shared with
other modules.

Theme domain provisioning uses this Agent path as the primary production model: the API creates
`NginxEdgeAgentJob` and `CertbotAgentJob` records, the edge agent leases them with outbound API
polling, performs the local Nginx/Certbot operation, and reports completion back to the API.

Implemented Nginx edge commands:

- `nginx.edge.domain.activate`: writes or refreshes the domain Nginx config.
- `nginx.edge.domain.remove`: removes the domain config and local certificate files.
- `nginx.edge.domain.inspect`: reports whether config and certificate files exist.
- `nginx.edge.config.test`: runs the configured Nginx config test command.
- `nginx.edge.reload`: runs the configured Nginx reload command.

Implemented Certbot commands:

- `certbot.certificate.issue`: creates the HTTP challenge config, issues a certificate with webroot
  validation using the job payload `email`, then refreshes the HTTPS config.
- `certbot.certificates.renew`: renews existing certificates and reloads Nginx through the
  configured deploy hook.
- `certbot.certificate.inspect`: reports local certificate paths for a domain.

For HTTP-01 validation, the Nginx edge host must serve `/.well-known/acme-challenge/` from the
configured `acme_root`, normally `/var/www/certbot`.

## Website Edge And Site Jobs

Hosted tenant websites (Website module) use three platform-only contracts:

- Certbot command `website.edge.ensure` `{base, email}` (platform edge Agent, `nginx-edge.manage` +
  `certbot.manage`): keeps the wildcard `*.<base>` certificate (`wildcard.<base>`, Let's Encrypt
  DNS-01, `--no-autorenew`, renewed by this command within 30 days) and writes
  `[nginx.edge].website_dir/<base>.conf` (default `/etc/nginx/mnscloud/website`): port 80 ACME and
  redirect, 443 `server_name *.<base>`, `/api/` to the API and `/` to webapps with the original
  Host. The certbot hooks in `/var/lib/mnscloud/agent/website-acme/` only exchange files with the
  Agent process; the Agent publishes the challenge (`/agent/website/acme-challenges`), waits for
  `published` and the TXT on every authoritative nameserver, releases it on cleanup and reports
  `/agent/website/edge-certificates`.
- Job type `website.site` (capability `mnscloud.webapps.site.v1`, present when
  `/opt/mnscloud/mnscloud-webapps/scripts/site-install.sh` is executable): `install` downloads the
  https snapshot (100 MB cap, Agent bearer only for the API's own origin) or, for `snapshot` (S1c,
  rendered by the API), `<api_base>/api/v1/agent/website/snapshots/<id>`, verifies its SHA-256 and
  runs `site-install.sh`; `remove` runs `site-remove.sh`.
- Nginx edge command `website.edge.domains` `{domains}` (platform edge Agent): the tenant
  ThemeDomains that serve a published site. The list is stored in
  `[nginx.edge].website_dir/site-domains.json` and every ThemeDomain vhost is re-rendered (one
  `nginx -t`; a failure restores the list and the files): a listed domain sends `/` to webapps
  (original Host, webapp security headers) instead of the App; `/api/` and the webapps paths are
  unchanged. `nginx.edge.domain.activate` of a listed domain whose certificate arrives later renders
  it in site mode directly. An unchanged list is a no-op. Optional `rootDomains` (WF1, the
  platform's institutional website domain) are stored in the same file and render in website mode:
  `/` goes to the webapps root app with the `website` security headers (own scripts, never framed,
  HSTS). A domain in both lists stays in site mode.

## WebRTC Edge Jobs

WebRTC edge provisioning uses a dedicated job contract instead of the generic Nginx edge domain
commands.

- Capability: `realtime.webrtc.manage`
- Job type: `realtime.webrtc.edge`
- Command: `realtime.webrtc.sync`
- Local command: `[realtime.webrtc.edge].sync_command`

The Agent derives API/App update capabilities, realtime runtime capabilities, and
Asterisk/FreeSWITCH management capabilities from the matching local command being present and
executable. This check runs on startup and before each heartbeat/job polling loop, so a host that
installs or removes a runtime publishes its current capability without relying on stale static
config.

The API assigns or auto-discovers the Agent for a `realtime.webrtc.server`, queues a
`RealtimeWebRtcAgentJob`, and the Agent executes only the configured sync command. The sync command
is expected to be the runtime script from `mnscloud-kamailio-webrtc`, which fetches the edge config
from the API, renders Nginx/Kamailio files, validates both services, and reloads them locally.

For SBC, the Agent reports the local `node_uuid_file` value and whether the local
`runtime_config_file` exists when the `voip.sbc.manage` capability is active. The API uses that node
UUID to bind the Agent to the canonical `voip.sbc.server` assignment and queues the initial
`voip.sbc.runtime` job when the assignment is new or local runtime config is missing.

WebRTC jobs are not Nginx edge jobs. The generic `nginx-edge.manage` capability owns
App/API/theme-domain HTTP edge work only. SIP/WSS, RTP/SRTP, TURN/STUN, SFU/video media, rtpengine
control, and PABX exposure must use WebRTC/media-specific capabilities and dedicated realtime
modules.

TURN/STUN hosts expose `realtime.turn.manage` when `[turn_edge].sync_command` points to an
executable `mnscloud-turn` runtime script. TURN jobs must stay typed and API/DB-owned before the
Agent executes local runtime sync.

Dedicated RTP/media hosts expose `realtime.media.manage` when `[realtime_media_edge].sync_command`
points to an executable `mnscloud-media` runtime script. Media jobs must stay typed and API/DB-owned
before the Agent executes local rtpengine runtime sync.

## Host observations

Optional `hostMetrics` in `/agent/heartbeat` carries CPU usage, physical RAM and system-filesystem
capacity/availability. See README for units, Linux/Windows semantics, null first CPU sample,
configuration and deployment order. The same master/tenant identity and browser-origin enrollment
contract applies; do not replace the Agent API domain with a fleet-wide infrastructure domain.

## Resident resource budget and validation

The Agent keeps its existing capabilities and wire contract. Heartbeat/telemetry and job polling run
in separate serial lanes: a long job does not block periodic host observations, and jobs are not
leased concurrently by multiple local pollers. Heartbeat calls share one in-flight request. Failed
lanes use bounded exponential backoff with jitter; mutating job operations are not automatically
replayed by the HTTP helper. The API still owns leases, authorization and retry decisions.

Subprocess output uses reusable 8 KiB BYOB buffers and is limited to 4 MiB per pipe. Both streams
drain concurrently. Overflow fails the command and terminates its process group on Linux; timeout
returns status 124. Windows retains direct-child termination behavior. Output is never silently
truncated into a successful result. Inventory probes use the same bounded command helper.
Capabilities and runtime versions refresh at most every five minutes; a completed runtime update
invalidates the version cache immediately.

HTTP deadlines cover response bodies as well as headers. Control-plane JSON responses are capped at
4 MiB before decoding. File transfers stream through a byte budget, close handles/bodies on error,
and never load the entire file into memory. Downloads use a sibling temporary file and rename only
after a successful transfer. Upload failure preserves the local file; configured deletion still
requires successful job completion. Signed upload authorization and existing path policies remain
unchanged. Uploads use a lazily loaded HTTP(S) transport to preserve Content-Length for signed
object storage; TLS verification remains enabled and redirects are not replayed.

The `[agent]` configuration supports these settings, preserved by both installers:

| Key                   | Default    | Accepted range  |
| --------------------- | ---------- | --------------- |
| `request_timeout_ms`  | 30000      | 1000–120000 ms  |
| `transfer_timeout_ms` | 900000     | 1000–3600000 ms |
| `transfer_max_bytes`  | 1073741824 | 1 byte–16 GiB   |

Values outside those ranges are clamped. Operators with larger legitimate transfers must review the
configured budget before scheduling them. Linux starts Deno directly, without a persistent
`deno task` wrapper. Both installers distribute every imported runtime module. No shared Deno
upgrade/downgrade is part of this resource change.

Every five minutes the Agent emits a numeric `Agent resource usage.` observation: `rssBytes`,
`heapUsedBytes`, `heapTotalBytes`, `externalBytes`, `jobPolling` and `uptimeSeconds`. `jobPolling`
covers leasing and execution, not a job-count metric. No credentials or file contents are included.
These are local diagnostic observations, not new persisted API/SQL metrics. Resident memory and
installer/child-process peaks must be assessed separately using operating-system cgroup/process
measurements.

Development acceptance requires 24–72 hours after warmup with regular samples, no unexplained
sustained RSS/PSS growth, no OOM, stable heartbeat, and successful transfer/timeout/update/rollback
tests. Use a provisional basic-load resident RSS P95 budget of 150 MiB as an engineering target, not
a universal `MemoryMax` value. Record version, uptime, jobs and available host memory with each
sample. A restart resets the observation baseline; do not count that as memory recovery by the fix.

Calibrate service/job memory ceilings only after the observation window. An arbitrary hard cap can
kill an installer or cause restart loops. Independent scheduler lanes do not create separate OS
memory cgroups; per-job OS containment remains a subsequent lifecycle change requiring measured job
peaks. If the optimized implementation fails the agreed budget, benchmark a native Go collector
against the same workload before migration. Production promotion remains a separate operator
decision after development acceptance. Do not use periodic restarts or forced GC as the acceptance
mechanism.

## Database schema release checkout

A leased `database.schema.reconcile` job with an explicit `dbReleaseTag` selects a detached worktree
of the canonical `manaoscloud/mnscloud-db` origin. Tags must be `vX.Y.Z`; moved tags, dirty release
worktrees and schema digest mismatches fail closed before any schema script executes. The existing
installation checkout is preserved. Inspect, plan, apply and verify use the same approved release
source. Schema convergence remains the specialized schema capability, never generic
`runtime.update`. Completion still requires the API-recorded applied revision. An omitted tag
retains the installed-checkout contract for existing jobs.

After a successful job the Agent bounds the DB host disk (best effort, never fails the job): release
worktrees beyond the newest 5 and `/var/backups/schema-reconcile-*` work directories (plans,
results, pre-apply dumps) beyond the newest 10 are removed once older than 3 days. The current job's
release worktree and plan directory are always kept, so a plan/apply pair and recent rollback dumps
survive; worktrees go through `git worktree remove` and `prune`.

The shared Linux/Windows runtime package includes `schema-release.ts`; execution is Linux DB hosts
only. Validate with `deno test --allow-all schema-release_test.ts` and
`python3 scripts/test-runtime-package.py`. Install/update and Agent rollback continue through the
existing tagged lifecycle; rolling back Agent code does not roll back an applied database schema.
Release worktrees are retained for reviewed plans and diagnostics, without storing migration
credentials in them.

### Workers handler reconciliation

The `runtime.reconcile` registry also supports `mnscloud-workers` / `workers.handlers`. The fixed
module adapter and `/etc/mnscloud/workers.env` are selected locally; payloads cannot supply paths or
commands. The control plane authorizes a single DNS or storage additive plan and apply digest. An
installed Workers checkout and env advertise the capability after Agent update. Use an exact Workers
release that supplies the adapter; that adapter owns activation, health verification and rollback.
Runtime update and configuration reconcile remain separate recorded jobs.

## Fenced PABX reconciliation

`voip.pabx.reconcile.v2` declares the renewable PABX lease protocol. Mutating jobs require a
`leaseToken`; progress renews it every 30 seconds, and complete/fail must return that exact token.
The API rejects reports from an expired/replaced execution. FreeSWITCH mutations use the module's
fixed reconciler and its fresh API-authorized retirement inventory. Do not interpret `UNREGED` as a
carrier removal acknowledgement: FreeSWITCH 1.11.3 goes to local `DOWN` on unregister. Local removal
is reported separately from unconfirmed remote removal. Configuration convergence and outbound
registration are separate observations; registration is polled after activation. The engine
maintains SIP refresh/retry; unrelated jobs never force a registered gateway to restart. A lost
completion response is retried without repeating the mutation. An interrupted attempt resumes
through the module journal and current desired state, not an obsolete shell payload. Deploy DB, API,
FreeSWITCH module, then Agent. Older Agents cannot lease PABX mutations after the DB protocol
update. Other typed jobs retain their existing contracts. Validate `pabx-state_test.ts` and the
FreeSWITCH module behavioral suite, then verify registration and renewal in DEV.

Runtime update diagnostics retain bounded failure highlights and the output tail so verbose setup or
rollback cannot hide the failing step.

### Private storage transfer proxy

Generated HTTP and HTTPS ThemeDomain hosts include the Nginx product's `proxy-storage-transfer.conf`
snippet for `/api/v1/hosting/storage/transfers/`. Install the matching Nginx release before this
Agent release: the snippet owns streaming, upload size, idle timeouts, retry prevention and
capability-safe logging. The API remains responsible for authorization and financial policy. Agent
domain reconciliation validates the resulting Nginx configuration before reload.

## Historical SSH log queries

The Linux diagnostic account supports filtered historical file/journal pages through diagnostics 4.3
`log-query`. Sources stay allowlisted, secrets are masked before matching, and explicit cursors
replace tail-only truncation. See
[the diagnostic contract](docs/ssh-diagnostics.md#historical-queries-diagnostics-43) for timezones,
rotations, budgets and incomplete-result statuses. This short-lived collector does not change the
resident Agent, its API capabilities, or the Windows service. Install/update and rollback use the
existing diagnostic lifecycle.

Diagnostics 4.4 adds `audio-stat` for the existence, size and modification time of one known
recording or PABX media file under fixed roots. It never returns audio or paths, and unsafe files
are distinct from missing files. See the audio metadata contract in `docs/ssh-diagnostics.md`. The
resident Agent, recording settings and file transfer behavior are unchanged.

## Private Filesystem transfers

Linux declares `mnscloud.filesystem.transfer.v1` only with the installed Python helper. The
`filesystem.transfer` job is delivered by the control plane with a fenced lease, expiry, fixed
source, relative audio path and optional single byte range. The helper accepts at most 16 KiB on
stdin, opens every path component without following symlinks, rejects hard links and non-regular
files, and streams at most 1 GiB in 64 KiB chunks. The process deadline is 180 seconds; the resident
supervisor terminates it after 185. Permanent credentials are passed only on stdin, never command
arguments or files.

Reads POST to the configured HTTPS API origin at the transfer's fixed `/source` path, with Agent
authentication and the exact lease. Redirects are not followed. The source file is never deleted
after a read. Inspect/delete are restricted to canonical API media and require an exact SHA-256;
they return metadata only. Deletion walks pinned parent descriptors and checks the opened file
identity before unlinking.

The API owns actor, tenant, commercial/resource authorization, immutable file owner, quotas and
transfer lifecycle. The helper does not accept a caller-selected URL, root, command or shell.
Windows does not advertise this Linux-only capability. Installers publish only the non-secret
canonical Agent UUID at `/etc/mnscloud/runtime-agent.uuid` for co-located runtime ownership
registration; Agent tokens remain private.

Agent-rendered domains use the edge Filesystem transfer snippet and rendezvous upstream. Deploy the
companion Nginx release before this Agent release. Follow the resident DEV soak requirements before
PROD; unit tests alone are not the soak.

## VoIP aggregate load observations

When host metrics are collected, PABX-capable Agents also report bounded aggregate `voipLoad`
observations. FreeSWITCH uses fixed `show calls count` and `status` queries; Asterisk uses
`core show channels count`. Calls, channels and FreeSWITCH sessions per second remain distinct
fields. Asterisk call arrival rate is unavailable. Missing, malformed and failed observations remain
unknown, never zero. These observations carry no subscriber identifiers, establish no configuration
readiness and do not authorize placement or prove failover. API resolves membership from
authenticated Agent assignments.

The optional `channelStartsPeakPerSecond` is the maximum number of channel-creation events in any
completed one-second bucket over the last 60 seconds. It uses AMI `Newchannel` (CALL permission
without event filters) or ESL `CHANNEL_CREATE` on the existing authenticated event connection. It
counts channel legs, not offered SIP calls. Capacity and reservation rate budgets must use the same
channel-start unit. The bounded window requires 61 seconds of uninterrupted subscription and a fixed
ping acknowledgement no older than 15 seconds. Missing permissions, warmup, disconnect, stale
acknowledgement or parser limits yield null, never a synthetic zero. Fixed keepalives run every ten
seconds; frames and buckets have hard bounds. No event identifiers or raw event bodies are sent to
the API or logged.

## PABX audio uploads

The media upload route allows a 51 MiB multipart request (50 MiB audio plus framing). It streams the
body with a 180-second idle timeout and never retries a POST on another upstream. All other routes
retain their existing body limits. The API enforces the file limit.
