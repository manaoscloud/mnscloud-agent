# MNSCloud Agent Windows services

This crate produces one native binary, `mnscloud-agent-svc.exe`, with the first argument selecting
the mode: `agent`, `helper`, or `version`. The embedded version is read from the repository
`VERSION` file at build time. All policy and parsing logic is platform-neutral; Win32 handles and
the SCM adapter are isolated in `src/windows_runtime.rs`.

## Modes

`agent` registers `MNSCloudAgent` and reports SCM start, stop, shutdown, wait hints, and running or
stopped states. It starts the adjacent `mnscloud-agent.exe`, supplies the fixed configuration and
system TLS environment, and forwards configured proxy settings. A failed child is restarted with a
bounded 1-second-to-5-minute exponential backoff; a run healthy for ten minutes resets the delay.
Stop terminates the child and service shutdown closes all owned handles. The production Windows
adapter uses a Job Object with kill-on-close and a CTRL_BREAK process-group stop before the
15-second termination deadline.

`helper` registers `MNSCloudAgentHelper` as LocalSystem and listens on
`\\.\pipe\mnscloud-agent-helper`. The pipe rejects remote clients and its security descriptor is
restricted to SYSTEM and `NT SERVICE\MNSCloudAgent`. Each connection carries exactly one UTF-8 JSON
line and receives exactly one JSON response:

```json
{"v":1,"id":"windows-posture","params":{},"requestId":"abc"}
{"v":1,"requestId":"abc","code":0,"stdout":"...","stderr":""}
```

Requests are capped at 64 KiB, output streams at 1 MiB, and script execution defaults to a 10-minute
manifest timeout (30 minutes for Windows Update). Script IDs, parameter types, enums, and SHA-256
values come from `../windows/ps/manifest.json`; `build.rs` verifies every file and embeds its
source. Invalid or unknown requests return code 2 without invoking PowerShell. The source is passed
as an encoded command, never as a script file. `MNSCLOUD_PS_PARAMS` contains the JSON parameter
text; the helper does not create a script or parameter file in a user-writable directory. For the
two legacy update scripts that use `Get-Content`, the helper applies an in-memory compatibility
wrapper before encoding the source, preserving the manifest hash and the existing legacy client.

The native `host.metrics.collect` request does not invoke PowerShell. Its parameters are `{}` or
`{"topProcesses":N}` where `N` is 1 through 20 (default 10). It returns one bounded JSON host
snapshot containing Windows volumes, memory, CPU, physical disks, network adapters, stopped
automatic services, and the union of the top processes by CPU and private memory. Counter rates are
sampled by the resident native collector with `PdhAddEnglishCounterW` (the first request warms the
query with two samples), and the response is capped at 1 MiB. Pagefile totals use the Windows
memory-status pagefile total minus physical memory, matching the native Agent contract.

The native `host.eventlog.collect` request does not invoke PowerShell. Its parameters are
`{"bookmarks":{"System":string|null,"Application":string|null,"Security":string|null},"maxEvents":N}`
where `N` is 1 through 100 and defaults to 100. It reads only the bounded critical/error and curated
Event IDs from System and Application, and aggregates Security 4625 failed logons. Invalid or
missing bookmarks reset a channel at the newest record from an unfiltered channel query, without
backfilling. Messages and providers are single-line, control-character-free, and bounded; the
response is capped at 1 MiB.

## Updates and rollback

`agent.update.apply` is handled in Rust. It accepts `msiPath`, `sha256`, and a strict semantic
version, requires the MSI to be inside `C:\ProgramData\MNSCloud\Agent\updates`, opens it without
following reparse points, checks its final handle path, link count, and digest, then copies from
that handle into `C:\Program Files\MNSCloud\Agent\staged` with a protected ACL. The helper reads
signature policy only from the admin/SYSTEM-only HKLM Policy key, requiring the configured signer
subject (or the compiled default) when signatures are enabled. It writes a pending `update.json`
atomically, launches detached `msiexec` only on the staged copy, and monitors health every 15
seconds, committing a matching healthy version or installing `previous.msi` after ten minutes.
Rollback waits up to 20 minutes for `msiexec` and only clears pending state for exit code 0 or 3010;
failed attempts remain pending and are retried at most three times. Install configuration is written
from a CREATE_NEW file in the SYSTEM/Administrators-only `staged` directory and atomically replaces
only a plain destination file. The transition and signature decisions are pure and unit-tested.

The helper does not provide a legacy PowerShell transport: when its named pipe is unavailable,
Windows jobs fail with `Windows helper service is not available`. The typed `package.install`
operation accepts only the pinned CrowdSec, Windows firewall bouncer, and .NET Runtime 10 artifacts,
verifies their compiled hashes and sizes after staging, and runs the installer as SYSTEM. Firewall
snapshot, management-listener rule creation, restore, and bouncer-stop are also typed helper
operations; no Chocolatey or free-form command is used.

The service writes operational events to the `MNSCloudAgent` Windows Event Log source and rotates
`C:\ProgramData\MNSCloud\Agent\logs\svc.log` at five 5 MiB files. No tenant authorization, secrets,
or control-plane policy is implemented in this public client.

## Validation

From this directory run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and
`cargo test`. When the MSVC target is installed, repeat clippy and test with
`--target x86_64-pc-windows-msvc`.
