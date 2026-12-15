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
adapter uses a Job Object with kill-on-close and a CTRL_BREAK process-group stop before the 15-second
termination deadline.

`helper` registers `MNSCloudAgentHelper` as LocalSystem and listens on
`\\.\pipe\mnscloud-agent-helper`. The pipe rejects remote clients and its security descriptor is
restricted to SYSTEM and `NT SERVICE\MNSCloudAgent`. Each connection carries exactly one UTF-8 JSON
line and receives exactly one JSON response:

```json
{"v":1,"id":"windows-posture","params":{},"requestId":"abc"}
{"v":1,"requestId":"abc","code":0,"stdout":"...","stderr":""}
```

Requests are capped at 64 KiB, output streams at 1 MiB, and script execution defaults to a
15-minute manifest timeout. Script IDs, parameter types, enums, and SHA-256 values come from
`../windows/ps/manifest.json`; `build.rs` verifies every file and embeds its source. Invalid or
unknown requests return code 2 without invoking PowerShell. Parameters and the temporary script
are written below the SYSTEM-only Agent temporary directory and removed after execution.

## Updates and rollback

`agent.update.apply` is handled in Rust. It accepts `msiPath`, `sha256`, and `version`, requires the
MSI to be inside `C:\ProgramData\MNSCloud\Agent\updates`, verifies the digest, preserves
`current.msi` as `previous.msi`, writes a pending `update.json`, and launches detached `msiexec` with
`/qn /norestart REINSTALL=ALL REINSTALLMODE=vomus`. The configured update policy defaults to
signature verification and can require an Authenticode signer subject. On helper start, a pending
state is completed only after `health.json` reports the requested version and `ok:true` within ten
minutes; otherwise the previous MSI is installed and the state records rollback. The transition
logic is pure and unit-tested.

The service writes operational events to the `MNSCloudAgent` Windows Event Log source and rotates
`C:\ProgramData\MNSCloud\Agent\logs\svc.log` at five 5 MiB files. No tenant authorization,
secrets, or control-plane policy is implemented in this public client.

## Validation

From this directory run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, and
`cargo test`. When the MSVC target is installed, repeat clippy and test with
`--target x86_64-pc-windows-msvc`.
