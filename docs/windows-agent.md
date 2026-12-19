# Windows Agent (preview)

Windows uses a per-machine WiX MSI. The package installs the native `MNSCloudAgent` service and the
LocalSystem `MNSCloudAgentHelper`; runtime configuration and enrollment are written to
`C:\ProgramData\MNSCloud\Agent`.

The MSI includes `build.json`, whose `buildRef` identifies the exact commit used to build the
package.

Install from an elevated PowerShell prompt with `scripts\install-agent-windows.ps1`, or use
`msiexec /i mnscloud-agent-<version>-windows-x64.msi /qn APIBASE=... ENROLLMENTTOKEN=...`. The same
MSI can be deployed as a GPO computer package or an Intune Win32 app. `-Proxy` and `NOPROXY` support
controlled egress and TLS inspection; install the inspection CA in the machine trust store and
verify the EDR permits the signed MNSCloud binaries.

`ENROLLMENTTOKEN` on an `msiexec` command line is visible to local process-listing tools. The
bootstrap script intentionally omits it from the command line: it accepts the token as a
`SecureString`, writes it in-process to the protected HKLM Install key after MSI completion, and
restarts the LocalSystem helper, which materializes `install.json` and deletes the registry value.

The MSI creates state, `updates`, and `logs` with ACLs for SYSTEM, Administrators, and the Agent
service account. The installation directory's `staged` directory is SYSTEM/Administrators-only; the
Agent service cannot write staged MSI files or rollback state. The MSI also creates
`HKLM\SOFTWARE\MNSCloud\Agent\Policy`, writable only by SYSTEM and Administrators, from the
`REQUIRESIGNATURE` (default `1`) and `SIGNERSUBJECT` public properties. It also grants the service
account Performance Monitor Users and Event Log Readers. Operational service events use the
`MNSCloudAgent` Event Log source; helper diagnostics are in
`C:\ProgramData\MNSCloud\Agent\logs\agent.log`.

An apply rejection is returned over the helper pipe with a specific reason and is written to
`agent.log` as `Windows update apply failed.`. The Agent includes the job UUID, target version, and
the same reason in its warning log and sends that reason to the job `/fail` endpoint. An empty
`SignerSubject` registry value is treated as unset; a pinned signer thumbprint is sufficient for the
provisional certificate's `UnknownError` Authenticode status. Staging failures distinguish opening,
copying, hashing, signature verification, state writing, and `msiexec` launch failures; the helper
never reports a bare apply failure.

Updates download the tagged MSI and `SHA256SUMS`, verify SHA-256, then pass the candidate to the
native helper. The helper validates the candidate through a non-reparse file handle, requires a
matching Authenticode signer subject when policy is enabled, and stages it under the protected
installation directory. It monitors `health.json` after the update; a matching successful heartbeat
commits, while a ten-minute timeout reinstalls `previous.msi` once. Keep the previous MSI for
rollback, or reinstall the earlier signed tag. Uninstall with `scripts\uninstall-agent-windows.ps1`;
`-KeepState` retains identity state.

CrowdSec must be installed by a Windows administrator, including Chocolatey and the CrowdSec Windows
Firewall remediation component. The LocalSystem helper never installs packages or bootstraps
Chocolatey from the internet; it manages an existing CrowdSec installation only. The signed Windows
package build requires a signing certificate in CI and release automation skips Windows assets with
a warning when the release certificate is not configured.

Troubleshooting: check both service states, the `MNSCloudAgent` Event Viewer source, `health.json`,
and `agent.log`; confirm outbound HTTPS, the machine trust chain, and that the configured signer is
allowed by policy. The Agent invokes the installed `mnscloud-agent-svc.exe helper-call` client for
every privileged operation. Deno cannot open a Windows named pipe without the unsafe `--allow-all`
permission, so the compiled Agent grants `--allow-run` only to that exact installed service path.
The native client waits briefly for a busy helper pipe, forwards one framed request, and reports the
underlying OS error if the pipe is denied or unavailable. The helper resolves the
`NT SERVICE\MNSCloudAgent` SID at runtime for its pipe ACL and still checks the connecting process
path and token SID. Windows remains preview until a signed release is verified on real hosts.

Updates launch `msiexec` detached from the helper service, with verbose output in
`C:\ProgramData\MNSCloud\Agent\logs\update-msi.log`, so replacing the helper cannot terminate the
installer before the new service performs the health-gated commit.

`APIBASE` is required: an install without it fails closed and never falls back to a built-in control
plane. An update that fails its health check is rolled back only to a staged, hash- and
signature-verified previous MSI; when none exists (the first update after a manual install) or three
rollback attempts fail, the update is marked `failed` in `update.json` and the server needs a manual
reinstall.

The service host pins the signing certificate: release builds compile the thumbprint of the signing
certificate into `mnscloud-agent-svc.exe` (`MNSCLOUD_SIGNER_THUMBPRINTS`), and an MSI update must be
Authenticode `Valid`, match the signer subject and match a pinned thumbprint. For a certificate
rotation, list the new thumbprint in the repository variable `WINDOWS_SIGNER_THUMBPRINTS_EXTRA` one
release before switching certificates; administrators can override the pins with the
`SignerThumbprints` value of `HKLM\SOFTWARE\MNSCloud\Agent\Policy`. The bootstrap script downloads
into a fresh directory under `%ProgramData%\MNSCloud` that only SYSTEM and Administrators can reach,
and runs `msiexec` only for a `Valid` Authenticode signature whose thumbprint is in the required
`-SignerThumbprint` list (`MNSCLOUD_AGENT_SIGNER_THUMBPRINT`; the App install command supplies it).
A staged MSI becomes the rollback package only after its update committed; a failed candidate is
discarded, and a successful rollback restores the verified previous MSI as the current package.

The Windows CI lifecycle test builds a second, higher-version MSI with the same ephemeral signing
certificate, serves it from a mock release endpoint, queues it as a `runtime.update` job, and waits
for the installed version and `health.json` to change before asserting `/complete`. It then serves a
one-byte-tampered MSI with its matching transport checksum; the helper must reject its broken
Authenticode signature with a specific reason, leave the healthy version installed, and report that
reason through `/fail`. The mock endpoint is selected only by the CI test environment variables
`MNSCLOUD_WINDOWS_UPDATE_TEST_MODE=1` and `MNSCLOUD_WINDOWS_UPDATE_TEST_BASE_URL`; production MSI
installations do not set either variable.

## Platform Windows images: first boot

Platform Windows Server templates built from `mnscloud-images` at `proxmox/windows-server/` include
`C:\Program Files\MNSCloud\Bootstrap\mnscloud-agent-firstboot.ps1`. Cloudbase-Init can optionally
run it from per-VM user-data on first boot:

```powershell
#ps1_sysnative
& 'C:\Program Files\MNSCloud\Bootstrap\mnscloud-agent-firstboot.ps1' `
  -ApiBase 'https://<API_BASE_HOST>' `
  -EnrollmentToken '<ONE_TIME_ENROLLMENT_TOKEN>' `
  -AgentVersion 'v<AGENT_VERSION>' `
  -SignerThumbprint '<SIGNER_THUMBPRINT>' `
  -SignerSubject '<OPTIONAL_SIGNER_SUBJECT>' `
  -InstallLabel '<VM_LABEL>' `
  -Proxy '<OPTIONAL_HTTPS_PROXY>' `
  -NoProxy '<OPTIONAL_NO_PROXY>'
```

`ApiBase` must use HTTPS. The enrollment token is single-use, must never appear on the `msiexec`
command line, and remains readable from the cloud-init drive until that drive is removed; remove the
cloud-init drive after enrollment. An empty token skips installation. This is for platform Windows
Server images only; customer Windows VPS images are out of scope.

## Provisional signing certificate

Until the organization buys a publicly trusted code signing certificate, releases are signed with a
provisional MNSCloud certificate (self-signed, RSA 3072, kept only in the repository secrets
`SIGN_PFX_BASE64`/`SIGN_PFX_PASSWORD`; subject in the variable `WINDOWS_SIGNER_SUBJECT`). Windows
reports its signatures as `UnknownError` (intact signature, root not in the machine store): the
service host, the build and the bootstrap accept that status only together with the pinned signer
thumbprint, and never accept `HashMismatch` or `NotSigned`. Nothing is added to the customer's root
store. Consequences: Windows shows "Unknown publisher" when an administrator opens the MSI by hand
(silent `msiexec` installs, GPO and Intune are unaffected), and some EDR products may ask for an
allow rule.

Switching to the purchased certificate: set its thumbprint in `WINDOWS_SIGNER_THUMBPRINTS_EXTRA` and
release once (installed Agents learn the new pin while still signed by the provisional certificate),
then replace the two secrets and `WINDOWS_SIGNER_SUBJECT` and release again.
