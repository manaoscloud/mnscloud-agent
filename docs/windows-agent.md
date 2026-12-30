# Windows Agent (preview)

Windows uses a per-machine WiX MSI. The package installs the native `MNSCloudAgent` service and the
LocalSystem `MNSCloudAgentHelper`; runtime configuration and enrollment are written to
`C:\ProgramData\MNSCloud\Agent`.

The MSI includes `build.json`, whose `buildRef` identifies the exact commit used to build the
package.

## Supported and tested versions

Verified on real hosts with Agent 1.0.234 or newer:

- Windows Server 2022 and 2025 (WN program, 2026-12)
- Windows 10 Pro 22H2 (build 19045; verified 2026-12-19)
- Windows 11 Pro 26H2 (build 26300; verified 2026-12-19 with Smart App Control off or in evaluation
  mode)

Verification covered install, telemetry, Event Log, default rules, Cyber inventory/posture/Defender/
Windows Update simulation, CrowdSec with the Windows Firewall bouncer, and self-update. Windows
Server 2019 and Windows 10/11 Enterprise are listed but not yet verified.

Windows 11 was verified with Smart App Control off or in evaluation mode. With Smart App Control On,
Windows blocks Agent binaries signed with the current provisional certificate, including new
installs and updates, until the definitive code-signing certificate is in place.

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
commits, while a Code Integrity block or ten-minute timeout reinstalls `previous.msi` once and then
waits for the previous version's fresh healthy heartbeat. Keep the previous MSI for rollback, or
reinstall the earlier signed tag. Uninstall with `scripts\uninstall-agent-windows.ps1`; `-KeepState`
retains identity state.

The restored version is judged only on Code Integrity events and health recorded after the helper
observed the restored package installed.

Forward helper applies must target a strictly newer version than the installed `VERSION` file.
Downgrades are permitted only through the helper's rollback property with its hash- and
signature-verified staged `previous.msi`; the MSI refuses other downgrades.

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
plane. After installation starts, Code Integrity/Operational events 3033, 3077, and 3118 naming the
Agent install directory fail the update immediately; otherwise the health check has a ten-minute
timeout. The stable `update.json` reason codes are `code-integrity-blocked`, `health-timeout`,
`rollback-unavailable`, and `rollback-failed`. An update is rolled back only to a staged, hash- and
signature-verified previous MSI. The terminal job reports the reason and short details; a restored
rollback is still reported as a failed update with the trigger reason. There are no infinite
rollback retries. Rollback cannot help when Windows also blocks the previous version (for example,
both versions use the same provisional certificate); the real remedy is the definitive certificate
(F13). The job UUID and terminal state are persisted in `update.json`; the Agent reads that
protected state through the LocalSystem helper. If the replacing MSI has already taken over, the
next Agent start reports that failure once and does not emit a generic timeout result.

### Proving a blocked update in a lab

Smart App Control in evaluation or On mode, without a reboot, does not block a freshly installed
provisional-certificate Agent. Use a WDAC policy instead:

1. Copy `C:\Windows\schemas\CodeIntegrity\ExamplePolicies\AllowAll.xml` to a working file.
2. Extract the target MSI with `msiexec /a <msi> /qn TARGETDIR=<dir>`.
3. Create a hash deny rule only for `<dir>\mnscloud-agent.exe` with
   `New-CIPolicyRule -Level Hash
   -Deny`, create it with `New-CIPolicy -UserPEs`, and merge it
   with `Merge-CIPolicy`.
4. Remove option 3 (audit), run `Set-CIPolicyIdInfo -ResetPolicyID`, `ConvertFrom-CIPolicy`, then
   apply it without reboot with `CiTool --update-policy <id>.cip`. Keep `mnscloud-agent-svc.exe`
   allowed so the helper can detect the block and roll back.
5. The installed version must come from a committed update (`staged\previous.msi` exists), and both
   `previous.msi` and the blocked candidate must be releases that carry the `MNSCLOUD_ROLLBACK` gate
   and the persisted rollback attempt (the candidate's helper starts the rollback, the previous
   version's helper completes it after its own restart); otherwise expect `rollback-unavailable` or
   `rollback-failed`.

Expect Code Integrity 3033/3077 events and `update.json` failed with `code-integrity-blocked` within
about a minute, followed by rollback to `previous.msi` and exactly one terminal job report by the
Agent running afterwards. `update.json` keeps `rollback: true`, `rollbackStartedAt` and
`rollbackInstalledAt`; Code Integrity events logged before `rollbackInstalledAt` belong to the
blocked candidate and never fail the restored version. `health-timeout` occurs only after ten
minutes when no event is seen. Clean up with `CiTool --remove-policy <id>` and reboot if the blocked
image stays denied.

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
discarded, and a successful rollback restores the verified previous MSI as the current package. The
helper persists the rollback attempt before running the previous MSI and completes it after its own
restart.

The Windows CI lifecycle test builds a second, higher-version MSI with the same ephemeral signing
certificate, serves it from a mock release endpoint, queues it as a `runtime.update` job, and waits
for the installed version and `health.json` to change before asserting `/complete`. It then serves a
one-byte-tampered MSI with its matching transport checksum; the helper must reject its broken
Authenticode signature with a specific reason, leave the healthy version installed, and report that
reason through `/fail`. The mock endpoint is selected only by the CI test environment variables
`MNSCLOUD_WINDOWS_UPDATE_TEST_MODE=1` and `MNSCLOUD_WINDOWS_UPDATE_TEST_BASE_URL`; production MSI
installations do not set either variable.

## Provisional signing certificate

Until the organization buys a publicly trusted code signing certificate (follow-up F13), releases
are signed with a provisional MNSCloud certificate: self-signed, RSA 3072, subject
`CN=MNSCloud Windows Agent Provisional`, valid 3 years. The current one was issued on 2026-12-28,
thumbprint `EB9526A3B82EA738CAF2A43739F45CEA7F738820`; it signs the MSIs from v1.0.237 on. The first
one (2026-12-15, thumbprint `4324473DA7F6DA887CFA7768632F09F7E8525D84`) was lost: its private key
was shredded right after it was written to the repository secrets, which cannot be read back.

### How a package is validated

Nothing is added to any Windows trust store, on our builder or on a customer host. Windows reports
the signature of the provisional certificate as `UnknownError` (intact signature, root not in the
machine store); every MNSCloud check accepts that status only together with a pinned thumbprint, and
never accepts `HashMismatch` (tampered) or `NotSigned`.

| Step                                | Who checks                                                                                                           | Pin source                                                                                                                                                              |
| ----------------------------------- | -------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Build (`scripts/build-windows.ps1`) | Verifies every signed file before packaging                                                                          | Thumbprint of the PFX used to sign, plus `WINDOWS_SIGNER_THUMBPRINTS_EXTRA`; the same list is compiled into the service host                                            |
| First install from the App          | `scripts/install-agent-windows.ps1` checks the downloaded MSI (`Get-AuthenticodeSignature`) before `msiexec`         | The install command generated by `mnscloud-api` (`WINDOWS_SIGNER_THUMBPRINT_DEFAULT`, or `MNSCLOUD_AGENT_WINDOWS_SIGNER_THUMBPRINTS` on the API host)                   |
| Self-update                         | The native service host (`svc`, `accepts_signature`) checks the new MSI and its `SHA256SUMS` entry before running it | Thumbprints compiled into the installed build, or `HKLM\SOFTWARE\MNSCloud\Agent\Policy\SignerThumbprints` when an administrator sets it (it replaces the compiled list) |
| `msiexec` itself                    | Windows Installer does not require a trusted publisher for a silent install                                          | none                                                                                                                                                                    |

Consequences: Windows shows "Unknown publisher" when an administrator opens the MSI by hand (silent
`msiexec`, GPO and Intune are unaffected); some EDR products may ask for an allow rule; Smart App
Control in enforced mode (Windows 11) blocks the binaries (F13). Authenticode signatures carry an
RFC 3161 timestamp (DigiCert), so packages signed before the certificate expires stay valid after
it.

### Custody

The private key exists only in three places, all written by the user (no copy on the workspace host
since 2026-12-28; only the public certificate is kept there):

1. The platform secret vault in the PROD App (master context, Sistema › Cyber Security › Segredos),
   stored in OpenVault: secret `Agent Windows signing certificate`, platform account `MNSCLOUD` on
   server `SRV-OPENVAULT-PROD1`, type PEM certificate (certificate and private key; the App checks
   that they match and shows the expiry, 2029-12-27). This is the durable copy, saved 2026-12-28.
   Create platform secret accounts from Sistema › Cyber Security › Contas de segredos: the inline
   "Nova conta de segredos" of the secret form posted to the tenant route until that App fix.
2. The `release` snapshot of the local CI Windows builder
   (`scripts/ops/ci-secret.sh dev SIGN_PFX_BASE64
   --windows` and `SIGN_PFX_PASSWORD`; `mnscloud`
   `docs/ci-runners.md` → Windows builder).
3. The repository secrets `SIGN_PFX_BASE64`/`SIGN_PFX_PASSWORD` (GitHub-hosted runners).

### Restore from the vault

When the builder snapshot is rebuilt (monthly refresh) or GitHub must be refilled: reveal the secret
in the App and paste the two PEM blocks into files on the workspace host, then rebuild the PFX with
a new random password and run the ceremony:

```bash
umask 077; D=$(mktemp -d /root/agent-signing.XXXX); cd "$D"
cat > cert.pem   # paste the certificate, then Ctrl+D
cat > key.pem    # paste the private key, then Ctrl+D
openssl rand -base64 33 | tr -d '\n' > pass.txt
openssl pkcs12 -export -inkey key.pem -in cert.pem -out signing.pfx -passout file:pass.txt \
  -keypbe AES-256-CBC -certpbe AES-256-CBC -macalg sha256
openssl x509 -in cert.pem -outform DER | sha1sum | cut -c1-40 | tr a-f A-F   # must be the pinned thumbprint
cd /opt/mnscloud   # a checkout of origin/main
base64 -w0 "$D/signing.pfx" | scripts/ops/ci-secret.sh dev SIGN_PFX_BASE64 --windows
scripts/ops/ci-secret.sh dev SIGN_PFX_PASSWORD --windows < "$D/pass.txt"
shred -u "$D"/*; rmdir "$D"
```

### Rotation (renewal or the purchased certificate)

1. Put the new thumbprint in the repository variable `WINDOWS_SIGNER_THUMBPRINTS_EXTRA` and in the
   API pin list (both thumbprints), and release once still signed with the current certificate:
   installed Agents learn the new pin.
2. Replace the PFX in the three custody places above and release again; drop the old thumbprint from
   the extra list and the API one release later.
3. An Agent that missed step 1 (or was installed with a lost certificate, like the 2026-12-15 one)
   refuses the new packages: an administrator sets
   `HKLM\SOFTWARE\MNSCloud\Agent\Policy\SignerThumbprints` to the old and the new thumbprints (comma
   separated) and the next update goes through; reinstalling with the App's current command also
   works.
