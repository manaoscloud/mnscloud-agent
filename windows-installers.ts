export type WindowsInstallerId =
  | "crowdsec"
  | "crowdsec-firewall-bouncer"
  | "dotnet-runtime-10";

export type WindowsInstaller = {
  id: WindowsInstallerId;
  url: string;
  algorithm: "SHA-256" | "SHA-512";
  hash: string;
  size: number;
  fileName: string;
  extension: ".msi" | ".exe";
};

export const WINDOWS_INSTALLERS: Readonly<Record<WindowsInstallerId, WindowsInstaller>> = {
  crowdsec: {
    id: "crowdsec",
    url: "https://github.com/crowdsecurity/crowdsec/releases/download/v1.8.3/crowdsec_1.8.3.msi",
    algorithm: "SHA-256",
    hash: "decc7a065720934de3c27ae795b52cfe055ba37a637892d8f07a799284c5e374",
    size: 121176064,
    fileName: "crowdsec_1.8.3.msi",
    extension: ".msi",
  },
  "crowdsec-firewall-bouncer": {
    id: "crowdsec-firewall-bouncer",
    url:
      "https://github.com/crowdsecurity/cs-windows-firewall-bouncer/releases/download/v0.0.6/cs_windows_firewall_bouncer_setup.msi",
    algorithm: "SHA-256",
    hash: "7e5696a6d6d1ec1e33ed953b809792f5d46ea0785a8ea8cb04afccc36fbcb3cd",
    size: 2179072,
    fileName: "cs_windows_firewall_bouncer_setup.msi",
    extension: ".msi",
  },
  "dotnet-runtime-10": {
    id: "dotnet-runtime-10",
    url:
      "https://builds.dotnet.microsoft.com/dotnet/Runtime/10.0.16/dotnet-runtime-10.0.16-win-x64.exe",
    algorithm: "SHA-512",
    hash:
      "dd733763df4cbcf638d7ab5abc36f401823b0e7d00d29eebaab2317955b3e1c80eec85cf8cad40924212c104908dfaaa2b7c714615985180aaca6d6c791d7890",
    size: 0,
    fileName: "dotnet-runtime-10.0.16-win-x64.exe",
    extension: ".exe",
  },
};

export type InstallerFileSystem = {
  mkdir(path: string): Promise<void>;
  write(path: string, data: Uint8Array): Promise<void>;
  remove(path: string): Promise<void>;
};

export type InstallerHelper = (id: WindowsInstallerId, path: string) => Promise<{
  code: number;
  stdout: string;
  stderr: string;
}>;

export type InstallerDeps = {
  fetch: typeof globalThis.fetch;
  fileSystem: InstallerFileSystem;
  stateDir: string;
  helper: InstallerHelper;
  dotnetRuntimePresent: () => Promise<boolean>;
  installerPresent?: (id: WindowsInstallerId) => Promise<boolean>;
};

export function installerExit(code: number): { ok: boolean; rebootRequired: boolean } {
  return {
    ok: code === 0 || code === 1638 || code === 3010,
    rebootRequired: code === 3010,
  };
}

export function parsePackageInstallResult(result: {
  code: number;
  stdout: string;
}): { code: number; rebootRequired: boolean } {
  try {
    const payload = JSON.parse(result.stdout) as Record<string, unknown>;
    const code = payload.exitCode;
    const rebootRequired = payload.rebootRequired;
    if (typeof code === "number" && Number.isInteger(code) && typeof rebootRequired === "boolean") {
      return { code, rebootRequired };
    }
  } catch {
    // Older helpers returned the installer code as the pipe code.
  }
  return { code: result.code, rebootRequired: result.code === 3010 };
}

function hex(bytes: Uint8Array): string {
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function verifyWindowsInstaller(
  installer: WindowsInstaller,
  bytes: Uint8Array,
): Promise<void> {
  if (installer.size > 0 && bytes.byteLength !== installer.size) {
    throw new Error(`${installer.id} size does not match the pinned artifact`);
  }
  const digest = await crypto.subtle.digest(installer.algorithm, bytes.slice().buffer);
  if (hex(new Uint8Array(digest)) !== installer.hash) {
    throw new Error(`${installer.id} hash does not match the pinned artifact`);
  }
}

async function download(installer: WindowsInstaller, deps: InstallerDeps): Promise<string> {
  const response = await deps.fetch(installer.url, {
    headers: { Accept: "application/octet-stream" },
  });
  if (!response.ok || !response.body) throw new Error(`Could not download ${installer.id}`);
  const length = Number(response.headers.get("content-length"));
  if (installer.size > 0 && Number.isFinite(length) && length !== installer.size) {
    throw new Error(`${installer.id} size does not match the pinned artifact`);
  }
  const bytes = new Uint8Array(await response.arrayBuffer());
  await verifyWindowsInstaller(installer, bytes);
  await deps.fileSystem.mkdir(deps.stateDir);
  const path = `${deps.stateDir}/${installer.fileName}`;
  await deps.fileSystem.write(path, bytes);
  return path;
}

/** The collection named by a CrowdSec install step; PowerShell steps quote the name. */
export function windowsCollectionFromScript(script: string): string | null {
  return /collections install '?([^\s'";]+)/i.exec(script)?.[1] ?? null;
}

/** Where the bouncer MSI installs its service; the folder is not on the service PATH. */
export const WINDOWS_BOUNCER_EXE =
  "$env:ProgramFiles\\CrowdSec\\bouncers\\cs-windows-firewall-bouncer\\cs-windows-firewall-bouncer.exe";

/** CrowdSec MSI install paths, used when the Agent started before CrowdSec was installed. */
export const WINDOWS_CROWDSEC_EXE = "$env:ProgramFiles\\CrowdSec\\crowdsec.exe";
export const WINDOWS_CSCLI_EXE = "$env:ProgramFiles\\CrowdSec\\cscli.exe";

/** Get-NetFirewallProfile serializes Enabled as a GpoBoolean: 1/0 on Windows PowerShell, true/false elsewhere. */
export function anyWindowsFirewallProfileEnabled(profilesJson: string): boolean {
  return /"Enabled"\s*:\s*(true|1)\b/i.test(profilesJson);
}

/** The bouncer MSI refuses to install without the .NET 10 runtime, so .NET goes first. */
export function windowsInstallOrder(dotnetPresent: boolean): WindowsInstallerId[] {
  return dotnetPresent
    ? ["crowdsec", "crowdsec-firewall-bouncer"]
    : ["crowdsec", "dotnet-runtime-10", "crowdsec-firewall-bouncer"];
}

export async function installWindowsPackages(deps: InstallerDeps): Promise<{
  installed: WindowsInstallerId[];
  skipped: WindowsInstallerId[];
  rebootRequired: boolean;
}> {
  const installed: WindowsInstallerId[] = [];
  const skipped: WindowsInstallerId[] = [];
  let rebootRequired = false;
  const dotnetPresent = await deps.dotnetRuntimePresent();
  const ids = windowsInstallOrder(dotnetPresent);
  if (dotnetPresent) skipped.push("dotnet-runtime-10");
  for (const id of ids) {
    if (deps.installerPresent && await deps.installerPresent(id)) {
      skipped.push(id);
      continue;
    }
    const installer = WINDOWS_INSTALLERS[id];
    const path = await download(installer, deps);
    try {
      const result = await deps.helper(id, path);
      const packageResult = parsePackageInstallResult(result);
      const exit = installerExit(packageResult.code);
      if (!exit.ok) {
        throw new Error(result.stderr || result.stdout || `${id} installation failed`);
      }
      installed.push(id);
      rebootRequired ||= packageResult.rebootRequired || exit.rebootRequired;
    } finally {
      await deps.fileSystem.remove(path).catch(() => undefined);
    }
  }
  return { installed, skipped, rebootRequired };
}

export type FirewallSafeguardDeps = {
  snapshot: () => Promise<string>;
  ensureManagementRules: () => Promise<void>;
  change: () => Promise<void>;
  probe: () => Promise<boolean>;
  restore: (snapshot: string) => Promise<void>;
  stopBouncer: () => Promise<void>;
  /** Waits between probe attempts; injected by tests. */
  sleep?: (milliseconds: number) => Promise<void>;
};

/** One lost heartbeat is not lost access: the probe tries again before the rollback. */
export const FIREWALL_PROBE_ATTEMPTS = 3;
export const FIREWALL_PROBE_DELAY_MS = 10_000;

async function probeWithRetries(deps: FirewallSafeguardDeps): Promise<boolean> {
  const sleep = deps.sleep ??
    ((milliseconds: number) => new Promise<void>((resolve) => setTimeout(resolve, milliseconds)));
  for (let attempt = 1; attempt <= FIREWALL_PROBE_ATTEMPTS; attempt++) {
    if (await deps.probe()) return true;
    if (attempt < FIREWALL_PROBE_ATTEMPTS) await sleep(FIREWALL_PROBE_DELAY_MS);
  }
  return false;
}

export const FIREWALL_PROBE_FAILED =
  "The Agent could not reach the platform after the firewall change";

function rollbackReason(error: unknown): string {
  const message = error instanceof Error ? error.message : String(error);
  return message.trim().slice(-500) || "The firewall change failed";
}

export async function runFirewallSafeguard(deps: FirewallSafeguardDeps): Promise<
  { outcome: "changed" | "rolled_back"; reason?: string }
> {
  const snapshot = await deps.snapshot();
  await deps.ensureManagementRules();
  let reason = FIREWALL_PROBE_FAILED;
  try {
    await deps.change();
    if (await probeWithRetries(deps)) return { outcome: "changed" };
  } catch (error) {
    // Restore below; the caller receives a stable rollback outcome and the cause.
    reason = rollbackReason(error);
  }
  let rollbackError: unknown = null;
  try {
    await deps.restore(snapshot);
  } catch (error) {
    rollbackError = error;
  }
  try {
    await deps.stopBouncer();
  } catch (error) {
    rollbackError ??= error;
  }
  if (rollbackError) throw new Error(`Firewall rollback failed after: ${reason}`);
  return { outcome: "rolled_back", reason };
}
