export type WindowsPrivilegedId =
  | "agent.update.state.read"
  | "host.eventlog.collect"
  | "windows-roles"
  | "windows-update-install"
  | "windows-update-search"
  | "windows-posture"
  | "defender-update"
  | "defender-quick-scan"
  | "defender-full-scan"
  | "crowdsec-collection-install"
  | "crowdsec-firewall-enable"
  | "crowdsec-services-start"
  | "crowdsec-services-restart"
  | "crowdsec-events-alerts"
  | "crowdsec-events-decisions"
  | "package.install"
  | "firewall.snapshot"
  | "firewall.ensure-management-rules"
  | "firewall.restore"
  | "firewall.stop-bouncer"
  | "windows-reboot";

type ParamRule = { type: "string" | "string[]" | "boolean" | "integer"; enum?: string[] };
type ManifestEntry = {
  id: WindowsPrivilegedId;
  file: string;
  sha256: string;
  params: Record<string, ParamRule>;
};
type Manifest = { scripts: ManifestEntry[] };

const HELPER_CLIENT_EXE = "mnscloud-agent-svc.exe";
const MAX_STDOUT_BYTES = 4 * 1024 * 1024;
const MAX_STDERR_BYTES = 512 * 1024;

let cachedManifest: Manifest | null = null;
let cachedEntries: Map<string, ManifestEntry> | null = null;

function loadManifest(): Manifest {
  if (!cachedManifest) {
    const manifestUrl = new URL("./windows/ps/manifest.json", import.meta.url);
    cachedManifest = JSON.parse(Deno.readTextFileSync(manifestUrl)) as Manifest;
    cachedEntries = new Map(cachedManifest.scripts.map((entry) => [entry.id, entry]));
  }
  return cachedManifest;
}

function entries(): Map<string, ManifestEntry> {
  loadManifest();
  return cachedEntries as Map<string, ManifestEntry>;
}

function validateParams(entry: ManifestEntry, params: unknown): Record<string, unknown> {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    throw new Error(`Invalid parameters for ${entry.id}`);
  }
  const value = params as Record<string, unknown>;
  for (const [name, rule] of Object.entries(entry.params)) {
    const item = value[name];
    const valid = rule.type === "string"
      ? typeof item === "string"
      : rule.type === "string[]"
      ? Array.isArray(item) && item.every((part) => typeof part === "string")
      : rule.type === "boolean"
      ? typeof item === "boolean"
      : Number.isInteger(item);
    if (!valid || (rule.enum && !rule.enum.includes(String(item)))) {
      throw new Error(`Invalid parameter ${name} for ${entry.id}`);
    }
  }
  for (const name of Object.keys(value)) {
    if (!entry.params[name]) {
      throw new Error(`Unexpected parameter ${name} for ${entry.id}`);
    }
  }
  if (
    (entry.id === "windows-update-install" || entry.id === "windows-update-search") &&
    ((value.kbs as string[]).length > 200 ||
      !(value.kbs as string[]).every((kb) => /^KB\d{4,8}$/.test(kb)))
  ) {
    throw new Error(`Invalid KB list for ${entry.id}`);
  }
  if (
    entry.id === "crowdsec-collection-install" &&
    !/^crowdsecurity\/[a-z0-9._-]{1,64}$/.test(value.collection as string)
  ) {
    throw new Error("Invalid CrowdSec collection");
  }
  if (
    entry.id === "windows-reboot" &&
    ((value.delaySeconds as number) < 0 || (value.delaySeconds as number) > 3600)
  ) {
    throw new Error("Invalid reboot delay");
  }
  return value;
}

export function validateWindowsPrivilegedRequest(id: string, params: unknown): ManifestEntry {
  if (id === "agent.update.state.read") {
    if (
      !params || typeof params !== "object" || Array.isArray(params) ||
      Object.keys(params).length !== 0
    ) {
      throw new Error("Invalid parameters for agent.update.state.read");
    }
    return { id, file: "", sha256: "", params: {} };
  }
  if (id === "host.eventlog.collect") {
    validateWindowsEventLogParams(params);
    return {
      id: id as WindowsPrivilegedId,
      file: "",
      sha256: "",
      params: {},
    };
  }
  if (id === "package.install") {
    if (!params || typeof params !== "object" || Array.isArray(params)) {
      throw new Error("Invalid parameters for package.install");
    }
    const value = params as Record<string, unknown>;
    if (Object.keys(value).sort((a, b) => a.localeCompare(b)).join(",") !== "id,path") {
      throw new Error("Unexpected parameters for package.install");
    }
    if (
      !new Set(["crowdsec", "crowdsec-firewall-bouncer", "dotnet-runtime-10"]).has(
        value.id as string,
      )
    ) {
      throw new Error("Invalid package id");
    }
    if (typeof value.path !== "string" || !/^[a-z]:\\[^\0]{1,500}\.(msi|exe)$/i.test(value.path)) {
      throw new Error("Invalid package path");
    }
    return { id: id as WindowsPrivilegedId, file: "", sha256: "", params: {} };
  }
  if (
    id === "firewall.snapshot" || id === "firewall.ensure-management-rules" ||
    id === "firewall.stop-bouncer"
  ) {
    if (params && typeof params === "object" && Object.keys(params as object).length === 0) {
      return { id: id as WindowsPrivilegedId, file: "", sha256: "", params: {} };
    }
    throw new Error(`Invalid parameters for ${id}`);
  }
  if (id === "firewall.restore") {
    if (
      params && typeof params === "object" && !Array.isArray(params) &&
      typeof (params as Record<string, unknown>).snapshot === "string"
    ) {
      return { id: id as WindowsPrivilegedId, file: "", sha256: "", params: {} };
    }
    throw new Error("Invalid parameters for firewall.restore");
  }
  const entry = entries().get(id as WindowsPrivilegedId);
  if (!entry) throw new Error(`Unknown Windows privileged script: ${id}`);
  validateParams(entry, params);
  return entry;
}

function validateWindowsEventLogParams(params: unknown): void {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    throw new Error("Invalid parameters for host.eventlog.collect");
  }
  const value = params as Record<string, unknown>;
  if (Object.keys(value).sort((a, b) => a.localeCompare(b)).join(",") !== "bookmarks,maxEvents") {
    throw new Error("Unexpected parameters for host.eventlog.collect");
  }
  if (
    !Number.isInteger(value.maxEvents) || (value.maxEvents as number) < 1 ||
    (value.maxEvents as number) > 100
  ) {
    throw new Error("Invalid maxEvents for host.eventlog.collect");
  }
  const bookmarks = value.bookmarks;
  if (!bookmarks || typeof bookmarks !== "object" || Array.isArray(bookmarks)) {
    throw new Error("Invalid bookmarks for host.eventlog.collect");
  }
  const record = bookmarks as Record<string, unknown>;
  if (
    Object.keys(record).sort((a, b) => a.localeCompare(b)).join(",") !==
      "Application,Security,System"
  ) {
    throw new Error("Invalid bookmark channels for host.eventlog.collect");
  }
  for (const channel of ["System", "Application", "Security"]) {
    const bookmark = record[channel];
    if (bookmark !== null && (typeof bookmark !== "string" || bookmark.length > 4096)) {
      throw new Error(`Invalid ${channel} bookmark for host.eventlog.collect`);
    }
  }
}

export function windowsPrivilegedManifest(): Manifest {
  return loadManifest();
}

type CommandResult = { code: number; stdout: string; stderr: string };
type CommandRunner = (
  executable: string,
  input: string,
  timeoutMs: number,
) => Promise<CommandResult>;
let testCommandRunner: CommandRunner | null = null;
export function setWindowsPrivilegedCommandForTest(runner: CommandRunner | null) {
  testCommandRunner = runner;
}

function helperExecutable(): string {
  return Deno.execPath().replace(/[^\\/]+$/, HELPER_CLIENT_EXE);
}

async function runHelperCommand(
  id: string,
  params: Record<string, unknown>,
  timeoutMs: number,
  requestId: string,
): Promise<CommandResult> {
  const request = JSON.stringify({ v: 1, id, params, requestId }) + "\n";
  if (testCommandRunner) return await testCommandRunner(helperExecutable(), request, timeoutMs);
  if (Deno.build.os !== "windows") throw new Error("Windows helper service is not available");
  const command = new Deno.Command(helperExecutable(), {
    args: ["helper-call"],
    stdin: "piped",
    stdout: "piped",
    stderr: "piped",
  }).spawn();
  const timer = setTimeout(() => command.kill("SIGTERM"), timeoutMs);
  try {
    const writer = command.stdin.getWriter();
    await writer.write(new TextEncoder().encode(request));
    await writer.close();
    const output = await command.output();
    const decoder = new TextDecoder();
    const stdout = decoder.decode(output.stdout);
    const stderr = decoder.decode(output.stderr).trim();
    if (!output.success && stderr) {
      throw new Error(`Windows helper pipe unavailable: ${stderr}`);
    }
    return { code: output.code, stdout, stderr };
  } catch (error) {
    if (error instanceof Error && error.message.startsWith("Windows helper pipe unavailable:")) {
      throw error;
    }
    const details = error instanceof Error ? error.message : String(error);
    throw new Error(`Windows helper pipe unavailable: ${details}`);
  } finally {
    clearTimeout(timer);
  }
}

function parseHelperResponse(result: CommandResult, requestId: string) {
  const line = result.stdout.split(/\r?\n/, 1)[0];
  const raw = JSON.parse(line) as Record<string, unknown>;
  if (raw.v !== 1 || raw.requestId !== requestId) {
    throw new Error("Invalid helper response framing");
  }
  const stdout = typeof raw.stdout === "string" ? raw.stdout : "";
  const stderr = typeof raw.stderr === "string" ? raw.stderr : "";
  if (
    new TextEncoder().encode(stdout).byteLength > MAX_STDOUT_BYTES ||
    new TextEncoder().encode(stderr).byteLength > MAX_STDERR_BYTES
  ) {
    throw new Error("Helper response exceeded its output budget");
  }
  return { code: Number.isInteger(raw.code) ? raw.code as number : 1, stdout, stderr };
}

export async function runWindowsPrivileged(
  id: string,
  params: Record<string, unknown>,
  timeoutMs: number,
) {
  validateWindowsPrivilegedRequest(id, params);
  const requestId = crypto.randomUUID();
  const result = await runHelperCommand(id, params, timeoutMs, requestId);
  return parseHelperResponse(result, requestId);
}

/** Collects bounded host observations from the native helper without invoking PowerShell. */
export async function runWindowsHostMetrics(topProcesses = 10, timeoutMs = 20_000) {
  if (!Number.isInteger(topProcesses) || topProcesses < 1 || topProcesses > 20) {
    throw new Error("Invalid top process count");
  }
  const requestId = crypto.randomUUID();
  const result = await runHelperCommand(
    "host.metrics.collect",
    { topProcesses },
    timeoutMs,
    requestId,
  );
  return parseHelperResponse(result, requestId);
}

/** Collects bounded Windows Event Log observations from the native helper. */
export async function runWindowsEventLog(
  bookmarks: Record<"System" | "Application" | "Security", string | null>,
  maxEvents = 100,
  timeoutMs = 20_000,
) {
  const params = { bookmarks, maxEvents };
  validateWindowsEventLogParams(params);
  const requestId = crypto.randomUUID();
  const result = await runHelperCommand("host.eventlog.collect", params, timeoutMs, requestId);
  return parseHelperResponse(result, requestId);
}

export function validateWindowsUpdateApply(params: unknown): {
  msiPath: string;
  sha256: string;
  version: string;
  jobUUID?: string;
} {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    throw new Error("Invalid parameters for agent.update.apply");
  }
  const value = params as Record<string, unknown>;
  const keys = Object.keys(value).sort((a, b) => a.localeCompare(b)).join(",");
  if (keys !== "jobUUID,msiPath,sha256,version" && keys !== "msiPath,sha256,version") {
    throw new Error("Unexpected parameters for agent.update.apply");
  }
  const { msiPath, sha256, version, jobUUID } = value;
  if (
    typeof msiPath !== "string" || !/^[a-z]:\\[^\0]{1,500}\.msi$/i.test(msiPath) ||
    msiPath.includes("..")
  ) {
    throw new Error("Invalid MSI path for agent.update.apply");
  }
  if (typeof sha256 !== "string" || !/^[a-f0-9]{64}$/i.test(sha256)) {
    throw new Error("Invalid SHA-256 for agent.update.apply");
  }
  if (typeof version !== "string" || !/^[0-9A-Za-z.+-]{1,64}$/.test(version)) {
    throw new Error("Invalid version for agent.update.apply");
  }
  if (
    jobUUID !== undefined &&
    (typeof jobUUID !== "string" || !/^[0-9A-Za-z_-]{1,128}$/.test(jobUUID))
  ) {
    throw new Error("Invalid job UUID for agent.update.apply");
  }
  return { msiPath, sha256, version, ...(jobUUID === undefined ? {} : { jobUUID }) };
}

export async function runWindowsUpdateApply(params: Record<string, unknown>, timeoutMs: number) {
  const validated = validateWindowsUpdateApply(params);
  const requestId = crypto.randomUUID();
  const result = await runHelperCommand("agent.update.apply", validated, timeoutMs, requestId);
  const response = parseHelperResponse(result, requestId);
  if (response.code !== 0) {
    throw new Error(response.stderr || response.stdout || "Windows helper rejected the update");
  }
  return response;
}

export async function runWindowsUpdateStateRead(timeoutMs = 20_000): Promise<string> {
  const requestId = crypto.randomUUID();
  const result = await runHelperCommand("agent.update.state.read", {}, timeoutMs, requestId);
  const response = parseHelperResponse(result, requestId);
  if (response.code !== 0) {
    throw new Error(response.stderr || response.stdout || "Windows helper rejected the state read");
  }
  return response.stdout;
}
