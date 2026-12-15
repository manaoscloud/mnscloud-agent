import { byteBudget } from "./bounded-io.ts";

export type WindowsPrivilegedId =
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
  | "windows-reboot";

type ParamRule = { type: "string" | "string[]" | "boolean" | "integer"; enum?: string[] };
type ManifestEntry = {
  id: WindowsPrivilegedId;
  file: string;
  sha256: string;
  params: Record<string, ParamRule>;
};
type Manifest = { scripts: ManifestEntry[] };

const PIPE_PATH = "\\\\.\\pipe\\mnscloud-agent-helper";
const MAX_LINE_BYTES = 1024 * 1024;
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
  const entry = entries().get(id as WindowsPrivilegedId);
  if (!entry) throw new Error(`Unknown Windows privileged script: ${id}`);
  validateParams(entry, params);
  return entry;
}

export function windowsPrivilegedManifest(): Manifest {
  return loadManifest();
}

type Pipe = {
  readable: ReadableStream<Uint8Array>;
  writable: WritableStream<Uint8Array>;
  close?: () => void;
};
let testPipe: ((path: string) => Promise<Pipe | null>) | null = null;
export function setWindowsPrivilegedPipeForTest(factory: typeof testPipe) {
  testPipe = factory;
}

async function openPipe(): Promise<Pipe | null> {
  if (testPipe) return await testPipe(PIPE_PATH);
  if (Deno.build.os !== "windows") return null;
  try {
    const conn = await Deno.open(PIPE_PATH, { read: true, write: true });
    return {
      readable: conn.readable,
      writable: conn.writable,
      close: () => conn.close(),
    };
  } catch (error) {
    const details = error instanceof Error ? error.message : String(error);
    const code = typeof error === "object" && error !== null && "code" in error
      ? String((error as { code?: unknown }).code ?? "")
      : "";
    throw new Error(
      `Windows helper pipe unavailable: ${code ? `os error ${code} ` : ""}${details}`,
    );
  }
}

async function readLine(stream: ReadableStream<Uint8Array>, timeoutMs: number): Promise<string> {
  const bounded = stream.pipeThrough(byteBudget(MAX_LINE_BYTES));
  const reader = bounded.getReader();
  const decoder = new TextDecoder();
  let text = "";
  const deadline = new Promise<never>((_, reject) =>
    setTimeout(() => reject(new Error("Windows privileged helper timed out")), timeoutMs)
  );
  const operation = (async () => {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      text += decoder.decode(value, { stream: true });
      const end = text.indexOf("\n");
      if (end >= 0) return text.slice(0, end).replace(/\r$/, "");
      if (text.length > MAX_LINE_BYTES) throw new Error("Helper response exceeded its byte budget");
    }
    throw new Error("Helper closed without a response");
  })();
  try {
    return await Promise.race([operation, deadline]);
  } finally {
    await reader.cancel().catch(() => undefined);
  }
}

async function runPipe(id: string, params: Record<string, unknown>, timeoutMs: number, pipe: Pipe) {
  const requestId = crypto.randomUUID();
  const writer = pipe.writable.getWriter();
  try {
    await writer.write(
      new TextEncoder().encode(JSON.stringify({ v: 1, id, params, requestId }) + "\n"),
    );
  } finally {
    writer.releaseLock();
  }
  const raw = JSON.parse(await readLine(pipe.readable, timeoutMs)) as Record<string, unknown>;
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
  const pipe = await openPipe();
  if (pipe) {
    try {
      return await runPipe(id, params, timeoutMs, pipe);
    } finally {
      pipe.close?.();
    }
  }
  throw new Error("Windows helper service is not available");
}

export function validateWindowsUpdateApply(params: unknown): {
  msiPath: string;
  sha256: string;
  version: string;
} {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    throw new Error("Invalid parameters for agent.update.apply");
  }
  const value = params as Record<string, unknown>;
  const keys = Object.keys(value).sort((a, b) => a.localeCompare(b)).join(",");
  if (keys !== "msiPath,sha256,version") {
    throw new Error("Unexpected parameters for agent.update.apply");
  }
  const { msiPath, sha256, version } = value;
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
  return { msiPath, sha256, version };
}

export async function runWindowsUpdateApply(params: Record<string, unknown>, timeoutMs: number) {
  const validated = validateWindowsUpdateApply(params);
  const pipe = await openPipe();
  if (!pipe) throw new Error("Windows helper service is not available");
  try {
    const result = await runPipe("agent.update.apply", validated, timeoutMs, pipe);
    if (result.code !== 0) {
      throw new Error(result.stderr || result.stdout || "Windows helper rejected the update");
    }
    return result;
  } finally {
    pipe.close?.();
  }
}
