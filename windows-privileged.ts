import { byteBudget, readCommandOutput } from "./bounded-io.ts";

export type WindowsPrivilegedId =
  | "windows-update-install"
  | "windows-update-search"
  | "windows-posture"
  | "defender-update"
  | "defender-quick-scan"
  | "defender-full-scan"
  | "crowdsec-install"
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
    await Deno.stat(PIPE_PATH);
    const conn = await Deno.open(PIPE_PATH, { read: true, write: true });
    return {
      readable: conn.readable,
      writable: conn.writable,
      close: () => conn.close(),
    };
  } catch {
    return null;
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

async function runLegacy(entry: ManifestEntry, params: Record<string, unknown>, timeoutMs: number) {
  const stateDir = Deno.env.get("MNSCLOUD_AGENT_STATE_DIR") ??
    `${Deno.env.get("ProgramData") ?? "C:\\ProgramData"}\\MNSCloud\\Agent`;
  const path = `${stateDir}\\ps-params-${crypto.randomUUID()}.json`;
  const installDir = Deno.env.get("MNSCLOUD_AGENT_INSTALL_DIR") ?? Deno.cwd();
  const script = `${installDir}\\windows\\ps\\${entry.file}`;
  await Deno.mkdir(stateDir, { recursive: true });
  await Deno.writeTextFile(path, JSON.stringify(params));
  try {
    const child = new Deno.Command(Deno.env.get("MNSCLOUD_POWERSHELL") ?? "powershell.exe", {
      args: ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script],
      env: { ...Deno.env.toObject(), MNSCLOUD_PS_PARAMS: path },
      stdout: "piped",
      stderr: "piped",
    }).spawn();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGTERM");
    }, timeoutMs);
    try {
      const [stdout, stderr, status] = await Promise.all([
        readCommandOutput(child.stdout, MAX_STDOUT_BYTES),
        readCommandOutput(child.stderr, MAX_STDERR_BYTES),
        child.status,
      ]);
      return {
        code: timedOut ? 124 : status.code,
        stdout,
        stderr: timedOut ? "Command timed out." : stderr,
      };
    } finally {
      clearTimeout(timer);
    }
  } finally {
    await Deno.remove(path).catch(() => undefined);
  }
}

export async function runWindowsPrivileged(
  id: string,
  params: Record<string, unknown>,
  timeoutMs: number,
) {
  const entry = validateWindowsPrivilegedRequest(id, params);
  const pipe = await openPipe();
  if (pipe) {
    try {
      return await runPipe(id, params, timeoutMs, pipe);
    } finally {
      pipe.close?.();
    }
  }
  return await runLegacy(entry, params, timeoutMs);
}
