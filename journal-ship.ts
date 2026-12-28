/** Linux journald to Logs-node syslog TLS shipper. */

export const JOURNAL_SHIP_CAPABILITY = "mnscloud.logs.journal.ship.v1";
export const JOURNAL_CONFIG_PATH = "/agent/logs/journal-config";
const UNIT_PATTERN = /^[A-Za-z0-9@._:-]+$/;
const MAX_LINE_BYTES = 256 * 1024;

export type JournalSourceConfig = {
  sourceUUID: string;
  nodeAddress: string;
  tlsPort: number;
  caPem: string;
  caFingerprint: string;
  minPriority: number;
  allowUnits: string[];
  denyUnits: string[];
  rateLimit: number;
  hostname?: string;
};

type JournalConfigResponse = {
  revision: string;
  sources: JournalSourceConfig[];
  unavailable?: boolean;
};

type JournalEntry = {
  [key: string]: unknown;
  MESSAGE?: unknown;
  PRIORITY?: unknown;
  SYSTEMD_UNIT?: unknown;
  _SYSTEMD_UNIT?: unknown;
  __CURSOR?: unknown;
  __REALTIME_TIMESTAMP?: unknown;
  SYSLOG_IDENTIFIER?: unknown;
  _PID?: unknown;
};

export type JournalShipperStats = {
  sent: number;
  dropped: number;
  errors: number;
};

export type JournalShipperDeps = {
  command?: string;
  spawn?: (command: string, args: string[]) => Deno.ChildProcess;
  connectTls?: (
    options: { hostname: string; port: number; caCerts: string[] },
  ) => Promise<Deno.Conn>;
  sleep?: (milliseconds: number) => Promise<void>;
  now?: () => number;
  random?: () => number;
};

function asString(value: unknown, fallback = "") {
  return typeof value === "string" ? value.trim() : fallback;
}

function asNumber(value: unknown, fallback: number) {
  const number = typeof value === "number" ? value : Number(value);
  return Number.isFinite(number) ? number : fallback;
}

function safeHost(value: unknown) {
  const host = asString(value);
  if (!host || host.length > 253 || /[\s/\\]/.test(host)) {
    throw new Error("Invalid Logs node address.");
  }
  return host;
}

function safeUnits(value: unknown) {
  if (!Array.isArray(value) || value.length > 256) return [];
  return value.map((item) => asString(item)).filter((item) => UNIT_PATTERN.test(item));
}

function sourceFromRecord(value: unknown): JournalSourceConfig | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const row = value as Record<string, unknown>;
  const sourceUUID = asString(row.sourceUUID ?? row.uuid);
  const port = asNumber(row.tlsPort ?? row.logsNodeTlsPort, 0);
  const minPriority = asNumber(row.minPriority ?? row.journalMinPriority, 6);
  const rateLimit = asNumber(row.rateLimit ?? row.journalRateLimit, 200);
  if (!sourceUUID || !/^[0-9a-fA-F-]{8,128}$/.test(sourceUUID)) return null;
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  if (!Number.isInteger(minPriority) || minPriority < 0 || minPriority > 7) return null;
  if (!Number.isInteger(rateLimit) || rateLimit < 1 || rateLimit > 5000) return null;
  const allowUnits = safeUnits(row.allowUnits ?? row.journalUnitsAllow);
  const denyUnits = safeUnits(row.denyUnits ?? row.journalUnitsDeny);
  const caPem = asString(row.caPem ?? row.caPEM);
  const caFingerprint = asString(row.caFingerprint ?? row.caSha256).toLowerCase().replace(/:/g, "");
  if (!caPem || !/^[a-f0-9]{64}$/.test(caFingerprint)) return null;
  try {
    return {
      sourceUUID,
      nodeAddress: safeHost(row.nodeAddress ?? row.logsNodeAddress ?? row.address),
      tlsPort: port,
      caPem,
      caFingerprint,
      minPriority,
      allowUnits,
      denyUnits,
      rateLimit,
      hostname: asString(row.hostname) || undefined,
    };
  } catch {
    return null;
  }
}

export function parseJournalConfig(payload: unknown): JournalConfigResponse {
  const root = payload && typeof payload === "object" && !Array.isArray(payload)
    ? payload as Record<string, unknown>
    : {};
  const data = root.data && typeof root.data === "object" && !Array.isArray(root.data)
    ? root.data as Record<string, unknown>
    : root;
  const rows = Array.isArray(data.sources) ? data.sources : [];
  return {
    revision: asString(data.revision),
    sources: rows.map(sourceFromRecord).filter((item): item is JournalSourceConfig =>
      item !== null
    ),
  };
}

export function priorityOf(entry: JournalEntry) {
  const priority = asNumber(entry.PRIORITY, 6);
  return Number.isInteger(priority) ? priority : 6;
}

export function maskJournalMessage(message: string) {
  return message
    .replace(/(bearer|basic)\s+[A-Za-z0-9._~+\/-]+=*/gi, "$1 [REDACTED]")
    .replace(
      /(password|passwd|secret|token|api[_-]?key|private[_-]?key)\s*[:=]\s*[^\s,;]+/gi,
      "$1=[REDACTED]",
    )
    .replace(/-----BEGIN [^-]+-----[\s\S]*?-----END [^-]+-----/g, "[REDACTED_KEY]");
}

function timestamp(entry: JournalEntry) {
  const micros = asNumber(entry.__REALTIME_TIMESTAMP, 0);
  return micros > 0 ? new Date(Math.floor(micros / 1000)).toISOString() : new Date().toISOString();
}

export function journalEntryToFrame(entry: JournalEntry, source: JournalSourceConfig) {
  const unit = asString(entry.SYSTEMD_UNIT ?? entry._SYSTEMD_UNIT);
  if (unit && !UNIT_PATTERN.test(unit)) return null;
  if (source.allowUnits.length && !source.allowUnits.includes(unit)) return null;
  if (source.denyUnits.includes(unit)) return null;
  if (priorityOf(entry) > source.minPriority) return null;
  const message = maskJournalMessage(asString(entry.MESSAGE)).replace(/[\r\n]+/g, " ").slice(
    0,
    64 * 1024,
  );
  const app =
    asString(entry.SYSLOG_IDENTIFIER, "mnscloud-agent").replace(/[^A-Za-z0-9_.-]/g, "_").slice(
      0,
      48,
    ) || "mnscloud-agent";
  const procid = asString(entry._PID, "-").replace(/[^A-Za-z0-9_.-]/g, "_").slice(0, 32) || "-";
  const host = source.hostname?.replace(/[^A-Za-z0-9_.:-]/g, "_") || "-";
  const frame = `<${Math.max(0, Math.min(191, priorityOf(entry)))}>1 ${
    timestamp(entry)
  } ${host} ${app} ${procid} - ${message}\n`;
  const bytes = new TextEncoder().encode(frame);
  return { frame: `${bytes.byteLength}:${frame}`, cursor: asString(entry.__CURSOR) };
}

async function caFingerprint(caPem: string) {
  const values = [new TextEncoder().encode(caPem)];
  const body = caPem.replace(/-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s/g, "");
  try {
    values.push(Uint8Array.from(atob(body), (item) => item.charCodeAt(0)));
  } catch { /* Malformed certificate data is rejected by TLS. */ }
  const fingerprints: string[] = [];
  for (const value of values) {
    const digest = await crypto.subtle.digest("SHA-256", value);
    fingerprints.push(
      [...new Uint8Array(digest)].map((item) => item.toString(16).padStart(2, "0")).join(""),
    );
  }
  return fingerprints;
}

async function verifiedConnect(source: JournalSourceConfig, deps: JournalShipperDeps) {
  if (!(await caFingerprint(source.caPem)).includes(source.caFingerprint)) {
    throw new Error("Logs node CA fingerprint mismatch.");
  }
  const connect = deps.connectTls ??
    ((options: { hostname: string; port: number; caCerts: string[] }) => Deno.connectTls(options));
  return await connect({
    hostname: source.nodeAddress,
    port: source.tlsPort,
    caCerts: [source.caPem],
  });
}

function defaultSpawn(command: string, args: string[]) {
  return new Deno.Command(command, { args, stdout: "piped", stderr: "piped" }).spawn();
}

async function writeAll(conn: Deno.Conn, text: string) {
  const bytes = new TextEncoder().encode(text);
  let offset = 0;
  while (offset < bytes.length) offset += await conn.write(bytes.subarray(offset));
}

export async function shipJournalSourceOnce(
  source: JournalSourceConfig,
  cursorPath: string,
  deps: JournalShipperDeps = {},
  signal?: AbortSignal,
): Promise<JournalShipperStats> {
  const stats: JournalShipperStats = { sent: 0, dropped: 0, errors: 0 };
  const cursor = await Deno.readTextFile(cursorPath).catch(() => "").then((value) => value.trim());
  const args = ["--follow", "--output=json", ...(cursor ? ["--after-cursor", cursor] : [])];
  const spawn = deps.spawn ?? defaultSpawn;
  const conn = await verifiedConnect(source, deps);
  const child = spawn(deps.command ?? "journalctl", args);
  const reader = child.stdout.getReader();
  const abort = () => {
    try {
      conn.close();
    } catch { /* already closed */ }
    try {
      child.kill("SIGTERM");
    } catch { /* already exited */ }
  };
  signal?.addEventListener("abort", abort, { once: true });
  const decoder = new TextDecoder();
  let pending = "";
  let tokenCount = source.rateLimit;
  let tokenAt = Date.now();
  try {
    while (!signal?.aborted) {
      const { value, done } = await reader.read();
      if (done) break;
      pending += decoder.decode(value, { stream: true });
      if (pending.length > MAX_LINE_BYTES * 2) {
        pending = pending.slice(-MAX_LINE_BYTES);
        stats.dropped++;
      }
      let newline = pending.indexOf("\n");
      while (newline >= 0) {
        const line = pending.slice(0, newline).trim();
        pending = pending.slice(newline + 1);
        newline = pending.indexOf("\n");
        if (!line || line.length > MAX_LINE_BYTES) {
          stats.dropped++;
          continue;
        }
        let entry: JournalEntry;
        try {
          const parsed = JSON.parse(line);
          if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
            throw new Error("not object");
          }
          entry = parsed as JournalEntry;
        } catch {
          stats.dropped++;
          continue;
        }
        const output = journalEntryToFrame(entry, source);
        if (!output) continue;
        const now = Date.now();
        tokenCount = Math.min(
          source.rateLimit,
          tokenCount + ((now - tokenAt) * source.rateLimit) / 1000,
        );
        tokenAt = now;
        if (tokenCount < 1) {
          stats.dropped++;
          continue;
        }
        await writeAll(conn, output.frame);
        tokenCount--;
        stats.sent++;
        if (output.cursor) {
          await Deno.writeTextFile(cursorPath, `${output.cursor}\n`, { mode: 0o600 });
        }
      }
    }
  } catch {
    stats.errors++;
  } finally {
    signal?.removeEventListener("abort", abort);
    reader.releaseLock();
    try {
      conn.close();
    } catch { /* already closed */ }
    try {
      child.kill("SIGTERM");
    } catch { /* already exited */ }
    await child.status.catch(() => undefined);
  }
  return stats;
}

export async function fetchJournalConfig(
  apiBase: string,
  token: string,
  agentUUID: string,
  requestTimeoutMs = 30_000,
): Promise<JournalConfigResponse> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), requestTimeoutMs);
  try {
    const response = await fetch(`${apiBase.replace(/\/+$/, "")}/api/v1${JOURNAL_CONFIG_PATH}`, {
      headers: {
        authorization: `Bearer ${token}`,
        "x-mnscloud-agent-uuid": agentUUID,
      },
      signal: controller.signal,
    });
    if (response.status === 404) return { revision: "", sources: [], unavailable: true };
    if (!response.ok) throw new Error(`Journal config returned HTTP ${response.status}.`);
    return parseJournalConfig(await response.json());
  } finally {
    clearTimeout(timer);
  }
}

export function journalCursorPath(tokenPath: string, sourceUUID: string) {
  const slash = Math.max(tokenPath.lastIndexOf("/"), tokenPath.lastIndexOf("\\"));
  const dir = slash >= 0 ? tokenPath.slice(0, slash) : ".";
  return `${dir}${
    dir.endsWith("/") || dir.endsWith("\\") ? "" : "/"
  }journal-cursors/${sourceUUID}.cursor`;
}

export class JournalShipManager {
  private revision = "";
  private stop = new AbortController();
  private readonly running = new Map<string, Promise<void>>();
  private totals: JournalShipperStats = { sent: 0, dropped: 0, errors: 0 };
  constructor(private readonly tokenPath: string, private readonly deps: JournalShipperDeps = {}) {}

  async apply(config: JournalConfigResponse) {
    if (config.revision === this.revision) return false;
    this.revision = config.revision;
    this.stop.abort();
    this.stop = new AbortController();
    for (const source of config.sources) {
      const cursorPath = journalCursorPath(this.tokenPath, source.sourceUUID);
      await Deno.mkdir(cursorPath.slice(0, cursorPath.lastIndexOf("/")), {
        recursive: true,
        mode: 0o700,
      });
      const task = this.run(source, cursorPath, this.stop.signal);
      this.running.set(source.sourceUUID, task);
      void task.finally(() => this.running.delete(source.sourceUUID));
    }
    return true;
  }

  private async run(source: JournalSourceConfig, cursorPath: string, signal: AbortSignal) {
    let backoff = 1000;
    while (!signal.aborted) {
      let result: JournalShipperStats;
      try {
        result = await shipJournalSourceOnce(source, cursorPath, this.deps, signal);
      } catch {
        result = { sent: 0, dropped: 0, errors: 1 };
      }
      this.totals.sent += result.sent;
      this.totals.dropped += result.dropped;
      this.totals.errors += result.errors;
      if (result.errors) backoff = Math.min(backoff * 2, 60_000);
      else backoff = 1000;
      if (!signal.aborted) {
        await (this.deps.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms))))(
          backoff,
        );
      }
    }
  }

  close() {
    this.stop.abort();
  }

  stats() {
    return { ...this.totals };
  }
}
