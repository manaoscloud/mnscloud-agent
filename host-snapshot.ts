import type { ResourceSample } from "./host-resources.ts";

export type HostService = {
  name: string;
  displayName: string;
  startType: "automatic" | "automatic-delayed";
  state: "stopped" | "stop-pending" | "start-pending" | "paused";
};
export type TopProcess = {
  pid: number;
  name: string;
  cpuPercent: number | null;
  memoryBytes: number;
};
export type HostSnapshot = {
  observedAt: string;
  bootTime: string | null;
  services: HostService[];
  topProcesses: TopProcess[];
};
export type HostMetricsData = {
  v: 1;
  observedAt: string;
  bootTime: string;
  uptimeSeconds: number;
  cpu: {
    usagePercent: number | null;
    queueLength: number | null;
    cores: { name: string; usagePercent: number | null }[];
  };
  memory: {
    totalBytes: number;
    availableBytes: number;
    pagefileTotalBytes: number | null;
    pagefileUsedBytes: number | null;
  };
  volumes: {
    name: string;
    label: string | null;
    fileSystem: string | null;
    totalBytes: number;
    freeBytes: number;
  }[];
  physicalDisks: {
    name: string;
    readIops: number | null;
    writeIops: number | null;
    readLatencyMs: number | null;
    writeLatencyMs: number | null;
  }[];
  nics: {
    name: string;
    rxBps: number | null;
    txBps: number | null;
    rxPps: number | null;
    txPps: number | null;
    rxErrorsPs: number | null;
    txErrorsPs: number | null;
    rxDropsPs: number | null;
    txDropsPs: number | null;
  }[];
  services: HostService[];
  topProcesses: TopProcess[];
};

const MAX_NAME = 190;
export const MAX_HOST_RESOURCES = 256;
const finite = (value: unknown, min = 0, max = Number.MAX_SAFE_INTEGER) =>
  typeof value === "number" && Number.isFinite(value) && value >= min && value <= max
    ? value
    : null;
const text = (value: unknown, max = MAX_NAME) =>
  typeof value === "string" && value.length <= max && [...value].every((c) => {
      const code = c.codePointAt(0) ?? 0;
      return code > 0x1f && code !== 0x7f;
    })
    ? value
    : null;
const iso = (value: unknown) =>
  typeof value === "string" && !Number.isNaN(Date.parse(value)) ? value : null;

type UnknownRecord = Record<string, unknown>;
function boundedService(value: unknown): HostService | null {
  if (!value || typeof value !== "object") return null;
  const item = value as Record<string, unknown>;
  const name = text(item.name), displayName = text(item.displayName);
  const startType = item.startType, state = item.state;
  if (
    !name || !displayName || (startType !== "automatic" && startType !== "automatic-delayed") ||
    !["stopped", "stop-pending", "start-pending", "paused"].includes(String(state))
  ) return null;
  return { name, displayName, startType, state: state as HostService["state"] };
}
function boundedProcess(value: unknown): TopProcess | null {
  if (!value || typeof value !== "object") return null;
  const item = value as Record<string, unknown>;
  const pid = finite(item.pid, 0, 0x7fffffff), name = text(item.name);
  const memoryBytes = finite(item.memoryBytes, 0);
  if (
    pid === null || !name || memoryBytes === null || !Number.isSafeInteger(pid) ||
    !Number.isSafeInteger(memoryBytes)
  ) return null;
  const cpuPercent = item.cpuPercent === null ? null : finite(item.cpuPercent, 0, 100);
  return { pid, name, cpuPercent, memoryBytes };
}

export function normalizeHostMetrics(raw: unknown): HostMetricsData | null {
  if (!raw || typeof raw !== "object") return null;
  const item = raw as UnknownRecord;
  const observedAt = iso(item.observedAt), bootTime = iso(item.bootTime);
  if (item.v !== 1 || !observedAt || !bootTime) return null;
  const uptimeSeconds = finite(item.uptimeSeconds, 0);
  const cpu = item.cpu as UnknownRecord, memory = item.memory as UnknownRecord;
  if (!cpu || !memory || uptimeSeconds === null || !Number.isSafeInteger(uptimeSeconds)) {
    return null;
  }
  const numberField = (v: unknown, max = Number.MAX_SAFE_INTEGER) =>
    v === null ? null : finite(v, 0, max);
  const cores = Array.isArray(cpu.cores)
    ? cpu.cores.slice(0, 128).flatMap((v: UnknownRecord) => {
      const name = text(v?.name, 32);
      const usagePercent = numberField(v?.usagePercent, 100);
      return name && usagePercent !== undefined ? [{ name, usagePercent }] : [];
    })
    : [];
  const volumes = Array.isArray(item.volumes)
    ? item.volumes.slice(0, 64).flatMap((v: UnknownRecord) => {
      const name = text(v?.name, 32),
        totalBytes = finite(v?.totalBytes, 1),
        freeBytes = finite(v?.freeBytes, 0);
      return name && totalBytes !== null && freeBytes !== null && freeBytes <= totalBytes
        ? [{
          name,
          label: text(v?.label),
          fileSystem: text(v?.fileSystem, 64),
          totalBytes,
          freeBytes,
        }]
        : [];
    })
    : [];
  const serviceList = Array.isArray(item.services)
    ? item.services.slice(0, 100).map(boundedService).filter((v): v is HostService => v !== null)
    : [];
  const processList = Array.isArray(item.topProcesses)
    ? item.topProcesses.slice(0, 80).map(boundedProcess).filter((v): v is TopProcess => v !== null)
    : [];
  const list = (field: string) =>
    Array.isArray(item[field])
      ? item[field].slice(0, 64).flatMap((v: UnknownRecord) => {
        const name = text(v?.name);
        return name
          ? [{
            name,
            readIops: numberField(v?.readIops),
            writeIops: numberField(v?.writeIops),
            readLatencyMs: numberField(v?.readLatencyMs),
            writeLatencyMs: numberField(v?.writeLatencyMs),
          }]
          : [];
      })
      : [];
  const nics = Array.isArray(item.nics)
    ? item.nics.slice(0, 64).flatMap((v: UnknownRecord) => {
      const name = text(v?.name);
      return name
        ? [{
          name,
          rxBps: numberField(v?.rxBps),
          txBps: numberField(v?.txBps),
          rxPps: numberField(v?.rxPps),
          txPps: numberField(v?.txPps),
          rxErrorsPs: numberField(v?.rxErrorsPs),
          txErrorsPs: numberField(v?.txErrorsPs),
          rxDropsPs: numberField(v?.rxDropsPs),
          txDropsPs: numberField(v?.txDropsPs),
        }]
        : [];
    })
    : [];
  const totalBytes = finite(memory.totalBytes, 1),
    availableBytes = finite(memory.availableBytes, 0);
  if (totalBytes === null || availableBytes === null || availableBytes > totalBytes) return null;
  return {
    v: 1,
    observedAt,
    bootTime,
    uptimeSeconds,
    cpu: {
      usagePercent: numberField(cpu.usagePercent, 100),
      queueLength: numberField(cpu.queueLength),
      cores,
    },
    memory: {
      totalBytes,
      availableBytes,
      pagefileTotalBytes: numberField(memory.pagefileTotalBytes),
      pagefileUsedBytes: numberField(memory.pagefileUsedBytes),
    },
    volumes,
    physicalDisks: list("physicalDisks"),
    nics,
    services: serviceList,
    topProcesses: processList,
  };
}

export function capResources(resources: ResourceSample[]): ResourceSample[] {
  const rank = (r: ResourceSample) =>
    r.kind === "system"
      ? 0
      : r.kind === "cpu" && r.name === "_total"
      ? 1
      : r.kind === "pagefile"
      ? 2
      : r.kind === "filesystem"
      ? 3
      : r.kind === "network"
      ? 4
      : r.kind === "physical_disk"
      ? 5
      : 6;
  return resources.map((r, i) => ({ r, i })).sort((a, b) => rank(a.r) - rank(b.r) || a.i - b.i)
    .slice(0, MAX_HOST_RESOURCES).map(({ r }) => r);
}

export function mapHostMetrics(
  data: HostMetricsData,
): {
  legacy: {
    cpuUsagePercent: number | null;
    memoryTotalBytes: number;
    memoryAvailableBytes: number;
    diskTotalBytes: number;
    diskAvailableBytes: number;
  };
  resources: ResourceSample[];
  hostSnapshot: HostSnapshot;
} {
  const resources: ResourceSample[] = [
    { kind: "system", name: "host", values: { uptime_seconds: data.uptimeSeconds } },
    {
      kind: "cpu",
      name: "_total",
      values: Object.fromEntries(
        [["usage_percent", data.cpu.usagePercent], ["queue_length", data.cpu.queueLength]]
          .filter(([, value]) => value !== null),
      ),
    },
    ...(data.memory.pagefileTotalBytes === null || data.memory.pagefileTotalBytes <= 0 ? [] : [{
      kind: "pagefile" as const,
      name: "pagefile",
      values: {
        total_bytes: data.memory.pagefileTotalBytes,
        ...(data.memory.pagefileUsedBytes === null ? {} : {
          used_bytes: data.memory.pagefileUsedBytes,
          usage_percent: 100 * data.memory.pagefileUsedBytes / data.memory.pagefileTotalBytes,
        }),
      },
    }]),
    ...data.volumes.map((v) => ({
      kind: "filesystem" as const,
      name: v.name,
      values: {
        total_bytes: v.totalBytes,
        available_bytes: v.freeBytes,
        usage_percent: 100 * (v.totalBytes - v.freeBytes) / v.totalBytes,
      },
    })),
    ...data.nics.map((n) => ({
      kind: "network" as const,
      name: n.name,
      values: Object.fromEntries(
        Object.entries(n).slice(1).filter(([, v]) => v !== null).map((
          [k, v],
        ) => [k.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`), v as number]),
      ),
    })),
    ...data.physicalDisks.map((d) => ({
      kind: "physical_disk" as const,
      name: d.name,
      values: Object.fromEntries(
        Object.entries(d).slice(1).filter(([, v]) => v !== null).map((
          [k, v],
        ) => [k.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`), v as number]),
      ),
    })),
    ...data.cpu.cores.map((c) => ({
      kind: "cpu" as const,
      name: c.name,
      values: c.usagePercent === null ? {} : { usage_percent: c.usagePercent },
    })),
  ];
  return {
    legacy: {
      cpuUsagePercent: data.cpu.usagePercent,
      memoryTotalBytes: data.memory.totalBytes,
      memoryAvailableBytes: data.memory.availableBytes,
      diskTotalBytes: data.volumes[0]?.totalBytes ?? 0,
      diskAvailableBytes: data.volumes[0]?.freeBytes ?? 0,
    },
    resources: capResources(resources),
    hostSnapshot: {
      observedAt: data.observedAt,
      bootTime: data.bootTime,
      services: data.services,
      topProcesses: data.topProcesses,
    },
  };
}

export function parseLinuxProcesses(textValue: string): TopProcess[] {
  const processes = textValue.split("\n").slice(0, 5000).flatMap((line) => {
    const fields = line.trim().split(/\s+/);
    if (fields.length < 4) return [];
    const pid = Number(fields[0]), cpu = Number(fields.at(-2)), rss = Number(fields.at(-1));
    const name = text(fields.slice(1, -2).join(" "));
    if (
      !Number.isSafeInteger(pid) || !name || !Number.isFinite(rss) || rss < 0 ||
      !Number.isSafeInteger(rss)
    ) return [];
    return [{
      pid,
      name,
      cpuPercent: Number.isFinite(cpu) ? Math.max(0, Math.min(100, cpu)) : null,
      memoryBytes: rss * 1024,
    }];
  }).filter((p) => p.pid > 0);
  const byCpu = [...processes].sort((a, b) =>
    (b.cpuPercent ?? -1) - (a.cpuPercent ?? -1) || b.memoryBytes - a.memoryBytes || a.pid - b.pid
  ).slice(0, 20);
  const byMemory = [...processes].sort((a, b) =>
    b.memoryBytes - a.memoryBytes || (b.cpuPercent ?? -1) - (a.cpuPercent ?? -1) || a.pid - b.pid
  ).slice(0, 20);
  const union = new Map<number, TopProcess>();
  for (const process of [...byCpu, ...byMemory]) union.set(process.pid, process);
  return [...union.values()].slice(0, 40);
}
