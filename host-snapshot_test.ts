import {
  capResources,
  mapHostMetrics,
  normalizeHostMetrics,
  parseLinuxProcesses,
} from "./host-snapshot.ts";

function assertEquals(actual: unknown, expected: unknown) {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(`Expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`);
  }
}

const sample = {
  v: 1,
  observedAt: "2026-12-16T00:00:00Z",
  bootTime: "2026-12-15T00:00:00Z",
  uptimeSeconds: 86400,
  cpu: { usagePercent: 12, queueLength: 1, cores: [{ name: "0", usagePercent: 10 }] },
  memory: {
    totalBytes: 1000,
    availableBytes: 400,
    pagefileTotalBytes: 2000,
    pagefileUsedBytes: 100,
  },
  volumes: [{ name: "C:", label: null, fileSystem: "NTFS", totalBytes: 10000, freeBytes: 2500 }],
  physicalDisks: [],
  nics: [],
  services: [],
  topProcesses: [{ pid: 4, name: "System", cpuPercent: 1, memoryBytes: 1024 }],
};
Deno.test("normalizes helper data and maps contract resources", () => {
  const data = normalizeHostMetrics(sample);
  if (!data) throw new Error("expected valid sample");
  const mapped = mapHostMetrics(data);
  assertEquals(mapped.legacy.diskAvailableBytes, 2500);
  assertEquals(mapped.resources.map((r) => `${r.kind}:${r.name}`), [
    "system:host",
    "cpu:_total",
    "pagefile:pagefile",
    "filesystem:C:",
    "cpu:0",
  ]);
});
Deno.test("omits a zero-total pagefile instead of emitting an invalid percentage", () => {
  const data = normalizeHostMetrics({
    ...sample,
    memory: { ...sample.memory, pagefileTotalBytes: 0, pagefileUsedBytes: 0 },
  });
  if (!data) throw new Error("expected valid sample");
  if (mapHostMetrics(data).resources.some((resource) => resource.kind === "pagefile")) {
    throw new Error("zero-total pagefile should be omitted");
  }
});
Deno.test("caps resources by contract priority and parses Linux processes", () => {
  const resources = Array.from(
    { length: 70 },
    (_, i) => ({ kind: "cpu" as const, name: String(i), values: {} }),
  );
  assertEquals(capResources(resources).length, 64);
  assertEquals(parseLinuxProcesses("12 worker 2.5 100\n13 bad 1.0 nope")[0].memoryBytes, 102400);
});
Deno.test("parses the union of the top 20 Linux processes by CPU and memory", () => {
  const rows = Array.from(
    { length: 100 },
    (_, i) =>
      `${i + 1} process${i + 1} ${i === 99 ? 99 : 0} ${i === 99 ? 0 : i === 98 ? 9999 : i + 1}`,
  );
  const processes = parseLinuxProcesses(rows.join("\n"));
  assertEquals(processes.length, 21);
  if (!processes.some((process) => process.pid === 100)) throw new Error("CPU leader missing");
  if (!processes.some((process) => process.pid === 99)) throw new Error("memory leader missing");
});
