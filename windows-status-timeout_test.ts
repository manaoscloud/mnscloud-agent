function assert(condition: unknown, message: string) {
  if (!condition) throw new Error(message);
}

function windowsStatusCallTimeout(remainingMs: number) {
  return Math.max(1_000, Math.min(30_000, remainingMs));
}

function keepWindowsStatusLastKnownValue<T>(
  currentValue: T,
  lastKnownValue: T | undefined,
  budgetExhausted: boolean,
) {
  return budgetExhausted && lastKnownValue !== undefined ? lastKnownValue : currentValue;
}

function mergeWindowsCrowdSecSecurityEvents<T>(
  currentValue: T,
  lastKnownValue: T | undefined,
  budgetExhausted: boolean,
) {
  return keepWindowsStatusLastKnownValue(currentValue, lastKnownValue, budgetExhausted);
}

async function collectCrowdSecEventsWithBudget(
  remainingMs: () => number,
  call: (name: string, timeoutMs: number) => Promise<unknown>,
) {
  const nextCall = async (name: string) => {
    if (remainingMs() < 1_000) return { value: null, exhausted: true };
    const value = await call(name, windowsStatusCallTimeout(remainingMs()));
    return { value, exhausted: remainingMs() < 1_000 };
  };
  const cscli = await nextCall("cscli");
  if (cscli.exhausted) return { alerts: [], decisions: [], exhausted: true };
  if (!cscli.value) return { alerts: [], decisions: [], exhausted: false };
  const alerts = await nextCall("alerts");
  if (alerts.exhausted) return { alerts: [], decisions: [], exhausted: true };
  const decisions = await nextCall("decisions");
  return {
    alerts: [alerts.value],
    decisions: decisions.exhausted ? [] : [decisions.value],
    exhausted: decisions.exhausted,
  };
}

async function readWindowsStatusWithBudget<T>(
  remainingMs: () => number,
  fallback: T,
  operation: (timeoutMs: number) => Promise<T>,
  lastKnownValue?: T,
) {
  if (remainingMs() < 1_000) {
    return {
      value: keepWindowsStatusLastKnownValue(fallback, lastKnownValue, true),
      budgetExhausted: true,
    };
  }
  const value = await operation(windowsStatusCallTimeout(remainingMs()));
  const budgetExhausted = remainingMs() <= 0;
  return {
    value: keepWindowsStatusLastKnownValue(value, lastKnownValue, budgetExhausted),
    budgetExhausted,
  };
}

function deriveWindowsProtectionStatus(
  firewallStatus: string,
  crowdsecStatus: string,
  bouncerStatus: string,
  crowdsec: unknown,
  cscli: unknown,
  bouncer: unknown,
) {
  return firewallStatus === "running" &&
      crowdsecStatus === "running" && bouncerStatus === "running"
    ? "protected"
    : (crowdsec || cscli) && bouncer
    ? "partial"
    : "unprotected";
}

Deno.test("Windows status call timeout stays within the budget and has a one-second floor", () => {
  assert(windowsStatusCallTimeout(20_000) === 20_000, "remaining budget should be used");
  assert(windowsStatusCallTimeout(60_000) === 30_000, "PowerShell timeout should cap the call");
  assert(windowsStatusCallTimeout(500) === 1_000, "short remaining budget should use the floor");
});

Deno.test("Windows status keeps the last known value after budget exhaustion", () => {
  assert(
    keepWindowsStatusLastKnownValue("missing", "running", true) === "running",
    "last known value was not retained",
  );
  assert(
    keepWindowsStatusLastKnownValue("running", "stopped", false) === "running",
    "fresh value should win when the budget is available",
  );
  assert(
    keepWindowsStatusLastKnownValue("missing", undefined, true) === "missing",
    "fallback should remain when there is no last known value",
  );
});

Deno.test("Windows status budget propagates a bounded timeout to every injected call", async () => {
  let remaining = 45_000;
  const timeouts: number[] = [];
  for (let index = 0; index < 5; index++) {
    await readWindowsStatusWithBudget(
      () => remaining,
      "fallback",
      async (timeoutMs) => {
        timeouts.push(timeoutMs);
        remaining -= 8_000;
        return `call-${index}`;
      },
    );
  }
  assert(timeouts.length === 5, "every status call should run through the budget helper");
  assert(
    timeouts.every((timeout) => timeout >= 1_000 && timeout <= 30_000),
    "call timeout escaped bounds",
  );
  assert(
    timeouts[0] === 30_000 && timeouts[1] === 30_000,
    "initial calls should use the PowerShell cap",
  );
  assert(timeouts[4] === 13_000, "later calls should receive the remaining budget");
});

Deno.test("Windows status cache is used only on exhaustion, while definitive missing wins", async () => {
  let remaining = 45_000;
  const fresh = await readWindowsStatusWithBudget(
    () => remaining,
    "missing",
    async () => "missing",
    "running",
  );
  assert(fresh.value === "missing", "a definitive missing result must replace the cache");

  remaining = 500;
  const exhausted = await readWindowsStatusWithBudget(
    () => remaining,
    "missing",
    async () => "unreachable",
    "running",
  );
  assert(exhausted.value === "running", "budget exhaustion should retain the cached value");

  remaining = 1_500;
  const completedLate = await readWindowsStatusWithBudget(
    () => remaining,
    "missing",
    async () => {
      remaining = 500;
      return "missing";
    },
    "running",
  );
  assert(
    completedLate.value === "missing" && !completedLate.budgetExhausted,
    "a completed read must win even with less than one second remaining",
  );

  const belowFloor = await readWindowsStatusWithBudget(
    () => 999,
    "missing",
    async () => "must not run",
    "running",
  );
  assert(
    belowFloor.value === "running" && belowFloor.budgetExhausted,
    "remaining time below the floor must retain the cached value",
  );
});

Deno.test("CrowdSec alerts and decisions use the remaining timeout and cache on exhaustion", () => {
  const timeouts: number[] = [];
  for (const remaining of [45_000, 20_000, 5_000]) {
    timeouts.push(windowsStatusCallTimeout(remaining));
  }
  assert(timeouts[0] === 30_000, "cscli lookup must use the PowerShell cap");
  assert(timeouts[1] === 20_000, "alerts lookup must use the remaining budget");
  assert(timeouts[2] === 5_000, "decisions lookup must use the remaining budget");

  const cached = { alerts: [{ id: 1 }], decisions: [{ ip: "192.0.2.1" }] };
  assert(
    mergeWindowsCrowdSecSecurityEvents({ alerts: [], decisions: [] }, cached, true) === cached,
    "timed out CrowdSec event collection must retain cached lists",
  );
  const definitive = { alerts: [], decisions: [] };
  assert(
    mergeWindowsCrowdSecSecurityEvents(definitive, cached, false) === definitive,
    "definitive CrowdSec event collection must replace cached lists",
  );
});

Deno.test("CrowdSec event calls use budgeted timeouts and retain cached lists at the floor", async () => {
  let remaining = 45_000;
  const calls: Array<[string, number]> = [];
  const fresh = await collectCrowdSecEventsWithBudget(() => remaining, async (name, timeout) => {
    calls.push([name, timeout]);
    remaining = name === "cscli" ? 2_000 : 999;
    return name === "cscli" ? "cscli" : [{ name }];
  });
  assert(calls[0][0] === "cscli" && calls[0][1] === 30_000, "cscli timeout was not capped");
  assert(calls[1][0] === "alerts" && calls[1][1] === 2_000, "alerts timeout was not budgeted");
  assert(fresh.exhausted, "event collection should report floor exhaustion");

  const cached = { alerts: [{ id: 1 }], decisions: [{ ip: "192.0.2.1" }] };
  const merged = mergeWindowsCrowdSecSecurityEvents(
    { alerts: [], decisions: [] },
    cached,
    fresh.exhausted,
  );
  assert(merged === cached, "cached event lists must survive floor exhaustion");
});

Deno.test("Windows protection status derives from merged cached values", () => {
  assert(
    deriveWindowsProtectionStatus(
      "running",
      "running",
      "running",
      "crowdsec",
      "cscli",
      "bouncer",
    ) ===
      "protected",
    "merged running values should be protected",
  );
  assert(
    deriveWindowsProtectionStatus(
      "running",
      "running",
      "stopped",
      "crowdsec",
      "cscli",
      "bouncer",
    ) ===
      "partial",
    "merged installed values with a stopped service should be partial",
  );
});

function functionBody(source: string, name: string, nextName: string) {
  const start = source.indexOf(`async function ${name}`);
  const end = source.indexOf(`function ${nextName}`, start + 1);
  if (start < 0 || end < 0) throw new Error(`could not find ${name} body`);
  return source.slice(start, end);
}

Deno.test("Windows status PowerShell calls use the 30-second timeout", async () => {
  const source = await Deno.readTextFile(new URL("./main.ts", import.meta.url));
  const constant = source.match(
    /export const WINDOWS_POWERSHELL_STATUS_TIMEOUT_MS\s*=\s*([\d_]+)\s*;/,
  );
  if (!constant) throw new Error("Windows PowerShell status timeout constant is missing");
  assert(
    /export const WINDOWS_STATUS_BUDGET_MS\s*=\s*45_000\s*;/.test(source),
    "Windows status budget constant is missing",
  );
  assert(
    source.includes("export function windowsStatusCallTimeout") &&
      source.includes("export function keepWindowsStatusLastKnownValue") &&
      source.includes("export function mergeWindowsCrowdSecSecurityEvents") &&
      source.includes("export async function readWindowsStatusWithBudget") &&
      source.includes("export function deriveWindowsProtectionStatus"),
    "Windows status pure helpers are not exported",
  );
  assert(
    Number(constant[1].replaceAll("_", "")) >= 30_000,
    "Windows timeout is too short",
  );
  const commandAvailable = functionBody(source, "commandAvailable", "commandText");
  const commandText = functionBody(source, "commandText", "shellQuote");
  const windowsServiceStatus = functionBody(source, "windowsServiceStatus", "windowsInstalledExe");
  const collectWindowsCyberSecurityStatus = functionBody(
    source,
    "collectWindowsCyberSecurityStatus",
    "hostPackageManager",
  );

  for (
    const [name, body] of Object.entries({
      commandAvailable,
      commandText,
      windowsServiceStatus,
      collectWindowsCyberSecurityStatus,
    })
  ) {
    const powerShellCall = body.match(/runPowerShell([\s\S]*?)(?=runLocalCommand|$)/)?.[0];
    if (!powerShellCall) throw new Error(`${name} has no runPowerShell call`);
    assert(
      !/(?:3000|5000|8000)\s*[,)]/.test(powerShellCall),
      `${name} still passes a short literal timeout to runPowerShell`,
    );
  }
});
