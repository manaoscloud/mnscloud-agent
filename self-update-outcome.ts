export type SelfUpdateOutcomeAction =
  | {
    kind: "failed";
    targetRef: string;
    step: string;
    exitCode: number;
    at: string;
    outputTail: string;
  }
  | {
    kind: "succeeded";
    targetRef: string;
    at: string;
  }
  | null;

type WindowsOutcomeMarker = {
  status: "reporting" | "reported";
  jobUUID: string;
};

let windowsOutcomeReportLock: Promise<void> = Promise.resolve();

/** Serialize the two startup/heartbeat paths that can report one Windows update. */
export async function withWindowsOutcomeReportLock<T>(operation: () => Promise<T>): Promise<T> {
  const previous = windowsOutcomeReportLock;
  let release!: () => void;
  windowsOutcomeReportLock = new Promise<void>((resolve) => {
    release = resolve;
  });
  await previous;
  try {
    return await operation();
  } finally {
    release();
  }
}

function parseWindowsOutcomeMarker(content: string): WindowsOutcomeMarker | null {
  try {
    const value = JSON.parse(content) as Partial<WindowsOutcomeMarker>;
    if (
      (value.status === "reporting" || value.status === "reported") &&
      typeof value.jobUUID === "string" && value.jobUUID
    ) {
      return value as WindowsOutcomeMarker;
    }
  } catch {
    // Older Agents stored only the reported job UUID.
  }
  return content.trim() ? { status: "reported", jobUUID: content.trim() } : null;
}

/** Claim and finalize one persisted Windows update outcome around its API POST. */
export async function reportWindowsOutcomeOnce<T>(
  jobUUID: string,
  readMarker: () => Promise<string>,
  writeMarker: (content: string) => Promise<void>,
  clearMarker: () => Promise<void>,
  report: () => Promise<T>,
): Promise<T | null> {
  return await withWindowsOutcomeReportLock(async () => {
    const marker = parseWindowsOutcomeMarker(await readMarker());
    if (marker?.status === "reported" && marker.jobUUID === jobUUID) return null;
    await writeMarker(JSON.stringify({ status: "reporting", jobUUID }));
    try {
      const result = await report();
      await writeMarker(JSON.stringify({ status: "reported", jobUUID }));
      return result;
    } catch (error) {
      await clearMarker();
      throw error;
    }
  });
}

/** Decide whether a newly written Linux self-update result needs one local log entry. */
export function decideSelfUpdateOutcome(
  content: string,
  currentVersion: string,
  lastReportedAt: string | null,
  now: number,
): SelfUpdateOutcomeAction {
  let value: Record<string, unknown>;
  try {
    const parsed = JSON.parse(content);
    if (!parsed || typeof parsed !== "object") return null;
    value = parsed as Record<string, unknown>;
  } catch {
    return null;
  }
  const status = value.status;
  const at = typeof value.at === "string" ? value.at : "";
  const targetRef = typeof value.targetRef === "string" ? value.targetRef : "";
  if (!at || !targetRef || at === lastReportedAt) return null;
  const timestamp = Date.parse(at);
  if (!Number.isFinite(timestamp)) return null;
  const step = typeof value.step === "string" ? value.step : "unknown";
  const exitCode = typeof value.exitCode === "number" && Number.isFinite(value.exitCode)
    ? value.exitCode
    : 0;
  const outputTail = typeof value.outputTail === "string" ? value.outputTail : "";
  if (status === "failed" || (status === "started" && now - timestamp >= 30 * 60 * 1000)) {
    return { kind: "failed", targetRef, step, exitCode, at, outputTail };
  }
  if (
    status === "succeeded" &&
    (currentVersion === targetRef || currentVersion === targetRef.replace(/^v/, ""))
  ) {
    return { kind: "succeeded", targetRef, at };
  }
  return null;
}
