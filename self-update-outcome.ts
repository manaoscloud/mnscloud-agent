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
