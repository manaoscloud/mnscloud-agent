export type WindowsUpdateDeps = {
  fetcher?: typeof fetch;
  privileged: (id: string, params: Record<string, unknown>, timeout: number) => Promise<unknown>;
  timeoutMs?: number;
  jobUUID?: string;
};

export type WindowsUpdateState = {
  pending?: boolean;
  failed?: boolean;
  rollback?: boolean;
  version?: string;
  startedAt?: string;
  rollbackStartedAt?: string;
  rollbackInstalledAt?: string;
  reasonCode?: string | null;
  failureReasons?: string[];
  reasonDetail?: string | null;
  jobUUID?: string;
};

export type WindowsUpdateOutcomeReport = {
  jobUUID: string;
  reasonCode: string;
  message: string;
} | null;

export type WindowsUpdateTerminalOutcomeReport = {
  jobUUID: string;
  failed: boolean;
  reasonCode: string;
  message: string;
} | null;

export type WindowsUpdateWaitResult = WindowsUpdateState | { stateReaderError: string } | null;

export type WindowsUpdateReLeaseAction = "pending" | "terminal" | null;

export function terminalWindowsUpdateState(
  content: string,
  targetVersion: string,
): WindowsUpdateState | null {
  try {
    const value = JSON.parse(content) as WindowsUpdateState;
    if (value.version !== targetVersion || value.pending === true) return null;
    return value.failed === true || value.rollback === true || value.pending === false
      ? value
      : null;
  } catch {
    return null;
  }
}

/** Extract a persisted terminal failure after the replacing MSI starts. */
export function windowsUpdateOutcomeReport(
  content: string,
  reportedJobUUID: string | null = null,
): WindowsUpdateOutcomeReport {
  const report = windowsUpdateTerminalOutcomeReport(content, reportedJobUUID);
  return report?.failed ? report : null;
}

/** Classify a re-leased Windows update without touching the helper or MSI again. */
export function windowsUpdateReLeaseAction(
  content: string,
  jobUUID: string,
): WindowsUpdateReLeaseAction {
  try {
    const value = JSON.parse(content) as WindowsUpdateState;
    if (value.jobUUID !== jobUUID) return null;
    return value.pending === true ? "pending" : value.pending === false ? "terminal" : null;
  } catch {
    return null;
  }
}

export function windowsUpdateTerminalOutcomeReport(
  content: string,
  reportedJobUUID: string | null = null,
): WindowsUpdateTerminalOutcomeReport {
  try {
    const value = JSON.parse(content) as WindowsUpdateState;
    if (value.pending === true || !value.jobUUID || value.jobUUID === reportedJobUUID) return null;
    if (value.failed !== true && value.pending !== false) return null;
    const failed = value.failed === true || value.rollback === true;
    if (!failed) {
      return {
        jobUUID: value.jobUUID,
        failed: false,
        reasonCode: "windows-update-complete",
        message: "Windows update completed and health was verified.",
      };
    }
    const reasonCode = value.reasonCode ?? "windows-update-failed";
    const reasons = value.failureReasons?.join(", ") ?? reasonCode;
    const detail = value.reasonDetail ? ` (${value.reasonDetail})` : "";
    return {
      jobUUID: value.jobUUID,
      failed: true,
      reasonCode,
      message: `${reasonCode}: ${reasons}${detail}`,
    };
  } catch {
    return null;
  }
}

export async function waitForWindowsUpdateOutcome(
  targetVersion: string,
  timeoutMs = 11 * 60 * 1000,
  stateReader: (() => Promise<string>) | null = null,
  pollIntervalMs = 15_000,
): Promise<WindowsUpdateWaitResult> {
  const deadline = Date.now() + timeoutMs;
  let lastStateReaderError = "";
  while (Date.now() < deadline) {
    let content: string;
    try {
      content = stateReader ? await stateReader() : "";
    } catch (error) {
      // A helper failure is not an absent update state. Retry on the next tick so the
      // caller never applies a second MSI or reports a generic terminal result.
      lastStateReaderError = error instanceof Error ? error.message : String(error);
      await new Promise((resolve) => setTimeout(resolve, pollIntervalMs));
      continue;
    }
    const state = terminalWindowsUpdateState(
      content,
      targetVersion,
    );
    if (state) return state;
    await new Promise((resolve) => setTimeout(resolve, pollIntervalMs));
  }
  // The running Agent can be replaced by the MSI while rollback is still settling. The
  // next Agent start owns the persisted terminal report; never create a generic result here.
  return lastStateReaderError ? { stateReaderError: lastStateReaderError } : null;
}
const MAX_MSI_BYTES = 512 * 1024 * 1024;

async function readBounded(response: Response) {
  if (!response.body) throw new Error("Windows update response has no body.");
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const item = await reader.read();
      if (item.done) break;
      size += item.value.byteLength;
      if (size > MAX_MSI_BYTES) throw new Error("Windows update exceeds the size limit.");
      chunks.push(item.value);
    }
  } finally {
    reader.releaseLock();
  }
  const result = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    result.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return result;
}

export async function downloadWindowsUpdate(
  targetRef: string,
  updatesDir: string,
  deps: WindowsUpdateDeps,
) {
  const match = /^v(\d+\.\d+\.\d+)$/.exec(targetRef);
  if (!match) throw new Error("Windows updates require a semantic release tag.");
  const version = match[1];
  // CI sets this only for the Windows lifecycle test. Production never sets the test-mode
  // switch, so release updates remain pinned to the GitHub release endpoint.
  const testBase = Deno.env.get("MNSCLOUD_WINDOWS_UPDATE_TEST_BASE_URL");
  const base = Deno.env.get("MNSCLOUD_WINDOWS_UPDATE_TEST_MODE") === "1" && testBase
    ? `${testBase.replace(/\/$/, "")}/${targetRef}`
    : `https://github.com/manaoscloud/mnscloud-agent/releases/download/${targetRef}`;
  const fetcher = deps.fetcher ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), deps.timeoutMs ?? 120_000);
  const [msiResponse, sumsResponse] = await Promise.all([
    fetcher(`${base}/mnscloud-agent-${version}-windows-x64.msi`, { signal: controller.signal }),
    fetcher(`${base}/SHA256SUMS`, { signal: controller.signal }),
  ]);
  clearTimeout(timer);
  if (!msiResponse.ok || !sumsResponse.ok) {
    throw new Error("Windows update artifacts were not available.");
  }
  const bytes = await readBounded(msiResponse);
  const sums = await sumsResponse.text();
  const expected = sums.split(/\r?\n/).map((line) => line.trim().split(/\s+/))
    .find((parts) => parts[1]?.endsWith(`mnscloud-agent-${version}-windows-x64.msi`))?.[0];
  if (!expected || !/^[a-f0-9]{64}$/i.test(expected)) {
    throw new Error("Windows update checksum is missing.");
  }
  const digest = [...new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))]
    .map((byte) => byte.toString(16).padStart(2, "0")).join("");
  if (digest.toLowerCase() !== expected.toLowerCase()) {
    throw new Error("Windows update checksum mismatch.");
  }
  await Deno.mkdir(updatesDir, { recursive: true });
  const msiPath = `${updatesDir}\\mnscloud-agent-${version}-windows-x64.msi`;
  await Deno.writeFile(msiPath, bytes);
  await deps.privileged(
    "agent.update.apply",
    { msiPath, sha256: digest, version, jobUUID: deps.jobUUID },
    1_800_000,
  );
  return { version, msiPath, sha256: digest };
}
