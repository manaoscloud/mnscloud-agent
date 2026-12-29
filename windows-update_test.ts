import {
  downloadWindowsUpdate,
  terminalWindowsUpdateState,
  waitForWindowsUpdateOutcome,
  windowsUpdateReLeaseAction,
  windowsUpdateTerminalOutcomeReport,
} from "./windows-update.ts";
import {
  runWindowsUpdateStateRead,
  setWindowsPrivilegedCommandForTest,
  validateWindowsUpdateApply,
} from "./windows-privileged.ts";

Deno.test("Windows update rejects a checksum mismatch before invoking the helper", async () => {
  let privileged = false;
  const fetcher: typeof fetch = (input) => {
    if (String(input).endsWith("SHA256SUMS")) {
      return Promise.resolve(
        new Response("0".repeat(64) + "  mnscloud-agent-1.2.3-windows-x64.msi\n"),
      );
    }
    return Promise.resolve(new Response(new Uint8Array([1, 2, 3]), { status: 200 }));
  };
  try {
    await downloadWindowsUpdate("v1.2.3", "C:\\does-not-write", {
      fetcher,
      privileged: () => {
        privileged = true;
        return Promise.resolve();
      },
    });
    throw new Error("checksum mismatch was not rejected");
  } catch (error) {
    if (!(error instanceof Error) || !error.message.includes("checksum mismatch")) throw error;
  }
  if (privileged) throw new Error("helper was invoked before checksum verification");
});

Deno.test("Windows update outcome keeps terminal rollback reasons", () => {
  const state = terminalWindowsUpdateState(
    JSON.stringify({
      pending: false,
      failed: true,
      version: "1.2.3",
      reasonCode: "rollback-failed",
      failureReasons: ["code-integrity-blocked", "rollback-failed"],
      reasonDetail: "rollback MSI failed: exit code 1603",
    }),
    "1.2.3",
  );
  if (state?.reasonCode !== "rollback-failed" || state.failureReasons?.length !== 2) {
    throw new Error("terminal update reasons were not preserved");
  }
  if (terminalWindowsUpdateState('{"pending":true,"version":"1.2.3"}', "1.2.3") !== null) {
    throw new Error("pending update was treated as terminal");
  }
});

Deno.test("Windows update apply accepts the persisted job UUID", () => {
  const value = validateWindowsUpdateApply({
    msiPath: "C:\\ProgramData\\MNSCloud\\Agent\\updates\\agent.msi",
    sha256: "a".repeat(64),
    version: "1.2.3",
    jobUUID: "job-health-timeout",
  });
  if (value.jobUUID !== "job-health-timeout") throw new Error("job UUID was not retained");
});

Deno.test("Windows update re-lease leaves a pending job in progress", () => {
  if (
    windowsUpdateReLeaseAction(
      '{"pending":true,"failed":false,"jobUUID":"job-1"}',
      "job-1",
    ) !== "pending"
  ) throw new Error("pending update was not preserved");
  if (windowsUpdateReLeaseAction('{"pending":true,"jobUUID":"job-1"}', "job-2") !== null) {
    throw new Error("different update was classified as this job");
  }
  if (windowsUpdateReLeaseAction('{"status":"none"}', "job-1") !== null) {
    throw new Error("missing helper state was treated as an update");
  }
  if (windowsUpdateReLeaseAction("not-json", "job-1") !== null) {
    throw new Error("helper read error was treated as an update");
  }
});

Deno.test("Windows update re-lease reports a terminal result once", () => {
  const content = JSON.stringify({
    pending: false,
    failed: false,
    rollback: false,
    version: "1.0.67",
    startedAt: "1798495365",
    rollbackAttempts: 0,
    failureReasons: [],
    jobUUID: "job-2",
  });
  if (windowsUpdateReLeaseAction(content, "job-2") !== "terminal") {
    throw new Error("terminal update was not recognized");
  }
  const report = windowsUpdateTerminalOutcomeReport(content);
  if (!report || report.failed || report.jobUUID !== "job-2") {
    throw new Error("terminal success was not reportable");
  }
  if (windowsUpdateTerminalOutcomeReport(content, "job-2") !== null) {
    throw new Error("terminal update was not deduplicated");
  }
});

Deno.test("Windows update state helper keeps pending, errors, and terminal state distinct", async () => {
  setWindowsPrivilegedCommandForTest(async (_executable, input) => {
    const request = JSON.parse(input) as { requestId: string };
    return {
      code: 0,
      stdout: JSON.stringify({
        v: 1,
        requestId: request.requestId,
        code: 0,
        stdout: JSON.stringify({ pending: true, jobUUID: "job-3" }),
        stderr: "",
      }) + "\n",
      stderr: "",
    };
  });
  try {
    const pending = await runWindowsUpdateStateRead();
    if (windowsUpdateReLeaseAction(pending, "job-3") !== "pending") {
      throw new Error("helper pending state was not preserved");
    }
  } finally {
    setWindowsPrivilegedCommandForTest(null);
  }

  setWindowsPrivilegedCommandForTest(async (_executable, input) => {
    const request = JSON.parse(input) as { requestId: string };
    return {
      code: 0,
      stdout: JSON.stringify({
        v: 1,
        requestId: request.requestId,
        code: 2,
        stdout: "",
        stderr: "access denied",
      }) + "\n",
      stderr: "",
    };
  });
  try {
    await runWindowsUpdateStateRead();
    throw new Error("helper state error was ignored");
  } catch (error) {
    if (!(error instanceof Error) || !error.message.includes("access denied")) throw error;
  } finally {
    setWindowsPrivilegedCommandForTest(null);
  }
});

Deno.test("Windows update outcome retries helper errors instead of treating them as no state", async () => {
  let reads = 0;
  const state = await waitForWindowsUpdateOutcome(
    "1.0.67",
    100,
    () => {
      reads++;
      if (reads === 1) return Promise.reject(new Error("access denied"));
      return Promise.resolve(JSON.stringify({ pending: false, failed: false, version: "1.0.67" }));
    },
    1,
  );
  if (!state || reads < 2) throw new Error("helper error was not retried");
});

Deno.test("Windows update outcome exposes a persistent helper error after timeout", async () => {
  const result = await waitForWindowsUpdateOutcome(
    "1.0.67",
    10,
    () => Promise.reject(new Error("helper unavailable")),
    1,
  );
  if (
    !result || !("stateReaderError" in result) || result.stateReaderError !== "helper unavailable"
  ) {
    throw new Error("persistent helper error was not preserved");
  }
});
