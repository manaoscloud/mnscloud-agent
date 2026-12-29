import { assertEquals } from "https://deno.land/std@0.224.0/assert/mod.ts";
import { decideSelfUpdateOutcome, reportWindowsOutcomeOnce } from "./self-update-outcome.ts";
import { windowsUpdateOutcomeReport } from "./windows-update.ts";

const now = Date.parse("2026-12-16T12:00:00Z");

Deno.test("reports a failed self-update once for its result timestamp", () => {
  const content = JSON.stringify({
    targetRef: "v1.2.3",
    status: "failed",
    step: "install",
    exitCode: 100,
    at: "2026-12-16T11:59:00Z",
    outputTail: "apt-get update failed",
  });
  assertEquals(decideSelfUpdateOutcome(content, "1.2.2", null, now), {
    kind: "failed",
    targetRef: "v1.2.3",
    step: "install",
    exitCode: 100,
    at: "2026-12-16T11:59:00Z",
    outputTail: "apt-get update failed",
  });
  assertEquals(decideSelfUpdateOutcome(content, "1.2.2", "2026-12-16T11:59:00Z", now), null);
});

Deno.test("reports a killed update after thirty minutes", () => {
  const content = JSON.stringify({
    targetRef: "v1.2.3",
    status: "started",
    step: "sync",
    exitCode: 0,
    at: "2026-12-16T11:29:59Z",
    outputTail: "",
  });
  assertEquals(decideSelfUpdateOutcome(content, "1.2.2", null, now)?.kind, "failed");
  assertEquals(
    decideSelfUpdateOutcome(content, "1.2.2", null, Date.parse("2026-12-16T11:59:58Z")),
    null,
  );
});

Deno.test("reports success only when the running version matches", () => {
  const content = JSON.stringify({
    targetRef: "v1.2.3",
    status: "succeeded",
    step: "restart",
    exitCode: 0,
    at: "2026-12-16T11:59:00Z",
    outputTail: "ok",
  });
  assertEquals(decideSelfUpdateOutcome(content, "1.2.3", null, now), {
    kind: "succeeded",
    targetRef: "v1.2.3",
    at: "2026-12-16T11:59:00Z",
  });
  assertEquals(decideSelfUpdateOutcome(content, "1.2.2", null, now), null);
});

Deno.test("reports a persisted Windows rollback failure after restart", () => {
  if (
    windowsUpdateOutcomeReport(
      '{"pending":true,"failed":false,"jobUUID":"job-health-timeout"}',
    )
  ) {
    throw new Error("pending Windows outcome was reported too early");
  }
  const report = windowsUpdateOutcomeReport(JSON.stringify({
    pending: false,
    failed: true,
    jobUUID: "job-health-timeout",
    reasonCode: "health-timeout",
    failureReasons: ["health-timeout", "rollback-failed"],
    reasonDetail: "rollback version failed its fresh health check",
  }));
  if (!report || report.jobUUID !== "job-health-timeout") throw new Error("missing report");
  if (!report.message.includes("health-timeout") || !report.message.includes("rollback-failed")) {
    throw new Error("rollback reason was not preserved");
  }
  if (
    windowsUpdateOutcomeReport(
      '{"failed":true,"jobUUID":"job-health-timeout"}',
      "job-health-timeout",
    )
  ) {
    throw new Error("reported Windows outcome was not deduplicated");
  }
});

Deno.test("serializes concurrent Windows outcome reports before claiming the marker", async () => {
  let marker = "";
  let posts = 0;
  const report = () =>
    reportWindowsOutcomeOnce(
      "job-concurrent",
      () => Promise.resolve(marker),
      (value) => {
        marker = value;
        return Promise.resolve();
      },
      () => {
        marker = "";
        return Promise.resolve();
      },
      async () => {
        posts++;
        await new Promise((resolve) => setTimeout(resolve, 5));
      },
    );
  await Promise.all([report(), report()]);
  if (posts !== 1) throw new Error(`expected one POST, got ${posts}`);
  if (!marker.includes('"status":"reported"')) throw new Error("outcome was not finalized");
});
