import { assertEquals } from "https://deno.land/std@0.224.0/assert/mod.ts";
import { decideSelfUpdateOutcome } from "./self-update-outcome.ts";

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
