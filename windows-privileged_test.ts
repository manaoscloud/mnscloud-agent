import {
  runWindowsPrivileged,
  setWindowsPrivilegedPipeForTest,
  validateWindowsPrivilegedRequest,
  windowsPrivilegedManifest,
} from "./windows-privileged.ts";
function assert(condition: unknown, message = "Assertion failed") {
  if (!condition) throw new Error(message);
}
function assertEquals(actual: unknown, expected: unknown, message = "Values differ") {
  if (JSON.stringify(actual) !== JSON.stringify(expected)) {
    throw new Error(`${message}: ${JSON.stringify(actual)} !== ${JSON.stringify(expected)}`);
  }
}
function assertThrows(fn: () => unknown, errorType: typeof Error) {
  try {
    fn();
  } catch (error) {
    if (error instanceof errorType) return;
    throw error;
  }
  throw new Error("Expected function to throw");
}

Deno.test("Windows privileged manifest hashes every script", async () => {
  for (const entry of windowsPrivilegedManifest().scripts) {
    const bytes = await Deno.readFile(new URL(`./windows/ps/${entry.file}`, import.meta.url));
    const digest = await crypto.subtle.digest("SHA-256", bytes);
    const hash = [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join(
      "",
    );
    assertEquals(hash, entry.sha256, entry.id);
  }
});

Deno.test("Windows privileged request validates ids and schemas", () => {
  assertEquals(
    validateWindowsPrivilegedRequest("windows-posture", {} as Record<string, unknown>).id,
    "windows-posture",
  );
  assertThrows(() => validateWindowsPrivilegedRequest("missing", {}), Error);
  assertThrows(
    () => validateWindowsPrivilegedRequest("windows-update-search", { kbs: "bad" }),
    Error,
  );
  assertThrows(() => validateWindowsPrivilegedRequest("windows-posture", { extra: true }), Error);
});

Deno.test("Windows privileged helper uses one-line request and response framing", async () => {
  let request = "";
  const response = new ReadableStream<Uint8Array>({
    start(controller) {
      setTimeout(() => {
        const parsed = JSON.parse(request.trim()) as { requestId: string };
        controller.enqueue(
          new TextEncoder().encode(
            JSON.stringify({
              v: 1,
              requestId: parsed.requestId,
              code: 0,
              stdout: "ok\n",
              stderr: "",
            }) + "\n",
          ),
        );
        controller.close();
      }, 0);
    },
  });
  const writable = new WritableStream<Uint8Array>({
    write(chunk) {
      request += new TextDecoder().decode(chunk);
    },
  });
  setWindowsPrivilegedPipeForTest(() => Promise.resolve({ readable: response, writable }));
  try {
    const result = await runWindowsPrivileged("windows-posture", {}, 1000);
    assertEquals(result, { code: 0, stdout: "ok\n", stderr: "" });
    const parsed = JSON.parse(request) as Record<string, unknown>;
    assertEquals(parsed.v, 1);
    assertEquals(parsed.id, "windows-posture");
    assert(typeof parsed.requestId === "string");
  } finally {
    setWindowsPrivilegedPipeForTest(null);
  }
});

Deno.test("every statically named privileged call site is in the manifest", async () => {
  const source = await Deno.readTextFile(new URL("./main.ts", import.meta.url));
  const ids = [...source.matchAll(/runWindowsPrivileged\(\s*["']([^"']+)["']/g)].map((match) =>
    match[1]
  );
  const allowed = new Set<string>(windowsPrivilegedManifest().scripts.map((entry) => entry.id));
  for (const id of ids) assert(allowed.has(id), `missing manifest entry for ${id}`);
});
