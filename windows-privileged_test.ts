import {
  runWindowsPrivileged,
  setWindowsPrivilegedCommandForTest,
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
  assertEquals(
    validateWindowsPrivilegedRequest("host.eventlog.collect", {
      bookmarks: { System: null, Application: null, Security: null },
      maxEvents: 100,
    }).id,
    "host.eventlog.collect",
  );
  assertThrows(
    () =>
      validateWindowsPrivilegedRequest("host.eventlog.collect", {
        bookmarks: { System: "x".repeat(4097), Application: null, Security: null },
        maxEvents: 100,
      }),
    Error,
  );
});

Deno.test("Windows privileged helper uses one-line request and response framing", async () => {
  let request = "";
  setWindowsPrivilegedCommandForTest((_executable, input) => {
    request = input;
    const parsed = JSON.parse(request.trim()) as { requestId: string };
    return Promise.resolve({
      code: 0,
      stdout:
        JSON.stringify({ v: 1, requestId: parsed.requestId, code: 0, stdout: "ok\n", stderr: "" }) +
        "\n",
      stderr: "",
    });
  });
  try {
    const result = await runWindowsPrivileged("windows-posture", {}, 1000);
    assertEquals(result, { code: 0, stdout: "ok\n", stderr: "" });
    const parsed = JSON.parse(request) as Record<string, unknown>;
    assertEquals(parsed.v, 1);
    assertEquals(parsed.id, "windows-posture");
    assert(typeof parsed.requestId === "string");
  } finally {
    setWindowsPrivilegedCommandForTest(null);
  }
});

Deno.test("every statically named privileged call site is in the manifest", async () => {
  const source = await Deno.readTextFile(new URL("./main.ts", import.meta.url));
  const ids = [...source.matchAll(/runWindowsPrivileged\(\s*["']([^"']+)["']/g)].map((match) =>
    match[1]
  );
  const allowed = new Set<string>(windowsPrivilegedManifest().scripts.map((entry) => entry.id));
  const native = new Set([
    "package.install",
    "firewall.snapshot",
    "firewall.ensure-management-rules",
    "firewall.restore",
    "firewall.stop-bouncer",
  ]);
  for (const id of ids) assert(allowed.has(id) || native.has(id), `missing helper entry for ${id}`);
});

Deno.test("main Windows privileged call sites use manifest-compatible parameter shapes", async () => {
  const source = await Deno.readTextFile(new URL("./main.ts", import.meta.url));
  const expectedShapes: Record<string, Record<string, unknown>> = {
    "windows-roles": {},
    "crowdsec-events-alerts": { confirm: true },
    "crowdsec-events-decisions": { confirm: true },
    "crowdsec-firewall-enable": { confirm: true },
    "crowdsec-services-start": { confirm: true },
    "windows-reboot": { delaySeconds: 120 },
  };
  const nativeIds = new Set([
    "package.install",
    "firewall.snapshot",
    "firewall.ensure-management-rules",
    "firewall.restore",
    "firewall.stop-bouncer",
  ]);
  const calls = [...source.matchAll(
    /runWindowsPrivileged\(\s*["']([^"']+)["']\s*,\s*(\{[^}]*\})/gs,
  )];
  for (const [, id, paramsLiteral] of calls) {
    if (nativeIds.has(id)) continue;
    const params = expectedShapes[id];
    assert(params, `unregistered static call-site shape for ${id}`);
    validateWindowsPrivilegedRequest(id, params);
    for (const name of Object.keys(params)) {
      assert(
        new RegExp(`${name}\\s*:\\s*${String(params[name])}`).test(paramsLiteral),
        `call site for ${id} does not pass ${name}`,
      );
    }
  }
  for (const [id, params] of Object.entries(expectedShapes)) {
    validateWindowsPrivilegedRequest(id, params);
    assert(calls.some(([, callId]) => callId === id), `missing call site for ${id}`);
  }
  for (
    const [id, params] of [
      ["crowdsec-collection-install", { collection: "crowdsecurity/windows" }],
      ["crowdsec-firewall-enable", { confirm: true }],
      ["crowdsec-services-start", { confirm: true }],
      ["crowdsec-services-restart", { confirm: true }],
    ] as const
  ) {
    validateWindowsPrivilegedRequest(id, params);
  }
});

Deno.test("agent.update.apply has its own validated request path", async () => {
  const { validateWindowsUpdateApply } = await import("./windows-privileged.ts");
  const ok = {
    msiPath: "C:\\ProgramData\\MNSCloud\\Agent\\updates\\mnscloud-agent-1.2.3-windows-x64.msi",
    sha256: "a".repeat(64),
    version: "1.2.3",
  };
  validateWindowsUpdateApply(ok);
  for (
    const bad of [
      { ...ok, sha256: "zz" },
      { ...ok, msiPath: "\\\\server\\share\\x.msi" },
      { ...ok, msiPath: "C:\\a\\..\\x.msi" },
      { ...ok, extra: true },
    ]
  ) {
    let threw = false;
    try {
      validateWindowsUpdateApply(bad);
    } catch {
      threw = true;
    }
    if (!threw) throw new Error(`accepted ${JSON.stringify(bad)}`);
  }
});
