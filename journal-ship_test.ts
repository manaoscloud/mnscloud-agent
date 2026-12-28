import { assert, assertEquals, assertRejects } from "https://deno.land/std@0.224.0/assert/mod.ts";
import {
  journalEntryToFrame,
  maskJournalMessage,
  parseJournalConfig,
  shipJournalSourceOnce,
} from "./journal-ship.ts";

const source = (overrides: Record<string, unknown> = {}) => ({
  sourceUUID: "11111111-1111-1111-1111-111111111111",
  nodeAddress: "localhost",
  tlsPort: 6514,
  caPem: "ca",
  caFingerprint: "a".repeat(64),
  minPriority: 6,
  allowUnits: [],
  denyUnits: [],
  rateLimit: 200,
  ...overrides,
});

Deno.test("journal config is fail-closed and masks journal messages", () => {
  const config = parseJournalConfig({
    data: { revision: "abc", sources: [{ ...source(), sourceUUID: "bad" }, source()] },
  });
  assertEquals(config.revision, "abc");
  assertEquals(config.sources.length, 1);
  assertEquals(
    maskJournalMessage("password=s3cret Bearer abc.def token:xyz"),
    "password=[REDACTED] Bearer [REDACTED] token=[REDACTED]",
  );
  assertEquals(journalEntryToFrame({ PRIORITY: 7, MESSAGE: "too noisy" }, source()), null);
  assertEquals(
    journalEntryToFrame({ PRIORITY: 5, SYSTEMD_UNIT: "bad unit", MESSAGE: "no" }, source()),
    null,
  );
  const output = journalEntryToFrame({
    PRIORITY: 5,
    MESSAGE: "password=s3cret",
    SYSTEMD_UNIT: "ssh.service",
    SYSLOG_IDENTIFIER: "sshd",
    _PID: 42,
    __CURSOR: "s=cursor",
    __REALTIME_TIMESTAMP: "1700000000000000",
  }, source());
  assert(output);
  assert(
    output.frame.startsWith(
      `${new TextEncoder().encode(output.frame.slice(output.frame.indexOf(":") + 1)).byteLength}:`,
    ),
  );
  assert(output.frame.includes("password=[REDACTED]"));
});

Deno.test("fake journalctl is read with a persisted cursor and sent to a local TLS server", async () => {
  const dir = await Deno.makeTempDir({ prefix: "mnscloud-journal-test-" });
  const keyPath = `${dir}/key.pem`;
  const certPath = `${dir}/cert.pem`;
  const generated = await new Deno.Command("openssl", {
    args: [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-days",
      "1",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-subj",
      "/CN=localhost",
    ],
    stdout: "piped",
    stderr: "piped",
  }).output();
  assertEquals(generated.code, 0, new TextDecoder().decode(generated.stderr));
  const caPem = await Deno.readTextFile(certPath);
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(caPem));
  const fingerprint = [...new Uint8Array(digest)].map((item) => item.toString(16).padStart(2, "0"))
    .join("");
  let listener: Deno.TlsListener;
  try {
    listener = Deno.listenTls({
      hostname: "127.0.0.1",
      port: 0,
      cert: caPem,
      key: await Deno.readTextFile(keyPath),
    });
  } catch (error) {
    if (error instanceof Deno.errors.PermissionDenied) {
      console.warn("Skipping local TLS listener: network binding is unavailable in this sandbox.");
      await Deno.remove(dir, { recursive: true });
      return;
    }
    throw error;
  }
  const port = (listener.addr as Deno.NetAddr).port;
  const received = new Promise<string>(async (resolve, reject) => {
    try {
      const conn = await listener.accept();
      const buffer = new Uint8Array(8192);
      const count = await conn.read(buffer);
      conn.close();
      listener.close();
      resolve(new TextDecoder().decode(buffer.subarray(0, count ?? 0)));
    } catch (error) {
      reject(error);
    }
  });
  const journalPath = `${dir}/journalctl`;
  const journalLine = JSON.stringify({
    PRIORITY: 5,
    MESSAGE: "password=s3cret",
    SYSTEMD_UNIT: "mnscloud-api.service",
    __CURSOR: "cursor-2",
  });
  await Deno.writeTextFile(journalPath, `#!/bin/sh\nprintf '%s\\n' '${journalLine}'\n`);
  await Deno.chmod(journalPath, 0o755);
  const cursorPath = `${dir}/cursor`;
  await Deno.writeTextFile(cursorPath, "cursor-1\n");
  const output = await shipJournalSourceOnce(
    source({ nodeAddress: "localhost", tlsPort: port, caPem, caFingerprint: fingerprint }),
    cursorPath,
    { command: journalPath },
  );
  const frame = await received;
  assertEquals(output.sent, 1);
  assert(
    frame.startsWith(
      `${new TextEncoder().encode(frame.slice(frame.indexOf(":") + 1)).byteLength}:`,
    ),
  );
  assert(frame.includes("password=[REDACTED]"));
  assertEquals(await Deno.readTextFile(cursorPath), "cursor-2\n");
  await Deno.remove(dir, { recursive: true });
});

Deno.test("CA fingerprint mismatch fails before opening TLS", async () => {
  await assertRejects(
    () =>
      shipJournalSourceOnce(source({ nodeAddress: "localhost" }), "/tmp/no-cursor", {
        connectTls: async () => {
          throw new Error("must not connect");
        },
        spawn: () => {
          throw new Error("must not spawn");
        },
      }),
    Error,
    "Logs node CA fingerprint mismatch.",
  );
});
