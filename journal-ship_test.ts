// deno-lint-ignore no-import-prefix
import { assert, assertEquals, assertRejects } from "https://deno.land/std@0.224.0/assert/mod.ts";
import {
  journalEntryToFrame,
  JournalShipManager,
  maskJournalMessage,
  parseJournalConfig,
  shipJournalSourceOnce,
} from "./journal-ship.ts";

const source = (overrides: Record<string, unknown> = {}) => ({
  sourceUUID: "11111111-1111-1111-1111-111111111111",
  sourceAddress: "127.0.0.1",
  nodeAddress: "localhost",
  nodePort: 6514,
  caPem: "ca",
  caFingerprint: "a".repeat(64),
  minPriority: 6,
  unitsAllow: [],
  unitsDeny: [],
  rateLimit: 200,
  sourceRevision: "source-r1",
  ...overrides,
});

Deno.test("journal config is fail-closed and masks journal messages", () => {
  const config = parseJournalConfig({
    data: { revision: "abc", sources: [{ ...source(), sourceUUID: "bad" }, source()] },
  });
  assertEquals(config.revision, "abc");
  assertEquals(config.sources.length, 1);
  assertEquals(
    maskJournalMessage('{"password":"s3cret","token":"agent-token"} Bearer abc.def', "agent-token"),
    '{"password":[REDACTED],"token":[REDACTED]} Bearer [REDACTED]',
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

Deno.test({
  name: "fake journalctl is read with a persisted cursor and sent to a local TLS server",
  // journald shipping is Linux only; the fixture needs a POSIX shell journalctl and openssl.
  ignore: Deno.build.os !== "linux",
  fn: async () => {
    const dir = await Deno.makeTempDir({ prefix: "mnscloud-journal-test-" });
    const keyPath = `${dir}/key.pem`;
    const caKeyPath = `${dir}/ca-key.pem`;
    const caPath = `${dir}/ca.pem`;
    const csrPath = `${dir}/server.csr`;
    const extPath = `${dir}/server-ext.cnf`;
    const certPath = `${dir}/cert.pem`;
    const caGenerated = await new Deno.Command("openssl", {
      args: [
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-days",
        "1",
        "-keyout",
        caKeyPath,
        "-out",
        caPath,
        "-subj",
        "/CN=MNSCloud test CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
      ],
      stdout: "piped",
      stderr: "piped",
    }).output();
    assertEquals(caGenerated.code, 0, new TextDecoder().decode(caGenerated.stderr));
    const csrGenerated = await new Deno.Command("openssl", {
      args: [
        "req",
        "-new",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        keyPath,
        "-out",
        csrPath,
        "-subj",
        "/CN=localhost",
      ],
      stdout: "piped",
      stderr: "piped",
    }).output();
    assertEquals(csrGenerated.code, 0, new TextDecoder().decode(csrGenerated.stderr));
    await Deno.writeTextFile(
      extPath,
      "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    );
    const leafGenerated = await new Deno.Command("openssl", {
      args: [
        "x509",
        "-req",
        "-in",
        csrPath,
        "-CA",
        caPath,
        "-CAkey",
        caKeyPath,
        "-CAcreateserial",
        "-days",
        "1",
        "-out",
        certPath,
        "-extfile",
        extPath,
      ],
      stdout: "piped",
      stderr: "piped",
    }).output();
    assertEquals(leafGenerated.code, 0, new TextDecoder().decode(leafGenerated.stderr));
    const caPem = await Deno.readTextFile(caPath);
    const caDer = Uint8Array.from(
      atob(caPem.replace(/-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s/g, "")),
      (item) => item.charCodeAt(0),
    );
    const digest = await crypto.subtle.digest("SHA-256", caDer);
    const fingerprint = [...new Uint8Array(digest)].map((item) =>
      item.toString(16).padStart(2, "0")
    )
      .join("");
    let listener: Deno.TlsListener;
    try {
      listener = Deno.listenTls({
        hostname: "127.0.0.1",
        port: 0,
        cert: await Deno.readTextFile(certPath),
        key: await Deno.readTextFile(keyPath),
      });
    } catch (error) {
      if (error instanceof Deno.errors.PermissionDenied) {
        console.warn(
          "Skipping local TLS listener: network binding is unavailable in this sandbox.",
        );
        await Deno.remove(dir, { recursive: true });
        return;
      }
      throw error;
    }
    const port = (listener.addr as Deno.NetAddr).port;
    const received = new Promise<string>((resolve, reject) => {
      listener.accept().then(async (conn) => {
        try {
          const buffer = new Uint8Array(8192);
          const count = await conn.read(buffer);
          conn.close();
          listener.close();
          resolve(new TextDecoder().decode(buffer.subarray(0, count ?? 0)));
        } catch (error) {
          reject(error);
        }
      }).catch(reject);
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
      source({ nodeAddress: "localhost", nodePort: port, caPem, caFingerprint: fingerprint }),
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
  },
});

Deno.test("CA fingerprint mismatch fails before opening TLS", async () => {
  await assertRejects(
    () =>
      shipJournalSourceOnce(source({ nodeAddress: "localhost" }), "/tmp/no-cursor", {
        connectTls: () => Promise.reject(new Error("must not connect")),
        spawn: () => {
          throw new Error("must not spawn");
        },
      }),
    Error,
    "Logs node CA fingerprint mismatch.",
  );
});

function fakeStream(lines: string[]) {
  let done = false;
  return {
    getReader() {
      return {
        read() {
          if (done) return { done: true, value: undefined };
          done = true;
          return { done: false, value: new TextEncoder().encode(`${lines.join("\n")}\n`) };
        },
        releaseLock() {},
      };
    },
  };
}

Deno.test("unit allow/deny and priority filters are applied", () => {
  const filtered = source({
    unitsAllow: ["allowed.service"],
    unitsDeny: ["denied.service"],
    minPriority: 4,
  });
  assertEquals(
    journalEntryToFrame({ SYSTEMD_UNIT: "other.service", PRIORITY: 3, MESSAGE: "x" }, filtered),
    null,
  );
  assertEquals(
    journalEntryToFrame({ SYSTEMD_UNIT: "denied.service", PRIORITY: 3, MESSAGE: "x" }, filtered),
    null,
  );
  assertEquals(
    journalEntryToFrame({ SYSTEMD_UNIT: "allowed.service", PRIORITY: 5, MESSAGE: "x" }, filtered),
    null,
  );
  assert(
    journalEntryToFrame({ SYSTEMD_UNIT: "allowed.service", PRIORITY: 4, MESSAGE: "x" }, filtered),
  );
});

Deno.test("token bucket drops events beyond the configured rate", async () => {
  const writes: string[] = [];
  const child = {
    stdout: fakeStream([
      JSON.stringify({ PRIORITY: 5, MESSAGE: "one" }),
      JSON.stringify({ PRIORITY: 5, MESSAGE: "two" }),
      JSON.stringify({ PRIORITY: 5, MESSAGE: "three" }),
    ]),
    kill() {},
    status: Promise.resolve({ success: true }),
  };
  const result = await shipJournalSourceOnce(
    source({
      rateLimit: 1,
      caFingerprint: "8e35c2cd3bf6641bdb0e2050b76932cbb2e6034a0ddacc1d9bea82a6ba57f7cf",
    }),
    "/tmp/mnscloud-no-cursor",
    {
      connectTls: () =>
        Promise.resolve({
          write(bytes: Uint8Array) {
            writes.push(new TextDecoder().decode(bytes));
            return Promise.resolve(bytes.length);
          },
          close() {},
        } as unknown as Deno.Conn),
      spawn: () => child as unknown as Deno.ChildProcess,
    },
  );
  assertEquals(writes.length, 1);
  assertEquals(result.sent, 1);
  assertEquals(result.dropped, 2);
});

Deno.test("manager does nothing for an unchanged revision and stops children for empty sources", async () => {
  let spawned = 0;
  let killed = 0;
  let closeCount = 0;
  let childKilled = false;
  let connClosed = false;
  let finishRead: ((value: { done: boolean; value?: undefined }) => void) | undefined;
  const child = {
    stdout: {
      getReader() {
        return {
          read: () =>
            new Promise((resolve) => {
              finishRead = resolve;
            }),
          releaseLock() {},
        };
      },
    },
    kill() {
      if (childKilled) return;
      childKilled = true;
      killed++;
      finishRead?.({ done: true });
    },
    status: Promise.resolve({ success: true }),
  };
  const manager = new JournalShipManager(`/tmp/mnscloud-manager-${crypto.randomUUID()}`, {
    connectTls: () =>
      Promise.resolve({
        close() {
          if (connClosed) return;
          connClosed = true;
          closeCount++;
        },
      } as unknown as Deno.Conn),
    spawn: () => {
      spawned++;
      return child as unknown as Deno.ChildProcess;
    },
  });
  const configured = {
    revision: "r1",
    sources: [
      source({ caFingerprint: "8e35c2cd3bf6641bdb0e2050b76932cbb2e6034a0ddacc1d9bea82a6ba57f7cf" }),
    ],
  };
  assertEquals(await manager.apply(configured), true);
  assertEquals(await manager.apply(configured), false);
  await new Promise((resolve) => setTimeout(resolve, 50));
  assertEquals(spawned, 1);
  await manager.apply({ revision: "r2", sources: [] });
  assertEquals(killed, 1);
  assertEquals(closeCount, 1);
  manager.close();
});
