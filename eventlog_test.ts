import {
  type EventLogBookmarks,
  type EventLogEvent,
  parseEventLogState,
  runEventLogCycle,
} from "./eventlog.ts";

const bookmarks: EventLogBookmarks = { System: null, Application: null, Security: null };
const collection = (systemBookmark: string, events: EventLogEvent[] = [], failedLogons = 0) => ({
  v: 1,
  collectedAt: "2026-12-17T00:00:00Z",
  channels: [
    { channel: "System", bookmark: systemBookmark, status: "reset", events },
    { channel: "Application", bookmark: "app-bookmark", status: "reset", events: [] },
    { channel: "Security", bookmark: "security-bookmark", status: "reset", events: [] },
  ],
  failedLogons: { count: failedLogons, firstAt: null, lastAt: null, accounts: [] },
});

async function withState(text: string, responseStatus?: number, includeEvent = false) {
  const path = await Deno.makeTempFile();
  await Deno.writeTextFile(path, text);
  let posted = 0;
  let saved = "";
  const result = await runEventLogCycle(path, {
    collect: () =>
      Promise.resolve({
        code: 0,
        stdout: JSON.stringify(collection(
          "new-system-bookmark",
          includeEvent
            ? [{
              channel: "System",
              recordId: 1,
              provider: "p",
              eventId: 41,
              level: "critical",
              occurredAt: "2026-12-17T00:00:00Z",
              message: "m",
            }]
            : [],
        )),
        stderr: "",
      }),
    request: () => {
      posted++;
      return Promise.resolve(new Response(null, { status: responseStatus ?? 200 }));
    },
    readText: (file) => Deno.readTextFile(file),
    writeText: (_file, value) => {
      saved = value;
      return Promise.resolve();
    },
    rename: () => Promise.resolve(),
  });
  return { result, posted, saved };
}

Deno.test("corrupt state is treated as no bookmarks and reset bookmarks are committed", async () => {
  const { result, posted, saved } = await withState("not json");
  if (posted !== 0) throw new Error("reset-only collection must not post");
  if (result.bookmarks.System !== "new-system-bookmark") throw new Error("System bookmark missing");
  if (!saved.includes("new-system-bookmark")) throw new Error("state was not committed");
});

Deno.test("normal batch commits bookmarks only after a 2xx response", async () => {
  const path = await Deno.makeTempFile();
  await Deno.writeTextFile(path, JSON.stringify({ v: 1, bookmarks }));
  let saved = "";
  const result = await runEventLogCycle(path, {
    collect: () =>
      Promise.resolve({
        code: 0,
        stdout: JSON.stringify(collection("committed", [{
          channel: "System",
          recordId: 1,
          provider: "provider",
          eventId: 41,
          level: "critical",
          occurredAt: "2026-12-17T00:00:00Z",
          message: "message",
        }])),
        stderr: "",
      }),
    request: (body) => {
      if ((body.events as unknown[]).length !== 1) throw new Error("event missing");
      return Promise.resolve(new Response(null, { status: 204 }));
    },
    writeText: (_file, value) => {
      saved = value;
      return Promise.resolve();
    },
    rename: () => Promise.resolve(),
  });
  if (!result.posted || !saved.includes("committed")) {
    throw new Error("successful batch not committed");
  }
});

Deno.test("400 advances, while 404, 429, 500 and network errors retain bookmarks", async () => {
  for (const status of [400, 404, 429, 500]) {
    const { result, posted, saved } = await withState(
      JSON.stringify({ v: 1, bookmarks }),
      status,
      true,
    );
    if (posted !== 1) throw new Error(`status ${status} did not post the test batch`);
    if (status === 400 && !saved) throw new Error("400 must advance bookmarks");
    if (status !== 400 && saved) throw new Error(`status ${status} advanced bookmarks`);
    if (result.bookmarks.System !== (status === 400 ? "new-system-bookmark" : null)) {
      throw new Error(`status ${status} returned the wrong bookmark`);
    }
  }
  const path = await Deno.makeTempFile();
  await Deno.writeTextFile(path, JSON.stringify({ v: 1, bookmarks }));
  let saved = false;
  const result = await runEventLogCycle(path, {
    collect: () =>
      Promise.resolve({
        code: 0,
        stdout: JSON.stringify(collection("network-bookmark", [{
          channel: "System",
          recordId: 2,
          provider: "p",
          eventId: 41,
          level: "critical",
          occurredAt: "2026-12-17T00:00:00Z",
          message: "m",
        }])),
        stderr: "",
      }),
    request: () => {
      return Promise.reject(new Error("offline"));
    },
    writeText: () => {
      saved = true;
      return Promise.resolve();
    },
    rename: () => Promise.resolve(),
  });
  if (saved || result.bookmarks.System !== null) {
    throw new Error("network error advanced bookmarks");
  }
});

Deno.test("empty collection skips upload and persists reset bookmarks", async () => {
  if (parseEventLogState("{}").System !== null) throw new Error("invalid state accepted");
  const { posted, saved } = await withState(JSON.stringify({ v: 1, bookmarks }));
  if (posted !== 0 || !saved) throw new Error("empty collection was not persisted without upload");
});

Deno.test("state requires version one", () => {
  const unsupported = JSON.stringify({ v: 2, bookmarks: { ...bookmarks, System: "old" } });
  if (parseEventLogState(unsupported).System !== null) {
    throw new Error("unsupported state version was accepted");
  }
});

Deno.test("Security channel events are never forwarded", async () => {
  const path = await Deno.makeTempFile();
  await Deno.writeTextFile(path, JSON.stringify({ v: 1, bookmarks }));
  let sent: Record<string, unknown> | undefined;
  await runEventLogCycle(path, {
    collect: () =>
      Promise.resolve({
        code: 0,
        stdout: JSON.stringify({
          ...collection("system-bookmark"),
          channels: [{
            channel: "Security",
            bookmark: "security-bookmark",
            status: "ok",
            events: [{ channel: "Security", recordId: 1, eventId: 4625 }],
          }],
          failedLogons: { count: 1, firstAt: null, lastAt: null, accounts: [] },
        }),
        stderr: "",
      }),
    request: (body) => {
      sent = body;
      return Promise.resolve(new Response(null, { status: 200 }));
    },
    writeText: () => Promise.resolve(),
    rename: () => Promise.resolve(),
  });
  if (!sent || sent.events && (sent.events as unknown[]).length !== 0) {
    throw new Error("Security event was forwarded");
  }
});

Deno.test("state saves use unique temporary names and clean up failed replacements", async () => {
  const path = "eventlog-state.json";
  const temporaryNames: string[] = [];
  const removed: string[] = [];
  let renameCount = 0;
  const deps = {
    collect: () =>
      Promise.resolve({
        code: 0,
        stdout: JSON.stringify(collection("bookmark")),
        stderr: "",
      }),
    request: () => Promise.resolve(new Response(null, { status: 200 })),
    readText: () => Promise.resolve(JSON.stringify({ v: 1, bookmarks })),
    writeText: (file: string) => {
      temporaryNames.push(file);
      return Promise.resolve();
    },
    rename: (from: string) => {
      renameCount++;
      if (renameCount === 2) throw new Error("replacement failed");
      if (from === path) throw new Error("destination used as temporary");
      return Promise.resolve();
    },
    remove: (file: string) => {
      removed.push(file);
      return Promise.resolve();
    },
  };
  await runEventLogCycle(path, deps);
  try {
    await runEventLogCycle(path, deps);
    throw new Error("failed replacement unexpectedly succeeded");
  } catch (error) {
    if (!(error instanceof Error) || error.message !== "replacement failed") throw error;
  }
  if (temporaryNames.length !== 2 || temporaryNames[0] === temporaryNames[1]) {
    throw new Error("state saves reused a temporary name");
  }
  if (removed[0] !== temporaryNames[1]) throw new Error("failed temporary file was not cleaned up");
});
