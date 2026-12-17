import { runWindowsEventLog } from "./windows-privileged.ts";

export type EventLogChannel = "System" | "Application" | "Security";
export type EventLogBookmarks = Record<EventLogChannel, string | null>;
export type EventLogEvent = {
  channel: "System" | "Application";
  recordId: number;
  provider: string;
  eventId: number;
  level: "critical" | "error" | "warning" | "information";
  occurredAt: string;
  message: string;
};
export type FailedLogons = {
  count: number;
  firstAt: string | null;
  lastAt: string | null;
  accounts: string[];
};
export type EventLogCollection = {
  v: 1;
  collectedAt: string;
  channels: Array<{
    channel: EventLogChannel;
    bookmark: string;
    status: "ok" | "unavailable" | "reset";
    events: EventLogEvent[];
  }>;
  failedLogons: FailedLogons;
};

type HelperResult = { code: number; stdout: string; stderr: string };
type EventLogDeps = {
  collect: (bookmarks: EventLogBookmarks, maxEvents: number) => Promise<HelperResult>;
  request: (body: Record<string, unknown>) => Promise<Response>;
  readText?: (path: string) => Promise<string>;
  writeText?: (path: string, text: string) => Promise<void>;
  rename?: (from: string, to: string) => Promise<void>;
  remove?: (path: string) => Promise<void>;
  log?: (level: "debug" | "warn", message: string, extra?: unknown) => void;
};

export const EMPTY_BOOKMARKS: EventLogBookmarks = {
  System: null,
  Application: null,
  Security: null,
};

function validBookmarks(value: unknown): value is EventLogBookmarks {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const record = value as Record<string, unknown>;
  if (
    Object.keys(record).sort((a, b) => a.localeCompare(b)).join(",") !==
      "Application,Security,System"
  ) return false;
  return ["System", "Application", "Security"].every((channel) => {
    const bookmark = record[channel];
    return bookmark === null || (typeof bookmark === "string" && bookmark.length <= 4096);
  });
}

export function parseEventLogState(text: string): EventLogBookmarks {
  try {
    const parsed = JSON.parse(text) as Record<string, unknown>;
    return parsed?.v === 1 && validBookmarks(parsed.bookmarks)
      ? parsed.bookmarks
      : { ...EMPTY_BOOKMARKS };
  } catch {
    return { ...EMPTY_BOOKMARKS };
  }
}

function returnedBookmarks(collection: EventLogCollection, previous: EventLogBookmarks) {
  const next = { ...previous };
  for (const channel of collection.channels) {
    if (
      (channel.channel === "System" || channel.channel === "Application" ||
        channel.channel === "Security") &&
      typeof channel.bookmark === "string" && channel.bookmark.length <= 4096
    ) next[channel.channel] = channel.bookmark;
  }
  return next;
}

function parseCollection(result: HelperResult): EventLogCollection {
  if (result.code !== 0) throw new Error(result.stderr || "Windows Event Log helper failed");
  const value = JSON.parse(result.stdout) as EventLogCollection;
  if (
    !value || value.v !== 1 || typeof value.collectedAt !== "string" ||
    !Array.isArray(value.channels)
  ) {
    throw new Error("Invalid Windows Event Log helper response");
  }
  for (const channel of value.channels) {
    if (
      !channel || typeof channel !== "object" ||
      !["System", "Application", "Security"].includes(channel.channel) ||
      typeof channel.bookmark !== "string" || channel.bookmark.length > 4096 ||
      !["ok", "unavailable", "reset"].includes(channel.status) ||
      !Array.isArray(channel.events)
    ) {
      throw new Error("Invalid Windows Event Log channel response");
    }
    if (channel.channel === "Security") continue;
    for (const event of channel.events) {
      if (
        !event || typeof event !== "object" || event.channel !== channel.channel ||
        !Number.isInteger(event.recordId) || event.recordId < 0 ||
        !Number.isInteger(event.eventId) || event.eventId < 0 ||
        typeof event.provider !== "string" || event.provider.length > 190 ||
        !["critical", "error", "warning", "information"].includes(event.level) ||
        typeof event.occurredAt !== "string" || typeof event.message !== "string" ||
        event.message.length > 2048
      ) {
        throw new Error("Invalid Windows Event Log event response");
      }
    }
  }
  const failed = value.failedLogons;
  if (
    !failed || !Number.isInteger(failed.count) || failed.count < 0 || failed.count > 10000 ||
    (failed.firstAt !== null && typeof failed.firstAt !== "string") ||
    (failed.lastAt !== null && typeof failed.lastAt !== "string") ||
    !Array.isArray(failed.accounts) || failed.accounts.length > 5 ||
    !failed.accounts.every((account) => typeof account === "string" && account.length <= 64)
  ) {
    throw new Error("Invalid Windows failed logon response");
  }
  return value;
}

async function saveState(path: string, bookmarks: EventLogBookmarks, deps: EventLogDeps) {
  const write = deps.writeText ?? ((target, text) => Deno.writeTextFile(target, text));
  const rename = deps.rename ?? ((from, to) => Deno.rename(from, to));
  const remove = deps.remove ?? ((target) => Deno.remove(target));
  const temporary = `${path}.${crypto.randomUUID()}.tmp`;
  try {
    await write(temporary, JSON.stringify({ v: 1, bookmarks }) + "\n");
    await rename(temporary, path);
  } catch (error) {
    await remove(temporary).catch(() => {});
    throw error;
  }
}

export async function runEventLogCycle(
  statePath: string,
  deps: EventLogDeps,
  maxEvents = 100,
): Promise<{ posted: boolean; bookmarks: EventLogBookmarks }> {
  const read = deps.readText ?? ((path) => Deno.readTextFile(path));
  const previous = parseEventLogState(await read(statePath).catch(() => ""));
  const collection = parseCollection(await deps.collect(previous, maxEvents));
  const events = collection.channels
    .filter((channel) => channel.channel === "System" || channel.channel === "Application")
    .flatMap((channel) => channel.events)
    .slice(0, 100);
  const hasFailedLogons = collection.failedLogons.count > 0;
  const next = returnedBookmarks(collection, previous);
  if (!events.length && !hasFailedLogons) {
    await saveState(statePath, next, deps);
    return { posted: false, bookmarks: next };
  }
  const body: Record<string, unknown> = {
    v: 1,
    collectedAt: collection.collectedAt,
    events,
    ...(hasFailedLogons ? { failedLogons: collection.failedLogons } : {}),
  };
  let response: Response;
  try {
    response = await deps.request(body);
  } catch (error) {
    deps.log?.("debug", "Windows Event Log upload deferred after a network error.", String(error));
    return { posted: false, bookmarks: previous };
  }
  if (response.status >= 200 && response.status < 300 || response.status === 400) {
    if (response.status === 400) {
      deps.log?.("warn", "Windows Event Log batch rejected; advancing bookmarks.");
    }
    await saveState(statePath, next, deps);
    return { posted: response.status >= 200 && response.status < 300, bookmarks: next };
  }
  deps.log?.("debug", "Windows Event Log upload deferred.", { status: response.status });
  return { posted: false, bookmarks: previous };
}

export function eventLogDeps(
  request: (body: Record<string, unknown>) => Promise<Response>,
  log?: EventLogDeps["log"],
): EventLogDeps {
  return {
    collect: (bookmarks, maxEvents) => runWindowsEventLog(bookmarks, maxEvents),
    request,
    log,
  };
}
