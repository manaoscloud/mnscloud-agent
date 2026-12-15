import { assertEquals } from "https://deno.land/std@0.224.0/assert/mod.ts";
import { normalizeBuildDate } from "./main.ts";

Deno.test("build dates are normalized to whole seconds in UTC", () => {
  assertEquals(normalizeBuildDate("2026-12-15T09:33:55.5659783Z"), "2026-12-15T09:33:55Z");
  assertEquals(normalizeBuildDate("2026-12-15T09:33:55Z"), "2026-12-15T09:33:55Z");
  assertEquals(normalizeBuildDate(""), "");
  assertEquals(normalizeBuildDate("not a date"), "");
});
