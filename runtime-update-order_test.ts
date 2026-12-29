import { assert } from "https://deno.land/std@0.224.0/assert/mod.ts";

// v1.0.241 called a `const` arrow before its declaration inside executeRuntimeUpdateJob, so every
// product runtime update failed with "Cannot access 'runProductUpdateCommand' before
// initialization". Inner `const` helpers of that function must be declared before their first use.
Deno.test("executeRuntimeUpdateJob declares its const helpers before using them", async () => {
  const source = await Deno.readTextFile(new URL("./main.ts", import.meta.url));
  const start = source.indexOf("async function executeRuntimeUpdateJob(");
  assert(start >= 0, "executeRuntimeUpdateJob not found");
  const end = source.indexOf("\nasync function ", start + 1);
  const body = source.slice(start, end < 0 ? undefined : end);
  for (const match of body.matchAll(/\n\s+const (\w+) = (?:async )?\(/g)) {
    const name = match[1];
    const declaredAt = match.index!;
    const firstUse = body.search(new RegExp(`\\b${name}\\(`));
    assert(
      firstUse < 0 || firstUse > declaredAt,
      `${name} is called before its declaration in executeRuntimeUpdateJob`,
    );
  }
});
