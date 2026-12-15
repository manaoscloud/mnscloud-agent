import { enrollWindowsAgent } from "./windows-enroll.ts";

function assert(condition: unknown, message: string) {
  if (!condition) throw new Error(message);
}

Deno.test("Windows enrollment merges config and removes the enrollment token", async () => {
  const dir = await Deno.makeTempDir();
  const install = `${dir}/install.json`;
  await Deno.writeTextFile(
    install,
    JSON.stringify({
      apiBase: "https://api.example",
      enrollmentToken: "secret-token",
      installLabel: "test-host",
      requireSignature: true,
    }),
  );
  const fetcher: typeof fetch = async (_input, init) => {
    const body = JSON.parse(String(init?.body));
    assert(body.enrollmentToken === "secret-token", "enrollment token body mismatch");
    return new Response(
      JSON.stringify({ data: { agentUUID: "canonical", agentToken: "runtime" } }),
      { status: 200 },
    );
  };
  await enrollWindowsAgent({
    installJsonPath: install,
    configPath: `${dir}/agent.conf`,
    uuidPath: `${dir}/agent.uuid`,
    tokenPath: `${dir}/agent.token`,
    existingConfig: "[agent]\ncustom = retained\n",
    fetcher,
  });
  const config = await Deno.readTextFile(`${dir}/agent.conf`);
  assert(config.includes("custom = retained"), "existing config was not merged");
  assert(config.includes("api_base = https://api.example"), "api base missing");
  assert(await Deno.readTextFile(`${dir}/agent.token`) === "runtime", "runtime token missing");
  const rewritten = JSON.parse(await Deno.readTextFile(install));
  assert(rewritten.enrollmentToken === undefined, "enrollment token was not removed");
});
