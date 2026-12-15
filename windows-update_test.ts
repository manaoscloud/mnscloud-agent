import { downloadWindowsUpdate } from "./windows-update.ts";

Deno.test("Windows update rejects a checksum mismatch before invoking the helper", async () => {
  let privileged = false;
  const fetcher: typeof fetch = async (input) => {
    if (String(input).endsWith("SHA256SUMS")) {
      return new Response("0".repeat(64) + "  mnscloud-agent-1.2.3-windows-x64.msi\n");
    }
    return new Response(new Uint8Array([1, 2, 3]), { status: 200 });
  };
  try {
    await downloadWindowsUpdate("v1.2.3", "C:\\does-not-write", {
      fetcher,
      privileged: async () => {
        privileged = true;
      },
    });
    throw new Error("checksum mismatch was not rejected");
  } catch (error) {
    if (!(error instanceof Error) || !error.message.includes("checksum mismatch")) throw error;
  }
  if (privileged) throw new Error("helper was invoked before checksum verification");
});
