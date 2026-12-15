export type WindowsUpdateDeps = {
  fetcher?: typeof fetch;
  privileged: (id: string, params: Record<string, unknown>, timeout: number) => Promise<unknown>;
  timeoutMs?: number;
};
const MAX_MSI_BYTES = 512 * 1024 * 1024;

async function readBounded(response: Response) {
  if (!response.body) throw new Error("Windows update response has no body.");
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const item = await reader.read();
      if (item.done) break;
      size += item.value.byteLength;
      if (size > MAX_MSI_BYTES) throw new Error("Windows update exceeds the size limit.");
      chunks.push(item.value);
    }
  } finally {
    reader.releaseLock();
  }
  const result = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    result.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return result;
}

export async function downloadWindowsUpdate(
  targetRef: string,
  updatesDir: string,
  deps: WindowsUpdateDeps,
) {
  const match = /^v(\d+\.\d+\.\d+)$/.exec(targetRef);
  if (!match) throw new Error("Windows updates require a semantic release tag.");
  const version = match[1];
  // CI sets this only for the Windows lifecycle test. Production never sets the test-mode
  // switch, so release updates remain pinned to the GitHub release endpoint.
  const testBase = Deno.env.get("MNSCLOUD_WINDOWS_UPDATE_TEST_BASE_URL");
  const base = Deno.env.get("MNSCLOUD_WINDOWS_UPDATE_TEST_MODE") === "1" && testBase
    ? `${testBase.replace(/\/$/, "")}/${targetRef}`
    : `https://github.com/manaoscloud/mnscloud-agent/releases/download/${targetRef}`;
  const fetcher = deps.fetcher ?? fetch;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), deps.timeoutMs ?? 120_000);
  const [msiResponse, sumsResponse] = await Promise.all([
    fetcher(`${base}/mnscloud-agent-${version}-windows-x64.msi`, { signal: controller.signal }),
    fetcher(`${base}/SHA256SUMS`, { signal: controller.signal }),
  ]);
  clearTimeout(timer);
  if (!msiResponse.ok || !sumsResponse.ok) {
    throw new Error("Windows update artifacts were not available.");
  }
  const bytes = await readBounded(msiResponse);
  const sums = await sumsResponse.text();
  const expected = sums.split(/\r?\n/).map((line) => line.trim().split(/\s+/))
    .find((parts) => parts[1]?.endsWith(`mnscloud-agent-${version}-windows-x64.msi`))?.[0];
  if (!expected || !/^[a-f0-9]{64}$/i.test(expected)) {
    throw new Error("Windows update checksum is missing.");
  }
  const digest = [...new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))]
    .map((byte) => byte.toString(16).padStart(2, "0")).join("");
  if (digest.toLowerCase() !== expected.toLowerCase()) {
    throw new Error("Windows update checksum mismatch.");
  }
  await Deno.mkdir(updatesDir, { recursive: true });
  const msiPath = `${updatesDir}\\mnscloud-agent-${version}-windows-x64.msi`;
  await Deno.writeFile(msiPath, bytes);
  await deps.privileged("agent.update.apply", { msiPath, sha256: digest, version }, 1_800_000);
  return { version, msiPath, sha256: digest };
}
