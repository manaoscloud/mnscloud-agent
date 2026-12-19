function assert(condition: unknown, message: string) {
  if (!condition) throw new Error(message);
}

function functionBody(source: string, name: string, nextName: string) {
  const start = source.indexOf(`async function ${name}`);
  const end = source.indexOf(`function ${nextName}`, start + 1);
  if (start < 0 || end < 0) throw new Error(`could not find ${name} body`);
  return source.slice(start, end);
}

Deno.test("Windows status PowerShell calls use the 30-second timeout", async () => {
  const source = await Deno.readTextFile(new URL("./main.ts", import.meta.url));
  const constant = source.match(
    /export const WINDOWS_POWERSHELL_STATUS_TIMEOUT_MS\s*=\s*([\d_]+)\s*;/,
  );
  if (!constant) throw new Error("Windows PowerShell status timeout constant is missing");
  assert(
    Number(constant[1].replaceAll("_", "")) >= 30_000,
    "Windows timeout is too short",
  );
  const commandAvailable = functionBody(source, "commandAvailable", "commandText");
  const commandText = functionBody(source, "commandText", "shellQuote");
  const windowsServiceStatus = functionBody(source, "windowsServiceStatus", "windowsInstalledExe");
  const collectWindowsCyberSecurityStatus = functionBody(
    source,
    "collectWindowsCyberSecurityStatus",
    "hostPackageManager",
  );

  for (
    const [name, body] of Object.entries({
      commandAvailable,
      commandText,
      windowsServiceStatus,
      collectWindowsCyberSecurityStatus,
    })
  ) {
    const powerShellCall = body.match(/runPowerShell([\s\S]*?)(?=runLocalCommand|$)/)?.[0];
    if (!powerShellCall) throw new Error(`${name} has no runPowerShell call`);
    assert(
      !/(?:3000|5000|8000)\s*[,)]/.test(powerShellCall),
      `${name} still passes a short literal timeout to runPowerShell`,
    );
  }
});
