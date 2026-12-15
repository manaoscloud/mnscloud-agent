export type WindowsInstallOptions = {
  installJsonPath: string;
  configPath: string;
  uuidPath: string;
  tokenPath: string;
  defaultApiBase?: string;
  hostname?: string;
  existingConfig?: string;
  fetcher?: typeof fetch;
};

const DEFAULT_CAPABILITIES = {
  "windows.package.install": true,
  "windows.service.manage": true,
  "mnscloud.agent.update": true,
  "security.crowdsec.manage": true,
  "security.windows.firewall.manage": true,
  "security.windows.defender.manage": false,
  "shell.exec": false,
};

function iniSection(text: string, section: string, values: Record<string, string>) {
  const lines = text.split(/\r?\n/);
  const start = lines.findIndex((line) => line.trim() === `[${section}]`);
  const rendered = Object.entries(values).map(([key, value]) => `${key} = ${value}`);
  if (start < 0) return `${text.trimEnd()}\n\n[${section}]\n${rendered.join("\n")}\n`;
  let end = start + 1;
  while (end < lines.length && !/^\s*\[.*\]\s*$/.test(lines[end])) end++;
  const names = new Set(Object.keys(values));
  const retained = lines.slice(start + 1, end).filter((line) => {
    const key = /^\s*([^=]+?)\s*=/.exec(line)?.[1]?.trim();
    return !key || !names.has(key);
  });
  lines.splice(start + 1, end - start - 1, ...retained, ...rendered);
  return `${lines.join("\n").trimEnd()}\n`;
}

function jsonString(value: unknown, fallback = "") {
  return typeof value === "string" ? value.trim() : fallback;
}

export async function enrollWindowsAgent(options: WindowsInstallOptions) {
  const fetcher = options.fetcher ?? fetch;
  let install: Record<string, unknown> = {};
  try {
    install = JSON.parse(await Deno.readTextFile(options.installJsonPath));
  } catch (error) {
    if (!(error instanceof Deno.errors.NotFound)) throw error;
    return false;
  }
  const apiBase = jsonString(install.apiBase, options.defaultApiBase ?? "").replace(/\/$/, "");
  if (!apiBase) throw new Error("Windows installation is missing apiBase.");
  const hostname = options.hostname ?? Deno.hostname();
  const name = jsonString(install.installLabel, hostname) || hostname;
  const proxy = jsonString(install.proxy);
  const noProxy = jsonString(install.noProxy);
  let config = options.existingConfig ?? "";
  config = iniSection(config, "agent", {
    name,
    hostname,
    api_base: apiBase,
    ...(proxy ? { proxy } : {}),
    ...(noProxy ? { no_proxy: noProxy } : {}),
    request_timeout_ms: "30000",
    transfer_timeout_ms: "900000",
    transfer_max_bytes: "1073741824",
    poll_interval_ms: "15000",
    heartbeat_interval_ms: "60000",
    host_metrics_enabled: "true",
    host_metrics_interval_ms: "60000",
    cyber_security_sync_interval_ms: "60000",
  });
  config = iniSection(config, "identity", {
    agent_uuid_file: options.uuidPath,
    agent_token_file: options.tokenPath,
  });
  config = iniSection(
    config,
    "capabilities",
    Object.fromEntries(
      Object.entries(DEFAULT_CAPABILITIES).map(([key, value]) => [key, String(value)]),
    ),
  );
  config = iniSection(config, "update", {
    require_signature: String(install.requireSignature !== false),
    signer_subject: jsonString(install.signerSubject),
  });
  await Deno.writeTextFile(options.configPath, config);
  const enrollmentToken = jsonString(install.enrollmentToken);
  const existingToken = await Deno.readTextFile(options.tokenPath).catch(() => "");
  if (!existingToken.trim() && enrollmentToken) {
    const localUuid = await Deno.readTextFile(options.uuidPath).catch(() => crypto.randomUUID());
    await Deno.writeTextFile(options.uuidPath, localUuid.trim(), { create: true });
    const response = await fetcher(`${apiBase}/api/v1/agent/enroll`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        enrollmentToken,
        agentUUID: localUuid.trim(),
        installationName: name,
        hostname,
      }),
    });
    if (!response.ok) throw new Error(`Agent enrollment failed with HTTP ${response.status}.`);
    const payload = await response.json() as { data?: { agentToken?: string; agentUUID?: string } };
    const token = payload.data?.agentToken;
    if (!token) throw new Error("Enrollment response did not include an agent runtime token.");
    await Deno.writeTextFile(options.uuidPath, payload.data?.agentUUID ?? localUuid.trim());
    await Deno.writeTextFile(options.tokenPath, token);
    delete install.enrollmentToken;
    await Deno.writeTextFile(options.installJsonPath, JSON.stringify(install, null, 2));
  }
  return true;
}
