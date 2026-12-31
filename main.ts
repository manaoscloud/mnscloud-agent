import { VoipRateWindow } from "./voip-rate.ts";
import { parseAsteriskLoad, parseFreeSwitchLoad, type VoipLoad } from "./voip-load.ts";
import { JOB_REPORT_PATH, JOB_REPORT_RETRY_DELAYS_MS, transientReportError } from "./job-report.ts";
import { trunkRegistrationStatus } from "./pabx-state.ts";
import {
  lastAsteriskFailure,
  lastFreeswitchFailure,
  parseAsteriskRegistration,
  parseAsteriskTransports,
  parseFreeswitchContactBinding,
  parseFreeswitchGateway,
  probeRegistrar,
  readEngineLogTail,
  sipTarget,
} from "./pabx-registration-insight.ts";
import { collectOpenVaultStatus } from "./openvault-status.ts";
import {
  blocklistCommands,
  type BlocklistEntry,
  bouncerApiKeyCheckCommand,
  CROWDSEC_WHITELIST_PATH,
  crowdSecFailureDiagnosticCommand,
  crowdSecLevelPolicy,
  crowdSecLevelSelection,
  crowdSecRepositorySetupScript,
  crowdSecWhitelistContent,
  managedListDecisions,
  retryCrowdSecCommand,
  usableBouncerApiKey,
} from "./cyber-security-policy.ts";
import { collectWebappsStatus } from "./webapps-status.ts";
import { webappsUpdateScript } from "./webapps-update.ts";
import {
  certbotWildcardArgs,
  needsWildcardRenewal,
  type NginxEdgeRootMode,
  nginxEdgeRootMode,
  parseHookRequest,
  parseOpensslEndDate,
  parseWebsiteRootDomainsState,
  parseWebsiteSiteDomainsState,
  publicApiLocation,
  publishWebsiteChallenge,
  renderNginxEdgeStorefrontLocation,
  renderWebsiteEdgeConfig,
  sha256Hex,
  WEBSITE_SITE_CAPABILITY,
  WEBSITE_SITE_MAX_ARCHIVE_BYTES,
  websiteAcmeHookScript,
  websiteBase,
  websiteEdgeConfigFile,
  websiteRootDomains,
  websiteSiteCommand,
  websiteSiteDomains,
  websiteSiteDomainsFile,
  wildcardCertName,
} from "./website-edge.ts";
import {
  DEFAULT_NGINX_EDGE_WEBAPPS_PATHS,
  edgeSecurityHeaders,
  type EdgeSurface,
  NGINX_EDGE_RENDER_REVISION,
  nginxEdgeWebapps,
  type NginxEdgeWebappsIni,
  siteCspMap,
  siteCspVariable,
} from "./nginx-webapps.ts";
import { prepareSchemaRelease, pruneSchemaArtifacts } from "./schema-release.ts";
import {
  ensureDiskForUpdate,
  HousekeepingCycle,
  type HousekeepingReport,
  insufficientDiskMessage,
  ProductLocks,
  runHousekeeping,
} from "./storage-guard.ts";
import {
  DATABASE_PRINCIPAL_CAPABILITY,
  DATABASE_PRINCIPAL_JOB_TYPE,
  databaseAdapterInput,
  forwardedErrorCode,
  genericErrorCode,
  MODULE_DATABASE_CREDENTIAL_ADAPTERS,
  MODULE_DATABASE_CREDENTIAL_CAPABILITY,
  moduleAdapterInput,
  parseDatabasePrincipalJob,
} from "./database-principal.ts";
import {
  adapterArgs,
  parseRuntimeReconcileJob,
  prepareModuleRelease,
  RUNTIME_RECONCILE_CAPABILITY,
  RUNTIME_RECONCILE_JOB_TYPE,
  RUNTIME_RECONCILE_PRODUCTS,
  runtimeReconcileProductAvailable,
} from "./runtime-reconcile.ts";
import { LOGS_REFRESH_JOB_TYPE, runLogsRefresh } from "./logs-refresh.ts";
import { fetchJournalConfig, JOURNAL_SHIP_CAPABILITY, JournalShipManager } from "./journal-ship.ts";
import {
  denoProbeDeps,
  DNS_PROBE_CAPABILITY,
  DNS_PROBE_JOB_TYPE,
  parseTarget,
  runDnsProbe,
} from "./dns-probe.ts";
import {
  denoMonitorQuery,
  DNS_MONITOR_CAPABILITY,
  DNS_MONITOR_JOB_TYPE,
  runDnsMonitor,
} from "./dns-monitor.ts";
import {
  amiEndpointFromManagerConf,
  coalesce,
  eslPasswordFromConfig,
  type EventEndpoint,
  listenPabxEvents,
} from "./pabx-events.ts";
import {
  PabxPresenceTracker,
  parseAsteriskPjsipContacts as parseAsteriskContactLines,
  type PresenceEngine,
  type PresenceObservation,
} from "./pabx-presence.ts";
import {
  applySofiaUserAgents,
  readSofiaRegistrations,
  sofiaProfiles,
} from "./pabx-freeswitch-user-agent.ts";
import {
  JOB_LONG_POLL_MAX_SECONDS,
  jobLeaseRequestTimeoutMs,
  jobLongPollSeconds,
  runLane,
} from "./scheduler.ts";
import { MACOS_UPDATE_LABEL, macosUpdatePlist } from "./macos-agent.ts";
import {
  collectSecurityInventory,
  encodePowerShell,
  findExecutable,
  INVENTORY_PATH,
  inventoryCachePath,
  MACOS_PACKAGE_PATHS,
  packageDbStamp,
  SecurityInventory,
  type SecurityInventoryAnswer,
} from "./security-inventory.ts";
import {
  applyPatch,
  type PackageManager,
  parsePatchRequest,
  PATCH_CAPABILITY,
  PATCH_COMMAND,
  PATCH_REBOOT_CAPABILITY,
  rebootStep,
  shouldReboot,
} from "./security-patch.ts";
import {
  busySimulation,
  parseSimulateRequest,
  SIMULATE_CAPABILITY,
  SIMULATE_COMMAND,
  simulatePatch,
} from "./security-patch-simulate.ts";
import {
  ANTIVIRUS_COMMAND,
  AntivirusRequestError,
  collectPosture,
  parseAntivirusAction,
  POSTURE_CAPABILITY,
  POSTURE_COMMAND,
  type PostureDeps,
  runAntivirusAction,
} from "./security-posture.ts";
import {
  collectDevice,
  NETWORK_DEVICE_CAPABILITY,
  NETWORK_DEVICE_COMMAND,
  NetworkDeviceError,
  parseMaterial,
  udpTransport,
} from "./network-device.ts";
import {
  runWindowsHostMetrics,
  runWindowsPrivileged,
  runWindowsUpdateApply,
  runWindowsUpdateStateRead,
} from "./windows-privileged.ts";
import { windowsRoleResources } from "./windows-roles.ts";
import {
  anyWindowsFirewallProfileEnabled,
  installWindowsPackages,
  runFirewallSafeguard,
  WINDOWS_BOUNCER_EXE,
  WINDOWS_CROWDSEC_EXE,
  WINDOWS_CSCLI_EXE,
  windowsCollectionFromScript,
} from "./windows-installers.ts";
import { enrollWindowsAgent } from "./windows-enroll.ts";
import {
  downloadWindowsUpdate,
  waitForWindowsUpdateOutcome,
  windowsUpdateReLeaseAction,
  windowsUpdateTerminalOutcomeReport,
} from "./windows-update.ts";
import {
  byteBudget,
  captureCommand,
  diagnosticExcerpt,
  readCommandOutput,
  readJson,
  uploadStream,
  withResponse,
} from "./bounded-io.ts";
import {
  DATABASE_MAINTENANCE_CAPABILITY,
  DATABASE_MAINTENANCE_ENV_PATH,
  hasRebuildDiskSpace,
  optimizeSucceeded,
  parseBatchRows,
  parseDfAvailable,
  parseMaintenanceEnv,
  selectMaintenanceTables,
} from "./database-maintenance.ts";
import {
  parseFilesystems,
  parseNetworkCounters,
  parseNetworkLinks,
  parsePrivateAddresses,
  parsePublicIpv6Addresses,
  type ResourceSample,
} from "./host-resources.ts";
import {
  capResources,
  type HostSnapshot,
  mapHostMetrics,
  normalizeHostMetrics,
  parseLinuxProcesses,
} from "./host-snapshot.ts";
import { decideSelfUpdateOutcome, reportWindowsOutcomeOnce } from "./self-update-outcome.ts";
import { eventLogDeps, runEventLogCycle } from "./eventlog.ts";
type AgentConfig = {
  os: "linux" | "windows" | "macos" | "other";
  apiBase: string;
  name: string;
  hostname: string;
  version: string;
  buildRef: string;
  buildDate: string;
  updateChannel: string;
  updateRepoDir: string;
  requestTimeoutMs: number;
  transferTimeoutMs: number;
  transferMaxBytes: number;
  pollIntervalMs: number;
  jobWaitSeconds: number;
  heartbeatIntervalMs: number;
  hostMetricsEnabled: boolean;
  hostMetricsIntervalMs: number;
  eventlogIntervalMs: number;
  eventlogStatePath: string;
  cyberSecuritySyncIntervalMs: number;
  agentUUIDFile: string;
  agentTokenFile: string;
  recordingsRoots: string[];
  recordingMounts: Array<{ hostRoot: string; containerRoot: string }>;
  deleteAfterUpload: boolean;
  mediaRoots: string[];
  mediaMounts: Array<{ hostRoot: string; containerRoot: string }>;
  capabilities: Record<string, boolean>;
  nginxEdgeConfigDir: string;
  nginxEdgeWebsiteDir: string;
  nginxEdgeAcmeRoot: string;
  nginxEdgeSslLiveDir: string;
  nginxEdgeSslArchiveDir: string;
  nginxEdgeSslRenewalDir: string;
  nginxEdgeAppUpstream: string;
  nginxEdgeApiUpstream: string;
  nginxEdgeWebappsEnabled: boolean;
  nginxEdgeWebappsUpstream: string;
  nginxEdgeWebappsPaths: string[];
  nginxEdgeSoftphonePaths: string[];
  nginxEdgeScannerPaths: string[];
  nginxEdgeTimeclockPaths: string[];
  nginxEdgeFieldPaths: string[];
  /** Agent ini overrides; /etc/mnscloud/nginx.env is re-read before every nginx edge job. */
  nginxEdgeWebappsIni: NginxEdgeWebappsIni;
  nginxEdgeTestCommand: string;
  nginxEdgeReloadCommand: string;
  certbotCommand: string;
  certbotDefaultEmail: string;
  webrtcEdgeSyncCommand: string;
  sbcSyncCommand: string;
  sbcNodeUUIDFile: string;
  sbcRuntimeConfigFile: string;
  softswitchSyncCommand: string;
  softswitchSubscriberStatusCommand: string;
  softswitchTrunkStatusCommand: string;
  softswitchNodeUUIDFile: string;
  softswitchRuntimeConfigFile: string;
  turnEdgeSyncCommand: string;
  mediaEdgeSyncCommand: string;
  freeswitchRuntimeSyncCommand: string;
  asteriskCli: string;
  freeswitchCli: string;
  asteriskAmiHost: string;
  asteriskAmiPort: number;
  asteriskAmiUsername: string;
  asteriskAmiSecret: string;
  freeswitchEslHost: string;
  freeswitchEslPort: number;
  freeswitchEslPassword: string;
  commandTimeoutMs: number;
};

type LeaseJob = {
  jobUUID: string;
  jobType?:
    | "recording.upload"
    | "media.file.sync"
    | "pabx.command"
    | "cyber.security"
    | "nginx.edge"
    | "certbot"
    | "realtime.webrtc.edge"
    | "voip.sbc.runtime"
    | "voip.softswitch.runtime"
    | "runtime.update"
    | "database.schema.reconcile"
    | "database.table.maintenance"
    | "runtime.reconcile"
    | string
    | null;
  action?: "sync" | "delete" | string | null;
  localPath?: string | null;
  engine?: string | null;
  commandType?: string | null;
  leaseToken?: string | null;
  attempt?: number;
  payload?: Record<string, unknown> | null;
  downloadUrl?: string | null;
  downloadMethod?: string | null;
  downloadHeaders?: Record<string, string> | null;
  uploadUrl?: string | null;
  uploadMethod?: string | null;
  uploadHeaders?: Record<string, string> | null;
  targetVersion?: string | null;
  targetRef?: string | null;
  targetBuildRef?: string | null;
  targetArtifactName?: string | null;
  targetArtifactUrl?: string | null;
  targetArtifactSha256?: string | null;
  targetArtifactSizeBytes?: number | string | null;
  targetArtifactContentType?: string | null;
  product?: string | null;
  capability?: string | null;
  channel?: string | null;
  stage?: string | null;
  schemaSha256?: string | null;
  dbReleaseTag?: string | null;
  scopesJson?: string | null;
  secretDelivery?: Record<string, unknown> | null;
  releaseTag?: string | null;
  resource?: string | null;
  desiredJson?: string | null;
  resolution?: string | null;
  planDigest?: string | null;
};

type RuntimeVersionReport = {
  product: string;
  version: string;
  buildRef: string;
  buildDate: string;
  updateChannel: string;
};

type PabxRegistrationReport = {
  engine: "asterisk" | "freeswitch";
  username: string;
  domain?: string;
  contact?: string;
  userAgent?: string;
  networkIP?: string;
  expiresAt?: string;
};

type IniConfig = Record<string, Record<string, string>>;

const IS_WINDOWS = Deno.build.os === "windows";
const IS_MACOS = Deno.build.os === "darwin";
export const WINDOWS_POWERSHELL_STATUS_TIMEOUT_MS = 30_000;
export const WINDOWS_STATUS_BUDGET_MS = 45_000;

export function windowsStatusCallTimeout(remainingMs: number) {
  return Math.max(1_000, Math.min(WINDOWS_POWERSHELL_STATUS_TIMEOUT_MS, remainingMs));
}

export function keepWindowsStatusLastKnownValue<T>(
  currentValue: T,
  lastKnownValue: T | undefined,
  budgetExhausted: boolean,
) {
  return budgetExhausted && lastKnownValue !== undefined ? lastKnownValue : currentValue;
}

export function mergeWindowsCrowdSecSecurityEvents<T>(
  currentValue: T,
  lastKnownValue: T | undefined,
  budgetExhausted: boolean,
) {
  return keepWindowsStatusLastKnownValue(currentValue, lastKnownValue, budgetExhausted);
}

export function deriveWindowsProtectionStatus(
  firewallStatus: string,
  crowdsecStatus: string,
  bouncerStatus: string,
  crowdsec: unknown,
  cscli: unknown,
  bouncer: unknown,
) {
  return firewallStatus === "running" &&
      crowdsecStatus === "running" && bouncerStatus === "running"
    ? "protected"
    : (crowdsec || cscli) && bouncer
    ? "partial"
    : "unprotected";
}

export async function readWindowsStatusWithBudget<T>(
  remainingMs: () => number,
  fallback: T,
  operation: (timeoutMs: number) => Promise<T>,
  lastKnownValue?: T,
) {
  if (remainingMs() < 1_000) {
    return {
      value: keepWindowsStatusLastKnownValue(fallback, lastKnownValue, true),
      budgetExhausted: true,
    };
  }
  const value = await operation(windowsStatusCallTimeout(remainingMs()));
  // A completed call is definitive, even when it leaves less than one second
  // for the next call. Only a call that runs through the deadline exhausts it.
  const budgetExhausted = remainingMs() <= 0;
  return {
    value: keepWindowsStatusLastKnownValue(value, lastKnownValue, budgetExhausted),
    budgetExhausted,
  };
}

function agentOs(): AgentConfig["os"] {
  if (IS_WINDOWS) return "windows";
  if (IS_MACOS) return "macos";
  return Deno.build.os === "linux" ? "linux" : "other";
}
const AGENT_OS = agentOs();
const PROGRAM_DATA = Deno.env.get("ProgramData") ?? "C:\\ProgramData";
const CONFIG_PATH = Deno.env.get("MNSCLOUD_AGENT_CONFIG") ??
  (IS_WINDOWS ? `${PROGRAM_DATA}\\MNSCloud\\Agent\\agent.conf` : "/etc/mnscloud/agent/agent.conf");
const SELF_UPDATE_OUTCOME_PATH = "/var/lib/mnscloud/agent/self-update-result.json";
const WINDOWS_UPDATE_OUTCOME_MARKER =
  `${PROGRAM_DATA}\\MNSCloud\\Agent\\windows-update-outcome-reported.json`;
let windowsUpdateStateReadWarningLogged = false;
const CROWDSEC_LOCAL_API_LISTEN_URI = "127.0.0.1:7422";
const CROWDSEC_LOCAL_API_URL = `http://${CROWDSEC_LOCAL_API_LISTEN_URI}/`;

function parseList(value: string) {
  return value.split(",").map((item) => item.trim()).filter(Boolean);
}

function parseRecordingMounts(value: string) {
  return parseList(value).map((entry) => {
    const [hostRoot, containerRoot] = entry.split("=").map((item) => item?.trim());
    return hostRoot && containerRoot ? { hostRoot, containerRoot } : null;
  }).filter((item): item is { hostRoot: string; containerRoot: string } => item !== null);
}

function parseIni(text: string): IniConfig {
  const config: IniConfig = { default: {} };
  let section = "default";
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#") || line.startsWith(";")) continue;
    const sectionMatch = line.match(/^\[([a-zA-Z0-9_.-]+)\]$/);
    if (sectionMatch) {
      section = sectionMatch[1];
      config[section] ??= {};
      continue;
    }
    const separator = line.indexOf("=");
    if (separator < 0) continue;
    const key = line.slice(0, separator).trim();
    const value = line.slice(separator + 1).trim();
    if (key) config[section][key] = value;
  }
  return config;
}

function capabilitiesFromConfig(config: IniConfig) {
  const capabilities: Record<string, boolean> = {};
  for (const key of Object.keys(config.capabilities ?? {})) {
    capabilities[key] = getBoolean(config, "capabilities", key, false);
  }
  return capabilities;
}

async function isExecutableFile(path: string) {
  const value = path.trim();
  if (!value) return false;
  try {
    const stat = await Deno.stat(value);
    if (!stat.isFile) return false;
    return stat.mode === null || (stat.mode & 0o111) !== 0;
  } catch {
    return false;
  }
}

const NETWORK_ACCESS_PROVISION_CAPABILITY = "network.access.provision.v1";
const ISP_EDGE_UPDATE_SCRIPT = "/opt/mnscloud/mnscloud-isp-edge/scripts/update-isp-edge.sh";
const ISP_EDGE_ENV_PATH = "/etc/mnscloud/isp-edge.env";

/** True when the ISP Edge updater is executable and its env file carries ISP_EDGE_ENABLED=1. */
export async function ispEdgeEnabled(
  scriptPath = ISP_EDGE_UPDATE_SCRIPT,
  envPath = ISP_EDGE_ENV_PATH,
) {
  if (!await isExecutableFile(scriptPath)) return false;
  try {
    return (await loadKeyValueEnv(envPath)).ISP_EDGE_ENABLED?.trim() === "1";
  } catch {
    return false;
  }
}

async function applyRuntimeCapabilities(config: AgentConfig) {
  config.capabilities[JOURNAL_SHIP_CAPABILITY] = !IS_WINDOWS && !IS_MACOS &&
    (await commandAvailable("journalctl")) !== null;
  config.capabilities["mnscloud.filesystem.transfer.v1"] = !IS_WINDOWS &&
    await isExecutableFile("/usr/bin/python3") &&
    await isExecutableFile("/opt/mnscloud/agent/filesystem-transfer.py");
  // Network diagnosis needs no installed runtime: every Agent (Linux and Windows) can probe.
  config.capabilities[DNS_PROBE_CAPABILITY] = true;
  config.capabilities[DNS_MONITOR_CAPABILITY] = true;
  config.capabilities["windows.eventlog.read"] = IS_WINDOWS;
  // Cyber Security patch management (V6): typed updates through the host package manager.
  config.capabilities[PATCH_CAPABILITY] = IS_WINDOWS || await hostPackageManager() !== null;
  config.capabilities[PATCH_REBOOT_CAPABILITY] = config.capabilities[PATCH_CAPABILITY];
  // E2b: read-only simulation of a patch (campaign preview), same hosts as the patch.
  config.capabilities[SIMULATE_CAPABILITY] = config.capabilities[PATCH_CAPABILITY];
  // Cyber Security hardening checks and native antivirus (V8): every Linux and Windows Agent.
  config.capabilities[POSTURE_CAPABILITY] = true;
  // Cyber Security network devices (V9): read-only SNMP GET of devices on this Agent's network.
  config.capabilities[NETWORK_DEVICE_CAPABILITY] = true;
  config.capabilities["mnscloud.api.update"] = await isExecutableFile(
    "/opt/mnscloud/mnscloud-api/scripts/update-api.sh",
  );
  config.capabilities["mnscloud.app.update"] = await isExecutableFile(
    "/opt/mnscloud/mnscloud-app/scripts/update-nginx-runtime.sh",
  );
  config.capabilities["mnscloud.kamailio-softswitch.update"] = await isExecutableFile(
    "/opt/mnscloud/mnscloud-kamailio-softswitch/scripts/update-kamailio-softswitch.sh",
  );
  config.capabilities["mnscloud.nginx.update"] = await isExecutableFile(
    "/opt/mnscloud/mnscloud-nginx/scripts/update-nginx.sh",
  );
  config.capabilities["mnscloud.rabbitmq.update"] = await isExecutableFile(
    "/opt/mnscloud/mnscloud-rabbitmq/scripts/update-rabbitmq.sh",
  );
  config.capabilities["mnscloud.workers.update"] = await isExecutableFile(
    "/opt/mnscloud/mnscloud-workers/scripts/update-workers.sh",
  );
  config.capabilities["mnscloud.authentication.update"] = await isExecutableFile(
    "/opt/mnscloud/mnscloud-authentication/scripts/update-authentication.sh",
  );
  config.capabilities["mnscloud.logs.update"] = await isExecutableFile(
    "/opt/mnscloud/mnscloud-logs/scripts/update-logs.sh",
  );
  for (const name of CONVENTIONAL_MODULE_RUNTIMES) {
    config.capabilities[`mnscloud.${name}.update`] = await isExecutableFile(
      `${moduleRuntimeDir(name)}/scripts/update-${name}.sh`,
    );
  }
  // ISP access provisioning runs only on hosts whose ISP Edge runtime is installed AND enabled.
  config.capabilities[NETWORK_ACCESS_PROVISION_CAPABILITY] = !IS_WINDOWS &&
    await ispEdgeEnabled();
  config.capabilities["mnscloud.freeswitch.update"] = await isExecutableFile(
    "/opt/mnscloud/mnscloud-freeswitch/scripts/update-freeswitch.sh",
  );
  config.capabilities["mnscloud.asterisk.update"] = await isExecutableFile(
    "/opt/mnscloud/mnscloud-asterisk/scripts/update-asterisk.sh",
  );
  config.capabilities["mnscloud.opensips-sbc.update"] = await isExecutableFile(
    "/opt/mnscloud/mnscloud-opensips-sbc/scripts/update-opensips-sbc.sh",
  );
  config.capabilities["mnscloud.kamailio-webrtc.update"] = await isExecutableFile(
    "/opt/mnscloud/mnscloud-kamailio-webrtc/scripts/update-kamailio-webrtc.sh",
  );
  config.capabilities["mnscloud.turn.update"] = await isExecutableFile(
    "/opt/mnscloud/mnscloud-turn/scripts/update-turn.sh",
  );
  config.capabilities["mnscloud.media.update"] = await isExecutableFile(
    "/opt/mnscloud/mnscloud-media/scripts/update-media.sh",
  );
  config.capabilities["mnscloud.webapps.update"] = await isExecutableFile(
    "/opt/mnscloud/mnscloud-webapps/scripts/update-webapps.sh",
  );
  // Hosted website snapshots need the webapps runtime that ships the site scripts.
  config.capabilities[WEBSITE_SITE_CAPABILITY] = await isExecutableFile(
    "/opt/mnscloud/mnscloud-webapps/scripts/site-install.sh",
  );
  config.capabilities["mnscloud.openvault.update"] = await isExecutableFile(
    "/opt/mnscloud/mnscloud-openvault/scripts/update-openvault.sh",
  );
  config.capabilities["mnscloud.authentication.lifecycle.v1"] = !IS_WINDOWS &&
    await isExecutableFile(
      "/opt/mnscloud/mnscloud-authentication/scripts/lifecycle-authentication.py",
    );
  config.capabilities["mnscloud.database.authentication.principal.v1"] = !IS_WINDOWS &&
    await isExecutableFile("/opt/mnscloud/mnscloud-db/scripts/reconcile-database-schema.py") &&
    await fileExists("/etc/mnscloud/db.env");
  // Per-module principals: DB hosts create/revoke accounts with the applied release adapter; module
  // hosts apply a credential with the adapter of their installed checkout.
  config.capabilities[DATABASE_PRINCIPAL_CAPABILITY] = !IS_WINDOWS &&
    await isExecutableFile("/opt/mnscloud/mnscloud-db/scripts/reconcile-database-schema.py") &&
    await fileExists("/etc/mnscloud/db.env");
  config.capabilities[MODULE_DATABASE_CREDENTIAL_CAPABILITY] = !IS_WINDOWS &&
    (await commandAvailable("python3")) !== null &&
    (await Promise.all(
      Object.values(MODULE_DATABASE_CREDENTIAL_ADAPTERS).map(async (module) =>
        await fileExists(`${module.repo}/${module.adapter}`) && await fileExists(module.envPath)
      ),
    )).some(Boolean);
  config.capabilities["mnscloud.database.schema.reconcile.v1"] = await isExecutableFile(
    "/opt/mnscloud/mnscloud-db/scripts/reconcile-database-schema.py",
  );
  // Table maintenance reuses the host-local migration credential of the DB host.
  config.capabilities[DATABASE_MAINTENANCE_CAPABILITY] = !IS_WINDOWS &&
    await fileExists(DATABASE_MAINTENANCE_ENV_PATH) &&
    (await isExecutableFile("/usr/bin/mariadb") ||
      await isExecutableFile("/usr/local/bin/mariadb"));

  // Configuration reconcile runs a release-owned adapter of a module installed on this host.
  config.capabilities[RUNTIME_RECONCILE_CAPABILITY] = !IS_WINDOWS &&
    (await commandAvailable("python3")) !== null &&
    (await Promise.all(
      Object.values(RUNTIME_RECONCILE_PRODUCTS).map(runtimeReconcileProductAvailable),
    )).some(Boolean);

  config.capabilities["realtime.webrtc.manage"] = await isExecutableFile(
    config.webrtcEdgeSyncCommand,
  );
  config.capabilities["voip.sbc.manage"] = await isExecutableFile(
    config.sbcSyncCommand,
  );
  // Runtime provisioning depends only on the canonical synchronizer. Subscriber
  // diagnostics validate their dedicated read-only command when a job is executed.
  config.capabilities["voip.softswitch.manage"] = await isExecutableFile(
    config.softswitchSyncCommand,
  );
  config.capabilities["realtime.turn.manage"] = await isExecutableFile(
    config.turnEdgeSyncCommand,
  );
  config.capabilities["realtime.media.manage"] = await isExecutableFile(
    config.mediaEdgeSyncCommand,
  );
  config.capabilities["voip.asterisk.manage"] =
    (await commandAvailable(config.asteriskCli)) !== null;
  config.capabilities["voip.freeswitch.manage"] =
    (await commandAvailable(config.freeswitchCli)) !== null &&
    await isExecutableFile(config.freeswitchRuntimeSyncCommand);
  config.capabilities["voip.pabx.reconcile.v2"] = config.capabilities["voip.asterisk.manage"] ||
    (config.capabilities["voip.freeswitch.manage"] &&
      await pathExists(
        config.freeswitchRuntimeSyncCommand.replace(/[^/]+$/, "reconcile-freeswitch-runtime.py"),
      ));
}

function getConfigValue(
  config: IniConfig,
  section: string,
  key: string,
  fallback: string,
) {
  return config[section]?.[key] ?? config.default?.[key] ?? fallback;
}

function getNumber(
  config: IniConfig,
  section: string,
  key: string,
  fallback: number,
) {
  const value = Number(getConfigValue(config, section, key, String(fallback)));
  return Number.isFinite(value) && value > 0 ? value : fallback;
}

function getBoolean(
  config: IniConfig,
  section: string,
  key: string,
  fallback: boolean,
) {
  const value = getConfigValue(config, section, key, String(fallback)).trim()
    .toLowerCase();
  if (["1", "true", "yes", "y", "on"].includes(value)) return true;
  if (["0", "false", "no", "n", "off"].includes(value)) {
    return false;
  }
  return fallback;
}

function parseEnvValue(value: string) {
  const trimmed = value.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

async function loadKeyValueEnv(path: string): Promise<Record<string, string>> {
  try {
    const content = await Deno.readTextFile(path);
    const values: Record<string, string> = {};
    for (const rawLine of content.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#") || !line.includes("=")) continue;
      const [rawKey, ...rawValueParts] = line.split("=");
      const key = rawKey.trim();
      if (!key) continue;
      values[key] = parseEnvValue(rawValueParts.join("="));
    }
    return values;
  } catch (error) {
    if (error instanceof Deno.errors.NotFound || error instanceof Deno.errors.NotCapable) return {};
    throw error;
  }
}

function _envBoolean(value: string | undefined, fallback: boolean) {
  const normalized = (value ?? "").trim().toLowerCase();
  if (["1", "true", "yes", "y", "on"].includes(normalized)) return true;
  if (["0", "false", "no", "n", "off"].includes(normalized)) return false;
  return fallback;
}

const NGINX_RUNTIME_ENV_PATH = "/etc/mnscloud/nginx.env";

function nginxEdgeWebappsIni(parsed: IniConfig): NginxEdgeWebappsIni {
  return {
    enabled: parsed["nginx.edge"]?.webapps_enabled ?? parsed.default?.webapps_enabled ?? null,
    upstream: parsed["nginx.edge"]?.webapps_upstream ?? parsed.default?.webapps_upstream ?? null,
    paths: getConfigValue(parsed, "nginx.edge", "webapps_paths", DEFAULT_NGINX_EDGE_WEBAPPS_PATHS),
  };
}

/** Re-reads nginx.env so a reconciled webapps path reaches ThemeDomains without a restart. */
async function refreshNginxEdgeWebapps(config: AgentConfig) {
  if (IS_WINDOWS) return;
  Object.assign(
    config,
    nginxEdgeWebapps(config.nginxEdgeWebappsIni, await loadKeyValueEnv(NGINX_RUNTIME_ENV_PATH)),
  );
}

async function loadConfig(): Promise<AgentConfig> {
  const parsed = parseIni(await Deno.readTextFile(CONFIG_PATH));
  const build = await loadBuildMetadata();
  // nginx.env is a Linux-only optional runtime override. Windows must not probe the POSIX path:
  // the compiled service intentionally does not have read permission outside ProgramData.
  const nginxRuntimeEnv = IS_WINDOWS ? {} : await loadKeyValueEnv(NGINX_RUNTIME_ENV_PATH);
  const defaultStateDir = IS_WINDOWS
    ? `${PROGRAM_DATA}\\MNSCloud\\Agent`
    : "/var/lib/mnscloud/agent";
  const defaultRecordingRoots = IS_WINDOWS
    ? `${PROGRAM_DATA}\\MNSCloud\\Recordings`
    : "/var/lib/freeswitch/recordings,/var/spool/asterisk/monitor";
  const defaultMediaRoots = IS_WINDOWS
    ? `${PROGRAM_DATA}\\MNSCloud\\MediaFiles`
    : "/var/lib/mnscloud/files";
  return {
    os: AGENT_OS,
    // Windows has no built-in control plane: the MSI must provide APIBASE (fail closed).
    apiBase: IS_WINDOWS
      ? requireWindowsApiBase(getConfigValue(parsed, "agent", "api_base", ""))
      : getConfigValue(parsed, "agent", "api_base", "https://dev1.publichost.cloud"),
    name: getConfigValue(parsed, "agent", "name", "mnscloud-agent"),
    hostname: getConfigValue(parsed, "agent", "hostname", "mnscloud-agent"),
    version: build.version,
    buildRef: build.buildRef,
    buildDate: build.buildDate,
    updateChannel: build.updateChannel,
    updateRepoDir: getConfigValue(
      parsed,
      "agent",
      "update_repo_dir",
      IS_WINDOWS ? "C:\\mnscloud\\mnscloud-agent" : "/opt/mnscloud/mnscloud-agent",
    ),
    hostMetricsEnabled: getBoolean(parsed, "agent", "host_metrics_enabled", true),
    hostMetricsIntervalMs: Math.max(
      30000,
      getNumber(parsed, "agent", "host_metrics_interval_ms", 60000),
    ),
    eventlogIntervalMs: Math.min(
      3600000,
      Math.max(
        60000,
        Number(Deno.env.get("MNSCLOUD_AGENT_EVENTLOG_INTERVAL_SECONDS")) * 1000 ||
          getNumber(parsed, "agent", "eventlog_interval_seconds", 60) * 1000,
      ),
    ),
    eventlogStatePath: `${defaultStateDir}${IS_WINDOWS ? "\\" : "/"}eventlog-state.json`,
    requestTimeoutMs: Math.min(
      120000,
      Math.max(1000, getNumber(parsed, "agent", "request_timeout_ms", 30000)),
    ),
    transferTimeoutMs: Math.min(
      3600000,
      Math.max(1000, getNumber(parsed, "agent", "transfer_timeout_ms", 900000)),
    ),
    transferMaxBytes: Math.min(
      16 * 1024 ** 3,
      Math.max(1, getNumber(parsed, "agent", "transfer_max_bytes", 1024 ** 3)),
    ),
    pollIntervalMs: getNumber(parsed, "agent", "poll_interval_ms", 15_000),
    jobWaitSeconds: getNumber(parsed, "agent", "job_wait_seconds", JOB_LONG_POLL_MAX_SECONDS),
    heartbeatIntervalMs: getNumber(
      parsed,
      "agent",
      "heartbeat_interval_ms",
      60_000,
    ),
    cyberSecuritySyncIntervalMs: getNumber(
      parsed,
      "agent",
      "cyber_security_sync_interval_ms",
      60_000,
    ),
    agentUUIDFile: getConfigValue(
      parsed,
      "identity",
      "agent_uuid_file",
      `${defaultStateDir}${IS_WINDOWS ? "\\" : "/"}agent.uuid`,
    ),
    agentTokenFile: getConfigValue(
      parsed,
      "identity",
      "agent_token_file",
      `${defaultStateDir}${IS_WINDOWS ? "\\" : "/"}agent.token`,
    ),
    recordingsRoots: parseList(
      getConfigValue(
        parsed,
        "recordings",
        "roots",
        defaultRecordingRoots,
      ),
    ),
    recordingMounts: parseRecordingMounts(
      getConfigValue(
        parsed,
        "recordings",
        "mounts",
        "",
      ),
    ),
    deleteAfterUpload: getBoolean(
      parsed,
      "recordings",
      "delete_after_upload",
      true,
    ),
    mediaRoots: parseList(
      getConfigValue(
        parsed,
        "media_files",
        "roots",
        defaultMediaRoots,
      ),
    ),
    mediaMounts: parseRecordingMounts(
      getConfigValue(
        parsed,
        "media_files",
        "mounts",
        "",
      ),
    ),
    capabilities: capabilitiesFromConfig(parsed),
    nginxEdgeConfigDir: getConfigValue(
      parsed,
      "nginx.edge",
      "config_dir",
      "/etc/nginx/mnscloud/theme-domains",
    ),
    nginxEdgeWebsiteDir: getConfigValue(
      parsed,
      "nginx.edge",
      "website_dir",
      "/etc/nginx/mnscloud/website",
    ),
    nginxEdgeAcmeRoot: getConfigValue(
      parsed,
      "nginx.edge",
      "acme_root",
      "/var/www/certbot",
    ),
    nginxEdgeSslLiveDir: getConfigValue(
      parsed,
      "nginx.edge",
      "ssl_live_dir",
      "/etc/letsencrypt/live",
    ),
    nginxEdgeSslArchiveDir: getConfigValue(
      parsed,
      "nginx.edge",
      "ssl_archive_dir",
      "/etc/letsencrypt/archive",
    ),
    nginxEdgeSslRenewalDir: getConfigValue(
      parsed,
      "nginx.edge",
      "ssl_renewal_dir",
      "/etc/letsencrypt/renewal",
    ),
    nginxEdgeAppUpstream: getConfigValue(
      parsed,
      "nginx.edge",
      "app_upstream",
      "$app_upstream",
    ),
    nginxEdgeApiUpstream: getConfigValue(
      parsed,
      "nginx.edge",
      "api_upstream",
      "$api_upstream",
    ),
    nginxEdgeWebappsIni: nginxEdgeWebappsIni(parsed),
    ...nginxEdgeWebapps(nginxEdgeWebappsIni(parsed), nginxRuntimeEnv),
    nginxEdgeTestCommand: getConfigValue(
      parsed,
      "nginx.edge",
      "test_command",
      "nginx -t",
    ),
    nginxEdgeReloadCommand: getConfigValue(
      parsed,
      "nginx.edge",
      "reload_command",
      "systemctl reload nginx",
    ),
    certbotCommand: getConfigValue(
      parsed,
      "certbot",
      "command",
      "certbot",
    ),
    certbotDefaultEmail: getConfigValue(parsed, "certbot", "default_email", ""),
    webrtcEdgeSyncCommand: getConfigValue(
      parsed,
      "realtime.webrtc.edge",
      "sync_command",
      "/opt/mnscloud/kamailio-webrtc/scripts/update-kamailio-webrtc.sh",
    ),
    sbcSyncCommand: getConfigValue(
      parsed,
      "voip.sbc.runtime",
      "sync_command",
      "/opt/mnscloud/mnscloud-opensips-sbc/scripts/sync-and-reload-opensips-sbc.sh",
    ),
    sbcNodeUUIDFile: getConfigValue(
      parsed,
      "voip.sbc.runtime",
      "node_uuid_file",
      "/etc/mnscloud/sbc/node.uuid",
    ),
    sbcRuntimeConfigFile: getConfigValue(
      parsed,
      "voip.sbc.runtime",
      "runtime_config_file",
      "/etc/mnscloud/sbc/runtime/config.json",
    ),
    softswitchSyncCommand: getConfigValue(
      parsed,
      "voip.softswitch.runtime",
      "sync_command",
      "/opt/mnscloud/mnscloud-kamailio-softswitch/scripts/sync-kamailio-softswitch-runtime.sh",
    ),
    softswitchSubscriberStatusCommand: getConfigValue(
      parsed,
      "voip.softswitch.runtime",
      "subscriber_status_command",
      "/opt/mnscloud/mnscloud-kamailio-softswitch/scripts/kamailio-subscriber-runtime-status.sh",
    ),
    softswitchTrunkStatusCommand: getConfigValue(
      parsed,
      "voip.softswitch.runtime",
      "trunk_status_command",
      "/opt/mnscloud/mnscloud-kamailio-softswitch/scripts/kamailio-trunk-runtime-status.sh",
    ),
    softswitchNodeUUIDFile: getConfigValue(
      parsed,
      "voip.softswitch.runtime",
      "node_uuid_file",
      "/etc/mnscloud/softswitch/node.uuid",
    ),
    softswitchRuntimeConfigFile: getConfigValue(
      parsed,
      "voip.softswitch.runtime",
      "runtime_config_file",
      "/etc/mnscloud/softswitch/runtime/registrations.json",
    ),
    turnEdgeSyncCommand: getConfigValue(
      parsed,
      "turn_edge",
      "sync_command",
      "/opt/mnscloud/turn/scripts/update-turn.sh",
    ),
    mediaEdgeSyncCommand: getConfigValue(
      parsed,
      "realtime_media_edge",
      "sync_command",
      "/opt/mnscloud/media/scripts/update-media.sh",
    ),
    freeswitchRuntimeSyncCommand: getConfigValue(
      parsed,
      "voip.freeswitch.runtime",
      "sync_command",
      "/opt/mnscloud/mnscloud-freeswitch/scripts/sync-freeswitch-runtime.sh",
    ),
    asteriskCli: getConfigValue(parsed, "commands", "asterisk_cli", "asterisk"),
    freeswitchCli: getConfigValue(
      parsed,
      "commands",
      "freeswitch_cli",
      "fs_cli",
    ),
    asteriskAmiHost: getConfigValue(
      parsed,
      "commands",
      "asterisk_ami_host",
      "127.0.0.1",
    ),
    asteriskAmiPort: getNumber(parsed, "commands", "asterisk_ami_port", 5038),
    asteriskAmiUsername: getConfigValue(
      parsed,
      "commands",
      "asterisk_ami_username",
      "",
    ),
    asteriskAmiSecret: getConfigValue(
      parsed,
      "commands",
      "asterisk_ami_secret",
      "",
    ),
    freeswitchEslHost: getConfigValue(
      parsed,
      "commands",
      "freeswitch_esl_host",
      "127.0.0.1",
    ),
    freeswitchEslPort: getNumber(
      parsed,
      "commands",
      "freeswitch_esl_port",
      8021,
    ),
    freeswitchEslPassword: getConfigValue(
      parsed,
      "commands",
      "freeswitch_esl_password",
      "",
    ),
    commandTimeoutMs: getNumber(parsed, "commands", "timeout_ms", 15_000),
  };
}

function requireWindowsApiBase(value: string) {
  if (!value.trim()) {
    throw new Error("Windows Agent is not configured: reinstall the MSI with APIBASE.");
  }
  return value;
}

/** The control plane stores build dates as `YYYY-MM-DDTHH:MM:SSZ`; drop fractional seconds. */
export function normalizeBuildDate(value: string) {
  if (!value) return "";
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? "" : parsed.toISOString().replace(/\.\d{3}Z$/, "Z");
}

async function loadBuildMetadata(cwd = Deno.cwd()) {
  const executableDir = (() => {
    const executable = Deno.execPath();
    const separator = IS_WINDOWS ? "\\" : "/";
    const index = executable.lastIndexOf(separator);
    return index >= 0 ? executable.slice(0, index) : cwd;
  })();
  const metadataDir = IS_WINDOWS ? executableDir : cwd;
  const buildJson = await optionalRead(`${metadataDir}${IS_WINDOWS ? "\\" : "/"}build.json`) ??
    await optionalRead(`${cwd}${IS_WINDOWS ? "\\" : "/"}build.json`);
  let build: Record<string, unknown> = {};
  if (buildJson) {
    try {
      const parsedBuild = JSON.parse(buildJson);
      if (parsedBuild && typeof parsedBuild === "object") {
        build = parsedBuild as Record<string, unknown>;
      }
    } catch {
      build = {};
    }
  }
  const versionFile = await optionalRead(`${metadataDir}${IS_WINDOWS ? "\\" : "/"}VERSION`) ??
    await optionalRead(`${cwd}${IS_WINDOWS ? "\\" : "/"}VERSION`);
  const version = typeof build["version"] === "string" && build["version"].trim()
    ? build["version"].trim()
    : versionFile?.trim() || "0.0.0";
  const explicitBuildRef = typeof build["buildRef"] === "string" ? build["buildRef"].trim() : "";
  const buildRef = explicitBuildRef || await gitBuildRef(cwd);
  const buildDate = normalizeBuildDate(
    typeof build["buildDate"] === "string" ? build["buildDate"].trim() : "",
  );
  const updateChannel = typeof build["updateChannel"] === "string" && build["updateChannel"].trim()
    ? build["updateChannel"].trim()
    : "stable";
  return { version, buildRef, buildDate, updateChannel };
}

async function gitBuildRef(cwd: string) {
  if (IS_WINDOWS) return "";
  try {
    const output = await runLocalCommand(
      "git",
      ["-C", cwd, "rev-parse", "--short=12", "HEAD"],
      5000,
    );
    return output.code === 0 ? output.stdout : "";
  } catch {
    return "";
  }
}

async function runtimeVersionReport(
  product: string,
  capability: string,
  repoDir: string,
  config: AgentConfig,
) {
  if (!config.capabilities[capability]) return null;
  const build = await loadBuildMetadata(repoDir);
  if (!build.version || build.version === "0.0.0") return null;
  return {
    product,
    version: build.version,
    buildRef: build.buildRef,
    buildDate: build.buildDate,
    updateChannel: build.updateChannel,
  } satisfies RuntimeVersionReport;
}

let runtimeVersionCache: { at: number; reports: RuntimeVersionReport[] } | null = null;
async function collectRuntimeVersions(config: AgentConfig) {
  if (runtimeVersionCache && Date.now() - runtimeVersionCache.at < 300000) {
    return runtimeVersionCache.reports;
  }
  if (config.os !== "linux") return [];
  const reports = await Promise.all([
    runtimeVersionReport(
      "mnscloud-api",
      "mnscloud.api.update",
      "/opt/mnscloud/mnscloud-api",
      config,
    ),
    runtimeVersionReport(
      "mnscloud-kamailio-softswitch",
      "mnscloud.kamailio-softswitch.update",
      "/opt/mnscloud/mnscloud-kamailio-softswitch",
      config,
    ),
    runtimeVersionReport(
      "mnscloud-app",
      "mnscloud.app.update",
      "/opt/mnscloud/mnscloud-app",
      config,
    ),
    runtimeVersionReport(
      "mnscloud-nginx",
      "mnscloud.nginx.update",
      "/opt/mnscloud/mnscloud-nginx",
      config,
    ),
    runtimeVersionReport(
      "mnscloud-rabbitmq",
      "mnscloud.rabbitmq.update",
      "/opt/mnscloud/mnscloud-rabbitmq",
      config,
    ),
    runtimeVersionReport(
      "mnscloud-workers",
      "mnscloud.workers.update",
      "/opt/mnscloud/mnscloud-workers",
      config,
    ),
    runtimeVersionReport(
      "mnscloud-authentication",
      "mnscloud.authentication.update",
      "/opt/mnscloud/mnscloud-authentication",
      config,
    ),
    runtimeVersionReport(
      "mnscloud-logs",
      "mnscloud.logs.update",
      "/opt/mnscloud/mnscloud-logs",
      config,
    ),
    ...CONVENTIONAL_MODULE_RUNTIMES.map((name) =>
      runtimeVersionReport(
        `mnscloud-${name}`,
        `mnscloud.${name}.update`,
        moduleRuntimeDir(name),
        config,
      )
    ),
    runtimeVersionReport(
      "mnscloud-freeswitch",
      "mnscloud.freeswitch.update",
      "/opt/mnscloud/mnscloud-freeswitch",
      config,
    ),
    runtimeVersionReport(
      "mnscloud-asterisk",
      "mnscloud.asterisk.update",
      "/opt/mnscloud/mnscloud-asterisk",
      config,
    ),
    runtimeVersionReport(
      "mnscloud-opensips-sbc",
      "mnscloud.opensips-sbc.update",
      "/opt/mnscloud/mnscloud-opensips-sbc",
      config,
    ),
    runtimeVersionReport(
      "mnscloud-kamailio-webrtc",
      "mnscloud.kamailio-webrtc.update",
      "/opt/mnscloud/mnscloud-kamailio-webrtc",
      config,
    ),
    runtimeVersionReport(
      "mnscloud-turn",
      "mnscloud.turn.update",
      "/opt/mnscloud/mnscloud-turn",
      config,
    ),
    runtimeVersionReport(
      "mnscloud-media",
      "mnscloud.media.update",
      "/opt/mnscloud/mnscloud-media",
      config,
    ),
    runtimeVersionReport(
      "mnscloud-webapps",
      "mnscloud.webapps.update",
      "/opt/mnscloud/mnscloud-webapps",
      config,
    ),
    runtimeVersionReport(
      "mnscloud-openvault",
      "mnscloud.openvault.update",
      "/opt/mnscloud/mnscloud-openvault",
      config,
    ),
  ]);
  const items = reports.filter((item): item is RuntimeVersionReport => item !== null);
  runtimeVersionCache = { at: Date.now(), reports: items };
  return items;
}

function log(
  level: "debug" | "info" | "warn" | "error",
  message: string,
  extra?: unknown,
) {
  const suffix = extra === undefined ? "" : ` ${JSON.stringify(extra)}`;
  console[level](
    `[mnscloud-agent] ${new Date().toISOString()} ${message}${suffix}`,
  );
}

function apiUrl(config: AgentConfig, path: string) {
  return `${config.apiBase.replace(/\/+$/, "")}/api/v1${path}`;
}

async function readText(path: string) {
  return (await Deno.readTextFile(path)).trim();
}

async function optionalRead(path: string) {
  try {
    return await readText(path);
  } catch {
    return "";
  }
}

async function reportSelfUpdateOutcome(
  config: AgentConfig,
  lastReportedAt: string | null,
  now: number,
) {
  if (config.os !== "linux") return lastReportedAt;
  const content = await optionalRead(SELF_UPDATE_OUTCOME_PATH);
  const action = decideSelfUpdateOutcome(content, config.version, lastReportedAt, now);
  if (!action) return lastReportedAt;
  if (action.kind === "failed") {
    log("error", "Agent self-update failed.", {
      targetRef: action.targetRef,
      step: action.step,
      exitCode: action.exitCode,
      outputTail: action.outputTail,
    });
  } else {
    log("info", "Agent self-update applied.", { targetRef: action.targetRef });
  }
  return action.at;
}

async function reportWindowsUpdateOutcome(
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
) {
  if (!IS_WINDOWS || !agentToken) return false;
  let content: string;
  try {
    content = await readWindowsUpdateState();
  } catch {
    return false;
  }
  const marker = await optionalRead(WINDOWS_UPDATE_OUTCOME_MARKER);
  const report = windowsUpdateTerminalOutcomeReport(content, marker || null);
  if (!report) {
    return windowsUpdateOutcomeWasReported(content, marker);
  }
  try {
    const reported = await reportWindowsOutcomeOnce(
      report.jobUUID,
      () => optionalRead(WINDOWS_UPDATE_OUTCOME_MARKER),
      (value) => Deno.writeTextFile(WINDOWS_UPDATE_OUTCOME_MARKER, value),
      () => Deno.remove(WINDOWS_UPDATE_OUTCOME_MARKER).catch(() => undefined),
      async () => {
        if (report.failed) {
          await jsonRequest(config, `/agent/jobs/${report.jobUUID}/fail`, agentToken, agentUUID, {
            jobType: "runtime.update",
            errorCode: report.reasonCode,
            message: report.message,
          });
        } else {
          await jsonRequest(
            config,
            `/agent/jobs/${report.jobUUID}/complete`,
            agentToken,
            agentUUID,
            {
              jobType: "runtime.update",
              result: { product: "mnscloud-agent", message: report.message },
            },
          );
        }
      },
    );
    if (reported === null) {
      return windowsUpdateOutcomeWasReported(
        content,
        await optionalRead(WINDOWS_UPDATE_OUTCOME_MARKER),
      );
    }
    log(
      report.failed ? "error" : "info",
      report.failed
        ? "Windows update failed after restart."
        : "Windows update completed after restart.",
      report,
    );
    return true;
  } catch (error) {
    log("warn", "Windows update outcome could not be reported yet.", String(error));
    return false;
  }
}

async function readWindowsUpdateState() {
  try {
    const content = await runWindowsUpdateStateRead();
    windowsUpdateStateReadWarningLogged = false;
    return content;
  } catch (error) {
    if (!windowsUpdateStateReadWarningLogged) {
      log("warn", "Windows update state is not readable; will retry.", String(error));
      windowsUpdateStateReadWarningLogged = true;
    }
    throw error;
  }
}

function windowsUpdateOutcomeWasReported(content: string, marker: string) {
  try {
    const state = JSON.parse(content) as {
      failed?: boolean;
      pending?: boolean;
      rollback?: boolean;
      jobUUID?: unknown;
    };
    if (
      typeof state.jobUUID !== "string" || state.pending === true ||
      (state.failed !== true && state.rollback !== true && state.pending !== false)
    ) return false;
    let markerJobUUID = marker.trim();
    try {
      const parsed = JSON.parse(marker) as { status?: unknown; jobUUID?: unknown };
      if (parsed.status !== "reported" || typeof parsed.jobUUID !== "string") return false;
      markerJobUUID = parsed.jobUUID;
    } catch {
      // Legacy Agents stored only the reported job UUID.
    }
    return markerJobUUID === state.jobUUID;
  } catch {
    return false;
  }
}

function bearerHeaders(token: string, agentUUID: string) {
  return {
    "content-type": "application/json",
    authorization: `Bearer ${token}`,
    "x-mnscloud-agent-uuid": agentUUID,
  };
}

async function reportJobProgress(
  config: AgentConfig,
  jobUUID: string,
  agentUUID: string,
  agentToken: string,
  step: string,
  percent: number,
  message: string,
  extra: Record<string, unknown> = {},
) {
  try {
    await jsonRequest(
      config,
      `/agent/jobs/${jobUUID}/progress`,
      agentToken,
      agentUUID,
      {
        jobType: String(extra.jobType ?? "cyber.security"),
        step,
        percent,
        message,
        ...extra,
      },
    );
  } catch (error) {
    log("warn", "Failed to report job progress.", {
      jobUUID,
      step,
      error: error instanceof Error ? error.message : String(error),
    });
  }
}

async function withProgressHeartbeat<T>(
  operation: Promise<T>,
  onHeartbeat: () => Promise<void>,
  intervalMs: number,
): Promise<T> {
  let heartbeatRunning = false;
  const heartbeatTimer = setInterval(() => {
    if (heartbeatRunning) {
      return;
    }
    heartbeatRunning = true;
    onHeartbeat()
      .catch(() => undefined)
      .finally(() => {
        heartbeatRunning = false;
      });
  }, intervalMs);

  try {
    return await operation;
  } finally {
    clearInterval(heartbeatTimer);
  }
}

/** Job results are retried across a short API restart (see job-report.ts). */
async function jsonRequest<T>(
  config: AgentConfig,
  path: string,
  token: string,
  agentUUID: string,
  body: Record<string, unknown>,
  delays: readonly number[] = JOB_REPORT_PATH.test(path) ? JOB_REPORT_RETRY_DELAYS_MS : [],
): Promise<T> {
  for (let attempt = 0;; attempt++) {
    try {
      return await jsonRequestOnce<T>(config, path, token, agentUUID, body);
    } catch (error) {
      if (attempt >= delays.length || !transientReportError(error)) throw error;
      log("warn", "Job report not accepted yet; retrying.", String(error));
      await new Promise((resolve) => setTimeout(resolve, delays[attempt]));
    }
  }
}

async function jsonRequestOnce<T>(
  config: AgentConfig,
  path: string,
  token: string,
  agentUUID: string,
  body: Record<string, unknown>,
) {
  return await withResponse(
    apiUrl(config, path),
    {
      method: "POST",
      headers: bearerHeaders(token, agentUUID),
      body: JSON.stringify(body),
    },
    config.requestTimeoutMs,
    async (response) => {
      const payload = await readJson(response);
      if (!response.ok) {
        const record = payload && typeof payload === "object" && !Array.isArray(payload)
          ? payload as Record<string, unknown>
          : {};
        const diagnostics = [record["code"], record["error"], record["detail"]]
          .filter((value): value is string => typeof value === "string" && value.trim().length > 0)
          .map((value) => value.replace(/\s+/g, " ").trim().slice(0, 300));
        throw new Error(
          `${path} returned HTTP ${response.status}${
            diagnostics.length ? `: ${diagnostics.join(" | ")}` : ""
          }`,
        );
      }
      return payload as T;
    },
  );
}

function recordString(
  row: Record<string, unknown>,
  aliases: string[],
): string | undefined {
  const values = new Map<string, unknown>();
  for (const [key, value] of Object.entries(row)) {
    values.set(key.toLowerCase(), value);
  }
  for (const alias of aliases) {
    const value = values.get(alias.toLowerCase());
    if (typeof value === "string" && value.trim()) return value.trim();
    if (typeof value === "number" && Number.isFinite(value)) {
      return String(value);
    }
  }
  return undefined;
}

function isoDateFromFreeSwitch(value: string | undefined) {
  if (!value) return undefined;
  const numeric = Number(value);
  if (Number.isFinite(numeric) && numeric > 1_000_000_000) {
    return new Date(numeric * 1000).toISOString();
  }
  const parsed = new Date(value);
  return Number.isFinite(parsed.getTime()) ? parsed.toISOString() : undefined;
}

function normalizeFreeSwitchRegistrationRow(
  row: Record<string, unknown>,
): PabxRegistrationReport | null {
  const username = recordString(row, [
    "reg_user",
    "user",
    "username",
    "sip_auth_username",
    "sip_user",
  ]);
  if (!username) return null;
  return {
    engine: "freeswitch",
    username,
    domain: recordString(row, ["realm", "domain", "host"]),
    contact: recordString(row, ["url", "contact", "uri"]),
    userAgent: recordString(row, ["user_agent", "userAgent"]),
    networkIP: recordString(row, ["network_ip", "networkIP", "ip"]),
    expiresAt: isoDateFromFreeSwitch(
      recordString(row, ["expires", "expires_at", "expiresAt"]),
    ),
  };
}

function rowsFromJsonPayload(payload: unknown): Record<string, unknown>[] {
  if (Array.isArray(payload)) {
    return payload.filter((item): item is Record<string, unknown> =>
      item !== null && typeof item === "object" && !Array.isArray(item)
    );
  }
  if (
    payload !== null && typeof payload === "object" && !Array.isArray(payload)
  ) {
    const object = payload as Record<string, unknown>;
    for (const key of ["rows", "data", "registrations"]) {
      const value = object[key];
      if (Array.isArray(value)) {
        return value.filter((item): item is Record<string, unknown> =>
          item !== null && typeof item === "object" && !Array.isArray(item)
        );
      }
    }
  }
  return [];
}

function parseFreeSwitchRegistrationsText(
  output: string,
): PabxRegistrationReport[] {
  const lines = output.split(/\r?\n/).map((line) => line.trim()).filter(
    Boolean,
  );
  const registrations: PabxRegistrationReport[] = [];
  for (const line of lines) {
    if (/^(reg_user|total|=|-|name\b)/i.test(line)) continue;
    const parts = line.includes("|")
      ? line.split("|").map((part) => part.trim())
      : line.includes(",")
      ? line.split(",").map((part) => part.trim())
      : line.split(/\s+/).map((part) => part.trim());
    if (parts.length < 2) continue;
    const row = normalizeFreeSwitchRegistrationRow({
      reg_user: parts[0],
      realm: parts[1],
      url: parts[2],
      expires: parts[3],
      network_ip: parts[4],
      user_agent: parts.slice(5).join(" "),
    });
    if (row) registrations.push(row);
  }
  return registrations;
}

/** Fills the SIP User-Agent (phone or softphone) that `show registrations` does not carry. */
async function withFreeSwitchUserAgents(
  config: AgentConfig,
  reports: PabxRegistrationReport[],
): Promise<PabxRegistrationReport[]> {
  if (!reports.length || reports.every((item) => item.userAgent?.trim())) return reports;
  const sofia = await readSofiaRegistrations(
    sofiaProfiles(reports),
    (args) => runLocalCommand(config.freeswitchCli, args, config.commandTimeoutMs),
  );
  return applySofiaUserAgents(reports, sofia);
}

/** FreeSWITCH registrations, or null when the engine could not be read. */
async function collectFreeSwitchRegistrations(
  config: AgentConfig,
): Promise<PabxRegistrationReport[] | null> {
  try {
    const result = await runLocalCommand(
      config.freeswitchCli,
      ["-x", "show registrations as json"],
      config.commandTimeoutMs,
    );
    if (result.code === 0 && result.stdout) {
      const rows = rowsFromJsonPayload(JSON.parse(result.stdout));
      return await withFreeSwitchUserAgents(
        config,
        rows.map(normalizeFreeSwitchRegistrationRow)
          .filter((item): item is PabxRegistrationReport => item !== null),
      );
    }
  } catch (error) {
    log(
      "warn",
      "FreeSWITCH registration JSON collection failed.",
      String(error),
    );
  }

  try {
    const result = await runLocalCommand(
      config.freeswitchCli,
      ["-x", "show registrations"],
      config.commandTimeoutMs,
    );
    if (result.code === 0) {
      return await withFreeSwitchUserAgents(
        config,
        parseFreeSwitchRegistrationsText(result.stdout),
      );
    }
  } catch (error) {
    log(
      "warn",
      "FreeSWITCH registration text collection failed.",
      String(error),
    );
  }
  return null;
}

/** Asterisk contacts, or null when the engine could not be read. */
async function collectAsteriskRegistrations(config: AgentConfig) {
  try {
    const result = await runLocalCommand(
      config.asteriskCli,
      ["-rx", "pjsip show contacts"],
      config.commandTimeoutMs,
    );
    if (result.code === 0) return parseAsteriskContactLines(result.stdout);
  } catch (error) {
    log("warn", "Asterisk contact collection failed.", String(error));
  }
  return null;
}

/** Registrations of every engine this Agent manages and could read now (one read per heartbeat). */
async function collectPabxPresenceObservations(config: AgentConfig) {
  const observed: Partial<Record<PresenceEngine, PresenceObservation[]>> = {};
  if (config.capabilities["voip.freeswitch.manage"]) {
    const rows = await collectFreeSwitchRegistrations(config);
    if (rows) {
      observed.freeswitch = rows.map((row) => ({
        engine: "freeswitch",
        username: row.username,
        domain: row.domain ?? null,
        userAgent: row.userAgent ?? null,
        networkIP: row.networkIP ?? null,
      }));
    }
  }
  if (config.capabilities["voip.asterisk.manage"]) {
    const rows = await collectAsteriskRegistrations(config);
    if (rows) observed.asterisk = rows;
  }
  return observed;
}

function boundedText(value: string, limit = 240) {
  return value.replace(/\s+/g, " ").trim().slice(0, limit);
}

async function collectSoftswitchRuntimeInventory(config: AgentConfig, nodeUUID: string | null) {
  if (!nodeUUID || !config.capabilities["voip.softswitch.manage"]) return undefined;
  const osRelease = await optionalRead("/etc/os-release");
  const osField = (name: string) => {
    const match = osRelease?.match(new RegExp(`^${name}=(?:\"([^\"]*)\"|([^\\n]*))$`, "m"));
    return boundedText(match?.[1] ?? match?.[2] ?? "", 120) || null;
  };
  const [kamailioVersion, kernelVersion, architecture, service] = await Promise.all([
    runLocalCommand("kamailio", ["-V"], Math.min(config.commandTimeoutMs, 10_000)).catch(() => ({
      stdout: "",
      stderr: "",
      code: 127,
    })),
    runLocalCommand("uname", ["-r"], Math.min(config.commandTimeoutMs, 10_000)).catch(() => ({
      stdout: "",
      stderr: "",
      code: 127,
    })),
    runLocalCommand("uname", ["-m"], Math.min(config.commandTimeoutMs, 10_000)).catch(() => ({
      stdout: "",
      stderr: "",
      code: 127,
    })),
    runLocalCommand(
      "systemctl",
      ["is-active", "kamailio"],
      Math.min(config.commandTimeoutMs, 10_000),
    ).catch(() => ({ stdout: "", stderr: "", code: 127 })),
  ]);
  const rpc = await runLocalCommand(
    "kamcmd",
    ["system.listMethods"],
    Math.min(config.commandTimeoutMs, 10_000),
  ).catch(() => ({ stdout: "", stderr: "", code: 127 }));
  const methods = rpc.stdout;
  const hasRpc = (name: string) =>
    new RegExp(`(^|\\s)${name.replace(".", "\\.")}(\\s|$)`, "m").test(methods);
  return {
    schemaVersion: 1,
    nodeUUID,
    engine: "kamailio",
    engineVersion: kamailioVersion.code === 0 ? boundedText(kamailioVersion.stdout, 240) : null,
    distribution: osField("ID"),
    osName: osField("NAME"),
    osVersion: osField("VERSION_ID"),
    kernelVersion: kernelVersion.code === 0 ? boundedText(kernelVersion.stdout, 120) : null,
    architecture: architecture.code === 0 ? boundedText(architecture.stdout, 80) : null,
    serviceStatus: service.code === 0 ? boundedText(service.stdout, 32) : "inactive",
    uacRpc: {
      regInfo: hasRpc("uac.reg_info"),
      regAdd: hasRpc("uac.reg_add"),
      regRegister: hasRpc("uac.reg_register"),
      regReload: hasRpc("uac.reg_reload"),
    },
    observedAt: new Date().toISOString(),
  };
}

export type HostMetrics = {
  resources?: ResourceSample[];
  hostSnapshot?: HostSnapshot;
  observedAt: string;
  cpuUsagePercent: number | null;
  memoryTotalBytes: number;
  memoryAvailableBytes: number;
  diskTotalBytes: number;
  diskAvailableBytes: number;
};

let previousCpu: { total: number; idle: number } | null = null;
let lastHostMetricsAt = 0;
let windowsHelperWarningLogged = false;
let windowsRolesWarningLogged = false;
let lastWindowsRolesAt = 0;
let cachedWindowsRoleResources: ResourceSample[] = [];
const pabxPresenceTracker = new PabxPresenceTracker();
// Software inventory: collected in its own lane; the heartbeat only carries the hash.
const securityInventory = new SecurityInventory({
  collect: () =>
    collectSecurityInventory({
      run: runLocalCommand,
      windows: IS_WINDOWS,
      macos: IS_MACOS,
      powershell: powerShellExecutable,
    }),
  stamp: () => packageDbStamp(IS_MACOS ? MACOS_PACKAGE_PATHS : undefined),
  log: (level, message, extra) => log(level, message, extra),
  windows: IS_WINDOWS,
});
// Runtime updates and housekeeping of one product never overlap (storage-guard.ts).
const productLocks = new ProductLocks();
const HOUSEKEEPING_STATE_FILE = "/var/lib/mnscloud/agent/housekeeping.json";
/** Installed runtime products whose updates this Agent runs (Linux only). */
async function installedRuntimeProducts(config: AgentConfig) {
  const installed: { product: string; repoDir: string }[] = [];
  for (const [product, target] of Object.entries(runtimeUpdateTargets())) {
    if (product === "mnscloud-agent" || !target.repoDir) continue;
    if (!config.capabilities[target.capability]) continue;
    if (!await pathExists(target.repoDir)) continue; // NOSONAR: a few local stats, in order.
    installed.push({ product, repoDir: target.repoDir });
  }
  return installed;
}

/** DB hosts: old schema release worktrees and reconcile dirs also expire without a new reconcile. */
async function schemaArtifactsHousekeeping(config: AgentConfig): Promise<HousekeepingReport[]> {
  if (!await pathExists("/opt/mnscloud/mnscloud-db-releases")) return [];
  const report = await productLocks.tryRun("mnscloud-db", async () => {
    try {
      const removed = await pruneSchemaArtifacts(
        "/opt/mnscloud/mnscloud-db",
        "/var/backups",
        {},
        (args) => runLocalCommand("git", args, Math.max(config.commandTimeoutMs, 180_000)),
      );
      return {
        product: "mnscloud-db",
        ok: true,
        code: 0,
        freedBytes: 0,
        results: [{ kind: "schema-artifacts", removed: removed.length }],
        message: null,
      };
    } catch (error) {
      return {
        product: "mnscloud-db",
        ok: false,
        code: -1,
        freedBytes: 0,
        results: [],
        message: error instanceof Error ? error.message : String(error),
      };
    }
  });
  return report ? [report] : [];
}

// The heartbeat and the event-driven reports share the presence baseline: one at a time.
let pabxPresenceQueue: Promise<unknown> = Promise.resolve();
function withPabxPresenceLock<T>(task: () => Promise<T>): Promise<T> {
  const run = pabxPresenceQueue.then(task, task);
  pabxPresenceQueue = run.catch(() => undefined);
  return run;
}

export function parseLinuxCpu(value: string) {
  const fields = value.split("\n")[0].trim().split(/\s+/).slice(1, 9).map(Number);
  if (fields.length < 4 || fields.some((n) => !Number.isFinite(n) || n < 0)) {
    throw new Error("Invalid CPU counters");
  }
  return { total: fields.reduce((a, b) => a + b, 0), idle: fields[3] + (fields[4] ?? 0) };
}

export function cpuUsage(
  current: { total: number; idle: number },
  previous: { total: number; idle: number } | null,
) {
  if (!previous || current.total <= previous.total || current.idle < previous.idle) return null;
  return Math.max(
    0,
    Math.min(100, 100 * (1 - (current.idle - previous.idle) / (current.total - previous.total))),
  );
}

export function parseLinuxMemory(value: string) {
  const fields = new Map(
    [...value.matchAll(/^(\w+):\s+(\d+) kB/gm)].map((m) => [m[1], Number(m[2]) * 1024]),
  );
  const total = fields.get("MemTotal");
  const available = fields.get("MemAvailable");
  if (!total || available === undefined || available > total) {
    throw new Error("Invalid memory counters");
  }
  return { memoryTotalBytes: total, memoryAvailableBytes: available };
}

export function parseRootDisk(value: string) {
  const line = value.trim().split("\n").at(-1) ?? "";
  const fields = line.trim().split(/\s+/);
  const total = Number(fields[1]) * 1024;
  const available = Number(fields[3]) * 1024;
  if (
    !Number.isFinite(total) || total <= 0 || !Number.isFinite(available) || available < 0 ||
    available > total
  ) throw new Error("Invalid filesystem counters");
  return { diskTotalBytes: total, diskAvailableBytes: available };
}

export async function collectHostMetrics(): Promise<HostMetrics | null> {
  try {
    if (IS_WINDOWS) {
      const roleResources = await collectWindowsRoleResources();
      try {
        const result = await runWindowsHostMetrics(10, 20_000);
        if (result.code !== 0) throw new Error(result.stderr || "Windows host helper failed");
        const mapped = mapHostMetrics(
          normalizeHostMetrics(JSON.parse(result.stdout)) ?? (() => {
            throw new Error("Invalid Windows host metrics");
          })(),
        );
        return {
          ...mapped.legacy,
          resources: capResources([...mapped.resources, ...roleResources]),
          hostSnapshot: mapped.hostSnapshot,
          observedAt: mapped.hostSnapshot.observedAt,
        };
      } catch {
        if (!windowsHelperWarningLogged) {
          windowsHelperWarningLogged = true;
          log("warn", "Windows host metrics helper unavailable; using legacy PowerShell metrics.");
        }
      }
      const result = await runPowerShell(
        `$ErrorActionPreference='Stop';
$o=Get-CimInstance Win32_OperatingSystem;
$c=Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'";
$d=Get-CimInstance Win32_LogicalDisk | Where-Object { $_.DeviceID -eq $o.SystemDrive };
@{cpuUsagePercent=[double]$c.PercentProcessorTime;memoryTotalBytes=[double]$o.TotalVisibleMemorySize*1024;memoryAvailableBytes=[double]$o.FreePhysicalMemory*1024;diskTotalBytes=[double]$d.Size;diskAvailableBytes=[double]$d.FreeSpace} | ConvertTo-Json -Compress`,
        15000,
      );
      if (result.code !== 0) throw new Error("Windows host metrics query failed");
      return {
        ...JSON.parse(result.stdout),
        ...(roleResources.length ? { resources: capResources(roleResources) } : {}),
        observedAt: new Date().toISOString(),
      };
    }
    if (Deno.build.os !== "linux") return null;
    const [counters, disk, network, filesystems, links, uptime, processes] = await Promise.all([
      // Deno guards /proc behind --allow-all. Use the existing bounded local-command
      // permission with fixed paths rather than broadening the service permissions.
      runLocalCommand("cat", ["/proc/stat", "/proc/meminfo"], 5000),
      runLocalCommand("df", ["-Pk", "/"], 5000),
      runLocalCommand("cat", ["/proc/net/dev"], 5000),
      runLocalCommand("df", [
        "-Pk",
        "-l",
        "-x",
        "tmpfs",
        "-x",
        "devtmpfs",
        "-x",
        "overlay",
        "-x",
        "squashfs",
      ], 5000),
      runLocalCommand("ip", ["-j", "link", "show"], 5000).catch(() => ({ code: 1, stdout: "" })),
      runLocalCommand("cat", ["/proc/uptime"], 5000).catch(() => ({ code: 1, stdout: "" })),
      runLocalCommand("ps", ["-eo", "pid=,comm=,pcpu=,rss="], 5000).catch(() => ({
        code: 1,
        stdout: "",
      })),
    ]);
    if (counters.code !== 0 || disk.code !== 0) throw new Error("Host counters query failed");
    const current = parseLinuxCpu(counters.stdout);
    const usage = cpuUsage(current, previousCpu);
    previousCpu = current;
    const observedAt = new Date().toISOString();
    const bootSeconds = /^\s*btime\s+(\d+)\s*$/m.exec(counters.stdout)?.[1];
    const bootTime = bootSeconds ? new Date(Number(bootSeconds) * 1000).toISOString() : null;
    const uptimeSeconds = /^\s*(\d+(?:\.\d+)?)/.exec(uptime.stdout)?.[1];
    const system = uptimeSeconds ? Number(uptimeSeconds) : null;
    return {
      observedAt,
      cpuUsagePercent: usage,
      resources: capResources([
        ...(system !== null && Number.isFinite(system)
          ? [{
            kind: "system" as const,
            name: "host",
            values: { uptime_seconds: Math.floor(system) },
          }]
          : []),
        ...(network.code === 0
          ? parseNetworkCounters(
            network.stdout,
            performance.now(),
            undefined,
            parseNetworkLinks(links.stdout),
          )
          : []),
        ...(filesystems.code === 0 ? parseFilesystems(filesystems.stdout) : []),
      ]),
      hostSnapshot: {
        observedAt,
        bootTime,
        services: [],
        topProcesses: processes.code === 0 ? parseLinuxProcesses(processes.stdout) : [],
      },
      ...parseLinuxMemory(counters.stdout),
      ...parseRootDisk(disk.stdout),
    };
  } catch {
    log("warn", "Host metrics collection unavailable; heartbeat remains enabled.");
    return null;
  }
}

async function collectWindowsRoleResources(): Promise<ResourceSample[]> {
  const now = Date.now();
  if (now - lastWindowsRolesAt < 300000) return cachedWindowsRoleResources;
  lastWindowsRolesAt = now;
  try {
    const result = await runWindowsPrivileged("windows-roles", {}, 30000);
    if (result.code !== 0) throw new Error(result.stderr || "Windows roles helper failed");
    cachedWindowsRoleResources = windowsRoleResources(JSON.parse(result.stdout));
    return cachedWindowsRoleResources;
  } catch (error) {
    if (!windowsRolesWarningLogged) {
      windowsRolesWarningLogged = true;
      log("warn", "Windows role collection unavailable; role resources remain absent.", {
        error: error instanceof Error ? error.message : String(error),
      });
    }
    return [];
  }
}

let privateAddressCache: { at: number; addresses: string[]; publicIpv6: string[] } | null = null;
/** Host addresses (private, and stable global IPv6) refreshed every 5 minutes. */
async function collectHostAddresses(config: AgentConfig) {
  if (config.os !== "linux") return undefined;
  if (privateAddressCache && Date.now() - privateAddressCache.at < 300000) {
    return privateAddressCache;
  }
  const result = await runLocalCommand("ip", ["-j", "addr", "show"], 5000)
    .catch(() => ({ code: 1, stdout: "" }));
  if (result.code !== 0) return undefined;
  privateAddressCache = {
    at: Date.now(),
    addresses: parsePrivateAddresses(result.stdout),
    publicIpv6: parsePublicIpv6Addresses(result.stdout),
  };
  return privateAddressCache;
}

let heartbeatInFlight: Promise<void> | null = null;
function heartbeat(
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
  cyberSecurityStatus?: Record<string, unknown> | null,
) {
  if (!heartbeatInFlight) {
    heartbeatInFlight = withPabxPresenceLock(() =>
      performHeartbeat(config, agentUUID, agentToken, cyberSecurityStatus)
    )
      .finally(() => {
        heartbeatInFlight = null;
      });
  }
  return heartbeatInFlight;
}

type PabxPresenceAnswer = { data?: { pabxPresence?: { applied?: unknown; needsFull?: unknown } } };

/** Registration changes right after an engine event, between heartbeats (only when something changed). */
function sendPabxPresenceChanges(config: AgentConfig, agentUUID: string, agentToken: string) {
  return withPabxPresenceLock(async () => {
    const pending = pabxPresenceTracker.build(await collectPabxPresenceObservations(config));
    const report = pending.report;
    if (!report.engines.length) return;
    if (!report.full && !report.registrations.length && !report.removed.length) return;
    let answer: PabxPresenceAnswer | null = null;
    try {
      answer = await jsonRequest<PabxPresenceAnswer>(
        config,
        "/agent/pabx/presence",
        agentToken,
        agentUUID,
        { pabxPresence: report },
      );
    } catch (error) {
      log("warn", "PABX presence change report failed; the heartbeat resends it.", String(error));
    } finally {
      pabxPresenceTracker.acknowledge(pending, answer?.data?.pabxPresence);
    }
  });
}

async function asteriskEventEndpoint(config: AgentConfig): Promise<EventEndpoint | null> {
  if (!config.capabilities["voip.asterisk.manage"]) return null;
  // manager.conf is what Asterisk itself enforces on this host; Agent settings may be stale.
  const managerConf = await optionalRead("/etc/asterisk/manager.conf");
  const local = managerConf ? amiEndpointFromManagerConf(managerConf) : null;
  if (local) return local;
  if (config.asteriskAmiUsername && config.asteriskAmiSecret) {
    return {
      engine: "asterisk",
      hostname: config.asteriskAmiHost,
      port: config.asteriskAmiPort,
      username: config.asteriskAmiUsername,
      secret: config.asteriskAmiSecret,
    };
  }
  return null;
}

async function freeswitchEventEndpoint(config: AgentConfig): Promise<EventEndpoint | null> {
  if (!config.capabilities["voip.freeswitch.manage"]) return null;
  const secret = config.freeswitchEslPassword ||
    (await optionalRead("/etc/mnscloud/pabx/freeswitch-esl.secret"))?.trim() ||
    eslPasswordFromConfig(
      await optionalRead("/etc/freeswitch/autoload_configs/event_socket.conf.xml") ?? "",
    );
  if (!secret) return null;
  return {
    engine: "freeswitch",
    channelEvents: true,
    hostname: config.freeswitchEslHost,
    port: config.freeswitchEslPort,
    secret,
  };
}

/**
 * Engine registration events (AMI ContactStatus, ESL sofia::register/unregister/expire) send the
 * presence change within seconds; reads are coalesced to at most one every 5 s.
 */
const voipRateWindows = { asterisk: new VoipRateWindow(), freeswitch: new VoipRateWindow() };
function startPabxPresenceEvents(config: AgentConfig, agentUUID: string) {
  if (IS_WINDOWS) return;
  const wake = coalesce(async () => {
    const agentToken = await optionalRead(config.agentTokenFile);
    if (agentToken) await sendPabxPresenceChanges(config, agentUUID, agentToken);
  });
  const logEvent = (level: "info" | "warn", message: string, details?: unknown) =>
    log(level, message, details);
  for (const resolve of [asteriskEventEndpoint, freeswitchEventEndpoint]) {
    listenPabxEvents({
      resolve: () => resolve(config),
      onEvent: wake.trigger,
      log: logEvent,
      onChannelStart: (engine) => voipRateWindows[engine].record(Date.now()),
      onStreamState: (engine, connected) =>
        connected
          ? voipRateWindows[engine].connect(Date.now())
          : voipRateWindows[engine].disconnect(),
      onKeepalive: (engine) => voipRateWindows[engine].acknowledge(Date.now()),
    });
  }
}

async function collectVoipLoad(config: AgentConfig): Promise<VoipLoad[]> {
  const observations: VoipLoad[] = [];
  const timeout = Math.min(config.commandTimeoutMs, 5000);
  if (config.capabilities["voip.freeswitch.manage"]) {
    try {
      const [calls, status] = await Promise.all([
        runLocalCommand(config.freeswitchCli, ["-x", "show calls count"], timeout),
        runLocalCommand(config.freeswitchCli, ["-x", "status"], timeout),
      ]);
      if (calls.code === 0 && status.code === 0) {
        observations.push(
          parseFreeSwitchLoad(calls.stdout, status.stdout, new Date().toISOString()),
        );
      }
    } catch { /* Unavailable metrics remain absent; never manufacture idle capacity. */ }
  }
  if (config.capabilities["voip.asterisk.manage"]) {
    try {
      const result = await runLocalCommand(
        config.asteriskCli,
        ["-rx", "core show channels count"],
        timeout,
      );
      if (result.code === 0) {
        observations.push(parseAsteriskLoad(result.stdout, new Date().toISOString()));
      }
    } catch { /* The aggregate must not interrupt heartbeat or disclose command output. */ }
  }
  return observations;
}

async function performHeartbeat(
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
  cyberSecurityStatus?: Record<string, unknown> | null,
) {
  let hostMetrics: HostMetrics | null = null;
  if (config.hostMetricsEnabled && Date.now() - lastHostMetricsAt >= config.hostMetricsIntervalMs) {
    hostMetrics = await collectHostMetrics();
    lastHostMetricsAt = Date.now();
  }
  const voipLoad = hostMetrics ? await collectVoipLoad(config) : [];
  const pabxPresence = pabxPresenceTracker.build(await collectPabxPresenceObservations(config));
  const runtimeVersions = await collectRuntimeVersions(config);
  const sbcNodeUUID = config.capabilities["voip.sbc.manage"]
    ? (await optionalRead(config.sbcNodeUUIDFile))?.trim()
    : null;
  const sbcRuntimeConfig = sbcNodeUUID ? await optionalRead(config.sbcRuntimeConfigFile) : "";
  const softswitchNodeUUID = config.capabilities["voip.softswitch.manage"]
    ? (await optionalRead(config.softswitchNodeUUIDFile))?.trim()
    : null;
  const softswitchRuntimeConfig = softswitchNodeUUID
    ? await optionalRead(config.softswitchRuntimeConfigFile)
    : "";
  const softswitchInventory = await collectSoftswitchRuntimeInventory(config, softswitchNodeUUID);
  // OpenVault hosts report the local OpenBao seal state so the platform can alert on it.
  const openvaultStatus = config.capabilities["mnscloud.openvault.update"]
    ? await collectOpenVaultStatus()
    : null;
  // Webapps hosts report each app's installed/resolved release and last sync result.
  const webapps = config.capabilities["mnscloud.webapps.update"]
    ? await collectWebappsStatus()
    : null;
  const hostAddresses = await collectHostAddresses(config);
  let heartbeat: {
    data?: {
      pabxPresence?: { applied?: unknown; needsFull?: unknown };
      securityInventory?: SecurityInventoryAnswer;
    };
  } | null = null;
  try {
    heartbeat = await jsonRequest(config, "/agent/heartbeat", agentToken, agentUUID, {
      name: config.name,
      hostname: config.hostname,
      version: config.version,
      buildRef: config.buildRef,
      buildDate: config.buildDate,
      updateChannel: config.updateChannel,
      os: config.os,
      uptimeSeconds: Math.floor(performance.now() / 1000),
      recordingsRoots: config.recordingsRoots,
      recordingMounts: config.recordingMounts,
      mediaRoots: config.mediaRoots,
      mediaMounts: config.mediaMounts,
      runtimeVersions,
      webapps: webapps ?? undefined,
      capabilities: config.capabilities,
      sbcRuntime: sbcNodeUUID
        ? {
          nodeUUID: sbcNodeUUID,
          engine: "opensips",
          needsSync: !sbcRuntimeConfig,
        }
        : undefined,
      softswitchRuntime: softswitchNodeUUID
        ? {
          nodeUUID: softswitchNodeUUID,
          engine: "kamailio",
          needsSync: !softswitchRuntimeConfig,
          inventory: softswitchInventory,
        }
        : undefined,
      pabxPresence: pabxPresence.report,
      securityInventory: securityInventory.heartbeatField(),
      cyberSecurityStatus: cyberSecurityStatus ?? undefined,
      hostMetrics: hostMetrics ?? undefined,
      hostSnapshot: hostMetrics?.hostSnapshot,
      voipLoad: voipLoad.length
        ? voipLoad.map((load) => ({
          ...load,
          channelStartsPeakPerSecond: voipRateWindows[load.engine].sample(Date.now()),
        }))
        : undefined,
      openvaultStatus: openvaultStatus ?? undefined,
      privateAddresses: hostAddresses?.addresses,
      publicIpv6Addresses: hostAddresses?.publicIpv6,
    });
  } finally {
    pabxPresenceTracker.acknowledge(pabxPresence, heartbeat?.data?.pabxPresence);
  }
  if (IS_WINDOWS) {
    await Deno.writeTextFile(
      `${PROGRAM_DATA}\\MNSCloud\\Agent\\health.json`,
      JSON.stringify({ version: config.version, ok: true, at: new Date().toISOString() }),
    ).catch(() => undefined);
  }
  // Only an accepted heartbeat changes the switch; the upload runs detached from this call.
  void securityInventory.acknowledge(
    heartbeat?.data?.securityInventory,
    (payload) => jsonRequest(config, INVENTORY_PATH, agentToken, agentUUID, { ...payload }),
  );
}

function normalizePath(path: string) {
  return path.replaceAll("\\", "/").replace(/\/+/g, "/");
}

function isAllowedLocalPath(path: string, roots: string[]) {
  const normalized = normalizePath(path);
  return roots.some((root) => {
    const normalizedRoot = normalizePath(root).replace(/\/+$/, "");
    return normalized === normalizedRoot ||
      normalized.startsWith(`${normalizedRoot}/`);
  });
}

function resolveReadablePath(path: string, config: AgentConfig) {
  const normalized = normalizePath(path);
  for (const mount of config.recordingMounts) {
    const hostRoot = normalizePath(mount.hostRoot).replace(/\/+$/, "");
    const containerRoot = normalizePath(mount.containerRoot).replace(
      /\/+$/,
      "",
    );
    if (normalized === hostRoot || normalized.startsWith(`${hostRoot}/`)) {
      const suffix = normalized.slice(hostRoot.length).replace(/^\/+/, "");
      const candidate = suffix ? `${containerRoot}/${suffix}` : containerRoot;
      return isAllowedLocalPath(candidate, config.recordingsRoots) ? candidate : null;
    }
  }
  return isAllowedLocalPath(normalized, config.recordingsRoots) ? normalized : null;
}

function resolveMediaPath(path: string, config: AgentConfig) {
  const normalized = normalizePath(path);
  for (const mount of config.mediaMounts) {
    const hostRoot = normalizePath(mount.hostRoot).replace(/\/+$/, "");
    const containerRoot = normalizePath(mount.containerRoot).replace(
      /\/+$/,
      "",
    );
    if (normalized === hostRoot || normalized.startsWith(`${hostRoot}/`)) {
      const suffix = normalized.slice(hostRoot.length).replace(/^\/+/, "");
      const candidate = suffix ? `${containerRoot}/${suffix}` : containerRoot;
      return isAllowedLocalPath(candidate, config.mediaRoots) ? candidate : null;
    }
  }
  return isAllowedLocalPath(normalized, config.mediaRoots) ? normalized : null;
}

async function ensureParentDirectory(path: string) {
  const normalized = normalizePath(path);
  const separator = normalized.lastIndexOf("/");
  if (separator <= 0) return;
  await Deno.mkdir(normalized.slice(0, separator), { recursive: true });
}

async function failJob(
  config: AgentConfig,
  jobUUID: string,
  agentUUID: string,
  agentToken: string,
  code: string,
  message: string,
  jobType = "recording.upload",
  leaseToken?: string | null,
) {
  await jsonRequest(
    config,
    `/agent/jobs/${jobUUID}/fail`,
    agentToken,
    agentUUID,
    {
      jobType,
      leaseToken,
      errorCode: code,
      message,
    },
  ).catch((error) => log("warn", "Failed to report job failure.", String(error)));
}

async function uploadJob(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
) {
  const localPath = typeof job.localPath === "string" ? job.localPath : "";
  const readablePath = resolveReadablePath(localPath, config);
  if (!readablePath) {
    await failJob(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "PATH_NOT_ALLOWED",
      localPath,
    );
    return;
  }
  if (!job.uploadUrl) {
    await failJob(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "UPLOAD_URL_MISSING",
      "No signed upload URL was provided.",
    );
    return;
  }

  let size = 0;
  try {
    using file = await Deno.open(readablePath, { read: true });
    const stat = await file.stat();
    if (!stat.isFile || stat.size > config.transferMaxBytes) {
      throw new Error("Upload is not a regular file within the transfer budget.");
    }
    size = await uploadStream(
      job.uploadUrl,
      file,
      stat.size,
      job.uploadMethod || "PUT",
      new Headers(job.uploadHeaders ?? {}),
      config.transferTimeoutMs,
    );
    const after = await file.stat();
    if (after.size !== stat.size || after.mtime?.getTime() !== stat.mtime?.getTime()) {
      throw new Error("Upload file changed during transfer.");
    }
  } catch {
    await failJob(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "UPLOAD_FAILED",
      "Upload failed or exceeded its time/size budget; local file preserved.",
    );
    return;
  }

  await jsonRequest(
    config,
    `/agent/jobs/${job.jobUUID}/complete`,
    agentToken,
    agentUUID,
    {
      size,
    },
  );

  if (config.deleteAfterUpload) {
    try {
      await Deno.remove(readablePath);
      log("info", "Local recording removed after successful upload.", {
        jobUUID: job.jobUUID,
        path: readablePath,
      });
    } catch (error) {
      log("warn", "Uploaded recording could not be removed locally.", {
        jobUUID: job.jobUUID,
        path: readablePath,
        error: String(error),
      });
    }
  }
}

/** A short-lived, bounded helper owns file descriptors; no audio enters resident memory. */
async function executeFilesystemTransfer(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
) {
  const payload = job.payload ?? {};
  try {
    if (IS_WINDOWS) throw new Error("Unsupported filesystem transfer platform");
    const child = new Deno.Command("python3", {
      args: ["/opt/mnscloud/agent/filesystem-transfer.py"],
      stdin: "piped",
      stdout: "piped",
      stderr: "piped",
    }).spawn();
    const result = captureCommand(child, 185_000, () => {
      try {
        child.kill("SIGKILL");
      } catch { /* Already exited. */ }
    }, 4096).catch(() => ({ code: 1, stdout: "", stderr: "" }));
    const writer = child.stdin.getWriter();
    let inputWritten = false;
    const relPath = payload.relativePath ?? (
      typeof payload.objectKey === "string" &&
        payload.objectKey.startsWith("/var/lib/mnscloud/files/")
        ? payload.objectKey.slice("/var/lib/mnscloud/files/".length)
        : payload.objectKey
    );
    const deadlineSeconds = typeof payload.expiresAt === "string"
      ? (Date.parse(payload.expiresAt) / 1000)
      : payload.expiresAt;
    try {
      await writer.write(new TextEncoder().encode(JSON.stringify({
        api: config.apiBase,
        agentUUID,
        agentToken,
        transferUUID: job.jobUUID,
        leaseUUID: job.leaseToken,
        action: payload.action,
        source: payload.source,
        relativePath: relPath,
        range: payload.range,
        expiresAt: deadlineSeconds,
        expectedSha256: payload.expectedSha256,
      })));
      inputWritten = true;
    } catch {
      try {
        child.kill("SIGKILL");
      } catch { /* Already exited. */ }
    } finally {
      await writer.close().catch(() => undefined);
    }
    const outcome = await result;
    if (!inputWritten || outcome.code !== 0) throw new Error("Filesystem transfer failed");
    const metadata = JSON.parse(outcome.stdout);
    await jsonRequest(config, `/agent/jobs/${job.jobUUID}/complete`, agentToken, agentUUID, {
      jobType: "filesystem.transfer",
      leaseToken: job.leaseToken,
      result: {
        exists: metadata.exists,
        sizeBytes: metadata.sizeBytes,
        sha256: metadata.sha256,
        bytes: metadata.bytes,
      },
    });
  } catch {
    await failJob(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "FILESYSTEM_TRANSFER_FAILED",
      "The bounded filesystem transfer did not complete.",
      "filesystem.transfer",
      job.leaseToken,
    );
  }
}

async function syncMediaFileJob(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
) {
  const requestedPath = typeof job.localPath === "string" ? job.localPath : "";
  const localPath = resolveMediaPath(requestedPath, config);
  if (!localPath) {
    await failJob(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "PATH_NOT_ALLOWED",
      requestedPath,
      "media.file.sync",
    );
    return;
  }

  if (job.action === "delete") {
    try {
      await Deno.remove(localPath);
    } catch (error) {
      if (!(error instanceof Deno.errors.NotFound)) {
        await failJob(
          config,
          job.jobUUID,
          agentUUID,
          agentToken,
          "DELETE_FAILED",
          String(error),
          "media.file.sync",
        );
        return;
      }
    }
    await jsonRequest(
      config,
      `/agent/jobs/${job.jobUUID}/complete`,
      agentToken,
      agentUUID,
      { jobType: "media.file.sync", action: "delete" },
    );
    log("info", "Offline media file removed.", {
      jobUUID: job.jobUUID,
      path: localPath,
    });
    return;
  }

  if (!job.downloadUrl) {
    await failJob(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "DOWNLOAD_URL_MISSING",
      "No download URL was provided.",
      "media.file.sync",
    );
    return;
  }

  const downloadUrl = job.downloadUrl.startsWith("/")
    ? `${config.apiBase.replace(/\/+$/, "")}${job.downloadUrl}`
    : job.downloadUrl;
  const headers = { ...(job.downloadHeaders ?? {}) };
  const sameApi = downloadUrl.startsWith(apiUrl(config, "/"));
  if (sameApi) {
    Object.assign(headers, bearerHeaders(agentToken, agentUUID));
  }

  let size = 0;
  const tmpPath = `${localPath}.tmp-${crypto.randomUUID()}`;
  try {
    await ensureParentDirectory(localPath);
    await withResponse(
      downloadUrl,
      {
        method: job.downloadMethod || "GET",
        headers,
      },
      config.transferTimeoutMs,
      async (response) => {
        if (!response.ok || !response.body) throw new Error("Download failed.");
        const length = Number(response.headers.get("content-length"));
        if (length > config.transferMaxBytes) throw new Error("Download exceeds its size budget.");
        using file = await Deno.open(tmpPath, { write: true, createNew: true });
        await response.body.pipeThrough(byteBudget(config.transferMaxBytes, (bytes) => {
          size = bytes;
        }))
          .pipeTo(file.writable);
      },
    );
    await Deno.rename(tmpPath, localPath);
  } catch {
    await Deno.remove(tmpPath).catch(() => undefined);
    await failJob(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "DOWNLOAD_FAILED",
      "Download failed or exceeded its time/size budget; destination preserved.",
      "media.file.sync",
    );
    return;
  }

  await jsonRequest(
    config,
    `/agent/jobs/${job.jobUUID}/complete`,
    agentToken,
    agentUUID,
    { jobType: "media.file.sync", action: "sync", size },
  );
  log("info", "Offline media file synced.", {
    jobUUID: job.jobUUID,
    path: localPath,
    size,
  });
}

async function runLocalCommand(
  command: string,
  args: string[],
  timeoutMs: number,
) {
  // Linux runs each command in its own session (setsid) so a timeout kills the whole group; macOS
  // has no setsid: the command runs directly and a timeout kills it.
  const direct = IS_WINDOWS || IS_MACOS;
  const process = new Deno.Command(direct ? command : "sh", {
    args: direct ? args : ["-lc", `exec setsid ${[command, ...args].map(shellQuote).join(" ")}`],
    stdin: "null",
    stdout: "piped",
    stderr: "piped",
  }).spawn();
  return await captureCommand(process, timeoutMs, () => {
    if (!direct) {
      try {
        Deno.kill(-process.pid, "SIGKILL");
      } catch { /* Group already exited. */ }
    }
    try {
      process.kill("SIGKILL");
    } catch { /* Process already exited. */ }
  });
}

async function readFromConnection(
  conn: Deno.Conn,
  timeoutMs: number,
  stopWhen?: (text: string) => boolean,
) {
  const decoder = new TextDecoder();
  const chunks: string[] = [];
  const buffer = new Uint8Array(8192);
  const deadline = Date.now() + timeoutMs;

  while (Date.now() < deadline) {
    const remaining = Math.max(100, deadline - Date.now());
    const readPromise = conn.read(buffer);
    const timeoutPromise = new Promise<null>((resolve) =>
      setTimeout(() => resolve(null), remaining)
    );
    const count = await Promise.race([readPromise, timeoutPromise]);
    if (count === null || count === 0) break;
    chunks.push(decoder.decode(buffer.subarray(0, count)));
    const text = chunks.join("");
    if (stopWhen?.(text)) break;
  }

  return chunks.join("");
}

async function writeToConnection(conn: Deno.Conn, text: string) {
  await conn.write(new TextEncoder().encode(text));
}

async function runAsteriskAmiValidate(config: AgentConfig) {
  const conn = await Deno.connect({
    hostname: config.asteriskAmiHost,
    port: config.asteriskAmiPort,
  });
  try {
    await readFromConnection(
      conn,
      config.commandTimeoutMs,
      (text) => text.includes("Asterisk Call Manager"),
    );
    await writeToConnection(
      conn,
      [
        "Action: Login",
        `Username: ${config.asteriskAmiUsername}`,
        `Secret: ${config.asteriskAmiSecret}`,
        "Events: off",
        "",
        "Action: Command",
        "Command: core show uptime",
        "",
        "Action: Logoff",
        "",
      ].join("\r\n"),
    );
    const output = await readFromConnection(
      conn,
      config.commandTimeoutMs,
      (text) => text.includes("Message: Goodbye") || text.includes("Response: Error"),
    );
    const success = output.includes("Response: Success") &&
      !output.includes("Authentication failed");
    return {
      code: success ? 0 : 1,
      stdout: output.trim(),
      stderr: success ? "" : output.trim(),
      method: "ami",
    };
  } finally {
    conn.close();
  }
}

async function runFreeswitchEslValidate(config: AgentConfig) {
  const conn = await Deno.connect({
    hostname: config.freeswitchEslHost,
    port: config.freeswitchEslPort,
  });
  try {
    await readFromConnection(
      conn,
      config.commandTimeoutMs,
      (text) => text.includes("auth/request"),
    );
    await writeToConnection(conn, `auth ${config.freeswitchEslPassword}\n\n`);
    const auth = await readFromConnection(
      conn,
      config.commandTimeoutMs,
      (text) => text.includes("+OK accepted") || text.includes("-ERR"),
    );
    if (!auth.includes("+OK accepted")) {
      return {
        code: 1,
        stdout: auth.trim(),
        stderr: auth.trim(),
        method: "esl",
      };
    }
    await writeToConnection(conn, "api status\n\n");
    const output = await readFromConnection(
      conn,
      config.commandTimeoutMs,
      (text) => text.includes("UP ") || text.includes("ERR"),
    );
    const success = !output.includes("-ERR") && output.trim().length > 0;
    return {
      code: success ? 0 : 1,
      stdout: output.trim(),
      stderr: success ? "" : output.trim(),
      method: "esl",
    };
  } finally {
    conn.close();
  }
}

const PABX_TRUNK_RUNTIME_NAME = /^trunk-[a-f0-9]{32}$/;
const PABX_EXTENSION_IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9_.+*-]{0,127}$/;
const MAX_DIAGNOSTIC_OUTPUT_LENGTH = 24_000;

function diagnosticOutput(value: string) {
  return diagnosticExcerpt(
    value.replace(/(password|secret|authorization)\s*[:=]\s*[^\s,;]+/gi, "$1=[REDACTED]"),
    MAX_DIAGNOSTIC_OUTPUT_LENGTH,
  );
}

function commandOutputFailed(result: { code: number; stdout: string; stderr: string }) {
  return result.code !== 0 || /(^|\n)\s*(?:-ERR|ERROR|FAILED)\b/i.test(
    `${result.stdout}\n${result.stderr}`,
  );
}

function _freeswitchGatewayState(output: string) {
  return output.match(/^\s*State\s+([^\s]+)/mi)?.[1]?.toUpperCase() ?? null;
}

async function runPabxTrunkRegistrationDiagnostic(
  engine: string,
  runtimeName: string,
  config: AgentConfig,
) {
  if (!PABX_TRUNK_RUNTIME_NAME.test(runtimeName)) {
    throw new Error("Invalid PABX trunk runtime name.");
  }
  if (engine === "asterisk") {
    const args = ["-rx", `pjsip show registration ${runtimeName}`];
    return {
      command: config.asteriskCli,
      args,
      result: await runLocalCommand(config.asteriskCli, args, config.commandTimeoutMs),
    };
  }
  if (engine === "freeswitch") {
    const args = ["-x", `sofia status gateway ${runtimeName}`];
    return {
      command: config.freeswitchCli,
      args,
      result: await runLocalCommand(config.freeswitchCli, args, config.commandTimeoutMs),
    };
  }
  throw new Error(`Unsupported PABX engine: ${engine || "empty"}`);
}

async function runPabxTrunkRegistrationDiagnosticWithConvergence(
  engine: string,
  runtimeName: string,
  config: AgentConfig,
) {
  let diagnostic = await runPabxTrunkRegistrationDiagnostic(engine, runtimeName, config);
  if (engine !== "freeswitch") return diagnostic;

  for (let attempt = 0; attempt < 3; attempt += 1) {
    const stdout = diagnosticOutput(diagnostic.result.stdout);
    const stderr = diagnosticOutput(diagnostic.result.stderr);
    const registrationStatus = trunkRegistrationStatus(
      engine,
      `${stdout}\n${stderr}`,
      diagnostic.result.code,
    );
    if (registrationStatus !== "registering") return diagnostic;
    await new Promise((resolve) => setTimeout(resolve, 2_000));
    diagnostic = await runPabxTrunkRegistrationDiagnostic(engine, runtimeName, config);
  }

  return diagnostic;
}

/**
 * Explains a trunk registration beyond the engine state: the last SIP failure the engine logged,
 * the runtime destination/contact, the local SIP binding and, when the trunk is not registered,
 * one unauthenticated REGISTER probe (Expires: 0, no credentials) that shows whether the
 * registrar answers this host and which realm it announces.
 */
async function pabxTrunkRegistrationInsight(
  engine: string,
  runtimeName: string,
  output: string,
  registrationStatus: string,
  config: AgentConfig,
) {
  const runtime = engine === "freeswitch"
    ? parseFreeswitchGateway(output)
    : parseAsteriskRegistration(output, runtimeName);
  const registered = registrationStatus === "registered";
  const log = registered ? "" : await readEngineLogTail(engine);
  const lastFailure = registered
    ? null
    : engine === "freeswitch"
    ? lastFreeswitchFailure(log, runtimeName)
    : runtime.serverUri
    ? lastAsteriskFailure(log, runtime.serverUri)
    : null;

  let localBinding = engine === "freeswitch"
    ? parseFreeswitchContactBinding(runtime.contact)
    : null;
  if (engine === "asterisk") {
    const transports = await runLocalCommand(
      config.asteriskCli,
      ["-rx", "pjsip show transports"],
      config.commandTimeoutMs,
    ).catch(() => null);
    localBinding = transports && transports.code === 0
      ? parseAsteriskTransports(transports.stdout, runtime.transport ?? "udp")
      : null;
  }

  const target = sipTarget(runtime.proxy ?? runtime.serverUri, runtime.transport ?? "udp");
  const probe = !registered && registrationStatus !== "not_configured" && target
    ? await probeRegistrar(target, runtime.username ?? "")
    : null;

  return { runtime, lastFailure, localBinding, probe };
}

type PabxExtensionRuntimeTarget = {
  extensionUUID: string;
  username: string;
  domain: string;
};

type PabxTrunkRuntimeTarget = {
  trunkUUID: string;
  name: string;
  runtimeName: string;
  registrationEnabled: boolean;
};

function pabxTrunkRuntimeTargets(payload: Record<string, unknown> | null | undefined) {
  const trunks = payload?.["trunks"];
  if (!Array.isArray(trunks) || trunks.length === 0 || trunks.length > 500) {
    throw new Error("PABX trunk runtime diagnostics require between 1 and 500 trunks.");
  }
  return trunks.map((item): PabxTrunkRuntimeTarget => {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      throw new Error("Invalid PABX trunk runtime target.");
    }
    const target = item as Record<string, unknown>;
    const trunkUUID = payloadString(target, "trunkUUID");
    const runtimeName = payloadString(target, "runtimeName").toLowerCase();
    const name = payloadString(target, "name") || runtimeName;
    const registrationEnabled = target["registrationEnabled"] === true ||
      target["registrationEnabled"] === 1 || target["registrationEnabled"] === "1";
    if (!trunkUUID || !PABX_TRUNK_RUNTIME_NAME.test(runtimeName)) {
      throw new Error("Invalid PABX trunk runtime target fields.");
    }
    return { trunkUUID, name, runtimeName, registrationEnabled };
  });
}

function pabxExtensionRuntimeTargets(payload: Record<string, unknown> | null | undefined) {
  const extensions = payload?.["extensions"];
  if (!Array.isArray(extensions) || extensions.length === 0 || extensions.length > 500) {
    throw new Error("PABX extension runtime diagnostics require between 1 and 500 extensions.");
  }
  return extensions.map((item): PabxExtensionRuntimeTarget => {
    if (!item || typeof item !== "object" || Array.isArray(item)) {
      throw new Error("Invalid PABX extension runtime target.");
    }
    const target = item as Record<string, unknown>;
    const extensionUUID = payloadString(target, "extensionUUID");
    const username = payloadString(target, "username");
    const domain = normalizeDomain(payloadString(target, "domain"));
    if (!extensionUUID || !PABX_EXTENSION_IDENTIFIER.test(username)) {
      throw new Error("Invalid PABX extension runtime target fields.");
    }
    assertSafeDomain(domain);
    return { extensionUUID, username, domain };
  });
}

function parseAsteriskPjsipContacts(output: string): PabxRegistrationReport[] {
  return parseAsteriskContactLines(output).map((item) => ({
    engine: "asterisk",
    username: item.username,
    domain: item.domain ?? undefined,
    contact: item.contact,
    networkIP: item.networkIP ?? undefined,
  }));
}

async function runPabxExtensionRegistrationDiagnostic(engine: string, config: AgentConfig) {
  if (engine === "freeswitch") {
    if (!config.capabilities["voip.freeswitch.manage"]) {
      throw new Error("FreeSWITCH management capability is unavailable on this Agent.");
    }
    const args = ["-x", "show registrations as json"];
    const result = await runLocalCommand(config.freeswitchCli, args, config.commandTimeoutMs);
    if (result.code !== 0) return { command: config.freeswitchCli, args, result, reports: [] };
    let reports: PabxRegistrationReport[] = [];
    try {
      reports = rowsFromJsonPayload(JSON.parse(result.stdout))
        .map(normalizeFreeSwitchRegistrationRow)
        .filter((item): item is PabxRegistrationReport => item !== null);
    } catch {
      reports = parseFreeSwitchRegistrationsText(result.stdout);
    }
    reports = await withFreeSwitchUserAgents(config, reports);
    return { command: config.freeswitchCli, args, result, reports };
  }
  if (engine === "asterisk") {
    if (!config.capabilities["voip.asterisk.manage"]) {
      throw new Error("Asterisk management capability is unavailable on this Agent.");
    }
    const args = ["-rx", "pjsip show contacts"];
    const result = await runLocalCommand(config.asteriskCli, args, config.commandTimeoutMs);
    return {
      command: config.asteriskCli,
      args,
      result,
      reports: result.code === 0 ? parseAsteriskPjsipContacts(result.stdout) : [],
    };
  }
  throw new Error(`Unsupported PABX engine: ${engine || "empty"}`);
}

function extensionRegistrationStatus(
  target: PabxExtensionRuntimeTarget,
  reports: PabxRegistrationReport[],
) {
  const registration = reports.find((item) =>
    item.username === target.username &&
    (!target.domain || normalizeDomain(item.domain ?? "") === target.domain)
  );
  return {
    extensionUUID: target.extensionUUID,
    username: target.username,
    domain: target.domain,
    registrationStatus: registration ? "registered" : "not_registered",
    endpoint: registration?.networkIP ?? null,
    contact: registration?.contact ?? null,
    userAgent: registration?.userAgent ?? null,
    expiresAt: registration?.expiresAt ?? null,
  };
}

async function executePabxCommandJob(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
) {
  if (!job.leaseToken && ["runtime.sync", "trunk.unregister"].includes(job.commandType ?? "")) {
    log("warn", "PABX mutation requires the fenced lease protocol.", { jobUUID: job.jobUUID });
    return;
  }
  const renew = () =>
    jsonRequest(config, `/agent/jobs/${job.jobUUID}/progress`, agentToken, agentUUID, {
      jobType: "pabx.command",
      leaseToken: job.leaseToken,
      step: "reconciling",
    });
  if (job.leaseToken) await renew();
  let renewal: Promise<unknown> = Promise.resolve();
  const timer = job.leaseToken
    ? setInterval(() => {
      renewal = renewal.then(renew).catch(() => {
        log("warn", "PABX lease renewal failed; completion remains fenced.", {
          jobUUID: job.jobUUID,
        });
      });
    }, 30_000)
    : undefined;
  try {
    await executePabxCommandJobInner(job, config, agentUUID, agentToken);
  } finally {
    if (timer !== undefined) clearInterval(timer);
    await renewal;
  }
}

async function executePabxCommandJobInner(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
) {
  const engine = String(job.engine ?? "").toLowerCase();
  const commandType = String(job.commandType ?? "");
  if (
    ![
      "server.health.validate",
      "trunk.registration.status",
      "trunk.registration.list",
      "extension.registration.status",
      "extension.registration.list",
      "runtime.sync",
      "trunk.unregister",
    ].includes(commandType)
  ) {
    await failJob(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "COMMAND_NOT_ALLOWED",
      `Unsupported PABX command type: ${commandType || "empty"}`,
      "pabx.command",
      job.leaseToken,
    );
    return;
  }

  let command = "";
  let args: string[] = [];
  let result: { code: number; stdout: string; stderr: string; method?: string };
  try {
    if (
      commandType === "extension.registration.status" ||
      commandType === "extension.registration.list"
    ) {
      const targets = pabxExtensionRuntimeTargets(job.payload);
      const diagnostic = await runPabxExtensionRegistrationDiagnostic(engine, config);
      command = diagnostic.command;
      args = diagnostic.args;
      result = diagnostic.result;
      const stdout = diagnosticOutput(result.stdout);
      const stderr = diagnosticOutput(result.stderr);
      if (result.code !== 0) {
        await failJob(
          config,
          job.jobUUID,
          agentUUID,
          agentToken,
          "COMMAND_FAILED",
          stderr || stdout || `Exit code ${result.code}`,
          "pabx.command",
          job.leaseToken,
        );
        return;
      }
      await jsonRequest(
        config,
        `/agent/jobs/${job.jobUUID}/complete`,
        agentToken,
        agentUUID,
        {
          jobType: "pabx.command",
          leaseToken: job.leaseToken,
          result: {
            engine,
            commandType,
            observedAt: new Date().toISOString(),
            command,
            args,
            method: result.method ?? "cli",
            exitCode: result.code,
            extensions: targets.map((target) =>
              extensionRegistrationStatus(target, diagnostic.reports)
            ),
            stdout,
            stderr,
          },
        },
      );
      log("info", "PABX extension runtime diagnostic completed.", {
        jobUUID: job.jobUUID,
        engine,
        commandType,
        extensionCount: targets.length,
      });
      return;
    }

    if (engine === "freeswitch" && ["runtime.sync", "trunk.unregister"].includes(commandType)) {
      if (!config.capabilities["voip.freeswitch.manage"]) {
        throw new Error("FreeSWITCH capability unavailable");
      }
      const applied = await runConfiguredShell(config.freeswitchRuntimeSyncCommand, 180_000);
      const observation = JSON.parse(applied.stdout.trim().split("\n").at(-1) ?? "{}");
      if (
        observation.configurationApplied !== true || !Array.isArray(observation.desiredGatewayNames)
      ) {
        throw new Error("FreeSWITCH module does not support verified reconciliation");
      }
      const runtimeName = payloadString(job.payload, "runtimeName").toLowerCase();
      if (runtimeName && !PABX_TRUNK_RUNTIME_NAME.test(runtimeName)) {
        throw new Error("Invalid runtime name");
      }
      const desired = observation.desiredGatewayNames.includes(runtimeName);
      const requestedRemoval = commandType === "trunk.unregister" ||
        payloadString(job.payload, "runtimeOperation") === "remove";
      const superseded = Boolean(runtimeName) && requestedRemoval === desired;
      let registrationStatus = "not_applicable";
      if (runtimeName && desired) {
        const deadline = Date.now() + 60_000;
        do {
          const status = await runLocalCommand(config.freeswitchCli, [
            "-x",
            `sofia status gateway ${runtimeName}`,
          ], config.commandTimeoutMs);
          registrationStatus = trunkRegistrationStatus(engine, status.stdout, status.code);
          if (
            registrationStatus === "registered" || registrationStatus === "failed" ||
            registrationStatus === "not_configured"
          ) break;
          if (job.payload?.registrationEnabled !== true) break;
          await new Promise((resolve) => setTimeout(resolve, 1_000));
        } while (Date.now() < deadline);
      }
      const result = {
        ...observation,
        engine,
        commandType,
        runtimeName,
        registrationStatus,
        superseded,
        remoteRemoval: "unconfirmed",
        unregistrationConfirmed: false,
        convergenceStatus: desired && job.payload?.registrationEnabled === true &&
            registrationStatus !== "registered"
          ? "registration_pending"
          : "converged",
        observedAt: new Date().toISOString(),
      };
      // Retrying an acknowledgement never repeats the runtime mutation.
      for (let attempt = 0;; attempt++) {
        try {
          await jsonRequest(config, `/agent/jobs/${job.jobUUID}/complete`, agentToken, agentUUID, {
            jobType: "pabx.command",
            leaseToken: job.leaseToken,
            result,
          });
          break;
        } catch (error) {
          if (attempt >= 3) throw error;
          await new Promise((resolve) => setTimeout(resolve, 2_000));
        }
      }
      log("info", "PABX runtime configuration verified.", {
        jobUUID: job.jobUUID,
        registrationStatus,
      });
      return;
    }

    if (commandType === "trunk.unregister") {
      const runtimeName = payloadString(job.payload, "runtimeName").toLowerCase();
      if (!PABX_TRUNK_RUNTIME_NAME.test(runtimeName)) {
        throw new Error("PABX trunk unregistration requires a valid runtime name.");
      }

      let unregisterResult: { code: number; stdout: string; stderr: string };
      let reconcileResult: { code: number; stdout: string; stderr: string };
      let verificationResult: { code: number; stdout: string; stderr: string };
      let unregisterCommand = "";
      let unregisterArgs: string[] = [];
      let reconcileCommand = "";
      let reconcileArgs: string[] = [];
      const unregistrationState: string | null = null;

      if (engine === "asterisk") {
        if (!config.capabilities["voip.asterisk.manage"]) {
          throw new Error("Asterisk management capability is unavailable on this Agent.");
        }

        unregisterCommand = config.asteriskCli;
        unregisterArgs = ["-rx", `pjsip send unregister ${runtimeName}`];
        unregisterResult = await runLocalCommand(
          unregisterCommand,
          unregisterArgs,
          config.commandTimeoutMs,
        );
        if (
          commandOutputFailed(unregisterResult) || /not found|no such/i.test(
            `${unregisterResult.stdout}\n${unregisterResult.stderr}`,
          )
        ) {
          throw new Error(
            `Asterisk unregistration request failed for ${runtimeName}: ` +
              `${
                diagnosticOutput(`${unregisterResult.stdout}\n${unregisterResult.stderr}`) ||
                "no output"
              }`,
          );
        }

        reconcileCommand = config.asteriskCli;
        reconcileArgs = ["-rx", "pjsip reload"];
        reconcileResult = await runLocalCommand(
          reconcileCommand,
          reconcileArgs,
          config.commandTimeoutMs,
        );
        if (commandOutputFailed(reconcileResult)) {
          throw new Error(
            `Asterisk PJSIP reload failed after unregistering ${runtimeName}: ` +
              `${
                diagnosticOutput(`${reconcileResult.stdout}\n${reconcileResult.stderr}`) ||
                "no output"
              }`,
          );
        }

        verificationResult = await runLocalCommand(
          config.asteriskCli,
          ["-rx", `pjsip show registration ${runtimeName}`],
          config.commandTimeoutMs,
        );
        if (
          !/not found|no such|no outbound registration/i.test(
            `${verificationResult.stdout}\n${verificationResult.stderr}`,
          )
        ) {
          throw new Error(`Asterisk registration ${runtimeName} remains loaded after removal.`);
        }
      } else {
        throw new Error(`Trunk unregistration is not implemented for ${engine || "empty"}.`);
      }

      await jsonRequest(config, `/agent/jobs/${job.jobUUID}/complete`, agentToken, agentUUID, {
        jobType: "pabx.command",
        leaseToken: job.leaseToken,
        result: {
          engine,
          commandType,
          runtimeName,
          unregistrationRequested: engine === "asterisk",
          unregistrationConfirmed: false,
          remoteRemoval: "unconfirmed",
          unregistrationState,
          runtimeRemoved: true,
          observedAt: new Date().toISOString(),
          unregisterCommand,
          unregisterArgs,
          reconcileCommand,
          reconcileArgs,
          exitCode: reconcileResult.code,
          stdout: diagnosticOutput(
            `${unregisterResult.stdout}\n${reconcileResult.stdout}\n${verificationResult.stdout}`,
          ),
          stderr: diagnosticOutput(
            `${unregisterResult.stderr}\n${reconcileResult.stderr}\n${verificationResult.stderr}`,
          ),
        },
      });
      log("info", "PABX trunk unregistered and removed from runtime.", {
        jobUUID: job.jobUUID,
        engine,
        runtimeName,
      });
      return;
    }

    if (commandType === "runtime.sync") {
      const runtimeName = payloadString(job.payload, "runtimeName").toLowerCase();
      const runtimeOperation = payloadString(job.payload, "runtimeOperation", "upsert");
      const registrationEnabled = job.payload?.["registrationEnabled"] === true ||
        job.payload?.["registrationEnabled"] === 1 || job.payload?.["registrationEnabled"] === "1";
      if (engine === "asterisk") {
        if (!config.capabilities["voip.asterisk.manage"]) {
          throw new Error("Asterisk management capability is unavailable on this Agent.");
        }
        command = config.asteriskCli;
        args = ["-rx", "pjsip reload"];
        result = await runLocalCommand(command, args, config.commandTimeoutMs);
        if (
          result.code !== 0 || /error|fail/.test(`${result.stdout}\n${result.stderr}`.toLowerCase())
        ) {
          throw new Error(
            `Asterisk PJSIP reload failed: ${
              diagnosticOutput(`${result.stdout}\n${result.stderr}`) || "no output"
            }`,
          );
        }
      } else {
        throw new Error(`Runtime synchronization is not implemented for ${engine || "empty"}.`);
      }

      let verification = "";
      let registrationStatus = "not_applicable";
      if (runtimeName) {
        if (!PABX_TRUNK_RUNTIME_NAME.test(runtimeName)) throw new Error("Invalid runtime name");
        const deadline = Date.now() + 60_000;
        do {
          const observation = await runLocalCommand(config.asteriskCli, [
            "-rx",
            `pjsip show registration ${runtimeName}`,
          ], config.commandTimeoutMs);
          verification = diagnosticOutput(observation.stdout);
          registrationStatus = trunkRegistrationStatus("asterisk", verification, observation.code);
          if (
            !registrationEnabled || registrationStatus === "registered" ||
            registrationStatus === "failed" || registrationStatus === "not_configured"
          ) break;
          await new Promise((resolve) => setTimeout(resolve, 1_000));
        } while (Date.now() < deadline);
      }
      await jsonRequest(config, `/agent/jobs/${job.jobUUID}/complete`, agentToken, agentUUID, {
        jobType: "pabx.command",
        leaseToken: job.leaseToken,
        result: {
          engine,
          commandType,
          runtimeName,
          runtimeOperation,
          registrationEnabled,
          registrationStatus,
          configurationApplied: true,
          convergenceStatus: registrationEnabled && registrationStatus !== "registered"
            ? "registration_pending"
            : "converged",
          observedAt: new Date().toISOString(),
          command,
          method: "pjsip-reload",
          exitCode: result.code,
          stdout: diagnosticOutput(`${result.stdout}\n${verification}`),
          stderr: diagnosticOutput(result.stderr),
        },
      });
      log("info", "PABX runtime synchronized.", { jobUUID: job.jobUUID, engine, runtimeName });
      return;
    }

    if (commandType === "trunk.registration.status") {
      const runtimeName = payloadString(job.payload, "runtimeName").toLowerCase();
      const registrationEnabled = job.payload?.["registrationEnabled"] === true ||
        job.payload?.["registrationEnabled"] === 1 || job.payload?.["registrationEnabled"] === "1";
      if (!registrationEnabled) {
        await jsonRequest(
          config,
          `/agent/jobs/${job.jobUUID}/complete`,
          agentToken,
          agentUUID,
          {
            jobType: "pabx.command",
            leaseToken: job.leaseToken,
            result: {
              engine,
              commandType,
              runtimeName,
              registrationEnabled: false,
              registrationStatus: "not_applicable",
              observedAt: new Date().toISOString(),
              method: "not_applicable",
              stdout: "Outbound SIP registration is disabled for this trunk.",
              stderr: "",
            },
          },
        );
        return;
      }
      const diagnostic = await runPabxTrunkRegistrationDiagnostic(engine, runtimeName, config);
      command = diagnostic.command;
      args = diagnostic.args;
      result = diagnostic.result;
      const stdout = diagnosticOutput(result.stdout);
      const stderr = diagnosticOutput(result.stderr);
      const registrationStatus = trunkRegistrationStatus(
        engine,
        `${stdout}\n${stderr}`,
        result.code,
      );
      const insight = await pabxTrunkRegistrationInsight(
        engine,
        runtimeName,
        result.stdout,
        registrationStatus,
        config,
      ).catch((error) => ({
        error: diagnosticOutput(error instanceof Error ? error.message : String(error)),
      }));
      await jsonRequest(
        config,
        `/agent/jobs/${job.jobUUID}/complete`,
        agentToken,
        agentUUID,
        {
          jobType: "pabx.command",
          leaseToken: job.leaseToken,
          result: {
            engine,
            commandType,
            runtimeName,
            registrationEnabled: true,
            registrationStatus,
            insight,
            observedAt: new Date().toISOString(),
            command,
            args,
            method: result.method ?? "cli",
            exitCode: result.code,
            stdout,
            stderr,
          },
        },
      );
      log("info", "PABX trunk runtime diagnostic completed.", {
        jobUUID: job.jobUUID,
        engine,
        runtimeName,
      });
      return;
    }

    if (commandType === "trunk.registration.list") {
      const targets = pabxTrunkRuntimeTargets(job.payload);
      const observedAt = new Date().toISOString();
      let engineLog: string | null = null;
      const trunks = [] as Array<Record<string, unknown>>;
      let output = "";
      let errors = "";

      for (const target of targets) {
        if (!target.registrationEnabled) {
          const stdout = "Outbound SIP registration is disabled for this trunk.";
          trunks.push({
            trunkUUID: target.trunkUUID,
            name: target.name,
            runtimeName: target.runtimeName,
            registrationEnabled: false,
            registrationStatus: "not_applicable",
            observedAt,
            method: "not_applicable",
            exitCode: 0,
            stdout,
            stderr: "",
          });
          output += `\n[${target.name}]\n${stdout}\n`;
          continue;
        }

        try {
          const diagnostic = await runPabxTrunkRegistrationDiagnosticWithConvergence(
            engine,
            target.runtimeName,
            config,
          );
          const stdout = diagnosticOutput(diagnostic.result.stdout);
          const stderr = diagnosticOutput(diagnostic.result.stderr);
          const registrationStatus = trunkRegistrationStatus(
            engine,
            `${stdout}\n${stderr}`,
            diagnostic.result.code,
          );
          let lastFailure = null;
          if (registrationStatus !== "registered") {
            engineLog ??= await readEngineLogTail(engine);
            const serverUri =
              parseAsteriskRegistration(diagnostic.result.stdout, target.runtimeName)
                .serverUri;
            lastFailure = engine === "freeswitch"
              ? lastFreeswitchFailure(engineLog, target.runtimeName)
              : serverUri
              ? lastAsteriskFailure(engineLog, serverUri)
              : null;
          }
          trunks.push({
            trunkUUID: target.trunkUUID,
            name: target.name,
            runtimeName: target.runtimeName,
            registrationEnabled: true,
            registrationStatus,
            lastFailure,
            observedAt,
            command: diagnostic.command,
            args: diagnostic.args,
            method: "cli",
            exitCode: diagnostic.result.code,
            stdout,
            stderr,
          });
          output += `\n[${target.name}]\n${stdout || stderr || "No command output returned."}\n`;
          if (stderr) errors += `\n[${target.name}]\n${stderr}\n`;
        } catch (error) {
          const message = error instanceof Error ? error.message : String(error);
          trunks.push({
            trunkUUID: target.trunkUUID,
            name: target.name,
            runtimeName: target.runtimeName,
            registrationEnabled: true,
            registrationStatus: "failed",
            observedAt,
            method: "cli",
            exitCode: 1,
            stdout: "",
            stderr: diagnosticOutput(message),
          });
          errors += `\n[${target.name}]\n${message}\n`;
        }
      }

      await jsonRequest(
        config,
        `/agent/jobs/${job.jobUUID}/complete`,
        agentToken,
        agentUUID,
        {
          jobType: "pabx.command",
          leaseToken: job.leaseToken,
          result: {
            engine,
            commandType,
            observedAt,
            method: "cli",
            exitCode: 0,
            trunks,
            stdout: diagnosticOutput(output),
            stderr: diagnosticOutput(errors),
          },
        },
      );
      log("info", "PABX trunk aggregate runtime diagnostic completed.", {
        jobUUID: job.jobUUID,
        engine,
        trunkCount: trunks.length,
      });
      return;
    }

    if (engine === "asterisk") {
      if (config.asteriskAmiUsername && config.asteriskAmiSecret) {
        result = await runAsteriskAmiValidate(config);
        command = "ami";
      } else {
        command = config.asteriskCli;
        args = ["-rx", "core show uptime"];
        result = await runLocalCommand(command, args, config.commandTimeoutMs);
      }
    } else if (engine === "freeswitch") {
      if (config.freeswitchEslPassword) {
        result = await runFreeswitchEslValidate(config);
        command = "esl";
      } else {
        command = config.freeswitchCli;
        args = ["-x", "status"];
        result = await runLocalCommand(command, args, config.commandTimeoutMs);
      }
    } else {
      await failJob(
        config,
        job.jobUUID,
        agentUUID,
        agentToken,
        "ENGINE_NOT_SUPPORTED",
        `Unsupported PABX engine: ${engine || "empty"}`,
        "pabx.command",
        job.leaseToken,
      );
      return;
    }

    if (result.code !== 0) {
      await failJob(
        config,
        job.jobUUID,
        agentUUID,
        agentToken,
        "COMMAND_FAILED",
        result.stderr || result.stdout || `Exit code ${result.code}`,
        "pabx.command",
        job.leaseToken,
      );
      return;
    }

    await jsonRequest(
      config,
      `/agent/jobs/${job.jobUUID}/complete`,
      agentToken,
      agentUUID,
      {
        jobType: "pabx.command",
        leaseToken: job.leaseToken,
        result: {
          engine,
          commandType,
          command,
          args,
          method: result.method ?? "cli",
          exitCode: result.code,
          stdout: result.stdout,
          stderr: result.stderr,
        },
      },
    );
    log("info", "PABX command completed.", {
      jobUUID: job.jobUUID,
      engine,
      commandType,
    });
  } catch (error) {
    await failJob(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "COMMAND_EXECUTION_FAILED",
      String(error),
      "pabx.command",
      job.leaseToken,
    );
  }
}

function payloadString(
  payload: Record<string, unknown> | null | undefined,
  key: string,
  fallback = "",
) {
  const value = payload?.[key];
  return typeof value === "string" ? value.trim() : fallback;
}

function normalizeDomain(value: string) {
  return value.trim().toLowerCase().replace(/\.$/, "");
}

function assertSafeDomain(domain: string) {
  if (
    !/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/
      .test(domain)
  ) {
    throw new Error(`Invalid domain: ${domain || "empty"}`);
  }
}

function normalizeNginxLocationPath(value: string) {
  const trimmed = value.trim();
  if (!trimmed) return "";
  const withLeadingSlash = trimmed.startsWith("/") ? trimmed : `/${trimmed}`;
  const normalized = withLeadingSlash.endsWith("/") ? withLeadingSlash : `${withLeadingSlash}/`;
  if (!/^\/[a-zA-Z0-9._~!$&'()*+,;=:@/-]+\/$/.test(normalized)) {
    throw new Error(`Invalid nginx location path: ${value || "empty"}`);
  }
  if (normalized.includes("//")) {
    throw new Error(`Invalid nginx location path: ${value || "empty"}`);
  }
  return normalized;
}

function nginxEdgeConfigPath(config: AgentConfig, domain: string) {
  const filename = `${domain.replace(/[^a-z0-9._-]/g, "_")}.conf`;
  return `${config.nginxEdgeConfigDir.replace(/\/+$/, "")}/${filename}`;
}

async function fileExists(path: string) {
  try {
    const stat = await Deno.stat(path);
    return stat.isFile;
  } catch {
    return false;
  }
}

async function pathExists(path: string) {
  try {
    await Deno.stat(path);
    return true;
  } catch {
    return false;
  }
}

async function writeAtomic(path: string, content: string) {
  await ensureParentDirectory(path);
  const tmpPath = `${path}.tmp-${crypto.randomUUID()}`;
  await Deno.writeTextFile(tmpPath, content);
  await Deno.rename(tmpPath, path);
}

async function removePathIfExists(path: string, recursive = false) {
  if (await pathExists(path)) await Deno.remove(path, { recursive });
}

async function runConfiguredShell(command: string, timeoutMs: number) {
  const result = await runLocalCommand("sh", ["-lc", command], timeoutMs);
  if (result.code !== 0) {
    throw new Error(
      result.stderr || result.stdout || `Command failed: ${command}`,
    );
  }
  return result;
}

async function testNginxEdge(config: AgentConfig) {
  return await runConfiguredShell(
    config.nginxEdgeTestCommand,
    config.commandTimeoutMs,
  );
}

async function reloadNginxEdge(config: AgentConfig) {
  return await runConfiguredShell(
    config.nginxEdgeReloadCommand,
    config.commandTimeoutMs,
  );
}

async function nginxEdgeHasCertificate(config: AgentConfig, domain: string) {
  const base = `${config.nginxEdgeSslLiveDir.replace(/\/+$/, "")}/${domain}`;
  return await fileExists(`${base}/fullchain.pem`) &&
    await fileExists(`${base}/privkey.pem`);
}

function frontendSecurityHeaders(
  indent = "    ",
  surface: EdgeSurface = "app",
  siteCsp?: string,
) {
  return edgeSecurityHeaders(surface, indent, siteCsp);
}

/**
 * The platform nginx edge (mnscloud-nginx runtime) declares the `mnscloud_api` limit zone in its
 * http block; other hosts with nginx-edge.manage (WebRTC) do not, so they render no `limit_req`.
 */
function nginxEdgeDefinesApiZone(config: AgentConfig) {
  return config.capabilities["mnscloud.nginx.update"] === true;
}

export function renderNginxEdgeDomainConfig(
  config: AgentConfig,
  domain: string,
  sslEnabled: boolean,
  mode: NginxEdgeRootMode = "app",
) {
  const acmeRoot = config.nginxEdgeAcmeRoot;
  // Site mode (a ThemeDomain that serves a published website): `/` goes to webapps, which routes
  // it by Host to the site snapshot; website mode (WF1, the institutional domain) sends `/` to the
  // webapps root app. /api/ and the webapps paths stay as in App mode.
  const webapps = config.nginxEdgeWebappsEnabled && !!config.nginxEdgeWebappsUpstream;
  const servedMode: NginxEdgeRootMode = mode !== "app" && webapps ? mode : "app";
  const appUpstream = servedMode === "app"
    ? config.nginxEdgeAppUpstream
    : config.nginxEdgeWebappsUpstream;
  const rootSurface: EdgeSurface = servedMode;
  // Site mode: the snapshot's own policy (or the strict one), through this file's own map.
  const siteCsp = servedMode === "site" ? siteCspVariable(`d_${domain}`) : undefined;
  const apiUpstream = config.nginxEdgeApiUpstream;
  const storefrontLocation = renderNginxEdgeStorefrontLocation(apiUpstream);
  const webappsLocations = renderNginxEdgeWebappsLocations(config);
  // Public storefront/sign-up API: throttled at the platform edge (same zone as its static vhosts).
  const rateLimit = nginxEdgeDefinesApiZone(config);
  const publicApi = (proto: string) =>
    rateLimit ? `${publicApiLocation(apiUpstream, proto).trimStart()}\n\n  ` : "";
  const envJsBlock = `location = /env.js {
    default_type application/javascript;
    add_header Cache-Control "no-store";
${frontendSecurityHeaders()}
    alias /etc/nginx/mnscloud/runtime/env.js;
  }`;
  const httpAppLocation = sslEnabled
    ? "location / { return 301 https://$host$request_uri; }"
    : `location / {
${frontendSecurityHeaders("    ", rootSurface, siteCsp)}
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;
    proxy_pass ${appUpstream};
  }`;

  const httpBlock = `server {
  listen 80;
  listen [::]:80;
  server_name ${domain};

  if ($request_uri ~ "^//") {
    return 404;
  }

  location = /healthz {
    return 200 'ok';
    add_header Content-Type text/plain;
  }

  location ^~ /.well-known/acme-challenge/ {
    root ${acmeRoot};
    default_type "text/plain";
    try_files $uri =404;
    access_log off;
  }

  location ~* ^/https?://[^/]+/favicon\\.ico$ {
    return 301 /favicon.ico;
  }

  ${envJsBlock}

  include /etc/nginx/mnscloud/access-gateways/*.conf;

    # Audio upload: 50 MiB file plus bounded multipart framing; other routes keep their limits.
    location ~ "^/api/v1/voip/pabx/media-files/[0-9a-fA-F-]{32,36}/upload$" {
        client_max_body_size 51m;
        client_body_timeout 180s;
        proxy_request_buffering off;
        proxy_next_upstream off;
        proxy_http_version 1.1;
        proxy_read_timeout 180s;
        proxy_send_timeout 180s;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_pass ${apiUpstream};
    }

  location ^~ /api/v1/filesystem/transfers/ {
    include /etc/nginx/mnscloud/snippets/proxy-filesystem-transfer.conf;
    proxy_pass $mnscloud_filesystem_upstream;
  }

  location ^~ /api/v1/hosting/storage/transfers/ {
    include /etc/nginx/mnscloud/snippets/proxy-storage-transfer.conf;
    proxy_pass ${apiUpstream};
  }

  location ^~ /api/v1/hosting/vps/internal/ {
    proxy_http_version 1.1;
    proxy_connect_timeout 3s;
    proxy_send_timeout 510s;
    proxy_read_timeout 510s;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;
    proxy_pass ${apiUpstream};
  }

  location ^~ /api/v1/hosting/vps-container/internal/ {
    proxy_http_version 1.1;
    proxy_connect_timeout 3s;
    proxy_send_timeout 510s;
    proxy_read_timeout 510s;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;
    proxy_pass ${apiUpstream};
  }

  ${publicApi("$scheme")}location /api/ {
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;
    proxy_pass ${apiUpstream};
  }

  ${storefrontLocation}

  ${webappsLocations}

  ${httpAppLocation}
}
`;

  const siteMap = siteCsp ? `${siteCspMap(siteCsp)}\n` : "";
  if (!sslEnabled) return `${siteMap}${httpBlock}`;

  const sslBase = `${config.nginxEdgeSslLiveDir.replace(/\/+$/, "")}/${domain}`;
  const httpsBlock = `server {
  listen 443 ssl;
  listen [::]:443 ssl;
  http2 on;
  server_name ${domain};

  if ($request_uri ~ "^//") {
    return 404;
  }

  ssl_certificate ${sslBase}/fullchain.pem;
  ssl_certificate_key ${sslBase}/privkey.pem;

  add_header Strict-Transport-Security "max-age=31536000" always;
  ssl_session_cache shared:SSL:10m;
  ssl_session_timeout 10m;
  ssl_protocols TLSv1.2 TLSv1.3;

  location = /healthz {
    return 200 'ok';
    add_header Content-Type text/plain;
  }

  location ^~ /.well-known/acme-challenge/ {
    root ${acmeRoot};
    default_type "text/plain";
    try_files $uri =404;
    access_log off;
  }

  location ~* ^/https?://[^/]+/favicon\\.ico$ {
    return 301 /favicon.ico;
  }

  ${envJsBlock}

  include /etc/nginx/mnscloud/access-gateways/*.conf;

    # Audio upload: 50 MiB file plus bounded multipart framing; other routes keep their limits.
    location ~ "^/api/v1/voip/pabx/media-files/[0-9a-fA-F-]{32,36}/upload$" {
        client_max_body_size 51m;
        client_body_timeout 180s;
        proxy_request_buffering off;
        proxy_next_upstream off;
        proxy_http_version 1.1;
        proxy_read_timeout 180s;
        proxy_send_timeout 180s;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_pass ${apiUpstream};
    }

  location ^~ /api/v1/filesystem/transfers/ {
    include /etc/nginx/mnscloud/snippets/proxy-filesystem-transfer.conf;
    proxy_pass $mnscloud_filesystem_upstream;
  }

  location ^~ /api/v1/hosting/storage/transfers/ {
    include /etc/nginx/mnscloud/snippets/proxy-storage-transfer.conf;
    proxy_pass ${apiUpstream};
  }

  location ^~ /api/v1/hosting/vps/internal/ {
    proxy_http_version 1.1;
    proxy_connect_timeout 3s;
    proxy_send_timeout 510s;
    proxy_read_timeout 510s;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;
    proxy_pass ${apiUpstream};
  }

  location ^~ /api/v1/hosting/vps-container/internal/ {
    proxy_http_version 1.1;
    proxy_connect_timeout 3s;
    proxy_send_timeout 510s;
    proxy_read_timeout 510s;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;
    proxy_pass ${apiUpstream};
  }

  ${publicApi("https")}location /api/ {
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;
    proxy_pass ${apiUpstream};
  }

  ${storefrontLocation}

  ${webappsLocations}

  location / {
${frontendSecurityHeaders("    ", rootSurface, siteCsp)}
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;
    proxy_pass ${appUpstream};
  }
}
`;

  return `${siteMap}${httpBlock}\n${httpsBlock}`;
}

function renderNginxEdgeWebappsLocations(config: AgentConfig) {
  if (!config.nginxEdgeWebappsEnabled) return "";
  const rendered: string[] = [];
  const seen = new Set<string>();
  for (const rawPath of config.nginxEdgeWebappsPaths) {
    const path = normalizeNginxLocationPath(rawPath);
    if (!path || seen.has(path)) continue;
    seen.add(path);
    const noSlash = path.replace(/\/+$/, "");
    rendered.push(`location = ${noSlash} {
    return 301 ${path};
  }

  location ^~ ${path} {
${
      frontendSecurityHeaders(
        "    ",
        config.nginxEdgeSoftphonePaths.includes(path)
          ? "softphone"
          : config.nginxEdgeScannerPaths.includes(path)
          ? "scanner"
          : config.nginxEdgeTimeclockPaths.includes(path)
          ? "timeclock"
          : config.nginxEdgeFieldPaths.includes(path)
          ? "field"
          : "webapp",
      )
    }
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection $connection_upgrade;
    proxy_set_header X-Forwarded-Prefix ${noSlash};
    proxy_pass ${config.nginxEdgeWebappsUpstream};
  }`);
  }
  return rendered.join("\n\n  ");
}

async function activateNginxEdgeDomain(config: AgentConfig, domain: string) {
  assertCapability(config, "nginx-edge.manage");
  assertSafeDomain(domain);
  await Deno.mkdir(config.nginxEdgeConfigDir, { recursive: true });
  await Deno.mkdir(config.nginxEdgeAcmeRoot, { recursive: true });
  const path = nginxEdgeConfigPath(config, domain);
  const previous = await fileExists(path) ? await Deno.readTextFile(path) : null;
  const sslEnabled = await nginxEdgeHasCertificate(config, domain);
  const { site, root } = await websiteEdgeDomainSets(config);
  await writeAtomic(
    path,
    renderNginxEdgeDomainConfig(config, domain, sslEnabled, nginxEdgeRootMode(domain, site, root)),
  );
  try {
    await testNginxEdge(config);
  } catch (error) {
    if (previous === null) {
      await Deno.remove(path).catch(() => undefined);
    } else {
      await writeAtomic(path, previous);
    }
    throw error;
  }
  await reloadNginxEdge(config);
  return { domain, path, sslEnabled };
}

/**
 * Re-renders every existing ThemeDomain server block with the current webapps settings (after an
 * nginx.webapps reconcile apply). One config test for all files; any failure restores them all.
 */
async function rerenderNginxEdgeDomains(config: AgentConfig) {
  if (!config.capabilities["nginx-edge.manage"]) return [];
  await refreshNginxEdgeWebapps(config);
  const previous = new Map<string, string>();
  try {
    for await (const entry of Deno.readDir(config.nginxEdgeConfigDir)) {
      if (!entry.isFile || !entry.name.endsWith(".conf")) continue;
      const domain = entry.name.slice(0, -".conf".length);
      assertSafeDomain(domain);
      const path = nginxEdgeConfigPath(config, domain);
      if (path.endsWith(`/${entry.name}`)) previous.set(domain, await Deno.readTextFile(path));
    }
  } catch (error) {
    if (error instanceof Deno.errors.NotFound) return [];
    throw error;
  }
  const domains = [...previous.keys()].sort((a, b) => Number(a > b) - Number(a < b));
  const { site, root } = await websiteEdgeDomainSets(config);
  try {
    for (const domain of domains) {
      await writeAtomic(
        nginxEdgeConfigPath(config, domain),
        renderNginxEdgeDomainConfig(
          config,
          domain,
          await nginxEdgeHasCertificate(config, domain),
          nginxEdgeRootMode(domain, site, root),
        ),
      );
    }
    await testNginxEdge(config);
  } catch (error) {
    for (const [domain, content] of previous) {
      await writeAtomic(nginxEdgeConfigPath(config, domain), content);
    }
    throw error;
  }
  if (domains.length) await reloadNginxEdge(config);
  return domains;
}

/** Existing website wildcard bases (`<base>.conf` of `website.edge.ensure`). */
async function websiteEdgeBases(config: AgentConfig) {
  const bases: string[] = [];
  try {
    for await (const entry of Deno.readDir(config.nginxEdgeWebsiteDir)) {
      if (!entry.isFile || !entry.name.endsWith(".conf")) continue;
      try {
        bases.push(websiteBase(entry.name.slice(0, -".conf".length)));
      } catch {
        // Not a file of website.edge.ensure.
      }
    }
  } catch (error) {
    if (error instanceof Deno.errors.NotFound) return [];
    throw error;
  }
  return bases.sort((a, b) => a.localeCompare(b));
}

/**
 * Render revision: every existing ThemeDomain vhost and website wildcard vhost is written with the
 * current template first and nginx is tested once, so a file one group left behind can never block
 * the other group's fix; on failure every file is restored. Keeps each file's TLS state.
 */
async function rerenderEdgeVhosts(config: AgentConfig) {
  if (!config.capabilities["nginx-edge.manage"]) return { domains: [], websiteBases: [] };
  await refreshNginxEdgeWebapps(config);
  const next = new Map<string, string>();
  const domains: string[] = [];
  try {
    for await (const entry of Deno.readDir(config.nginxEdgeConfigDir)) {
      if (!entry.isFile || !entry.name.endsWith(".conf")) continue;
      const domain = entry.name.slice(0, -".conf".length);
      assertSafeDomain(domain);
      if (nginxEdgeConfigPath(config, domain).endsWith(`/${entry.name}`)) domains.push(domain);
    }
  } catch (error) {
    if (!(error instanceof Deno.errors.NotFound)) throw error;
  }
  domains.sort((a, b) => Number(a > b) - Number(a < b));
  const { site, root } = await websiteEdgeDomainSets(config);
  for (const domain of domains) {
    next.set(
      nginxEdgeConfigPath(config, domain),
      renderNginxEdgeDomainConfig(
        config,
        domain,
        await nginxEdgeHasCertificate(config, domain),
        nginxEdgeRootMode(domain, site, root),
      ),
    );
  }
  const websiteBases = await websiteEdgeBases(config);
  for (const base of websiteBases) {
    next.set(
      websiteEdgeConfigFile(config.nginxEdgeWebsiteDir, base),
      renderWebsiteEdgeFor(
        config,
        base,
        await nginxEdgeHasCertificate(config, wildcardCertName(base)),
      ),
    );
  }
  const previous = new Map<string, string>();
  for (const path of next.keys()) previous.set(path, await Deno.readTextFile(path));
  try {
    for (const [path, content] of next) await writeAtomic(path, content);
    await testNginxEdge(config);
  } catch (error) {
    for (const [path, content] of previous) await writeAtomic(path, content);
    throw error;
  }
  if (next.size) await reloadNginxEdge(config);
  return { domains, websiteBases };
}

/**
 * Re-renders the existing ThemeDomain vhosts once per `NGINX_EDGE_RENDER_REVISION`, so a header
 * or block change shipped in an Agent update reaches every domain without a manual reconcile.
 */
async function ensureNginxEdgeRenderRevision(config: AgentConfig) {
  if (!config.capabilities["nginx-edge.manage"]) return;
  const marker = `${config.nginxEdgeConfigDir.replace(/\/+$/, "")}/.render-revision`;
  if ((await optionalRead(marker))?.trim() === NGINX_EDGE_RENDER_REVISION) return;
  const { domains, websiteBases } = await rerenderEdgeVhosts(config);
  await writeAtomic(marker, `${NGINX_EDGE_RENDER_REVISION}\n`);
  log("info", "ThemeDomain vhosts re-rendered for the render revision.", {
    revision: NGINX_EDGE_RENDER_REVISION,
    domains: domains.length,
    websiteBases: websiteBases.length,
  });
}

async function removeNginxEdgeDomain(config: AgentConfig, domain: string) {
  assertCapability(config, "nginx-edge.manage");
  assertSafeDomain(domain);
  const path = nginxEdgeConfigPath(config, domain);
  const previous = await fileExists(path) ? await Deno.readTextFile(path) : null;
  if (previous !== null) await Deno.remove(path);
  try {
    await testNginxEdge(config);
  } catch (error) {
    if (previous !== null) await writeAtomic(path, previous);
    throw error;
  }
  await reloadNginxEdge(config);
  await removePathIfExists(
    `${config.nginxEdgeSslLiveDir.replace(/\/+$/, "")}/${domain}`,
    true,
  );
  await removePathIfExists(
    `${config.nginxEdgeSslArchiveDir.replace(/\/+$/, "")}/${domain}`,
    true,
  );
  await removePathIfExists(
    `${config.nginxEdgeSslRenewalDir.replace(/\/+$/, "")}/${domain}.conf`,
  );
  return { domain, path, removed: previous !== null };
}

async function inspectNginxEdgeDomain(config: AgentConfig, domain: string) {
  assertCapability(config, "nginx-edge.manage");
  assertSafeDomain(domain);
  const path = nginxEdgeConfigPath(config, domain);
  return {
    domain,
    configPath: path,
    configExists: await fileExists(path),
    sslEnabled: await nginxEdgeHasCertificate(config, domain),
  };
}

/** Site-mode (tenant snapshot) and website-mode (institutional root app) ThemeDomains. */
async function websiteEdgeDomainSets(config: AgentConfig) {
  const text = await optionalRead(websiteSiteDomainsFile(config.nginxEdgeWebsiteDir));
  return {
    site: new Set(parseWebsiteSiteDomainsState(text)),
    root: new Set(parseWebsiteRootDomainsState(text)),
  };
}

/**
 * `website.edge.domains`: stores the ThemeDomains that serve a published site and re-renders every
 * ThemeDomain vhost (one nginx test; any failure restores the previous list and files).
 */
async function syncWebsiteSiteDomains(
  config: AgentConfig,
  payload: Record<string, unknown> | null | undefined,
) {
  assertCapability(config, "nginx-edge.manage");
  const domains = websiteSiteDomains(payload?.domains);
  const rootDomains = websiteRootDomains(payload?.rootDomains);
  const file = websiteSiteDomainsFile(config.nginxEdgeWebsiteDir);
  const previous = await optionalRead(file);
  if (
    parseWebsiteSiteDomainsState(previous).join("\n") === domains.join("\n") &&
    parseWebsiteRootDomainsState(previous).join("\n") === rootDomains.join("\n")
  ) {
    return {
      command: "website.edge.domains",
      domains: domains.length,
      rootDomains: rootDomains.length,
      changed: false,
    };
  }
  await Deno.mkdir(config.nginxEdgeWebsiteDir, { recursive: true });
  await writeAtomic(file, `${JSON.stringify({ domains, rootDomains }, null, 2)}\n`);
  let rendered: string[];
  try {
    rendered = await rerenderNginxEdgeDomains(config);
  } catch (error) {
    if (previous === null) await Deno.remove(file).catch(() => undefined);
    else await writeAtomic(file, previous);
    throw error;
  }
  const served = new Set(rendered);
  return {
    command: "website.edge.domains",
    domains: domains.length,
    rootDomains: rootDomains.length,
    changed: true,
    siteMode: domains.filter((domain) => served.has(domain)),
    websiteMode: rootDomains.filter((domain) => served.has(domain) && !domains.includes(domain)),
    // Domains without an edge vhost yet (certificate pending): they switch on activation.
    pending: [...domains, ...rootDomains].filter((domain) => !served.has(domain)),
  };
}

async function executeNginxEdgeJob(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
) {
  const command = String(
    job.commandType ?? job.payload?.command ?? job.payload?.["command"] ?? "",
  );
  const domain = normalizeDomain(payloadString(job.payload, "domain"));
  try {
    await refreshNginxEdgeWebapps(config);
    let result: Record<string, unknown>;
    if (command === "website.edge.domains") {
      result = await syncWebsiteSiteDomains(config, job.payload);
    } else if (command === "nginx.edge.domain.activate") {
      result = await activateNginxEdgeDomain(config, domain);
    } else if (command === "nginx.edge.domain.remove") {
      result = await removeNginxEdgeDomain(config, domain);
    } else if (command === "nginx.edge.domain.inspect") {
      result = await inspectNginxEdgeDomain(config, domain);
    } else if (command === "nginx.edge.config.test") {
      const test = await testNginxEdge(config);
      result = { command, exitCode: test.code, stdout: test.stdout };
    } else if (command === "nginx.edge.reload") {
      const reload = await reloadNginxEdge(config);
      result = { command, exitCode: reload.code, stdout: reload.stdout };
    } else {
      await failJob(
        config,
        job.jobUUID,
        agentUUID,
        agentToken,
        "NGINX_EDGE_COMMAND_NOT_IMPLEMENTED",
        `${command || "unknown"} is not implemented by this agent version.`,
        "nginx.edge",
      );
      return;
    }
    await jsonRequest(
      config,
      `/agent/jobs/${job.jobUUID}/complete`,
      agentToken,
      agentUUID,
      { jobType: "nginx.edge", result },
    );
    log("info", "Nginx edge job completed.", { jobUUID: job.jobUUID, result });
  } catch (error) {
    await failJob(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "NGINX_EDGE_COMMAND_FAILED",
      error instanceof Error ? error.message : String(error),
      "nginx.edge",
    );
  }
}

async function issueCertbotCertificate(
  config: AgentConfig,
  payload: Record<string, unknown>,
) {
  assertCapability(config, "certbot.manage");
  const domain = normalizeDomain(payloadString(payload, "domain"));
  assertSafeDomain(domain);
  const email = payloadString(payload, "email", config.certbotDefaultEmail);
  if (!email) throw new Error("Certificate email is required.");

  await activateNginxEdgeDomain(config, domain);
  const command = [
    shellQuote(config.certbotCommand),
    "certonly",
    "--webroot",
    "-w",
    shellQuote(config.nginxEdgeAcmeRoot),
    "-d",
    shellQuote(domain),
    "--email",
    shellQuote(email),
    "--agree-tos",
    "--non-interactive",
    "--keep-until-expiring",
  ].join(" ");
  const issue = await runConfiguredShell(
    command,
    Math.max(config.commandTimeoutMs, 180_000),
  );
  const activation = await activateNginxEdgeDomain(config, domain);
  return { ...activation, email, stdout: issue.stdout };
}

async function renewCertbotCertificates(config: AgentConfig) {
  assertCapability(config, "certbot.manage");
  const deployHook = `${config.nginxEdgeTestCommand} && ${config.nginxEdgeReloadCommand}`;
  const command = [
    shellQuote(config.certbotCommand),
    "renew",
    "--webroot",
    "-w",
    shellQuote(config.nginxEdgeAcmeRoot),
    "--deploy-hook",
    shellQuote(deployHook),
  ].join(" ");
  const result = await runConfiguredShell(
    command,
    Math.max(config.commandTimeoutMs, 180_000),
  );
  return { stdout: result.stdout, stderr: result.stderr };
}

async function inspectCertbotCertificate(
  config: AgentConfig,
  payload: Record<string, unknown>,
) {
  assertCapability(config, "certbot.manage");
  const domain = normalizeDomain(payloadString(payload, "domain"));
  assertSafeDomain(domain);
  return {
    domain,
    sslEnabled: await nginxEdgeHasCertificate(config, domain),
    livePath: `${config.nginxEdgeSslLiveDir.replace(/\/+$/, "")}/${domain}`,
    renewalPath: `${config.nginxEdgeSslRenewalDir.replace(/\/+$/, "")}/${domain}.conf`,
  };
}

// --- Website edge serving (storefront S1b) ---------------------------------------------------
const WEBSITE_ACME_DIR = "/var/lib/mnscloud/agent/website-acme";
const WEBAPPS_REPO_DIR = "/opt/mnscloud/mnscloud-webapps";
const WEBAPPS_ENV_FILE = "/etc/mnscloud/webapps/webapps.env";

async function agentApiRequest(
  config: AgentConfig,
  method: "GET" | "POST" | "DELETE",
  path: string,
  agentToken: string,
  agentUUID: string,
  body?: Record<string, unknown>,
) {
  return await withResponse(
    apiUrl(config, path),
    {
      method,
      headers: bearerHeaders(agentToken, agentUUID),
      ...(body ? { body: JSON.stringify(body) } : {}),
    },
    config.requestTimeoutMs,
    async (response) => {
      const payload = await readJson(response) as Record<string, unknown> | null;
      if (!response.ok) {
        const detail = typeof payload?.error === "string" ? `: ${payload.error.slice(0, 300)}` : "";
        throw new Error(`${path} returned HTTP ${response.status}${detail}`);
      }
      return (payload?.data ?? {}) as Record<string, unknown>;
    },
  );
}

/** True when every authoritative nameserver of the base answers the TXT value. */
async function websiteTxtVisible(base: string, name: string, value: string) {
  try {
    const nameservers = await Deno.resolveDns(base, "NS");
    if (!nameservers.length) return false;
    for (const nameserver of nameservers) {
      const addresses = await Deno.resolveDns(nameserver.replace(/\.$/, ""), "A").catch(() => []);
      if (!addresses.length) return false;
      const records = await Deno.resolveDns(name, "TXT", {
        nameServer: { ipAddr: addresses[0], port: 53 },
      })
        .catch(() => [] as string[][]);
      if (!records.some((chunks) => chunks.join("") === value)) return false;
    }
    return true;
  } catch {
    return false;
  }
}

async function websiteCertificateExpiry(config: AgentConfig, base: string) {
  const file = `${config.nginxEdgeSslLiveDir.replace(/\/+$/, "")}/${
    wildcardCertName(base)
  }/fullchain.pem`;
  if (!await fileExists(file)) return null;
  const result = await runLocalCommand(
    "openssl",
    ["x509", "-enddate", "-noout", "-in", file],
    15_000,
  );
  return result.code === 0 ? parseOpensslEndDate(result.stdout) : null;
}

/** Publishes one hook request and answers the hook with ok.<id> or err.<id>; never throws. */
async function answerWebsiteHookRequest(
  deps: Parameters<typeof publishWebsiteChallenge>[0],
  base: string,
  id: string,
  text: string,
  open: Map<string, string>,
) {
  try {
    const request = parseHookRequest(text, base);
    open.set(id, await publishWebsiteChallenge(deps, request.name, request.value));
    await writeAtomic(`${WEBSITE_ACME_DIR}/ok.${id}`, "ok\n");
  } catch (error) {
    await writeAtomic(`${WEBSITE_ACME_DIR}/err.${id}`, `${String(error).slice(0, 500)}\n`)
      .catch(() => undefined);
  }
}

/**
 * Runs certbot DNS-01 for `*.<base>`; while it runs, answers the hook requests (publish through the
 * API, wait for the authoritative TXT) and releases each challenge on cleanup or at the end.
 */
async function issueWebsiteWildcard(
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
  base: string,
  email: string,
) {
  await Deno.mkdir(WEBSITE_ACME_DIR, { recursive: true, mode: 0o700 });
  for await (const entry of Deno.readDir(WEBSITE_ACME_DIR)) {
    if (entry.name !== "hook.sh") {
      await Deno.remove(`${WEBSITE_ACME_DIR}/${entry.name}`).catch(() => undefined);
    }
  }
  const hook = `${WEBSITE_ACME_DIR}/hook.sh`;
  await writeAtomic(hook, websiteAcmeHookScript());
  await Deno.chmod(hook, 0o700);
  const api = {
    create: async (name: string, value: string) => {
      const data = await agentApiRequest(
        config,
        "POST",
        "/agent/website/acme-challenges",
        agentToken,
        agentUUID,
        {
          name,
          value,
        },
      );
      return { challengeUUID: String(data.challengeUUID), state: String(data.state) };
    },
    get: async (challengeUUID: string) => {
      const data = await agentApiRequest(
        config,
        "GET",
        `/agent/website/acme-challenges/${challengeUUID}`,
        agentToken,
        agentUUID,
      );
      return { state: String(data.state), errorCode: data.errorCode };
    },
    release: async (challengeUUID: string) => {
      await agentApiRequest(
        config,
        "DELETE",
        `/agent/website/acme-challenges/${challengeUUID}`,
        agentToken,
        agentUUID,
      );
    },
  };
  const deps = {
    api,
    txtVisible: (name: string, value: string) => websiteTxtVisible(base, name, value),
    sleep: (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)),
    now: () => Date.now(),
  };
  const open = new Map<string, string>(); // hook id -> challenge UUID
  const handling = new Set<string>();
  const releaseAll = async () => {
    for (const [id, challengeUUID] of open) {
      await api.release(challengeUUID).catch((error) =>
        log("warn", "Website ACME release failed.", String(error))
      );
      open.delete(id);
    }
  };
  let done = false;
  const certbot = runLocalCommand(
    config.certbotCommand,
    certbotWildcardArgs({ base, hook, email }),
    1_800_000,
  ).finally(() => {
    done = true;
  });
  try {
    while (!done) {
      for await (const entry of Deno.readDir(WEBSITE_ACME_DIR)) {
        const [kind, id] = entry.name.split(".");
        if (!id || entry.name.endsWith(".tmp") || handling.has(entry.name)) continue;
        const path = `${WEBSITE_ACME_DIR}/${entry.name}`;
        if (kind === "req") {
          handling.add(entry.name);
          const text = await Deno.readTextFile(path);
          await Deno.remove(path).catch(() => undefined);
          // Answered in the background: certbot waits on the hook while other files keep flowing.
          void answerWebsiteHookRequest(deps, base, id, text, open).finally(() =>
            handling.delete(entry.name)
          );
        } else if (kind === "cleanup") {
          await Deno.remove(path).catch(() => undefined);
          const challengeUUID = open.get(id);
          if (challengeUUID) {
            open.delete(id);
            await api.release(challengeUUID).catch((error) =>
              log("warn", "Website ACME release failed.", String(error))
            );
          }
        }
      }
      await deps.sleep(1000);
    }
    const result = await certbot;
    if (result.code !== 0) {
      throw new Error(diagnosticExcerpt(result.stderr || result.stdout || "certbot failed", 2000));
    }
  } finally {
    await releaseAll();
  }
}

/** The website wildcard vhost of `base` with the current template. */
function renderWebsiteEdgeFor(config: AgentConfig, base: string, sslEnabled: boolean) {
  return renderWebsiteEdgeConfig({
    base,
    sslEnabled,
    acmeRoot: config.nginxEdgeAcmeRoot,
    apiUpstream: config.nginxEdgeApiUpstream,
    webappsUpstream: config.nginxEdgeWebappsUpstream,
    certificateDir: `${config.nginxEdgeSslLiveDir.replace(/\/+$/, "")}/${wildcardCertName(base)}`,
    securityHeaders: frontendSecurityHeaders("    ", "site", siteCspVariable(`w_${base}`)),
    siteCspMap: siteCspMap(siteCspVariable(`w_${base}`)),
    // The site server of webapps also serves the sub-path clients: keep their own headers.
    appLocations: renderNginxEdgeWebappsLocations({ ...config, nginxEdgeWebappsEnabled: true }),
    publicApiRateLimit: nginxEdgeDefinesApiZone(config),
  });
}

async function activateWebsiteEdge(config: AgentConfig, base: string, sslEnabled: boolean) {
  const path = websiteEdgeConfigFile(config.nginxEdgeWebsiteDir, base);
  await Deno.mkdir(config.nginxEdgeWebsiteDir, { recursive: true });
  await Deno.mkdir(config.nginxEdgeAcmeRoot, { recursive: true });
  const previous = await fileExists(path) ? await Deno.readTextFile(path) : null;
  const rendered = renderWebsiteEdgeFor(config, base, sslEnabled);
  if (previous === rendered) return { path, changed: false };
  await writeAtomic(path, rendered);
  try {
    await testNginxEdge(config);
  } catch (error) {
    if (previous === null) await Deno.remove(path).catch(() => undefined);
    else await writeAtomic(path, previous);
    throw error;
  }
  await reloadNginxEdge(config);
  return { path, changed: true };
}

/** website.edge.ensure: wildcard certificate (issue or renew within 30 days) + edge server, reported. */
async function ensureWebsiteEdge(
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
  payload: Record<string, unknown>,
) {
  assertCapability(config, "certbot.manage");
  assertCapability(config, "nginx-edge.manage");
  const base = websiteBase(payloadString(payload, "base"));
  const email = payloadString(payload, "email", config.certbotDefaultEmail);
  const report = (status: string, expiresAt: Date | null, error?: string) =>
    jsonRequest(config, "/agent/website/edge-certificates", agentToken, agentUUID, {
      base,
      status,
      expiresAt: expiresAt?.toISOString() ?? null,
      error: error ?? null,
    }).catch((reportError) =>
      log("warn", "Website edge certificate report failed.", String(reportError))
    );
  try {
    let expiresAt = await websiteCertificateExpiry(config, base);
    // Port 80 first: ACME and, until the certificate exists, the sites over HTTP.
    await activateWebsiteEdge(config, base, expiresAt !== null);
    let issued = false;
    if (needsWildcardRenewal(expiresAt)) {
      await issueWebsiteWildcard(config, agentUUID, agentToken, base, email);
      expiresAt = await websiteCertificateExpiry(config, base);
      if (!expiresAt) throw new Error(`certbot finished without ${wildcardCertName(base)}`);
      issued = true;
    }
    const edge = await activateWebsiteEdge(config, base, true);
    // A renewed certificate under the same path needs a reload even when the config is unchanged.
    if (issued && !edge.changed) await reloadNginxEdge(config);
    await report("issued", expiresAt);
    return { base, issued, expiresAt: expiresAt?.toISOString() ?? null, path: edge.path };
  } catch (error) {
    await report(
      "failed",
      null,
      String(error instanceof Error ? error.message : error).slice(0, 500),
    );
    throw error;
  }
}

/** Streams an https artifact to disk with a size cap, the API bearer only for the API's own origin. */
async function downloadWebsiteSnapshot(
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
  url: string,
  target: string,
) {
  const sameApi = new URL(url).origin === new URL(config.apiBase).origin;
  await withResponse(
    url,
    { headers: sameApi ? bearerHeaders(agentToken, agentUUID) : {} },
    300_000,
    async (response) => {
      if (!response.ok || !response.body) {
        throw new Error(`Website snapshot download returned HTTP ${response.status}`);
      }
      const file = await Deno.open(target, {
        write: true,
        create: true,
        truncate: true,
        mode: 0o600,
      });
      let total = 0;
      try {
        for await (const chunk of response.body) {
          total += chunk.byteLength;
          if (total > WEBSITE_SITE_MAX_ARCHIVE_BYTES) {
            throw new Error("Website snapshot exceeds 100 MB");
          }
          let written = 0;
          while (written < chunk.byteLength) written += await file.write(chunk.subarray(written));
        }
      } finally {
        file.close();
      }
    },
  );
}

async function executeWebsiteSiteJob(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
) {
  const command = String(job.commandType ?? job.payload?.command ?? "");
  let workDir: string | null = null;
  try {
    assertCapability(config, WEBSITE_SITE_CAPABILITY);
    const site = websiteSiteCommand(command, job.payload ?? {}, (path) => apiUrl(config, path));
    const script = `${WEBAPPS_REPO_DIR}/scripts/${site.script}`;
    if (!await isExecutableFile(script)) {
      throw new Error(`${site.script} is missing; update mnscloud-webapps first`);
    }
    const args = [script, "--env", WEBAPPS_ENV_FILE, ...site.args];
    if (site.artifactUrl && site.sha256) {
      workDir = await Deno.makeTempDir({ prefix: "mnscloud-website-" });
      const archive = `${workDir}/site.tar.gz`;
      await downloadWebsiteSnapshot(config, agentUUID, agentToken, site.artifactUrl, archive);
      const actual = await sha256Hex(await Deno.readFile(archive));
      if (actual !== site.sha256) {
        throw new Error(`Website snapshot checksum mismatch: got ${actual}`);
      }
      args.push("--archive", archive);
    }
    const result = await runLocalCommand("bash", args, 600_000);
    if (result.code !== 0) {
      throw new Error(
        diagnosticExcerpt(result.stderr || result.stdout || `${site.script} failed`, 2000),
      );
    }
    await jsonRequest(config, `/agent/jobs/${job.jobUUID}/complete`, agentToken, agentUUID, {
      jobType: "website.site",
      result: { command, output: diagnosticExcerpt(result.stdout, 2000) },
    });
  } catch (error) {
    await failJob(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      command === "remove" ? "WEBSITE_SITE_REMOVE_FAILED" : "WEBSITE_SITE_INSTALL_FAILED",
      String(error instanceof Error ? error.message : error).slice(0, 500),
      "website.site",
    );
  } finally {
    if (workDir) await Deno.remove(workDir, { recursive: true }).catch(() => undefined);
  }
}

async function executeCertbotJob(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
) {
  const command = String(
    job.commandType ?? job.payload?.command ?? job.payload?.["command"] ?? "",
  );
  try {
    let result: Record<string, unknown>;
    if (command === "certbot.certificate.issue") {
      result = await issueCertbotCertificate(config, job.payload ?? {});
    } else if (command === "certbot.certificates.renew") {
      result = await renewCertbotCertificates(config);
    } else if (command === "certbot.certificate.inspect") {
      result = await inspectCertbotCertificate(config, job.payload ?? {});
    } else if (command === "website.edge.ensure") {
      result = await ensureWebsiteEdge(config, agentUUID, agentToken, job.payload ?? {});
    } else {
      await failJob(
        config,
        job.jobUUID,
        agentUUID,
        agentToken,
        "CERTBOT_COMMAND_NOT_IMPLEMENTED",
        `${command || "unknown"} is not implemented by this agent version.`,
        "certbot",
      );
      return;
    }
    await jsonRequest(
      config,
      `/agent/jobs/${job.jobUUID}/complete`,
      agentToken,
      agentUUID,
      { jobType: "certbot", result },
    );
    log("info", "Certbot job completed.", { jobUUID: job.jobUUID, result });
  } catch (error) {
    await failJob(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "CERTBOT_COMMAND_FAILED",
      error instanceof Error ? error.message : String(error),
      "certbot",
    );
  }
}

async function executeWebRtcEdgeJob(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
) {
  const command = String(
    job.commandType ?? job.payload?.command ?? job.payload?.["command"] ?? "",
  );
  try {
    assertCapability(config, "realtime.webrtc.manage");
    if (command !== "realtime.webrtc.sync") {
      await failJob(
        config,
        job.jobUUID,
        agentUUID,
        agentToken,
        "WEBRTC_EDGE_COMMAND_NOT_IMPLEMENTED",
        `${command || "unknown"} is not implemented by this agent version.`,
        "realtime.webrtc.edge",
      );
      return;
    }
    const result = await runConfiguredShell(
      config.webrtcEdgeSyncCommand,
      Math.max(config.commandTimeoutMs, 180_000),
    );
    await jsonRequest(
      config,
      `/agent/jobs/${job.jobUUID}/complete`,
      agentToken,
      agentUUID,
      {
        jobType: "realtime.webrtc.edge",
        result: {
          command,
          stdout: result.stdout,
          stderr: result.stderr,
          serverUUID: payloadString(job.payload, "serverUUID"),
          domainUUID: payloadString(job.payload, "domainUUID"),
          domain: payloadString(job.payload, "domain"),
        },
      },
    );
    log("info", "WebRTC edge job completed.", { jobUUID: job.jobUUID });
  } catch (error) {
    await failJob(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "WEBRTC_EDGE_COMMAND_FAILED",
      error instanceof Error ? error.message : String(error),
      "realtime.webrtc.edge",
    );
  }
}

function assertSafeRuntimeUpdateRef(ref: string) {
  if (!/^v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$/.test(ref)) {
    throw new Error(`Invalid runtime update ref: ${ref || "empty"}`);
  }
}

/**
 * Module runtimes that follow the plain convention: checkout `/opt/mnscloud/mnscloud-<name>`,
 * converge with `scripts/update-<name>.sh` and private environment `/etc/mnscloud/<name>.env`.
 * New modules are added here instead of repeating the capability, version and update entries.
 */
const CONVENTIONAL_MODULE_RUNTIMES = ["dns", "access-gateway", "isp-edge"] as const;
const MODULE_RUNTIME_LABELS: Record<(typeof CONVENTIONAL_MODULE_RUNTIMES)[number], string> = {
  dns: "DNS",
  "access-gateway": "Access Gateway",
  "isp-edge": "ISP Edge",
};

function moduleRuntimeDir(name: string) {
  return `/opt/mnscloud/mnscloud-${name}`;
}

/**
 * Private runtime repositories whose release reaches the host as a git bundle kept by the API (FA5):
 * hosts have no GitHub credential. Without a package (older API) the update falls back to origin.
 */
const RUNTIME_PACKAGE_PRODUCTS = new Set(["mnscloud-dns", "mnscloud-isp-edge"]);
const RUNTIME_PACKAGE_MAX_BYTES = 100 * 1024 * 1024;

/**
 * Downloads the package of `product` `version` with this Agent's identity, checks its SHA-256 against
 * the API header and returns the bundle path, or null when there is none (caller uses origin).
 */
async function downloadRuntimePackage(
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
  product: string,
  version: string,
): Promise<string | null> {
  if (!RUNTIME_PACKAGE_PRODUCTS.has(product) || !/^\d+\.\d+\.\d+$/.test(version)) return null;
  const url = apiUrl(config, `/agent/runtime/packages/${product}/${version}`);
  if (new URL(url).protocol !== "https:" && !url.startsWith("http://127.0.0.1")) return null;
  const dir = "/var/lib/mnscloud/agent/runtime-packages";
  await Deno.mkdir(dir, { recursive: true, mode: 0o700 });
  const target = `${dir}/${product}-${version}.bundle`;
  // Bundles are transport only (removed after each update): drop leftovers of older versions.
  try {
    for await (const entry of Deno.readDir(dir)) {
      if (entry.isFile && entry.name.startsWith(`${product}-`) && entry.name.endsWith(".bundle")) {
        await Deno.remove(`${dir}/${entry.name}`).catch(() => undefined);
      }
    }
  } catch { /* Cleanup only; the download below decides the outcome. */ }
  let expected = "";
  try {
    await withResponse(
      url,
      { headers: bearerHeaders(agentToken, agentUUID) },
      300_000,
      async (response) => {
        if (!response.ok || !response.body) {
          throw new Error(`Runtime package download returned HTTP ${response.status}`);
        }
        expected = (response.headers.get("x-content-sha256") ?? "").trim().toLowerCase();
        const file = await Deno.open(target, {
          write: true,
          create: true,
          truncate: true,
          mode: 0o600,
        });
        let total = 0;
        try {
          for await (const chunk of response.body) {
            total += chunk.byteLength;
            if (total > RUNTIME_PACKAGE_MAX_BYTES) {
              throw new Error("Runtime package exceeds 100 MB");
            }
            let written = 0;
            while (written < chunk.byteLength) written += await file.write(chunk.subarray(written));
          }
        } finally {
          file.close();
        }
      },
    );
    const digest = new Uint8Array(
      await crypto.subtle.digest("SHA-256", await Deno.readFile(target)),
    );
    const actual = [...digest].map((byte) => byte.toString(16).padStart(2, "0")).join("");
    if (!/^[0-9a-f]{64}$/.test(expected) || actual !== expected) {
      throw new Error("Runtime package digest mismatch");
    }
    return target;
  } catch (error) {
    await Deno.remove(target).catch(() => undefined);
    console.warn(
      `[runtime.update] ${product} ${version} package unavailable, using origin: ${
        error instanceof Error ? error.message : error
      }`,
    );
    return null;
  }
}

/** Update target of a conventional module runtime after checking out the approved release. */
function checkoutRuntimeTarget(name: (typeof CONVENTIONAL_MODULE_RUNTIMES)[number]) {
  return {
    label: MODULE_RUNTIME_LABELS[name],
    capability: `mnscloud.${name}.update`,
    repoDir: moduleRuntimeDir(name),
    command: (targetRef: string, _job?: LeaseJob, bundlePath?: string | null) => [
      "bash",
      "-lc",
      [
        // A private release comes as the API's git bundle (FA5); otherwise from origin.
        bundlePath
          // The bundle holds only the release tag (no HEAD): fetch its tags explicitly.
          ? `git fetch ${shellQuote(bundlePath)} ${shellQuote("+refs/tags/*:refs/tags/*")}`
          : "git fetch --tags --prune origin",
        `git checkout ${shellQuote(targetRef)}`,
        `bash scripts/update-${name}.sh --env /etc/mnscloud/${name}.env`,
      ].join(" && "),
    ],
  };
}

function runtimeUpdateTarget(product: string) {
  return runtimeUpdateTargets()[product] ?? null;
}

function runtimeUpdateTargets() {
  const targets: Record<
    string,
    {
      label: string;
      capability: string;
      repoDir?: string;
      command?: (targetRef: string, job: LeaseJob, bundlePath?: string | null) => string[];
    }
  > = {
    "mnscloud-agent": {
      label: "Agent",
      capability: "mnscloud.agent.update",
    },
    "mnscloud-api": {
      label: "API",
      capability: "mnscloud.api.update",
      repoDir: "/opt/mnscloud/mnscloud-api",
      command: (targetRef) => [
        "bash",
        "scripts/update-api.sh",
        "--ref",
        targetRef,
        "--env",
        "/etc/mnscloud/api.env",
      ],
    },
    "mnscloud-app": {
      label: "App",
      capability: "mnscloud.app.update",
      repoDir: "/opt/mnscloud/mnscloud-app",
      command: (targetRef, job) => {
        const artifactUrl = String(
          job.targetArtifactUrl ?? job.payload?.targetArtifactUrl ?? "",
        );
        const artifactSha256 = String(
          job.targetArtifactSha256 ?? job.payload?.targetArtifactSha256 ?? "",
        );
        const artifactName = String(
          job.targetArtifactName ?? job.payload?.targetArtifactName ?? "",
        );
        const updateArgs = [
          "--ref",
          targetRef,
          "--artifact-url",
          artifactUrl,
          "--artifact-sha256",
          artifactSha256,
        ];
        if (artifactName) updateArgs.push("--artifact-name", artifactName);
        // Fetch only the target tag (older App release tags carry a browser tarball each:
        // fetching every tag filled the host disk), then run the TARGET's updater so a fixed
        // release always heals a broken one. The running commit goes along for its rollback.
        const tagRef = `+refs/tags/${targetRef}:refs/tags/${targetRef}`;
        const command = [
          `MNSCLOUD_APP_PREVIOUS_COMMIT="$(git rev-parse HEAD)"`,
          `git fetch --no-tags origin ${shellQuote(tagRef)}`,
          `git checkout ${shellQuote(targetRef)}`,
          `MNSCLOUD_APP_PREVIOUS_COMMIT="$MNSCLOUD_APP_PREVIOUS_COMMIT" bash scripts/update-nginx-runtime.sh ${
            updateArgs.map(shellQuote).join(" ")
          }`,
        ].join(" && ");
        return ["bash", "-lc", command];
      },
    },
    "mnscloud-kamailio-softswitch": {
      label: "Kamailio Softswitch",
      capability: "mnscloud.kamailio-softswitch.update",
      repoDir: "/opt/mnscloud/mnscloud-kamailio-softswitch",
      command: (targetRef) => ["bash", "scripts/update-kamailio-softswitch.sh", "--ref", targetRef],
    },
    "mnscloud-nginx": {
      label: "Nginx Edge",
      capability: "mnscloud.nginx.update",
      repoDir: "/opt/mnscloud/mnscloud-nginx",
      command: (targetRef) => [
        "bash",
        "-lc",
        `git fetch --tags --prune origin && git checkout ${
          shellQuote(targetRef)
        } && MNSCLOUD_SKIP_REPO_SYNC=1 bash scripts/update-nginx.sh --env /etc/mnscloud/nginx.env`,
      ],
    },
    "mnscloud-rabbitmq": {
      label: "RabbitMQ",
      capability: "mnscloud.rabbitmq.update",
      repoDir: "/opt/mnscloud/mnscloud-rabbitmq",
      command: (targetRef) => [
        "bash",
        "-lc",
        `git fetch --tags --prune origin && git checkout ${
          shellQuote(targetRef)
        } && MNSCLOUD_SKIP_REPO_SYNC=1 bash scripts/update-rabbitmq.sh --env /etc/mnscloud/rabbitmq.env`,
      ],
    },
    "mnscloud-workers": {
      label: "Workers",
      capability: "mnscloud.workers.update",
      repoDir: "/opt/mnscloud/mnscloud-workers",
      command: (targetRef) => [
        "bash",
        "-lc",
        `git fetch --tags --prune origin && git checkout ${
          shellQuote(targetRef)
        } && MNSCLOUD_SKIP_REPO_SYNC=1 bash scripts/update-workers.sh --env /etc/mnscloud/workers.env`,
      ],
    },
    "mnscloud-authentication": {
      label: "Authentication",
      capability: "mnscloud.authentication.update",
      repoDir: "/opt/mnscloud/mnscloud-authentication",
      command: (targetRef) => [
        "bash",
        "-lc",
        `git fetch --tags --prune origin && git checkout ${
          shellQuote(targetRef)
        } && MNSCLOUD_SKIP_REPO_SYNC=1 bash scripts/update-authentication.sh --env /etc/mnscloud/authentication.env`,
      ],
    },
    "mnscloud-logs": {
      label: "Logs",
      capability: "mnscloud.logs.update",
      repoDir: "/opt/mnscloud/mnscloud-logs",
      command: (targetRef) => [
        "bash",
        "-lc",
        `git fetch --tags --prune origin && git checkout ${
          shellQuote(targetRef)
        } && bash scripts/update-logs.sh --env /etc/mnscloud/logs.env`,
      ],
    },
    ...Object.fromEntries(
      CONVENTIONAL_MODULE_RUNTIMES.map((name) => [`mnscloud-${name}`, checkoutRuntimeTarget(name)]),
    ),
    "mnscloud-freeswitch": {
      label: "FreeSWITCH PABX",
      capability: "mnscloud.freeswitch.update",
      repoDir: "/opt/mnscloud/mnscloud-freeswitch",
      command: (targetRef) => ["bash", "scripts/update-freeswitch.sh", "--ref", targetRef],
    },
    "mnscloud-asterisk": {
      label: "Asterisk PABX",
      capability: "mnscloud.asterisk.update",
      repoDir: "/opt/mnscloud/mnscloud-asterisk",
      command: (targetRef) => ["bash", "scripts/update-asterisk.sh", "--ref", targetRef],
    },
    "mnscloud-opensips-sbc": {
      label: "OpenSIPS SBC",
      capability: "mnscloud.opensips-sbc.update",
      repoDir: "/opt/mnscloud/mnscloud-opensips-sbc",
      command: (targetRef) => ["bash", "scripts/update-opensips-sbc.sh", "--ref", targetRef],
    },
    "mnscloud-kamailio-webrtc": {
      label: "Kamailio WebRTC Edge",
      capability: "mnscloud.kamailio-webrtc.update",
      repoDir: "/opt/mnscloud/mnscloud-kamailio-webrtc",
      command: (targetRef) => [
        "bash",
        "-lc",
        `git fetch --tags --prune origin && git checkout ${
          shellQuote(targetRef)
        } && bash scripts/update-kamailio-webrtc.sh`,
      ],
    },
    "mnscloud-turn": {
      label: "TURN Edge",
      capability: "mnscloud.turn.update",
      repoDir: "/opt/mnscloud/mnscloud-turn",
      command: (targetRef) => [
        "bash",
        "-lc",
        `git fetch --tags --prune origin && git checkout ${
          shellQuote(targetRef)
        } && bash scripts/update-turn.sh`,
      ],
    },
    "mnscloud-media": {
      label: "Media Relay",
      capability: "mnscloud.media.update",
      repoDir: "/opt/mnscloud/mnscloud-media",
      command: (targetRef) => [
        "bash",
        "-lc",
        `git fetch --tags --prune origin && git checkout ${
          shellQuote(targetRef)
        } && bash scripts/update-media.sh`,
      ],
    },
    "mnscloud-webapps": {
      label: "Webapps Runtime",
      capability: "mnscloud.webapps.update",
      repoDir: "/opt/mnscloud/mnscloud-webapps",
      command: (targetRef, job) => [
        "bash",
        "-lc",
        `git fetch --tags --prune origin && git checkout ${shellQuote(targetRef)} && ${
          webappsUpdateScript(job.payload)
        }`,
      ],
    },
    "mnscloud-openvault": {
      label: "OpenVault",
      capability: "mnscloud.openvault.update",
      repoDir: "/opt/mnscloud/mnscloud-openvault",
      command: (targetRef) => [
        "bash",
        "-lc",
        `git fetch --tags --prune origin && git checkout ${
          shellQuote(targetRef)
        } && bash scripts/update-openvault.sh --ref ${
          shellQuote(targetRef)
        } --env /etc/mnscloud/openvault.env`,
      ],
    },
  };
  return targets;
}

async function scheduleLinuxAgentUpdate(
  config: AgentConfig,
  jobUUID: string,
  targetRef: string,
) {
  const unit = `mnscloud-agent-update-${jobUUID.replace(/[^a-zA-Z0-9_-]/g, "-")}`;
  const command = [
    "sleep 2",
    `cd ${shellQuote(config.updateRepoDir)}`,
    `bash scripts/update-agent.sh --ref ${shellQuote(targetRef)}`,
  ].join(" && ");
  return await runLocalCommand("systemd-run", [
    "--unit",
    unit,
    "--collect",
    "--property",
    "After=network-online.target",
    "/bin/bash",
    "-lc",
    command,
  ], Math.max(config.commandTimeoutMs, 15_000));
}

async function scheduleMacosAgentUpdate(config: AgentConfig, targetRef: string) {
  const path = "/var/lib/mnscloud/agent/agent-update.plist";
  await Deno.writeTextFile(path, macosUpdatePlist(config.updateRepoDir, targetRef), {
    mode: 0o644,
  });
  // A previous update job stays loaded after it ran: remove it before loading the new one.
  await runLocalCommand("/bin/launchctl", ["bootout", `system/${MACOS_UPDATE_LABEL}`], 15_000);
  return await runLocalCommand(
    "/bin/launchctl",
    ["bootstrap", "system", path],
    Math.max(config.commandTimeoutMs, 15_000),
  );
}

async function scheduleWindowsAgentUpdate(
  _config: AgentConfig,
  targetRef: string,
  jobUUID: string,
) {
  const updatesDir = `${PROGRAM_DATA}\\MNSCloud\\Agent\\updates`;
  await downloadWindowsUpdate(targetRef, updatesDir, {
    privileged: (_id: string, params: Record<string, unknown>, timeout: number) =>
      runWindowsUpdateApply(params, timeout),
    jobUUID,
  });
  const state = await waitForWindowsUpdateOutcome(
    targetRef.replace(/^v/, ""),
    11 * 60 * 1000,
    runWindowsUpdateStateRead,
  );
  if (state && "stateReaderError" in state) {
    const message =
      `Windows update state could not be read before timeout: ${state.stateReaderError}`;
    log("warn", message, { jobUUID });
    return { code: 0, stdout: "", stderr: message, deferred: true, stateReaderError: true };
  }
  if (!state) {
    return { code: 0, stdout: "", stderr: "", deferred: true };
  }
  if (state.failed || state.rollback) {
    const reason = state.reasonCode ?? "windows-update-failed";
    const details = state.failureReasons?.join(", ");
    const detail = state.reasonDetail ? ` (${state.reasonDetail})` : "";
    return {
      code: 1,
      stdout: "",
      stderr: `${reason}: ${details ?? "windows update failed"}${detail}`,
      windowsUpdateState: state,
    };
  }
  return { code: 0, stdout: "Windows MSI update completed and health was verified.", stderr: "" };
}

async function executeRuntimeUpdateJob(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
) {
  const product = String(
    job.product ?? job.payload?.product ?? "mnscloud-agent",
  );
  const target = runtimeUpdateTarget(product);
  const targetRef = String(job.targetRef ?? job.payload?.targetRef ?? "");
  const targetVersion = String(
    job.targetVersion ?? job.payload?.targetVersion ?? "",
  );
  try {
    if (!target) {
      throw new Error(`Unsupported runtime update product: ${product}.`);
    }
    if (!config.capabilities[target.capability]) {
      throw new Error(`Agent capability is disabled: ${target.capability}.`);
    }
    assertSafeRuntimeUpdateRef(targetRef);
    if (targetVersion && targetRef !== `v${targetVersion}`) {
      throw new Error("Runtime update target version/ref mismatch.");
    }
    if (IS_WINDOWS && product === "mnscloud-agent") {
      let updateState: string;
      try {
        updateState = await readWindowsUpdateState();
      } catch {
        return;
      }
      const reLeaseAction = windowsUpdateReLeaseAction(updateState, job.jobUUID);
      if (reLeaseAction === "pending") {
        log("info", "Windows update was re-leased while still pending; leaving it in progress.", {
          jobUUID: job.jobUUID,
        });
        return;
      }
      if (reLeaseAction === "terminal") {
        await reportWindowsUpdateOutcome(config, agentUUID, agentToken);
        return;
      }
    }
    await reportJobProgress(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      product === "mnscloud-agent" ? "scheduling" : "running",
      product === "mnscloud-agent" ? 40 : 20,
      `${target.label} update to ${targetRef} started.`,
      { jobType: "runtime.update", product, targetRef, targetVersion },
    );

    let scheduled = false;
    let result: { code: number; stdout: string; stderr: string };
    let diskCheck: Awaited<ReturnType<typeof ensureDiskForUpdate>> | null = null;
    let housekeeping: HousekeepingReport | null = null;
    // Declared before the branch that calls it (a const arrow is not hoisted).
    const runProductUpdateCommand = async (
      bundlePath: string | null,
      repoDir: string,
      updateCommand: NonNullable<NonNullable<typeof target>["command"]>,
    ) => {
      const command = [
        `export MNSCLOUD_RUNTIME_UPDATE_IN_PROGRESS=1`,
        `export MNSCLOUD_RUNTIME_UPDATE_JOB_UUID=${shellQuote(job.jobUUID)}`,
        `export MNSCLOUD_RUNTIME_UPDATE_PRODUCT=${shellQuote(product)}`,
        `cd ${shellQuote(repoDir)}`,
        updateCommand(targetRef, job, bundlePath).map(shellQuote).join(" "),
      ].join(" && ");
      return await runLocalCommand(
        "/bin/bash",
        ["-lc", command],
        Math.max(config.commandTimeoutMs, 3_600_000),
      );
    };
    if (product === "mnscloud-agent") {
      scheduled = true;
      if (IS_WINDOWS) result = await scheduleWindowsAgentUpdate(config, targetRef, job.jobUUID);
      else if (IS_MACOS) result = await scheduleMacosAgentUpdate(config, targetRef);
      else result = await scheduleLinuxAgentUpdate(config, job.jobUUID, targetRef);
    } else {
      if (IS_WINDOWS || IS_MACOS) {
        throw new Error(
          `${target.label} runtime update is supported on Linux agents only.`,
        );
      }
      if (!target.repoDir || !target.command) {
        throw new Error(
          `${target.label} runtime update command is not configured.`,
        );
      }
      const repoDir = target.repoDir;
      const updateCommand = target.command;
      let heartbeatCount = 0;
      const timeoutMs = Math.max(config.commandTimeoutMs, 3_600_000);
      // Progress covers the lock wait, the disk check, housekeeping and the updater.
      const outcome = await withProgressHeartbeat(
        productLocks.run(product, async () => {
          // Refuse before touching anything when the disk cannot hold the update.
          diskCheck = await ensureDiskForUpdate(product, repoDir, {
            run: runLocalCommand,
            exists: pathExists,
          });
          if (!diskCheck.ok) return null;
          const bundlePath = await downloadRuntimePackage(
            config,
            agentUUID,
            agentToken,
            product,
            targetVersion || targetRef.replace(/^v/, ""),
          );
          try {
            const updated = await runProductUpdateCommand(
              bundlePath,
              repoDir,
              updateCommand,
            );
            if (updated.code === 0) {
              housekeeping = await runHousekeeping(product, repoDir, {
                run: runLocalCommand,
                exists: pathExists,
              });
            }
            return updated;
          } finally {
            // The package is only the transport of this update; the checkout keeps the release.
            if (bundlePath) await Deno.remove(bundlePath).catch(() => undefined);
          }
        }),
        () =>
          reportJobProgress(
            config,
            job.jobUUID,
            agentUUID,
            agentToken,
            "running",
            40,
            `${target.label} update to ${targetRef} is still running.`,
            {
              jobType: "runtime.update",
              product,
              targetRef,
              targetVersion,
              heartbeat: ++heartbeatCount,
            },
          ),
        Math.min(Math.max(Math.floor(timeoutMs / 12), 120_000), 300_000),
      );
      if (!outcome) {
        await failJob(
          config,
          job.jobUUID,
          agentUUID,
          agentToken,
          "INSUFFICIENT_DISK",
          insufficientDiskMessage(target.label, diskCheck!),
          "runtime.update",
        );
        return;
      }
      result = outcome;
    }

    if ("deferred" in result && result.deferred) {
      log("info", "Windows update outcome deferred to the next Agent start.", {
        jobUUID: job.jobUUID,
        targetRef,
      });
      return;
    }
    if ("windowsUpdateState" in result && result.windowsUpdateState) {
      const reported = await reportWindowsUpdateOutcome(config, agentUUID, agentToken);
      if (!reported) throw new Error(result.stderr || "Windows update failed.");
      return;
    }
    if (result.code !== 0) {
      const stdout = diagnosticOutput(result.stdout);
      const stderr = diagnosticOutput(result.stderr);
      const message = [
        `${target.label} updater exited with code ${result.code}.`,
        stdout ? `stdout:\n${stdout}` : "",
        stderr ? `stderr:\n${stderr}` : "",
        `Guidance: review the failing step above, correct the local prerequisite, then retry the same version.`,
      ].filter(Boolean).join("\n");
      log("warn", "Runtime update failed.", {
        jobUUID: job.jobUUID,
        product,
        targetRef,
        error: message,
      });
      await failJob(
        config,
        job.jobUUID,
        agentUUID,
        agentToken,
        "RUNTIME_UPDATE_FAILED",
        message,
        "runtime.update",
      );
      return;
    }

    runtimeVersionCache = null;
    const installedRuntime = product !== "mnscloud-agent" && target.repoDir
      ? await runtimeVersionReport(
        product,
        target.capability,
        target.repoDir,
        config,
      )
      : null;

    await jsonRequest(
      config,
      `/agent/jobs/${job.jobUUID}/complete`,
      agentToken,
      agentUUID,
      {
        jobType: "runtime.update",
        result: {
          product,
          targetRef,
          targetVersion,
          targetBuildRef: job.targetBuildRef ?? null,
          installedRuntime,
          scheduled,
          diskCheck,
          housekeeping,
          stdout: result.stdout,
          stderr: result.stderr,
        },
      },
    );
    if (product !== "mnscloud-agent") {
      await heartbeat(config, agentUUID, agentToken);
    }
    log("info", scheduled ? "Runtime update scheduled." : "Runtime update completed.", {
      jobUUID: job.jobUUID,
      product,
      targetRef,
      scheduled,
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    const version = targetVersion || targetRef.replace(/^v/, "") || "unknown";
    if (product === "mnscloud-agent" && IS_WINDOWS) {
      log("warn", "Windows update apply failed.", {
        jobUUID: job.jobUUID,
        version,
        reason: message,
      });
    }
    log("warn", "Runtime update failed.", {
      jobUUID: job.jobUUID,
      product,
      targetRef,
      error: message,
    });
    await failJob(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "RUNTIME_UPDATE_FAILED",
      message,
      "runtime.update",
    );
  }
}

async function commandAvailable(command: string, timeoutMs = WINDOWS_POWERSHELL_STATUS_TIMEOUT_MS) {
  if (IS_WINDOWS) {
    const result = await runPowerShell(
      `($cmd = Get-Command ${
        powerShellQuote(command)
      } -ErrorAction SilentlyContinue) | ForEach-Object { $_.Source }`,
      timeoutMs,
    );
    return result.code === 0 && result.stdout ? result.stdout.split(/\r?\n/)[0] || command : null;
  }

  const result = await runLocalCommand(
    "sh",
    ["-lc", `command -v ${command}`],
    3000,
  );
  return result.code === 0 ? result.stdout.split(/\r?\n/)[0] || command : null;
}

async function commandText(
  command: string,
  fallback = "",
  timeoutMs = WINDOWS_POWERSHELL_STATUS_TIMEOUT_MS,
) {
  if (IS_WINDOWS) {
    const result = await runPowerShell(command, timeoutMs);
    return result.code === 0 ? result.stdout : fallback;
  }

  const result = await runLocalCommand("sh", ["-lc", command], 8000);
  return result.code === 0 ? result.stdout : fallback;
}

function shellQuote(value: string) {
  return `'${value.replaceAll("'", "'\\''")}'`;
}

function powerShellQuote(value: string) {
  return `'${value.replaceAll("'", "''")}'`;
}

function powerShellExecutable() {
  return Deno.env.get("MNSCLOUD_POWERSHELL") ?? "powershell.exe";
}

async function runPowerShell(script: string, timeoutMs: number) {
  return await runLocalCommand(powerShellExecutable(), [
    "-NoProfile",
    "-ExecutionPolicy",
    "Bypass",
    "-Command",
    script,
  ], timeoutMs);
}

function payloadStringArray(
  payload: Record<string, unknown> | null | undefined,
  key: string,
  fallback: string[],
) {
  const value = payload?.[key];
  if (!Array.isArray(value)) return fallback;
  const items = value
    .map((item) => typeof item === "string" ? item.trim() : "")
    .filter((item) => item && /^[a-zA-Z0-9_./:-]+$/.test(item));
  return items.length ? [...new Set(items)] : fallback;
}

function stringArrayFromUnknown(value: unknown) {
  if (!Array.isArray(value)) return [];
  return value
    .map((item) => typeof item === "string" ? item.trim() : "")
    .filter((item) => item);
}

type CrowdSecPolicyArtifact = {
  path: string;
  content: string | null;
};

type CrowdSecPolicyService = {
  slug: string;
  name: string;
};

function crowdSecPolicyMode(value: unknown) {
  return typeof value === "string" && value.trim().toLowerCase() === "enforce"
    ? "enforce"
    : "monitor";
}

function crowdSecPolicyLevel(value: unknown) {
  const level = typeof value === "string" ? value.trim().toLowerCase() : "";
  return ["basic", "balanced", "strict", "custom"].includes(level) ? level : "balanced";
}

function crowdSecDecisionDuration(value: unknown) {
  const duration = typeof value === "string" ? value.trim() : "";
  return /^[1-9][0-9]*(s|m|h)$/.test(duration) ? duration : "4h";
}

function crowdSecPolicyServices(services: unknown[]) {
  return services.flatMap((service): CrowdSecPolicyService[] => {
    if (!service || typeof service !== "object") return [];
    const record = service as Record<string, unknown>;
    const slug = typeof record["slug"] === "string" ? record["slug"].trim().toLowerCase() : "";
    const nameValue = record["name"];
    const name = typeof nameValue === "string" && nameValue.trim() ? nameValue.trim() : slug;
    if (!slug || !/^[a-z0-9_-]+$/.test(slug)) return [];
    return [{ slug, name }];
  });
}

function crowdSecScenarioContainsFilter(services: CrowdSecPolicyService[]) {
  const supported = services
    .map((service) => service.slug)
    .filter((slug) =>
      ["asterisk", "freeswitch", "kamailio", "opensips", "ssh", "nginx", "apache"].includes(slug)
    );
  const unique = [...new Set(supported)];
  if (unique.length === 0) return "";
  return unique.map((slug) => `Alert.GetScenario() contains "${slug}"`).join(
    " || ",
  );
}

function crowdSecLocalProfileContent(
  services: CrowdSecPolicyService[],
  mode: string,
  duration: string,
) {
  const scenarioFilter = crowdSecScenarioContainsFilter(services);
  if (!scenarioFilter) return null;
  const filter = `Alert.Remediation == true && Alert.GetScope() == "Ip" && (${scenarioFilter})`;
  const lines = [
    "# Managed by MNSCloud Agent. Do not edit manually.",
    "name: mnscloud_selected_services_remediation",
    "filters:",
    ` - ${JSON.stringify(filter)}`,
  ];
  if (mode === "enforce") {
    lines.push(
      "decisions:",
      " - type: ban",
      `   duration: ${duration}`,
    );
  } else {
    lines.push("decisions: []");
  }
  lines.push("on_success: break", "");
  return lines.join("\n");
}

function crowdSecStrictScenarioContent(services: CrowdSecPolicyService[]) {
  const slugs = new Set(services.map((service) => service.slug));
  const documents: string[] = [];
  if (slugs.has("freeswitch")) {
    documents.push([
      "type: leaky",
      "name: mnscloud/freeswitch-user-enumeration-strict",
      'description: "MNSCloud strict FreeSWITCH user enumeration detection"',
      "filter: \"evt.Meta.service == 'freeswitch' && evt.Meta.sub_type == 'user_enumeration'\"",
      'leakspeed: "1m"',
      "capacity: 8",
      "groupby: evt.Meta.source_ip",
      'blackhole: "10m"',
      "labels:",
      "  service: freeswitch",
      "  confidence: 3",
      "  spoofable: 0",
      "  classification:",
      "    - attack.T1589",
      '  behavior: "generic:bruteforce"',
      '  label: "MNSCloud Strict FreeSWITCH User Enumeration"',
      "  remediation: true",
    ].join("\n"));
    documents.push([
      "type: leaky",
      "name: mnscloud/freeswitch-auth-bruteforce-strict",
      'description: "MNSCloud strict FreeSWITCH authentication bruteforce detection"',
      "filter: \"evt.Meta.service == 'freeswitch' && evt.Meta.sub_type == 'auth_failure'\"",
      'leakspeed: "1m"',
      "capacity: 8",
      "groupby: evt.Meta.source_ip",
      'blackhole: "10m"',
      "labels:",
      "  service: freeswitch",
      "  confidence: 3",
      "  spoofable: 0",
      "  classification:",
      "    - attack.T1110",
      '  behavior: "generic:bruteforce"',
      '  label: "MNSCloud Strict FreeSWITCH Bruteforce"',
      "  remediation: true",
    ].join("\n"));
  }
  if (slugs.has("asterisk")) {
    documents.push([
      "type: leaky",
      "name: mnscloud/asterisk-auth-bruteforce-strict",
      'description: "MNSCloud strict Asterisk authentication bruteforce detection"',
      "filter: \"evt.Meta.service == 'asterisk' && evt.Meta.log_type == 'asterisk_failed_auth'\"",
      'leakspeed: "1m"',
      "capacity: 5",
      "groupby: evt.Meta.source_ip",
      'blackhole: "10m"',
      "labels:",
      "  service: asterisk",
      "  confidence: 3",
      "  spoofable: 0",
      "  classification:",
      "    - attack.T1110",
      '  behavior: "generic:bruteforce"',
      '  label: "MNSCloud Strict Asterisk Bruteforce"',
      "  remediation: true",
    ].join("\n"));
    documents.push([
      "type: leaky",
      "name: mnscloud/asterisk-user-enumeration-strict",
      'description: "MNSCloud strict Asterisk user enumeration detection"',
      "filter: \"evt.Meta.service == 'asterisk' && evt.Meta.log_type == 'asterisk_user_enum'\"",
      'leakspeed: "1m"',
      "capacity: 5",
      "groupby: evt.Meta.source_ip",
      'blackhole: "10m"',
      "labels:",
      "  service: asterisk",
      "  confidence: 3",
      "  spoofable: 0",
      "  classification:",
      "    - attack.T1589",
      '  behavior: "generic:bruteforce"',
      '  label: "MNSCloud Strict Asterisk User Enumeration"',
      "  remediation: true",
    ].join("\n"));
  }
  for (const engine of ["kamailio", "opensips"]) {
    if (!slugs.has(engine)) continue;
    documents.push([
      "type: leaky",
      `name: mnscloud/${engine}-sip-auth-bruteforce-strict`,
      `description: \"MNSCloud strict ${engine} SIP authentication bruteforce detection\"`,
      `filter: \"evt.Meta.log_type == 'mnscloud_sip_edge_denied' && evt.Meta.service == '${engine}'\"`,
      'leakspeed: "1m"',
      "capacity: 8",
      "groupby: evt.Meta.source_ip",
      'blackhole: "10m"',
      "labels:",
      `  service: ${engine}`,
      "  confidence: 3",
      "  spoofable: 0",
      "  classification:",
      "    - attack.T1110",
      '  behavior: "generic:bruteforce"',
      `  label: \"MNSCloud Strict ${engine} SIP Bruteforce\"`,
      "  remediation: true",
    ].join("\n"));
  }
  if (documents.length === 0) return null;
  return [
    "# Managed by MNSCloud Agent. Do not edit manually.",
    documents.join("\n---\n"),
    "",
  ].join("\n");
}

function crowdSecSipParserContent(services: CrowdSecPolicyService[]) {
  const hasSipEdge = services.some((service) =>
    service.slug === "kamailio" || service.slug === "opensips"
  );
  if (!hasSipEdge) return null;
  return [
    "# Managed by MNSCloud Agent. Do not edit manually.",
    "name: mnscloud/sip-edge-denied",
    'description: "Extracts MNSCloud SIP edge denials for CrowdSec scenarios"',
    "filter: \"evt.Line.Raw contains 'MNSCloud SIP edge denied'\"",
    "onsuccess: next_stage",
    "nodes:",
    "  - grok:",
    "      pattern: '%{GREEDYDATA}MNSCloud SIP edge denied engine=%{WORD:service} source=%{IP:source_ip} username=%{DATA:sip_username} domain=%{DATA:sip_domain} reason=%{WORD:sip_reason}'",
    "statics:",
    "  - meta: log_type",
    "    value: mnscloud_sip_edge_denied",
    "  - meta: service",
    "    expression: evt.Parsed.service",
    "  - meta: source_ip",
    "    expression: evt.Parsed.source_ip",
    "",
  ].join("\n");
}

function crowdSecPolicyArtifacts(
  services: CrowdSecPolicyService[],
  mode: string,
  level: string,
  duration: string,
  whitelist: string | null = null,
): CrowdSecPolicyArtifact[] {
  return [
    { path: CROWDSEC_WHITELIST_PATH, content: whitelist },
    {
      path: "/etc/crowdsec/profiles.yaml.local",
      content: crowdSecLocalProfileContent(services, mode, duration),
    },
    {
      path: "/etc/crowdsec/scenarios/mnscloud-profile.yaml",
      content: crowdSecLevelPolicy(level).strictScenarios
        ? crowdSecStrictScenarioContent(services)
        : null,
    },
    {
      path: "/etc/crowdsec/parsers/s01-parse/mnscloud-sip-edge.yaml",
      content: crowdSecSipParserContent(services),
    },
  ];
}

async function readOptionalTextFile(path: string) {
  try {
    return await Deno.readTextFile(path);
  } catch (error) {
    if (error instanceof Deno.errors.NotFound) return null;
    throw error;
  }
}

async function restoreCrowdSecPolicyArtifacts(
  backups: Map<string, string | null>,
) {
  for (const [path, content] of backups) {
    if (content === null) {
      await Deno.remove(path).catch((error) => {
        if (!(error instanceof Deno.errors.NotFound)) throw error;
      });
      continue;
    }
    await ensureParentDirectory(path);
    await Deno.writeTextFile(path, content);
    await Deno.chmod(path, 0o644).catch(() => undefined);
  }
}

async function writeCrowdSecPolicyArtifacts(
  artifacts: CrowdSecPolicyArtifact[],
) {
  const backups = new Map<string, string | null>();
  for (const artifact of artifacts) {
    backups.set(artifact.path, await readOptionalTextFile(artifact.path));
  }
  try {
    for (const artifact of artifacts) {
      if (artifact.content === null) {
        await Deno.remove(artifact.path).catch((error) => {
          if (!(error instanceof Deno.errors.NotFound)) throw error;
        });
        continue;
      }
      await ensureParentDirectory(artifact.path);
      await Deno.writeTextFile(artifact.path, artifact.content);
      await Deno.chmod(artifact.path, 0o644).catch(() => undefined);
    }
    const validation = await runLocalCommand("crowdsec", ["-t"], 45_000);
    if (validation.code !== 0) {
      throw new Error(
        `CrowdSec policy validation failed: ${
          validation.stderr || validation.stdout || "unknown error"
        }`,
      );
    }
  } catch (error) {
    await restoreCrowdSecPolicyArtifacts(backups);
    throw error;
  }
  return artifacts.map((artifact) => artifact.path);
}

function crowdSecAcquisitionType(slug: string) {
  const map: Record<string, string> = {
    apache: "apache2",
    asterisk: "asterisk",
    dovecot: "dovecot",
    freeswitch: "freeswitch",
    mariadb: "mysql",
    nginx: "nginx",
    kamailio: "syslog",
    opensips: "syslog",
    postfix: "postfix",
    postgresql: "postgresql",
    ssh: "syslog",
  };
  return map[slug] ?? slug;
}

async function writeCrowdSecProfileAcquisition(services: unknown[]) {
  const entries = services.flatMap((service) => {
    if (!service || typeof service !== "object") return [];
    const record = service as Record<string, unknown>;
    const slug = typeof record["slug"] === "string" ? record["slug"].trim() : "";
    const logPaths = stringArrayFromUnknown(record["logPaths"]);
    if (!slug || logPaths.length === 0) return [];
    return [{
      slug,
      logPaths,
      type: crowdSecAcquisitionType(slug),
    }];
  });

  const path = "/etc/crowdsec/acquis.d/mnscloud-profile.yaml";
  await ensureParentDirectory(path);
  if (entries.length === 0) {
    await Deno.writeTextFile(path, "# Managed by MNSCloud Agent.\n");
    await Deno.chmod(path, 0o644).catch(() => undefined);
    return entries;
  }

  const content = entries.map((entry) =>
    [
      "filenames:",
      ...entry.logPaths.map((logPath) => `  - ${JSON.stringify(logPath)}`),
      "labels:",
      `  type: ${JSON.stringify(entry.type)}`,
    ].join("\n")
  ).join("\n---\n") + "\n";
  await Deno.writeTextFile(path, content);
  await Deno.chmod(path, 0o644).catch(() => undefined);
  return entries;
}

function crowdSecCollectionInstallCommand(collection: string) {
  const quotedCollection = shellQuote(collection);
  return [
    "set -eu",
    "command -v jq >/dev/null 2>&1",
    "cscli hub update",
    `cscli collections install ${quotedCollection} --force`,
    `inspect="$(cscli collections inspect ${quotedCollection} -o json)"`,
    'for spec in \'collections:collections\' \'parsers:parsers\' \'scenarios:scenarios\' \'postoverflows:postoverflows\'; do field="${spec%%:*}"; command="${spec##*:}"; printf \'%s\\n\' "$inspect" | jq -r --arg field "$field" \'.[$field][]?\' | while IFS= read -r item; do if [ -n "$item" ]; then cscli "$command" inspect "$item" -o json | jq -e \'.installed == true and (.tainted | not)\' >/dev/null 2>&1 || cscli "$command" install "$item" --force; fi; done; done',
    `cscli collections install ${quotedCollection} --force`,
    `cscli collections inspect ${quotedCollection} -o json | jq -e '.installed == true and (.tainted | not)' >/dev/null`,
  ].join("\n");
}

function crowdSecCollectionInstallPowerShellCommand(collection: string) {
  const quotedCollection = powerShellQuote(collection);
  return [
    "$ErrorActionPreference = 'Stop'",
    "$types = @(",
    "  @{ Field = 'collections'; Command = 'collections' },",
    "  @{ Field = 'parsers'; Command = 'parsers' },",
    "  @{ Field = 'scenarios'; Command = 'scenarios' },",
    "  @{ Field = 'postoverflows'; Command = 'postoverflows' }",
    ")",
    "cscli hub update",
    `cscli collections install ${quotedCollection} --force`,
    `$inspect = cscli collections inspect ${quotedCollection} -o json | ConvertFrom-Json`,
    "foreach ($type in $types) {",
    "  $items = @($inspect.($type.Field))",
    "  foreach ($item in $items) {",
    "    if (-not $item) { continue }",
    "    try {",
    "      $itemInspect = & cscli $($type.Command) inspect $item -o json | ConvertFrom-Json",
    "      if (-not $itemInspect.installed -or $itemInspect.tainted) { & cscli $($type.Command) install $item --force }",
    "    } catch {",
    "      & cscli $($type.Command) install $item --force",
    "    }",
    "  }",
    "}",
    `cscli collections install ${quotedCollection} --force`,
    `$final = cscli collections inspect ${quotedCollection} -o json | ConvertFrom-Json`,
    "if (-not $final.installed -or $final.tainted) { throw 'CrowdSec collection is not installed cleanly.' }",
  ].join("; ");
}

type LinuxPackageFamily = "debian" | "rhel" | "unsupported";

async function detectLinuxPackageFamily() {
  const osID = await commandText(
    '. /etc/os-release 2>/dev/null && printf "%s" "${ID:-}"',
  );
  const osLike = await commandText(
    '. /etc/os-release 2>/dev/null && printf "%s" "${ID_LIKE:-}"',
  );
  const combined = `${osID} ${osLike}`.toLowerCase();
  const family: LinuxPackageFamily = /\b(debian|ubuntu)\b/.test(combined)
    ? "debian"
    : /\b(rhel|rocky|almalinux|centos|fedora)\b/.test(combined)
    ? "rhel"
    : "unsupported";
  return { family, osID, osLike };
}

function packagesInstalledForFamilyCommand(
  packages: string[],
  family: LinuxPackageFamily,
) {
  if (family === "rhel") {
    const checks = packages
      .map((pkg) => `rpm -q ${shellQuote(pkg)} >/dev/null 2>&1`)
      .join(" && ");
    return `! (${checks})`;
  }

  const checks = packages
    .map((pkg) =>
      `dpkg-query -W -f='\\${"${Status}"}' ${
        shellQuote(pkg)
      } 2>/dev/null | grep -qx 'install ok installed'`
    )
    .join(" && ");
  return `! (${checks})`;
}

async function commandOk(command: string, timeoutMs = 5000) {
  const result = await runLocalCommand("sh", ["-lc", command], timeoutMs);
  return result.code === 0;
}

function stepResult(label: string, stdout: string) {
  return { label, code: 0, stdout, stderr: "" };
}

function metadataRefreshCommand(family: LinuxPackageFamily) {
  if (family === "rhel") return "dnf -y makecache";
  return "DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::ForceIPv4=true update -y";
}

function packageInstallCommand(
  packages: string[],
  family: LinuxPackageFamily,
) {
  const quotedPackages = packages.map(shellQuote).join(" ");
  if (family === "rhel") {
    return `dnf install -y ${quotedPackages}`;
  }
  return `DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends ${quotedPackages}`;
}

function parseJsonList(text: string): Array<Record<string, unknown>> {
  if (!text.trim()) return [];
  try {
    const parsed = JSON.parse(text);
    const candidates = Array.isArray(parsed) ? parsed : parsed && typeof parsed === "object"
      ? [
        (parsed as Record<string, unknown>).alerts,
        (parsed as Record<string, unknown>).decisions,
        (parsed as Record<string, unknown>).items,
        (parsed as Record<string, unknown>).data,
        (parsed as Record<string, unknown>).result,
        (parsed as Record<string, unknown>).rows,
      ].find(Array.isArray)
      : [];
    return (Array.isArray(candidates) ? candidates : []).filter((
      item,
    ): item is Record<string, unknown> =>
      !!item && typeof item === "object" && !Array.isArray(item)
    );
  } catch {
    return [];
  }
}

async function collectCrowdSecSecurityEvents(config: AgentConfig) {
  const cscli = await commandAvailable("cscli");
  if (!cscli) return { alerts: [], decisions: [] };

  const alertsResult = await runLocalCommand("sh", [
    "-lc",
    "cscli alerts list -o json 2>/dev/null || cscli alerts list --output json 2>/dev/null || true",
  ], config.commandTimeoutMs);
  const decisionsResult = await runLocalCommand("sh", [
    "-lc",
    "cscli decisions list -o json 2>/dev/null || cscli decisions list --output json 2>/dev/null || true",
  ], config.commandTimeoutMs);

  return {
    alerts: parseJsonList(alertsResult.stdout).slice(0, 200),
    decisions: parseJsonList(decisionsResult.stdout).slice(0, 500),
  };
}

async function generateOpenVaultTls(
  payload: Record<string, unknown> | undefined,
  rotate: boolean,
  timeoutMs: number,
) {
  const secretServerUUID = typeof payload?.secretServerUUID === "string"
    ? payload.secretServerUUID
    : "";
  const script = "/opt/mnscloud/mnscloud-openvault/scripts/generate-openvault-tls.sh";
  const args = [script, "--env", "/etc/mnscloud/openvault.env"];
  if (rotate) args.push("--force");
  const result = await runLocalCommand(
    "bash",
    args,
    Math.max(timeoutMs, 180_000),
  );
  if (result.code !== 0) {
    throw new Error(result.stderr || result.stdout || "OpenVault TLS generation failed.");
  }
  const jsonLine = result.stdout.trim().split(/\r?\n/).reverse().find((line) =>
    line.trim().startsWith("{")
  );
  const parsed = jsonLine ? JSON.parse(jsonLine) as Record<string, unknown> : {};
  return {
    ...parsed,
    secretServerUUID,
    command: rotate ? "openvault.tls.rotate" : "openvault.tls.generate",
    status: "success",
  };
}

function assertCapability(config: AgentConfig, capability: string) {
  if (!config.capabilities[capability]) {
    throw new Error(`Capability is disabled: ${capability}`);
  }
}

async function runInstallStep(
  label: string,
  command: string,
  timeoutMs: number,
  allowFailure = false,
) {
  const timeoutSeconds = Math.max(1, Math.ceil(timeoutMs / 1000));
  const result = await runLocalCommand(
    "flock",
    [
      "-w",
      "10",
      "/var/run/mnscloud-agent-cyber-security.lock",
      "timeout",
      "-k",
      "10s",
      `${timeoutSeconds}s`,
      "sh",
      "-lc",
      command,
    ],
    timeoutMs + 15_000,
  );
  const diagnostic = result.code !== 0 && label.includes("CrowdSec")
    ? await runLocalCommand(
      "sh",
      ["-lc", crowdSecFailureDiagnosticCommand(label)],
      20_000,
    )
    : null;
  const failureDetails = [
    result.stderr,
    result.stdout,
    diagnostic?.stdout,
    diagnostic?.stderr,
  ].filter(Boolean).join("\n").slice(-6000);
  const step = {
    label,
    code: result.code,
    stdout: [result.stdout, diagnostic?.stdout].filter(Boolean).join("\n")
      .slice(-2000),
    stderr: [result.stderr, diagnostic?.stderr].filter(Boolean).join("\n")
      .slice(-2000),
  };
  if (result.code !== 0 && !allowFailure) {
    throw new Error(
      `${label} failed: ${failureDetails || `exit ${result.code}`}`,
    );
  }
  return step;
}

async function packageAvailable(
  packageName: string,
  family: LinuxPackageFamily,
) {
  if (family === "rhel") {
    const result = await runLocalCommand(
      "sh",
      ["-lc", `dnf -q list ${shellQuote(packageName)} >/dev/null 2>&1`],
      10_000,
    );
    return result.code === 0;
  }

  const result = await runLocalCommand(
    "sh",
    [
      "-lc",
      `apt-cache policy ${shellQuote(packageName)} | awk '/Candidate:/ {print $2}'`,
    ],
    10_000,
  );
  return result.code === 0 && result.stdout && result.stdout !== "(none)";
}

async function officialCrowdSecRepositoryConfigured(
  family: LinuxPackageFamily,
) {
  const command = family === "rhel"
    ? "find /etc/yum.repos.d -maxdepth 1 -type f -name '*.repo' -print0 2>/dev/null | xargs -0 grep -Eiq 'packagecloud.io/.*/crowdsec|crowdsec/crowdsec|install.crowdsec.net'"
    : "find /etc/apt/sources.list /etc/apt/sources.list.d -maxdepth 1 -type f -print0 2>/dev/null | xargs -0 grep -Eiq 'packagecloud.io/.*/crowdsec|crowdsec/crowdsec|install.crowdsec.net'";
  return await commandOk(command, 10_000);
}

async function ensureCrowdSecRepository(
  family: LinuxPackageFamily,
  timeoutMs: number,
) {
  if (await officialCrowdSecRepositoryConfigured(family)) {
    return {
      label: "Official CrowdSec repository already configured",
      code: 0,
      stdout: "",
      stderr: "",
    };
  }
  if (family === "unsupported") {
    throw new Error("CrowdSec repository setup requires a Debian or RHEL family host.");
  }
  // Signing keys pinned by fingerprint; no remote installation script is executed.
  return await runInstallStep(
    "Add CrowdSec package repository",
    crowdSecRepositorySetupScript(family),
    timeoutMs,
  );
}

async function ensureCrowdSecHubReady(timeoutMs: number) {
  if (
    await commandOk(
      "test -d /var/lib/crowdsec/data/hub && find /var/lib/crowdsec/data/hub -type f | grep -q .",
    )
  ) {
    return await stepResult(
      "CrowdSec Hub already ready",
      "CrowdSec Hub cache already exists.",
    );
  }
  return await runInstallStep(
    "Update CrowdSec Hub",
    "cscli hub update",
    timeoutMs,
    true,
  );
}

async function resolveCrowdSecFirewallBouncerPackage(
  family: LinuxPackageFamily,
) {
  const candidates = family === "rhel"
    ? ["crowdsec-firewall-bouncer-iptables", "crowdsec-firewall-bouncer"]
    : ["crowdsec-firewall-bouncer-nftables", "crowdsec-firewall-bouncer"];
  for (const packageName of candidates) {
    if (await packageAvailable(packageName, family)) return packageName;
  }
  throw new Error(
    `No CrowdSec firewall bouncer package is available. Checked: ${candidates.join(", ")}`,
  );
}

async function configureCrowdSecFirewallBouncer(
  timeoutMs: number,
  mode: "iptables" | "nftables",
  apiUrl = CROWDSEC_LOCAL_API_URL,
) {
  const configPath = "/etc/crowdsec/bouncers/crowdsec-firewall-bouncer.yaml";
  const configExists = await runLocalCommand("test", ["-f", configPath], 3000);
  if (configExists.code !== 0) {
    return {
      label: "Configure CrowdSec firewall bouncer",
      code: 0,
      stdout: "Bouncer configuration file not found; package defaults will be used.",
      stderr: "",
    };
  }

  const hostSuffix = (await commandText(
    "hostname -s 2>/dev/null || hostname",
    "host",
  )).replace(/[^a-zA-Z0-9_.-]/g, "-") || "host";
  const staleLiteralName = `mnscloud-firewall-bouncer-${hostSuffix}-$(date +%s)`;
  const staleBouncer = await runLocalCommand("sh", [
    "-lc",
    `cscli bouncers list 2>/dev/null | grep -Fq ${shellQuote(staleLiteralName)}`,
  ], Math.min(timeoutMs, 10_000));
  let apiKey = usableBouncerApiKey(
    await commandText(
      `awk -F: '/^api_key:/ {gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); print $2; exit}' ${
        shellQuote(configPath)
      }`,
    ),
  );
  // A key the local API refuses (403: a package placeholder, or a key registered against another
  // database) leaves the bouncer restarting forever with "access forbidden"; register a new one.
  const keyRefused = apiKey
    ? (await commandText(bouncerApiKeyCheckCommand(apiUrl, configPath))) === "403"
    : false;
  if (!apiKey || keyRefused || staleBouncer.code === 0) {
    const bouncerName = `mnscloud-firewall-bouncer-${hostSuffix}-${Date.now()}`;
    const keyResult = await runLocalCommand(
      "sh",
      [
        "-lc",
        `cscli bouncers delete ${
          shellQuote(staleLiteralName)
        } >/dev/null 2>&1 || true; cscli bouncers add ${shellQuote(bouncerName)} -o raw`,
      ],
      timeoutMs,
    );
    apiKey = keyResult.stdout.trim();
    if (keyResult.code !== 0 || !apiKey) {
      throw new Error(
        keyResult.stderr || "Unable to create CrowdSec bouncer API key.",
      );
    }
  }

  const script = [
    `cp -a ${shellQuote(configPath)} ${
      shellQuote(`${configPath}.mnscloud.bak`)
    } 2>/dev/null || true`,
    `if grep -q '^api_url:' ${
      shellQuote(configPath)
    }; then sed -i 's#^api_url:.*#api_url: ${apiUrl}#' ${
      shellQuote(configPath)
    }; else printf '\\napi_url: ${apiUrl}\\n' >> ${shellQuote(configPath)}; fi`,
    `if grep -q '^api_key:' ${
      shellQuote(configPath)
    }; then sed -i 's#^api_key:.*#api_key: ${apiKey}#' ${
      shellQuote(configPath)
    }; else printf '\\napi_key: ${apiKey}\\n' >> ${shellQuote(configPath)}; fi`,
    `if grep -q '^mode:' ${shellQuote(configPath)}; then sed -i 's#^mode:.*#mode: ${mode}#' ${
      shellQuote(configPath)
    }; else printf '\\nmode: ${mode}\\n' >> ${shellQuote(configPath)}; fi`,
  ].join(" && ");

  return await runInstallStep(
    "Configure CrowdSec firewall bouncer",
    script,
    Math.min(timeoutMs, 60_000),
  );
}

async function configureCrowdSecLocalApi(timeoutMs: number) {
  const configPath = "/etc/crowdsec/config.yaml";
  const credentialsPath = "/etc/crowdsec/local_api_credentials.yaml";
  const configExists = await runLocalCommand("test", ["-f", configPath], 3000);
  if (configExists.code !== 0) {
    return {
      label: "Configure CrowdSec local API",
      code: 0,
      stdout: "CrowdSec configuration file not found; package defaults will be used.",
      stderr: "",
    };
  }

  const escapedListenUri = CROWDSEC_LOCAL_API_LISTEN_URI.replaceAll(
    ".",
    "\\.",
  );
  const script = [
    `cp -a ${shellQuote(configPath)} ${
      shellQuote(`${configPath}.mnscloud.bak`)
    } 2>/dev/null || true`,
    `if grep -Eq '^[[:space:]]*listen_uri:' ${
      shellQuote(configPath)
    }; then sed -i 's#^\\([[:space:]]*listen_uri:[[:space:]]*\\).*#\\1${CROWDSEC_LOCAL_API_LISTEN_URI}#' ${
      shellQuote(configPath)
    }; else printf '\\napi:\\n  server:\\n    listen_uri: ${CROWDSEC_LOCAL_API_LISTEN_URI}\\n' >> ${
      shellQuote(configPath)
    }; fi`,
    `if test -f ${shellQuote(credentialsPath)}; then cp -a ${shellQuote(credentialsPath)} ${
      shellQuote(`${credentialsPath}.mnscloud.bak`)
    } 2>/dev/null || true; if grep -Eq '^[[:space:]]*url:' ${
      shellQuote(credentialsPath)
    }; then sed -i 's#^\\([[:space:]]*url:[[:space:]]*\\).*#\\1${CROWDSEC_LOCAL_API_URL}#' ${
      shellQuote(credentialsPath)
    }; else printf '\\nurl: ${CROWDSEC_LOCAL_API_URL}\\n' >> ${
      shellQuote(credentialsPath)
    }; fi; fi`,
    `grep -Eq '^[[:space:]]*listen_uri:[[:space:]]*${escapedListenUri}[[:space:]]*$' ${
      shellQuote(configPath)
    }`,
  ].join(" && ");

  return await runInstallStep(
    "Configure CrowdSec local API",
    script,
    Math.min(timeoutMs, 30_000),
  );
}

function crowdSecLocalApiReadyCommand() {
  const port = CROWDSEC_LOCAL_API_LISTEN_URI.split(":").at(-1) ?? "7422";
  return [
    `for i in $(seq 1 30); do`,
    `  if ss -lntp 2>/dev/null | grep -Fq '${CROWDSEC_LOCAL_API_LISTEN_URI}'; then exit 0; fi;`,
    `  sleep 1;`,
    `done;`,
    `echo 'CrowdSec local API did not start on ${CROWDSEC_LOCAL_API_LISTEN_URI}.' >&2;`,
    `ss -lntp 2>/dev/null | grep -E ':(${port}|8080)' >&2 || true;`,
    `exit 1`,
  ].join(" ");
}

function restartCrowdSecCommand() {
  return [
    "if command -v crowdsec >/dev/null 2>&1; then",
    "  if ! crowdsec -t >/tmp/mnscloud-crowdsec-test.log 2>&1; then",
    "    if grep -q 'mnscloud-profile.yaml\\|/etc/crowdsec/acquis.d/mnscloud-profile.yaml' /tmp/mnscloud-crowdsec-test.log 2>/dev/null; then",
    "      mv /etc/crowdsec/acquis.d/mnscloud-profile.yaml /etc/crowdsec/acquis.d/mnscloud-profile.yaml.disabled.$(date +%s) 2>/dev/null || true",
    "      crowdsec -t >/tmp/mnscloud-crowdsec-test.log 2>&1",
    "    else",
    "      cat /tmp/mnscloud-crowdsec-test.log >&2",
    "      exit 1",
    "    fi",
    "  fi",
    "fi",
    "systemctl reset-failed crowdsec || true",
    "timeout 75s systemctl restart crowdsec || true",
    "systemctl is-active --quiet crowdsec",
    crowdSecLocalApiReadyCommand(),
  ].join("\n");
}

async function installCyberSecurityStack(
  config: AgentConfig,
  payload: Record<string, unknown> | null | undefined,
  agentUUID: string,
  agentToken: string,
  progress: (
    step: string,
    percent: number,
    message: string,
    extra?: Record<string, unknown>,
  ) => Promise<void>,
) {
  if (IS_WINDOWS) {
    return await installWindowsCyberSecurityStack(
      config,
      payload,
      agentUUID,
      agentToken,
      progress,
    );
  }

  assertCapability(config, "linux.package.install");
  assertCapability(config, "linux.service.manage");
  assertCapability(config, "security.nftables.manage");
  assertCapability(config, "security.crowdsec.manage");

  const packageInfo = await detectLinuxPackageFamily();
  if (packageInfo.family === "unsupported") {
    throw new Error(
      `Unsupported Linux distribution for automatic install: ${
        packageInfo.osID || "unknown"
      }. Supported automatic Linux cyber security install requires Debian 12/13, Ubuntu 22.04/24.04 LTS, RHEL 9/10, Rocky Linux 9/10, or AlmaLinux 9/10.`,
    );
  }
  const packageFamily = packageInfo.family;

  const timeoutMs = Math.max(
    120_000,
    Math.min(Number(payload?.["timeoutMs"] ?? 900_000), 1_800_000),
  );
  const collections = payloadStringArray(payload, "collections", [
    "crowdsecurity/linux",
    "crowdsecurity/sshd",
  ]);
  const basePackages = packageFamily === "rhel"
    ? ["ca-certificates", "curl", "gnupg2", "jq", "nftables", "dnf-plugins-core"]
    : ["ca-certificates", "curl", "gnupg", "jq", "nftables"];
  const steps = [];
  const runStep = async (
    percent: number,
    label: string,
    command: string,
    allowFailure = false,
    stepTimeoutMs = timeoutMs,
  ) => {
    await progress(label, percent, `${label} started.`);
    const result = await runInstallStep(
      label,
      command,
      stepTimeoutMs,
      allowFailure,
    );
    await progress(
      label,
      percent,
      result.code === 0 ? `${label} completed.` : `${label} completed with warnings.`,
      {
        status: result.code === 0 ? "running" : "warning",
        output: result.stdout || result.stderr,
      },
    );
    return result;
  };

  await progress(
    "Validate operating system",
    5,
    `Using ${packageFamily} package management for ${packageInfo.osID}.`,
    {
      osID: packageInfo.osID,
      osLike: packageInfo.osLike,
      packageFamily,
    },
  );

  steps.push(
    await runStep(
      10,
      "Refresh package metadata",
      `if ${
        packagesInstalledForFamilyCommand(
          [...basePackages, "crowdsec"],
          packageFamily,
        )
      }; then ${
        metadataRefreshCommand(packageFamily)
      }; else echo 'Package metadata refresh skipped; required packages are already installed.'; fi`,
      true,
      75_000,
    ),
  );
  steps.push(
    await runStep(
      20,
      "Install base packages",
      `if ${packagesInstalledForFamilyCommand(basePackages, packageFamily)}; then ${
        packageInstallCommand(basePackages, packageFamily)
      }; else echo 'Base packages already installed.'; fi`,
      false,
      90_000,
    ),
  );
  await progress(
    "Prepare CrowdSec repository",
    32,
    "Checking CrowdSec package repository.",
  );
  steps.push(
    await ensureCrowdSecRepository(packageFamily, Math.min(timeoutMs, 90_000)),
  );
  steps.push(
    await runStep(
      42,
      "Refresh CrowdSec package metadata",
      metadataRefreshCommand(packageFamily),
      true,
      75_000,
    ),
  );
  const bouncerPackage = await resolveCrowdSecFirewallBouncerPackage(
    packageFamily,
  );
  const bouncerMode = bouncerPackage.includes("nftables") ? "nftables" : "iptables";
  const securityPackages = ["crowdsec", bouncerPackage, "nftables"];
  await progress(
    "Select CrowdSec firewall bouncer package",
    48,
    "Detecting available CrowdSec firewall bouncer package.",
  );
  await progress(
    "Select CrowdSec firewall bouncer package",
    48,
    `Using ${bouncerPackage}.`,
    { package: bouncerPackage },
  );
  steps.push(
    await runStep(
      55,
      "Install CrowdSec and firewall bouncer",
      packageInstallCommand(securityPackages, packageFamily),
      false,
      120_000,
    ),
  );
  steps.push(
    await runStep(
      68,
      "Enable nftables",
      "systemctl enable --now nftables",
      true,
      90_000,
    ),
  );
  await progress(
    "Configure CrowdSec local API",
    70,
    `Configuring CrowdSec Local API on ${CROWDSEC_LOCAL_API_LISTEN_URI}.`,
  );
  steps.push(
    await configureCrowdSecLocalApi(Math.min(timeoutMs, 30_000)),
  );
  steps.push(
    await runStep(
      74,
      "Enable CrowdSec",
      [
        "systemctl enable crowdsec",
        "systemctl reset-failed crowdsec || true",
        "timeout 75s systemctl restart crowdsec",
        "systemctl is-active crowdsec",
        crowdSecLocalApiReadyCommand(),
      ].join(" && "),
      false,
      90_000,
    ),
  );
  await progress(
    "Configure CrowdSec firewall bouncer",
    80,
    "Configuring local bouncer credentials.",
  );
  steps.push(
    await configureCrowdSecFirewallBouncer(
      Math.min(timeoutMs, 60_000),
      bouncerMode,
      CROWDSEC_LOCAL_API_URL,
    ),
  );
  steps.push(await ensureCrowdSecHubReady(Math.min(timeoutMs, 75_000)));
  for (const collection of collections) {
    steps.push(
      await runStep(
        90,
        `Install CrowdSec collection ${collection}`,
        crowdSecCollectionInstallCommand(collection),
        false,
        60_000,
      ),
    );
  }
  steps.push(
    await runStep(
      95,
      "Restart CrowdSec",
      restartCrowdSecCommand(),
      false,
      90_000,
    ),
  );
  steps.push(
    await runStep(
      98,
      "Restart CrowdSec firewall bouncer",
      [
        "systemctl reset-failed crowdsec-firewall-bouncer || true",
        "timeout 45s systemctl restart crowdsec-firewall-bouncer",
        "systemctl is-active crowdsec-firewall-bouncer",
      ].join(" && "),
      false,
      60_000,
    ),
  );

  await progress(
    "Collect protection status",
    99,
    "Collecting final security service status.",
  );
  const status = await collectCyberSecurityStatus(config);
  return {
    ...status,
    protectionStatus: status.firewallStatus === "running" &&
        status.crowdsecStatus === "running" &&
        status.bouncerStatus === "running"
      ? "protected"
      : status.protectionStatus,
    installedPackages: [
      "nftables",
      "crowdsec",
      bouncerPackage,
    ],
    installedCollections: collections,
    steps,
  };
}

async function runPowerShellInstallStep(
  label: string,
  script: string,
  timeoutMs: number,
  allowFailure = false,
) {
  let result;
  if (IS_WINDOWS) {
    const collection = windowsCollectionFromScript(script);
    const id = collection
      ? "crowdsec-collection-install"
      : label === "Enable Windows Firewall profiles"
      ? "crowdsec-firewall-enable"
      : label === "Start CrowdSec services"
      ? "crowdsec-services-start"
      : label === "Restart CrowdSec services"
      ? "crowdsec-services-restart"
      : null;
    result = id
      ? await runWindowsPrivileged(id, collection ? { collection } : { confirm: true }, timeoutMs)
      : {
        code: 1,
        stdout: "",
        stderr:
          "On Windows, CrowdSec must be installed by an administrator; the agent manages an existing installation only",
      };
  } else {
    result = await runPowerShell(script, timeoutMs);
  }
  const step = {
    label,
    code: result.code,
    stdout: result.stdout.slice(-2000),
    stderr: result.stderr.slice(-2000),
  };
  if (result.code !== 0 && !allowFailure) {
    throw new Error(
      `${label} failed: ${[result.stderr, result.stdout].filter(Boolean).join("\n").slice(-6000)}`,
    );
  }
  return step;
}

async function installWindowsCyberSecurityStack(
  config: AgentConfig,
  payload: Record<string, unknown> | null | undefined,
  agentUUID: string,
  agentToken: string,
  progress: (
    step: string,
    percent: number,
    message: string,
    extra?: Record<string, unknown>,
  ) => Promise<void>,
) {
  assertCapability(config, "windows.package.install");
  assertCapability(config, "windows.service.manage");
  assertCapability(config, "security.crowdsec.manage");
  assertCapability(config, "security.windows.firewall.manage");

  const timeoutMs = Math.max(
    120_000,
    Math.min(Number(payload?.["timeoutMs"] ?? 900_000), 1_800_000),
  );
  const collections = payloadStringArray(payload, "collections", [
    "crowdsecurity/windows",
  ]);
  const steps = [];
  const runStep = async (
    percent: number,
    label: string,
    script: string,
    allowFailure = false,
    stepTimeoutMs = timeoutMs,
  ) => {
    await progress(label, percent, `${label} started.`);
    const result = await runPowerShellInstallStep(
      label,
      script,
      stepTimeoutMs,
      allowFailure,
    );
    await progress(
      label,
      percent,
      result.code === 0 ? `${label} completed.` : `${label} completed with warnings.`,
      {
        status: result.code === 0 ? "running" : "warning",
        output: result.stdout || result.stderr,
      },
    );
    return result;
  };

  await progress(
    "Validate operating system",
    5,
    "Validating Windows host.",
  );
  await progress(
    "Install pinned Windows packages",
    35,
    "Downloading and verifying official installers.",
  );
  const packageResult = await installWindowsPackages({
    fetch,
    stateDir: `${PROGRAM_DATA}\\MNSCloud\\Agent\\installers`,
    fileSystem: {
      mkdir: async (path) => await Deno.mkdir(path, { recursive: true }),
      write: async (path, data) => await Deno.writeFile(path, data),
      remove: async (path) => await Deno.remove(path),
    },
    dotnetRuntimePresent: async () =>
      // The service PATH is fixed at start, so a runtime installed later is found by full path.
      /Microsoft\.NETCore\.App\s+10\./i.test(
        await commandText('& "$env:ProgramFiles\\dotnet\\dotnet.exe" --list-runtimes', ""),
      ),
    installerPresent: async (id) => {
      if (id === "crowdsec") {
        return /1\.8\.3/.test(
          await commandText(`& "${WINDOWS_CROWDSEC_EXE}" -version 2>&1 | Out-String; exit 0`, ""),
        );
      }
      if (id === "crowdsec-firewall-bouncer") {
        // The bouncer prints its version on stderr and exits non-zero.
        return /0\.0\.6/.test(
          await commandText(`& "${WINDOWS_BOUNCER_EXE}" --version 2>&1 | Out-String; exit 0`, ""),
        );
      }
      return false;
    },
    helper: async (id, path) => {
      const result = await runWindowsPrivileged("package.install", { id, path }, 600_000);
      return result;
    },
  });
  steps.push({
    label: "Install pinned Windows packages",
    code: 0,
    stdout: JSON.stringify(packageResult),
    stderr: "",
  });
  for (const collection of collections) {
    steps.push(
      await runStep(
        75,
        `Install CrowdSec collection ${collection}`,
        `if (Get-Command cscli -ErrorAction SilentlyContinue) { ${
          crowdSecCollectionInstallPowerShellCommand(collection)
        } } else { throw 'cscli not found; collection install skipped.' }`,
        false,
        90_000,
      ),
    );
  }
  await progress("Protect Windows management access", 90, "Applying the firewall safeguard.");
  const safeguard = await runFirewallSafeguard({
    snapshot: async () => {
      const result = await runWindowsPrivileged("firewall.snapshot", {}, 30_000);
      if (result.code !== 0) {
        throw new Error(result.stderr || "Could not snapshot Windows Firewall state");
      }
      return result.stdout;
    },
    ensureManagementRules: async () => {
      const result = await runWindowsPrivileged("firewall.ensure-management-rules", {}, 60_000);
      if (result.code !== 0) {
        throw new Error(result.stderr || "Could not protect management listeners");
      }
    },
    change: async () => {
      const firewall = await runWindowsPrivileged(
        "crowdsec-firewall-enable",
        { confirm: true },
        60_000,
      );
      if (firewall.code !== 0) {
        throw new Error(firewall.stderr || "Could not enable Windows Firewall");
      }
      const services = await runWindowsPrivileged(
        "crowdsec-services-start",
        { confirm: true },
        90_000,
      );
      if (services.code !== 0) {
        throw new Error(services.stderr || "Could not start CrowdSec services");
      }
    },
    probe: async () => {
      try {
        await performHeartbeat(config, agentUUID, agentToken);
        return true;
      } catch {
        return false;
      }
    },
    restore: async (snapshot) => {
      const result = await runWindowsPrivileged("firewall.restore", { snapshot }, 60_000);
      if (result.code !== 0) {
        throw new Error(result.stderr || "Could not restore Windows Firewall state");
      }
    },
    stopBouncer: async () => {
      const result = await runWindowsPrivileged("firewall.stop-bouncer", {}, 60_000);
      if (result.code !== 0) {
        throw new Error(result.stderr || "Could not stop the Windows Firewall bouncer");
      }
    },
  });
  steps.push({
    label: "Firewall safeguard",
    code: safeguard.outcome === "changed" ? 0 : 1,
    stdout: safeguard.outcome,
    stderr: safeguard.reason ?? "",
  });

  await progress(
    "Collect protection status",
    99,
    "Collecting final Windows security service status.",
  );
  const status = await collectCyberSecurityStatus(config);
  return {
    ...status,
    installedPackages: ["crowdsec", "crowdsec-windows-firewall-bouncer"],
    installedCollections: collections,
    outcome: safeguard.outcome,
    rollbackReason: safeguard.reason ?? null,
    rebootRequired: packageResult.rebootRequired,
    steps,
  };
}

async function applyCyberSecurityProfile(
  config: AgentConfig,
  payload: Record<string, unknown> | null | undefined,
  progress: (
    step: string,
    percent: number,
    message: string,
    extra?: Record<string, unknown>,
  ) => Promise<void>,
) {
  if (IS_WINDOWS) {
    return await applyWindowsCyberSecurityProfile(config, payload, progress);
  }

  assertCapability(config, "linux.service.manage");
  assertCapability(config, "security.crowdsec.manage");

  const timeoutMs = Math.max(
    120_000,
    Math.min(Number(payload?.["timeoutMs"] ?? 600_000), 1_800_000),
  );
  const profileName = typeof payload?.["profileName"] === "string"
    ? payload["profileName"]
    : "Security profile";
  const bouncerEnabled = payload?.["bouncerEnabled"] !== false;
  const mode = bouncerEnabled ? crowdSecPolicyMode(payload?.["mode"]) : "monitor";
  const level = crowdSecPolicyLevel(payload?.["level"]);
  const decisionDuration = crowdSecDecisionDuration(
    payload?.["defaultDecisionDuration"],
  );
  const profileServices = Array.isArray(payload?.["services"])
    ? payload["services"] as Array<Record<string, unknown>>
    : [];
  // basic = OS and SSH only; balanced = + profile services; strict = + MNSCloud scenarios.
  const selection = crowdSecLevelSelection(
    level,
    profileServices,
    payloadStringArray(payload, "collections", []),
  );
  const services: unknown[] = selection.services;
  const policyServices = crowdSecPolicyServices(services);
  const collections = selection.collections;
  const allowlist = Array.isArray(payload?.["allowlist"]) ? payload["allowlist"] : [];
  const trustedNetworks = Array.isArray(payload?.["trustedNetworks"])
    ? payload["trustedNetworks"]
    : [];
  const blocklist = (Array.isArray(payload?.["blocklist"]) ? payload["blocklist"] : [])
    .filter((entry): entry is BlocklistEntry =>
      Boolean(entry) && typeof entry === "object" &&
      typeof (entry as Record<string, unknown>)["value"] === "string"
    );
  const unsupportedListEntries = Array.isArray(payload?.["unsupported"])
    ? payload["unsupported"]
    : [];
  const serviceLabels = services.map((service) => {
    if (!service || typeof service !== "object") return "";
    const record = service as Record<string, unknown>;
    const label = record["name"] ?? record["slug"];
    return typeof label === "string" ? label.trim() : "";
  }).filter(Boolean);
  const steps = [];
  const runStep = async (
    percent: number,
    label: string,
    command: string,
    allowFailure = false,
    stepTimeoutMs = timeoutMs,
  ) => {
    await progress(label, percent, `${label} started.`);
    const result = await runInstallStep(
      label,
      command,
      stepTimeoutMs,
      allowFailure,
    );
    await progress(
      label,
      percent,
      result.code === 0 ? `${label} completed.` : `${label} completed with warnings.`,
      {
        status: result.code === 0 ? "running" : "warning",
        output: result.stdout || result.stderr,
      },
    );
    return result;
  };

  await progress(
    "Validate CrowdSec profile prerequisites",
    10,
    `Preparing to apply ${profileName}.`,
    { services, collections, mode, level, decisionDuration, bouncerEnabled },
  );
  const cscli = await commandAvailable("cscli");
  if (!cscli) {
    throw new Error(
      "CrowdSec cscli is not available. Install protection first.",
    );
  }

  await progress(
    "Resolve selected profile services",
    18,
    serviceLabels.length
      ? `Selected services: ${serviceLabels.join(", ")}.`
      : "No services selected in this profile.",
    { services, collections, mode, level, decisionDuration, bouncerEnabled },
  );

  await progress(
    "Configure CrowdSec log acquisition",
    22,
    "Writing log acquisition for selected services.",
  );
  const acquisition = await writeCrowdSecProfileAcquisition(services);
  await progress(
    "Configure CrowdSec log acquisition",
    22,
    acquisition.length
      ? `Configured log acquisition for ${acquisition.map((entry) => entry.slug).join(", ")}.`
      : "No log acquisition paths configured for selected services.",
    { acquisition },
  );

  await progress(
    "Configure CrowdSec policy",
    28,
    `Applying ${mode} mode with ${level} level.`,
    { mode, level, decisionDuration, bouncerEnabled, services: policyServices },
  );
  const policyArtifacts = await writeCrowdSecPolicyArtifacts(
    crowdSecPolicyArtifacts(
      policyServices,
      mode,
      level,
      decisionDuration,
      crowdSecWhitelistContent(allowlist, trustedNetworks),
    ),
  );
  await progress(
    "Configure CrowdSec policy",
    28,
    "CrowdSec policy artifacts validated.",
    { mode, level, decisionDuration, bouncerEnabled, policyArtifacts },
  );

  steps.push(await ensureCrowdSecHubReady(Math.min(timeoutMs, 75_000)));
  const installedCollections = [];
  let percent = 35;
  if (collections.length === 0) {
    await progress(
      "Install CrowdSec collections",
      70,
      "No CrowdSec collections configured for the selected services.",
      { services, collections, status: "skipped" },
    );
  } else {
    for (const collection of collections) {
      steps.push(
        await runStep(
          Math.min(percent, 85),
          `Install CrowdSec collection ${collection}`,
          crowdSecCollectionInstallCommand(collection),
          false,
          60_000,
        ),
      );
      installedCollections.push(collection);
      percent += Math.max(5, Math.floor(45 / Math.max(collections.length, 1)));
    }
  }
  steps.push(
    await runStep(
      90,
      "Reload CrowdSec",
      "timeout 45s systemctl reload crowdsec || timeout 75s systemctl restart crowdsec",
      false,
      90_000,
    ),
  );

  const lists = await applyCyberSecurityBlocklist(blocklist, bouncerEnabled, progress);
  const listsResult = {
    ...lists,
    allowlistCount: allowlist.length,
    trustedNetworksCount: trustedNetworks.length,
    unsupported: unsupportedListEntries,
  };

  await progress(
    "Collect protection status",
    98,
    "Collecting security service status after profile apply.",
  );
  const status = await collectCyberSecurityStatus(config);
  return {
    ...status,
    protectionStatus: status.firewallStatus === "running" &&
        status.crowdsecStatus === "running" &&
        status.bouncerStatus === "running"
      ? "protected"
      : status.protectionStatus,
    profileName,
    mode,
    level,
    decisionDuration,
    bouncerEnabled,
    services,
    installedCollections,
    policyArtifacts,
    lists: listsResult,
    steps,
  };
}

/**
 * Converges the Agent-owned blocklist decisions (reason `mnscloud-list`): new decisions are added
 * before stale or refreshed ones are deleted, so a listed address is never left unblocked.
 * Decisions made by CrowdSec scenarios or by an operator are never touched.
 */
async function applyCyberSecurityBlocklist(
  blocklist: BlocklistEntry[],
  bouncerEnabled: boolean,
  progress: (
    step: string,
    percent: number,
    message: string,
    extra?: Record<string, unknown>,
  ) => Promise<void>,
) {
  if (!bouncerEnabled) {
    await progress("Apply blocklist", 94, "Firewall bouncer disabled; blocklist not enforced.", {
      status: "warning",
    });
    return { blocklistStatus: "skipped", blocked: [] as string[], unblocked: [] as string[] };
  }
  const listed = await retryCrowdSecCommand(() =>
    runLocalCommand("cscli", ["decisions", "list", "-o", "json"], 45_000)
  );
  if (listed.code !== 0) {
    throw new Error(`Could not list CrowdSec decisions: ${listed.stderr || listed.stdout}`);
  }
  const plan = blocklistCommands(blocklist, managedListDecisions(parseJsonList(listed.stdout)));
  for (const args of [...plan.adds, ...plan.deletes]) {
    const result = await retryCrowdSecCommand(() => runLocalCommand("cscli", args, 30_000));
    if (result.code !== 0) {
      throw new Error(
        `cscli ${args.slice(0, 2).join(" ")} failed: ${result.stderr || result.stdout}`,
      );
    }
  }
  await progress(
    "Apply blocklist",
    94,
    `Blocklist applied: ${plan.applied.length} blocked, ${plan.removed.length} removed.`,
    { blocked: plan.applied, unblocked: plan.removed },
  );
  return { blocklistStatus: "applied", blocked: plan.applied, unblocked: plan.removed };
}

async function applyWindowsCyberSecurityProfile(
  config: AgentConfig,
  payload: Record<string, unknown> | null | undefined,
  progress: (
    step: string,
    percent: number,
    message: string,
    extra?: Record<string, unknown>,
  ) => Promise<void>,
) {
  assertCapability(config, "windows.service.manage");
  assertCapability(config, "security.crowdsec.manage");

  const timeoutMs = Math.max(
    120_000,
    Math.min(Number(payload?.["timeoutMs"] ?? 600_000), 1_800_000),
  );
  const profileName = typeof payload?.["profileName"] === "string"
    ? payload["profileName"]
    : "Windows security profile";
  const collections = payloadStringArray(payload, "collections", [
    "crowdsecurity/windows",
  ]);
  const steps = [];

  await progress(
    "Validate CrowdSec profile prerequisites",
    10,
    `Preparing to apply ${profileName}.`,
    { collections },
  );
  if (!(await commandAvailable("cscli"))) {
    throw new Error(
      "CrowdSec cscli is not available. Install protection first.",
    );
  }

  let percent = 35;
  for (const collection of collections) {
    await progress(
      `Install CrowdSec collection ${collection}`,
      Math.min(percent, 85),
      `Installing ${collection}.`,
    );
    steps.push(
      await runPowerShellInstallStep(
        `Install CrowdSec collection ${collection}`,
        crowdSecCollectionInstallPowerShellCommand(collection),
        Math.min(timeoutMs, 90_000),
        false,
      ),
    );
    percent += Math.max(5, Math.floor(45 / Math.max(collections.length, 1)));
  }
  steps.push(
    await runPowerShellInstallStep(
      "Restart CrowdSec services",
      "$services = @('crowdsec','cs-windows-firewall-bouncer','crowdsec-windows-firewall-bouncer'); foreach ($name in $services) { $svc = Get-Service -Name $name -ErrorAction SilentlyContinue; if ($svc) { Restart-Service -Name $svc.Name -Force -ErrorAction SilentlyContinue } }",
      90_000,
      true,
    ),
  );

  await progress(
    "Collect protection status",
    98,
    "Collecting Windows security service status after profile apply.",
  );
  const status = await collectCyberSecurityStatus(config);
  return {
    ...status,
    profileName,
    mode: payload?.["mode"] ?? "monitor",
    installedCollections: collections,
    steps,
  };
}

async function collectCyberSecurityStatus(config: AgentConfig) {
  if (IS_WINDOWS) return await collectWindowsCyberSecurityStatus();

  const nft = await commandAvailable("nft");
  const crowdsec = await commandAvailable("crowdsec");
  const cscli = await commandAvailable("cscli");
  const bouncer = await commandAvailable("crowdsec-firewall-bouncer");
  const hostname = await commandText("hostname -f 2>/dev/null || hostname");
  const kernelVersion = await commandText("uname -r");
  const osName = await commandText(
    '. /etc/os-release 2>/dev/null && printf "%s" "${NAME:-Linux}"',
    "Linux",
  );
  const osVersion = await commandText(
    '. /etc/os-release 2>/dev/null && printf "%s" "${VERSION_ID:-}"',
  );
  const privateIP = await commandText(
    "ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i==\"src\") {print $(i+1); exit}}'",
  );
  const nftRules = nft
    ? await runLocalCommand("nft", ["list", "ruleset"], config.commandTimeoutMs)
    : null;
  const crowdsecActive = await runLocalCommand("sh", [
    "-lc",
    "systemctl is-active crowdsec 2>/dev/null || true",
  ], 3000);
  const bouncerActive = await runLocalCommand("sh", [
    "-lc",
    "systemctl is-active crowdsec-firewall-bouncer 2>/dev/null || true",
  ], 3000);
  const firewallStatus = nft ? (nftRules?.code === 0 ? "running" : "error") : "missing";
  const crowdsecStatus = crowdsec || cscli
    ? (crowdsecActive.stdout === "active" ? "running" : "stopped")
    : "missing";
  const bouncerStatus = bouncer
    ? (bouncerActive.stdout === "active" ? "running" : "stopped")
    : "missing";
  const protectionStatus = firewallStatus === "running" &&
      crowdsecStatus === "running" && bouncerStatus === "running"
    ? "protected"
    : nft && (crowdsec || cscli) && bouncer
    ? "partial"
    : "unprotected";
  const securityEvents = await collectCrowdSecSecurityEvents(config);

  return {
    hostname,
    privateIP,
    osName,
    osVersion,
    kernelVersion,
    firewallBackend: "nftables",
    firewallStatus,
    crowdsecStatus,
    bouncerStatus,
    protectionStatus,
    crowdsecAlerts: securityEvents.alerts,
    crowdsecDecisions: securityEvents.decisions,
    binaries: { nft, crowdsec, cscli, bouncer },
  };
}

async function collectWindowsCrowdSecSecurityEvents(
  timeoutMs: number | (() => number) = WINDOWS_POWERSHELL_STATUS_TIMEOUT_MS,
) {
  const nextTimeout = () => typeof timeoutMs === "function" ? timeoutMs() : timeoutMs;
  if (nextTimeout() < 1_000) {
    return { alerts: [], decisions: [], budgetExhausted: true };
  }
  const cscli = await commandAvailable("cscli", nextTimeout());
  if (!cscli) return { alerts: [], decisions: [], budgetExhausted: false };
  if (nextTimeout() < 1_000) {
    return { alerts: [], decisions: [], budgetExhausted: true };
  }

  const alertsResult = await runWindowsPrivileged(
    "crowdsec-events-alerts",
    { confirm: true },
    nextTimeout(),
  );
  if (nextTimeout() < 1_000) {
    return {
      alerts: parseJsonList(alertsResult.stdout),
      decisions: [],
      budgetExhausted: true,
    };
  }
  const decisionsResult = await runWindowsPrivileged(
    "crowdsec-events-decisions",
    { confirm: true },
    nextTimeout(),
  );

  return {
    alerts: parseJsonList(alertsResult.stdout).slice(0, 200),
    decisions: parseJsonList(decisionsResult.stdout).slice(0, 500),
    budgetExhausted: nextTimeout() <= 0,
  };
}

async function windowsServiceStatus(
  serviceNames: string[],
  timeoutMs = WINDOWS_POWERSHELL_STATUS_TIMEOUT_MS,
) {
  const names = serviceNames.map(powerShellQuote).join(",");
  const result = await runPowerShell(
    `$names = @(${names}); $svc = Get-Service -ErrorAction SilentlyContinue | Where-Object { $names -contains $_.Name -or $names -contains $_.DisplayName } | Select-Object -First 1; if ($svc) { $svc.Status.ToString().ToLowerInvariant() } else { 'missing' }`,
    timeoutMs,
  );
  if (result.code !== 0 || !result.stdout) return "missing";
  const status = result.stdout.trim().toLowerCase();
  return status === "running" ? "running" : status === "missing" ? "missing" : "stopped";
}

/** An executable at its MSI install path: a package installed after the Agent started is not on its PATH. */
async function windowsInstalledExe(path: string, timeoutMs = WINDOWS_POWERSHELL_STATUS_TIMEOUT_MS) {
  const found = await commandText(
    `$path = "${path}"; if (Test-Path -LiteralPath $path) { $path }`,
    "",
    timeoutMs,
  );
  return found.trim() || null;
}

let lastWindowsCyberSecurityStatus: Record<string, unknown> | undefined;

async function collectWindowsCyberSecurityStatus() {
  const deadline = Date.now() + WINDOWS_STATUS_BUDGET_MS;
  const remainingMs = () => deadline - Date.now();
  const previous = lastWindowsCyberSecurityStatus;
  const keep = <T>(field: string, value: T, budgetExhausted: boolean) =>
    keepWindowsStatusLastKnownValue(value, previous?.[field] as T | undefined, budgetExhausted);
  const read = async <T>(fallback: T, operation: (timeoutMs: number) => Promise<T>) =>
    await readWindowsStatusWithBudget(remainingMs, fallback, operation);
  const readBinary = async (commands: string[], path: string) => {
    for (const command of commands) {
      const commandResult = await read<string | null>(
        null,
        (timeoutMs) => commandAvailable(command, timeoutMs),
      );
      if (commandResult.value || commandResult.budgetExhausted) return commandResult;
    }
    return await read<string | null>(
      null,
      async (timeoutMs) => await windowsInstalledExe(path, timeoutMs),
    );
  };

  const crowdsecResult = await readBinary(["crowdsec"], WINDOWS_CROWDSEC_EXE);
  const cscliResult = await readBinary(["cscli"], WINDOWS_CSCLI_EXE);
  const bouncerResult = await readBinary([
    "cs-windows-firewall-bouncer",
    "crowdsec-windows-firewall-bouncer",
  ], WINDOWS_BOUNCER_EXE);
  const crowdsec = keep("crowdsec", crowdsecResult.value, crowdsecResult.budgetExhausted);
  const cscli = keep("cscli", cscliResult.value, cscliResult.budgetExhausted);
  const bouncer = keep("bouncer", bouncerResult.value, bouncerResult.budgetExhausted);

  const hostnameResult = await read(
    "",
    (timeoutMs) => commandText("[System.Net.Dns]::GetHostName()", "", timeoutMs),
  );
  const osNameResult = await read(
    "Windows",
    (timeoutMs) =>
      commandText("(Get-CimInstance Win32_OperatingSystem).Caption", "Windows", timeoutMs),
  );
  const osVersionResult = await read(
    "",
    (timeoutMs) => commandText("(Get-CimInstance Win32_OperatingSystem).Version", "", timeoutMs),
  );
  const kernelVersionResult = await read(
    "",
    (timeoutMs) => commandText("[System.Environment]::OSVersion.VersionString", "", timeoutMs),
  );
  const privateIPResult = await read("", (timeoutMs) =>
    commandText(
      "Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '169.254.*' -and $_.IPAddress -ne '127.0.0.1' } | Select-Object -First 1 -ExpandProperty IPAddress",
      "",
      timeoutMs,
    ));
  const firewallProfilesResult = await read("", async (timeoutMs) =>
    (await runPowerShell(
      "Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json -Compress",
      timeoutMs,
    )).stdout);
  const firewallProfiles = keep(
    "firewallProfiles",
    firewallProfilesResult.value,
    firewallProfilesResult.budgetExhausted,
  );
  const anyFirewallEnabled = anyWindowsFirewallProfileEnabled(firewallProfiles);
  const crowdsecStatusResult = crowdsec || cscli
    ? await read(
      "missing",
      (timeoutMs) => windowsServiceStatus(["crowdsec", "CrowdSec"], timeoutMs),
    )
    : { value: "missing", budgetExhausted: false };
  const bouncerStatusResult = bouncer
    ? await read("missing", (timeoutMs) =>
      windowsServiceStatus([
        "cs-windows-firewall-bouncer",
        "crowdsec-windows-firewall-bouncer",
        "CrowdSec Windows Firewall Bouncer",
      ], timeoutMs))
    : { value: "missing", budgetExhausted: false };
  const crowdsecStatus = keep(
    "crowdsecStatus",
    crowdsecStatusResult.value,
    crowdsecStatusResult.budgetExhausted,
  );
  const bouncerStatus = keep(
    "bouncerStatus",
    bouncerStatusResult.value,
    bouncerStatusResult.budgetExhausted,
  );
  const firewallStatusResult = anyFirewallEnabled ? "running" : "stopped";
  const firewallStatus = keep(
    "firewallStatus",
    firewallStatusResult,
    firewallProfilesResult.budgetExhausted,
  );
  const mergedCrowdsec = crowdsecResult.budgetExhausted
    ? keep("crowdsec", crowdsec, true)
    : crowdsec;
  const mergedCscli = cscliResult.budgetExhausted ? keep("cscli", cscli, true) : cscli;
  const mergedBouncer = bouncerResult.budgetExhausted ? keep("bouncer", bouncer, true) : bouncer;
  const protectionStatus = deriveWindowsProtectionStatus(
    firewallStatus,
    crowdsecStatus,
    bouncerStatus,
    mergedCrowdsec,
    mergedCscli,
    mergedBouncer,
  );
  let securityEvents = {
    alerts: (previous?.crowdsecAlerts as unknown[]) ?? [],
    decisions: (previous?.crowdsecDecisions as unknown[]) ?? [],
  };
  let crowdSecEventsBudgetExhausted = false;
  if (remainingMs() >= 1_000 && (mergedCscli || mergedCrowdsec)) {
    const eventsResult = await read(
      securityEvents,
      async () => {
        const collected = await collectWindowsCrowdSecSecurityEvents(() =>
          windowsStatusCallTimeout(remainingMs())
        );
        crowdSecEventsBudgetExhausted = collected.budgetExhausted;
        return { alerts: collected.alerts, decisions: collected.decisions };
      },
    );
    securityEvents = mergeWindowsCrowdSecSecurityEvents(
      eventsResult.value,
      previous
        ? {
          alerts: previous.crowdsecAlerts as unknown[],
          decisions: previous.crowdsecDecisions as unknown[],
        }
        : undefined,
      eventsResult.budgetExhausted || crowdSecEventsBudgetExhausted,
    );
  }

  const result = {
    hostname: keep("hostname", hostnameResult.value, hostnameResult.budgetExhausted),
    privateIP: keep("privateIP", privateIPResult.value, privateIPResult.budgetExhausted),
    osName: keep("osName", osNameResult.value, osNameResult.budgetExhausted),
    osVersion: keep("osVersion", osVersionResult.value, osVersionResult.budgetExhausted),
    kernelVersion: keep(
      "kernelVersion",
      kernelVersionResult.value,
      kernelVersionResult.budgetExhausted,
    ),
    firewallBackend: "windows-firewall",
    firewallStatus,
    crowdsecStatus,
    bouncerStatus,
    protectionStatus,
    crowdsecAlerts: securityEvents.alerts,
    crowdsecDecisions: securityEvents.decisions,
    binaries: { crowdsec: mergedCrowdsec, cscli: mergedCscli, bouncer: mergedBouncer },
    firewallProfiles,
  };
  lastWindowsCyberSecurityStatus = result;
  return result;
}

/** Package manager of this Linux host, from the installed tools (never from the platform). */
async function hostPackageManager(): Promise<PackageManager | null> {
  if (IS_WINDOWS) return "windows";
  if (await findExecutable("dpkg-query") && await findExecutable("apt-get")) return "dpkg";
  if (await findExecutable("rpm") && (await findExecutable("dnf") || await findExecutable("yum"))) {
    return "rpm";
  }
  if (await findExecutable("apk")) return "apk";
  return null;
}

async function hostRebootRequired(): Promise<boolean> {
  if (IS_WINDOWS) return false;
  try {
    await Deno.stat("/var/run/reboot-required");
    return true;
  } catch { /* Not a Debian reboot flag. */ }
  if (await findExecutable("needs-restarting")) {
    const result = await runLocalCommand("needs-restarting", ["-r"], 60_000);
    return result.code === 1;
  }
  return false;
}

const PATCH_PROGRESS_HEARTBEAT_MS = 5 * 60_000;

/**
 * H6 patch lane: a patch runs beside the job lane, so status, inventory, posture and simulation
 * jobs keep answering during an update of up to 150 minutes. Patches run one at a time (the
 * platform queues one patch job per server). While the lane is busy, the jobs that use the package
 * manager or restart services (the Agent itself included, which would kill a running apt/dpkg) are
 * queued behind the patch instead of running on the job lane; while they wait they report their
 * progress every 5 minutes, so their lease holds and the job lane stays free.
 */
let patchLane: Promise<void> = Promise.resolve();
let patchLaneJobs = 0;

const PATCH_LANE_CYBER_COMMANDS = new Set([
  "cyber.security.install",
  "cyber.security.profile.apply",
  ANTIVIRUS_COMMAND,
]);

/** Jobs that must not run while a patch holds the package manager (see the lane above). */
function waitsForPatchLane(job: LeaseJob): boolean {
  if (job.jobType === "runtime.update" || job.jobType === RUNTIME_RECONCILE_JOB_TYPE) return true;
  if (job.jobType !== "cyber.security") return false;
  const command = String((job as Record<string, unknown>)["command"] ?? job.commandType ?? "");
  return PATCH_LANE_CYBER_COMMANDS.has(command);
}

function enqueuePatchLane(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
  run: () => Promise<void>,
) {
  const waiting = patchLaneJobs > 0;
  patchLaneJobs++;
  let started = false;
  let timer: ReturnType<typeof setInterval> | null = null;
  if (waiting) {
    log("info", "Job waits for the running security patch.", {
      jobUUID: job.jobUUID,
      jobType: job.jobType,
    });
    const report = () =>
      reportJobProgress(
        config,
        job.jobUUID,
        agentUUID,
        agentToken,
        "waiting",
        1,
        "Waiting for the running security patch to finish",
        { jobType: job.jobType, status: "running" },
      );
    void report();
    timer = setInterval(() => {
      if (!started) void report();
    }, PATCH_PROGRESS_HEARTBEAT_MS);
  }
  patchLane = patchLane
    .then(async () => {
      started = true;
      if (timer !== null) clearInterval(timer);
      await run();
    })
    .catch(async (error) => {
      log("warn", "Patch lane job failed.", { jobUUID: job.jobUUID, error: String(error) });
      await failJob(
        config,
        job.jobUUID,
        agentUUID,
        agentToken,
        job.jobType === "cyber.security" ? "CYBER_COMMAND_FAILED" : "AGENT_JOB_FAILED",
        error instanceof Error ? error.message : String(error),
        job.jobType ?? undefined,
      ).catch((failError) =>
        log("warn", "Patch lane job failure was not reported.", {
          jobUUID: job.jobUUID,
          error: String(failError),
        })
      );
    })
    .finally(() => {
      if (timer !== null) clearInterval(timer);
      patchLaneJobs--;
    });
}

/** E2b simulation job: what the patch would change, nothing installed (security-patch-simulate.ts). */
async function executeCyberSecurityPatchSimulate(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
) {
  let request;
  try {
    request = parseSimulateRequest(job.payload);
  } catch (error) {
    await failJob(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "CYBER_PATCH_INVALID_REQUEST",
      error instanceof Error ? error.message : String(error),
      "cyber.security",
    );
    return;
  }
  // A patch holds the package manager (dpkg may be mid-transaction): answer at once, run nothing.
  const result = patchLaneJobs > 0 ? busySimulation(request) : await simulatePatch(request, {
    run: runLocalCommand,
    windows: IS_WINDOWS,
    powershell: powerShellExecutable,
    encode: encodePowerShell,
    manager: hostPackageManager,
    hasCommand: async (name) => await findExecutable(name) !== null,
    windowsPrivileged: (id, params, timeout) => runWindowsPrivileged(id, params, timeout),
  });
  await jsonRequest(config, `/agent/jobs/${job.jobUUID}/complete`, agentToken, agentUUID, {
    jobType: "cyber.security",
    result,
  });
  log("info", "Cyber Security patch simulation finished.", {
    jobUUID: job.jobUUID,
    outcome: result.outcome,
    upgrade: result.upgrade.length,
    install: result.install.length,
    remove: result.remove.length,
  });
}

/**
 * V6 patch job: validates the request, updates, refreshes the inventory (so the platform marks the
 * fixed findings), reports the result and only then reboots, when the run's policy asks for it.
 */
async function executeCyberSecurityPatch(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
) {
  // The last step is reported again every 5 minutes, so a long apt/dnf step keeps the job lease.
  let last = { step: "start", percent: 5, message: "Patch started" };
  const report = () =>
    reportJobProgress(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      last.step,
      last.percent,
      last.message,
      { status: "running" },
    );
  const progress = (step: string, percent: number, message: string) => {
    last = { step, percent, message };
    return report();
  };
  let request;
  try {
    request = parsePatchRequest(job.payload);
  } catch (error) {
    await failJob(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "CYBER_PATCH_INVALID_REQUEST",
      error instanceof Error ? error.message : String(error),
      "cyber.security",
    );
    return;
  }
  await progress("start", 5, "Patch started");
  const result = await withProgressHeartbeat(
    applyPatch(request, {
      run: runLocalCommand,
      windows: IS_WINDOWS,
      powershell: powerShellExecutable,
      encode: encodePowerShell,
      manager: hostPackageManager,
      rebootRequired: hostRebootRequired,
      hasCommand: async (name) => await findExecutable(name) !== null,
      windowsPrivileged: (id, params, timeout) => runWindowsPrivileged(id, params, timeout),
    }, progress),
    report,
    PATCH_PROGRESS_HEARTBEAT_MS,
  );
  await progress("inventory", 90, "Refreshing the software inventory");
  const inventoryRefreshed = await securityInventory.refreshNow(
    (payload) => jsonRequest(config, INVENTORY_PATH, agentToken, agentUUID, { ...payload }),
  ).catch(() => false);
  const changed = result.updated.length > 0 || (result.windows?.installed.length ?? 0) > 0;
  const reboot = result.outcome !== "failed" &&
    shouldReboot(request.rebootPolicy, result.rebootRequired, changed, request.scope);
  const final = { ...result, inventoryRefreshed, rebootScheduled: reboot };
  await jsonRequest(config, `/agent/jobs/${job.jobUUID}/complete`, agentToken, agentUUID, {
    jobType: "cyber.security",
    result: final,
  });
  log("info", "Cyber Security patch finished.", {
    jobUUID: job.jobUUID,
    outcome: result.outcome,
    updated: result.updated.length,
    reboot,
  });
  if (reboot) {
    const step = rebootStep(IS_WINDOWS);
    const answer = IS_WINDOWS
      ? await runWindowsPrivileged("windows-reboot", { delaySeconds: 120 }, 60_000)
      : await runLocalCommand(step.command, step.args, 60_000);
    if (answer.code !== 0) {
      log("warn", "Reboot after the patch could not be scheduled.", {
        jobUUID: job.jobUUID,
        code: answer.code,
      });
    }
  }
}

/** Host access of the V8 posture jobs (checks read files and run fixed commands only). */
function postureDeps(config: AgentConfig): PostureDeps {
  const index = Math.max(
    config.agentTokenFile.lastIndexOf("/"),
    config.agentTokenFile.lastIndexOf("\\"),
  );
  const dir = index >= 0 ? config.agentTokenFile.slice(0, index) : ".";
  return {
    run: runLocalCommand,
    windows: IS_WINDOWS,
    macos: IS_MACOS,
    powershell: powerShellExecutable,
    encode: encodePowerShell,
    readText: (path) => Deno.readTextFile(path).catch(() => null),
    statMode: async (path) => {
      try {
        const info = await Deno.stat(path);
        return { mode: info.mode ?? 0, uid: info.uid ?? -1 };
      } catch {
        return null;
      }
    },
    hasCommand: async (name) => !IS_WINDOWS && await findExecutable(name) !== null,
    writeText: (path, text) => writeAtomic(path, text),
    statePath: `${dir}${IS_WINDOWS ? "\\" : "/"}security-antivirus.json`,
    packageManager: hostPackageManager,
    now: () => new Date(),
    windowsPrivileged: (id, params, timeout) => runWindowsPrivileged(id, params, timeout),
  };
}

/**
 * V8 jobs: the daily hardening and antivirus check, and one antivirus action (update, scans, ClamAV
 * install). Both report the antivirus state so the platform shows it right after the action.
 */
async function executeCyberSecurityPosture(
  job: LeaseJob,
  command: string,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
) {
  let action;
  try {
    action = command === ANTIVIRUS_COMMAND ? parseAntivirusAction(job.payload) : null;
  } catch (error) {
    if (!(error instanceof AntivirusRequestError)) throw error;
    await failJob(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "CYBER_ANTIVIRUS_INVALID_REQUEST",
      error.message,
      "cyber.security",
    );
    return;
  }
  await reportJobProgress(
    config,
    job.jobUUID,
    agentUUID,
    agentToken,
    action ?? "check",
    10,
    action ? `Antivirus ${action} started` : "Hardening and antivirus check started",
    { status: "running" },
  );
  const deps = postureDeps(config);
  const result = action ? await runAntivirusAction(deps, action) : await collectPosture(deps);
  await jsonRequest(config, `/agent/jobs/${job.jobUUID}/complete`, agentToken, agentUUID, {
    jobType: "cyber.security",
    result,
  });
  log("info", "Cyber Security posture job finished.", {
    jobUUID: job.jobUUID,
    command,
    action,
    checks: result.checks?.length ?? null,
    threats: result.threats.length,
    outcome: result.actionResult?.outcome ?? null,
  });
}

/**
 * V9 job: reads one network device over SNMP GET. The device address and credential come from the
 * platform only for this leased job and are never written to disk or logs.
 */
async function executeNetworkDeviceCollect(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
) {
  let target;
  try {
    const material = await jsonRequest<{ data?: Record<string, unknown> }>(
      config,
      `/agent/cyber-security/network-devices/${job.jobUUID}/material`,
      agentToken,
      agentUUID,
      {},
    );
    target = parseMaterial(material.data ?? {});
    const result = await collectDevice(target, udpTransport());
    await jsonRequest(config, `/agent/jobs/${job.jobUUID}/complete`, agentToken, agentUUID, {
      jobType: "cyber.security",
      result,
    });
    log("info", "Network device collected.", {
      jobUUID: job.jobUUID,
      deviceUUID: result.deviceUUID,
      vendor: result.vendor,
      version: result.version,
    });
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    const message = error instanceof NetworkDeviceError
      ? detail
      : `Network device collection failed: ${detail}`;
    log("warn", "Network device collection failed.", { jobUUID: job.jobUUID, message });
    await failJob(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "CYBER_NETWORK_DEVICE_FAILED",
      message.slice(0, 500),
      "cyber.security",
    );
  }
}

async function executeCyberSecurityJob(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
) {
  const command = String(
    job.commandType ?? job.payload?.command ?? job.payload?.["command"] ?? "",
  );
  const leasedCommand = String(
    (job as Record<string, unknown>)["command"] ?? command,
  );
  try {
    if (leasedCommand === "cyber.security.status") {
      const result = await collectCyberSecurityStatus(config);
      await jsonRequest(
        config,
        `/agent/jobs/${job.jobUUID}/complete`,
        agentToken,
        agentUUID,
        {
          jobType: "cyber.security",
          result,
        },
      );
      log("info", "Cyber Security status collected.", {
        jobUUID: job.jobUUID,
        result,
      });
      return;
    }

    if (leasedCommand === "cyber.security.install") {
      const result = await installCyberSecurityStack(
        config,
        job.payload,
        agentUUID,
        agentToken,
        (step, percent, message, extra = {}) =>
          reportJobProgress(
            config,
            job.jobUUID,
            agentUUID,
            agentToken,
            step,
            percent,
            message,
            extra,
          ),
      );
      await jsonRequest(
        config,
        `/agent/jobs/${job.jobUUID}/complete`,
        agentToken,
        agentUUID,
        {
          jobType: "cyber.security",
          result,
        },
      );
      log("info", "Cyber Security stack installed.", {
        jobUUID: job.jobUUID,
        result,
      });
      return;
    }

    if (leasedCommand === "cyber.security.profile.apply") {
      const result = await applyCyberSecurityProfile(
        config,
        job.payload,
        (step, percent, message, extra = {}) =>
          reportJobProgress(
            config,
            job.jobUUID,
            agentUUID,
            agentToken,
            step,
            percent,
            message,
            extra,
          ),
      );
      await jsonRequest(
        config,
        `/agent/jobs/${job.jobUUID}/complete`,
        agentToken,
        agentUUID,
        {
          jobType: "cyber.security",
          result,
        },
      );
      log("info", "Cyber Security profile applied.", {
        jobUUID: job.jobUUID,
        result,
      });
      return;
    }

    if (leasedCommand === PATCH_COMMAND) {
      enqueuePatchLane(
        job,
        config,
        agentUUID,
        agentToken,
        () => executeCyberSecurityPatch(job, config, agentUUID, agentToken),
      );
      return;
    }

    if (leasedCommand === SIMULATE_COMMAND) {
      await executeCyberSecurityPatchSimulate(job, config, agentUUID, agentToken);
      return;
    }

    if (leasedCommand === POSTURE_COMMAND || leasedCommand === ANTIVIRUS_COMMAND) {
      await executeCyberSecurityPosture(job, leasedCommand, config, agentUUID, agentToken);
      return;
    }

    if (leasedCommand === NETWORK_DEVICE_COMMAND) {
      await executeNetworkDeviceCollect(job, config, agentUUID, agentToken);
      return;
    }

    if (
      leasedCommand === "openvault.tls.generate" ||
      leasedCommand === "openvault.tls.rotate"
    ) {
      const result = await generateOpenVaultTls(
        job.payload ?? undefined,
        leasedCommand === "openvault.tls.rotate",
        config.commandTimeoutMs,
      );
      await jsonRequest(
        config,
        `/agent/jobs/${job.jobUUID}/complete`,
        agentToken,
        agentUUID,
        {
          jobType: "cyber.security",
          result,
        },
      );
      log("info", "OpenVault TLS job completed.", {
        jobUUID: job.jobUUID,
        result,
      });
      return;
    }

    await failJob(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "CYBER_COMMAND_NOT_IMPLEMENTED",
      `${leasedCommand || "unknown"} is modeled but not implemented by this agent version yet.`,
      "cyber.security",
    );
  } catch (error) {
    if (
      leasedCommand === "cyber.security.install" ||
      leasedCommand === "cyber.security.profile.apply"
    ) {
      await reportJobProgress(
        config,
        job.jobUUID,
        agentUUID,
        agentToken,
        "failed",
        100,
        error instanceof Error ? error.message : String(error),
        {
          status: "failed",
          error: error instanceof Error ? error.message : String(error),
        },
      );
    }
    await failJob(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "CYBER_COMMAND_FAILED",
      error instanceof Error ? error.message : String(error),
      "cyber.security",
    );
  }
}

async function executeSbcRuntimeJob(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
) {
  const command = String(
    job.commandType ?? job.payload?.command ?? job.payload?.["command"] ?? "",
  );
  try {
    assertCapability(config, "voip.sbc.manage");
    if (command !== "voip.sbc.sync") {
      await failJob(
        config,
        job.jobUUID,
        agentUUID,
        agentToken,
        "SBC_RUNTIME_COMMAND_NOT_IMPLEMENTED",
        `${command || "unknown"} is not implemented by this agent version.`,
        "voip.sbc.runtime",
      );
      return;
    }
    const result = await runConfiguredShell(
      config.sbcSyncCommand,
      Math.max(config.commandTimeoutMs, 180_000),
    );
    await jsonRequest(
      config,
      `/agent/jobs/${job.jobUUID}/complete`,
      agentToken,
      agentUUID,
      {
        jobType: "voip.sbc.runtime",
        result: {
          command,
          stdout: result.stdout,
          stderr: result.stderr,
          serverUUID: payloadString(job.payload, "serverUUID"),
          reason: payloadString(job.payload, "reason"),
        },
      },
    );
    log("info", "SBC runtime job completed.", { jobUUID: job.jobUUID });
  } catch (error) {
    await failJob(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "SBC_RUNTIME_COMMAND_FAILED",
      error instanceof Error ? error.message : String(error),
      "voip.sbc.runtime",
    );
  }
}

async function executeSoftswitchRuntimeJob(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
) {
  const command = String(job.commandType ?? job.payload?.command ?? job.payload?.["command"] ?? "");
  try {
    assertCapability(config, "voip.softswitch.manage");
    if (
      ![
        "voip.softswitch.sync",
        "subscriber.registration.status",
        "subscriber.registration.list",
        "trunk.registration.status",
        "trunk.registration.list",
      ]
        .includes(command)
    ) {
      await failJob(
        config,
        job.jobUUID,
        agentUUID,
        agentToken,
        "SOFTSWITCH_RUNTIME_COMMAND_NOT_IMPLEMENTED",
        `${command || "unknown"} is not implemented by this agent version.`,
        "voip.softswitch.runtime",
      );
      return;
    }
    let result: { stdout: string; stderr: string; code?: number };
    if (command === "voip.softswitch.sync") {
      result = await runConfiguredShell(
        config.softswitchSyncCommand,
        Math.max(config.commandTimeoutMs, 180_000),
      );
    } else {
      const engine = payloadString(job.payload, "engine", String(job.engine ?? "")).toLowerCase();
      if (engine !== "kamailio") {
        throw new Error(
          `Softswitch runtime diagnostics are not implemented for engine: ${engine || "unknown"}.`,
        );
      }
      const isTrunkDiagnostic = command.startsWith("trunk.registration.");
      const targets = isTrunkDiagnostic
        ? (Array.isArray(job.payload?.trunks) ? job.payload.trunks : [])
        : (Array.isArray(job.payload?.subscribers) ? job.payload.subscribers : []);
      if (!targets.length || targets.length > 500) {
        throw new Error(
          `Softswitch ${isTrunkDiagnostic ? "trunk" : "subscriber"} diagnostic payload is invalid.`,
        );
      }
      const input = await Deno.makeTempFile({
        prefix: `mnscloud-softswitch-${isTrunkDiagnostic ? "trunks" : "subscribers"}-`,
        suffix: ".json",
      });
      try {
        await Deno.writeTextFile(
          input,
          JSON.stringify(isTrunkDiagnostic ? { trunks: targets } : { subscribers: targets }),
        );
        await Deno.chmod(input, 0o600);
        result = await runLocalCommand(
          isTrunkDiagnostic
            ? config.softswitchTrunkStatusCommand
            : config.softswitchSubscriberStatusCommand,
          ["--input", input],
          Math.max(config.commandTimeoutMs, 60_000),
        );
        if (result.code !== 0) {
          throw new Error(
            result.stderr || result.stdout || "Softswitch subscriber diagnostic failed.",
          );
        }
      } finally {
        await Deno.remove(input).catch(() => undefined);
      }
    }
    let diagnostic: unknown = null;
    try {
      diagnostic = JSON.parse(result.stdout);
    } catch {
      diagnostic = null;
    }
    await jsonRequest(config, `/agent/jobs/${job.jobUUID}/complete`, agentToken, agentUUID, {
      jobType: "voip.softswitch.runtime",
      result: {
        command,
        stdout: result.stdout,
        stderr: result.stderr,
        serverUUID: payloadString(job.payload, "serverUUID"),
        reason: payloadString(job.payload, "reason"),
        ...(diagnostic && typeof diagnostic === "object"
          ? diagnostic as Record<string, unknown>
          : {}),
      },
    });
    log("info", "Softswitch runtime job completed.", { jobUUID: job.jobUUID });
  } catch (error) {
    await failJob(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "SOFTSWITCH_RUNTIME_COMMAND_FAILED",
      error instanceof Error ? error.message : String(error),
      "voip.softswitch.runtime",
    );
  }
}

async function executeDatabaseSchemaReconcileJob(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
) {
  const capability = "mnscloud.database.schema.reconcile.v1";
  let script = "/opt/mnscloud/mnscloud-db/scripts/reconcile-database-schema.py";
  try {
    if (!config.capabilities[capability]) {
      throw new Error(`Agent capability is disabled: ${capability}.`);
    }
    if (IS_WINDOWS) {
      throw new Error("database.schema.reconcile is supported on Linux DB hosts only.");
    }
    const payload = job.payload && typeof job.payload === "object" ? job.payload : {};
    const stage = String(job.stage ?? payload.stage ?? "inspect");
    const schemaSha256 = String(job.schemaSha256 ?? payload.schemaSha256 ?? "");
    const scopesJson = job.scopesJson ?? payload.scopesJson ?? null;
    const scopes = Array.isArray(payload.scopes)
      ? payload.scopes.map((item) => String(item))
      : typeof scopesJson === "string"
      ? JSON.parse(scopesJson)
      : ["schema-reconcile"];
    const scope = String(scopes[0] ?? "schema-reconcile");
    const secretDelivery = (job.secretDelivery && typeof job.secretDelivery === "object"
      ? job.secretDelivery
      : payload.secretDelivery && typeof payload.secretDelivery === "object"
      ? payload.secretDelivery
      : { delivery: "local-env", path: "/etc/mnscloud/db-migration.env" }) as Record<
        string,
        unknown
      >;
    const migrationEnvPath = String(
      secretDelivery.path ?? payload.migrationEnvPath ?? "/etc/mnscloud/db-migration.env",
    );
    if (
      migrationEnvPath !== "/etc/mnscloud/db-migration.env" &&
      migrationEnvPath !== "/etc/mnscloud/db.env"
    ) {
      throw new Error("Migration env path is not allowlisted.");
    }
    if (String(secretDelivery.delivery ?? secretDelivery.mode ?? "local-env") === "openvault") {
      // OpenVault unwrap is job-bound and never logged. Until unwrap streaming is enrolled,
      // require the ceremony-staged local migration env at the allowlisted path.
      throw new Error(
        "OpenVault unwrap for schema migration is not active on this Agent; use local-env delivery at /etc/mnscloud/db-migration.env.",
      );
    }
    if (!schemaSha256 || !/^[a-fA-F0-9]{64}$/.test(schemaSha256)) {
      throw new Error("Valid schemaSha256 is required.");
    }

    await reportJobProgress(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "running",
      10,
      `Schema reconcile ${stage} started.`,
      { jobType: "database.schema.reconcile", stage, schemaSha256, scope },
    );

    const dbReleaseTag = String(job.dbReleaseTag ?? payload.dbReleaseTag ?? "");
    let releaseDirectory = "";
    if (dbReleaseTag) {
      releaseDirectory = await prepareSchemaRelease(
        "/opt/mnscloud/mnscloud-db",
        dbReleaseTag,
        schemaSha256,
        (args) =>
          runLocalCommand("git", args, Math.max(config.commandTimeoutMs, 180_000)),
      );
      script = `${releaseDirectory}/scripts/reconcile-database-schema.py`;
    }

    // Plan/apply are separate jobs; keep the reviewed plan artifact keyed by schema
    // SHA so apply can load the plan produced by the prior plan stage.
    const planDir = `/var/backups/schema-reconcile-${schemaSha256.toLowerCase()}`;
    const planPath = `${planDir}/plan.json`;
    const resultPath = `${planDir}/result-${job.jobUUID}.json`;
    const prepare = await runLocalCommand(
      "/bin/bash",
      ["-lc", `mkdir -p ${shellQuote(planDir)} && chmod 700 ${shellQuote(planDir)}`],
      Math.max(config.commandTimeoutMs, 30_000),
    );
    if (prepare.code !== 0) {
      throw new Error(`Unable to create schema reconcile work directory: ${prepare.stderr}`);
    }
    if (stage === "plan") {
      try {
        await Deno.remove(planPath);
      } catch {
        // Plan may not exist yet.
      }
    }
    if (stage === "apply") {
      try {
        await Deno.stat(planPath);
      } catch {
        throw new Error(
          `Reviewed plan is missing at ${planPath}; queue and complete a plan stage for this schema SHA first.`,
        );
      }
    }

    const command = [
      "python3",
      shellQuote(script),
      "--stage",
      shellQuote(stage),
      "--scope",
      shellQuote(scope),
      "--env",
      shellQuote(migrationEnvPath),
      "--expected-schema-sha256",
      shellQuote(schemaSha256),
      "--job-uuid",
      shellQuote(job.jobUUID),
      "--plan",
      shellQuote(planPath),
      "--result-json",
      shellQuote(resultPath),
    ].join(" ");

    let heartbeatCount = 0;
    const timeoutMs = Math.max(config.commandTimeoutMs, 3_600_000);
    const result = await withProgressHeartbeat(
      runLocalCommand("/bin/bash", ["-lc", command], timeoutMs),
      () =>
        reportJobProgress(
          config,
          job.jobUUID,
          agentUUID,
          agentToken,
          "running",
          40,
          `Schema reconcile ${stage} is still running.`,
          {
            jobType: "database.schema.reconcile",
            stage,
            schemaSha256,
            heartbeat: ++heartbeatCount,
          },
        ),
      Math.min(Math.max(Math.floor(timeoutMs / 12), 120_000), 300_000),
    );

    if (result.code !== 0) {
      const message = [
        `Schema reconcile ${stage} exited with code ${result.code}.`,
        result.stdout ? `stdout:\n${diagnosticOutput(result.stdout)}` : "",
        result.stderr ? `stderr:\n${diagnosticOutput(result.stderr)}` : "",
      ].filter(Boolean).join("\n");
      await failJob(
        config,
        job.jobUUID,
        agentUUID,
        agentToken,
        "SCHEMA_RECONCILE_FAILED",
        message,
        "database.schema.reconcile",
      );
      return;
    }

    let parsed: Record<string, unknown> = {
      stage,
      schemaSha256,
      scopes,
      status: "ok",
      dbReleaseTag: job.dbReleaseTag ?? payload.dbReleaseTag ?? null,
      clusterKey: payload.clusterKey ?? "primary",
      stdout: diagnosticOutput(result.stdout),
    };
    try {
      const raw = await Deno.readTextFile(resultPath);
      parsed = { ...parsed, ...JSON.parse(raw) };
    } catch {
      // Result file is optional when inspect prints JSON to stdout.
    }

    await jsonRequest(
      config,
      `/agent/jobs/${job.jobUUID}/complete`,
      agentToken,
      agentUUID,
      {
        jobType: "database.schema.reconcile",
        result: parsed,
      },
    );
    log("info", "Database schema reconcile completed.", {
      jobUUID: job.jobUUID,
      stage,
      schemaSha256,
      status: parsed.status ?? null,
    });
    try {
      const removed = await pruneSchemaArtifacts(
        "/opt/mnscloud/mnscloud-db",
        "/var/backups",
        { releaseDirectory, planDirectory: planDir },
        (args) => runLocalCommand("git", args, Math.max(config.commandTimeoutMs, 180_000)),
      );
      if (removed.length > 0) {
        log("info", "Old schema release checkouts and reconcile work directories removed.", {
          removed: removed.length,
        });
      }
    } catch (error) {
      log("warn", "Schema artifact cleanup failed; the reconcile result is unaffected.", {
        error: error instanceof Error ? error.message : String(error),
      });
    }
  } catch (error) {
    await failJob(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "SCHEMA_RECONCILE_FAILED",
      error instanceof Error ? error.message : String(error),
      "database.schema.reconcile",
    );
  }
}

async function runMaintenanceSql(
  env: { password: string; database: string },
  sql: string,
  timeoutMs: number,
) {
  const mariadb = await isExecutableFile("/usr/bin/mariadb")
    ? "/usr/bin/mariadb"
    : "/usr/local/bin/mariadb";
  // The password travels only through the child environment, never argv or logs.
  const process = new Deno.Command(mariadb, {
    args: ["-uroot", "--protocol=socket", "-N", "--batch", "--raw", env.database, "-e", sql],
    env: { MYSQL_PWD: env.password },
    stdin: "null",
    stdout: "piped",
    stderr: "piped",
  }).spawn();
  const result = await captureCommand(process, timeoutMs, () => {
    try {
      process.kill("SIGKILL");
    } catch { /* Process already exited. */ }
  });
  if (result.code !== 0) {
    throw new Error(`mariadb exited with code ${result.code}: ${diagnosticOutput(result.stderr)}`);
  }
  return parseBatchRows(result.stdout);
}

async function datadirFreeBytes(datadir: string) {
  const result = await runLocalCommand("df", ["-B1", "--output=avail", datadir], 30_000);
  return result.code === 0 ? parseDfAvailable(result.stdout) : Number.NaN;
}

async function tableFileBytes(datadir: string, database: string, table: string) {
  try {
    return (await Deno.stat(`${datadir.replace(/\/+$/, "")}/${database}/${table}.ibd`)).size;
  } catch {
    return null;
  }
}

async function executeDatabaseTableMaintenanceJob(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
) {
  const jobType = "database.table.maintenance";
  try {
    if (!config.capabilities[DATABASE_MAINTENANCE_CAPABILITY]) {
      throw new Error(`Agent capability is disabled: ${DATABASE_MAINTENANCE_CAPABILITY}.`);
    }
    const action = String(job.action ?? "inspect");
    if (action !== "inspect" && action !== "optimize") {
      throw new Error("Unsupported database maintenance action.");
    }
    const tables = selectMaintenanceTables((job as Record<string, unknown>).tables);
    const env = parseMaintenanceEnv(await Deno.readTextFile(DATABASE_MAINTENANCE_ENV_PATH));
    await reportJobProgress(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "inspect",
      5,
      `Database ${action} started.`,
      { jobType },
    );

    const datadir = (await runMaintenanceSql(env, "SELECT @@datadir", 60_000))[0]?.[0] ?? "";
    const list = tables.map((table) => `'${table}'`).join(",");
    const statsRows = await runMaintenanceSql(
      env,
      `SELECT TABLE_NAME, IFNULL(TABLE_ROWS,0), IFNULL(DATA_LENGTH,0), IFNULL(INDEX_LENGTH,0), IFNULL(DATA_FREE,0) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN (${list})`,
      120_000,
    );
    const freeBefore = await datadirFreeBytes(datadir);
    const results: Array<Record<string, unknown>> = [];
    for (const row of statsRows) {
      const table = row[0];
      results.push({
        table,
        estimatedRows: Number(row[1]),
        dataBytes: Number(row[2]),
        indexBytes: Number(row[3]),
        reclaimableBytes: Number(row[4]),
        fileBytes: await tableFileBytes(datadir, env.database, table),
        status: action === "inspect" ? "inspected" : "pending",
      });
    }

    if (action === "optimize") {
      let index = 0;
      for (const item of results) {
        index++;
        const table = String(item.table);
        const before = Number(item.fileBytes ?? Number(item.dataBytes) + Number(item.indexBytes));
        const free = await datadirFreeBytes(datadir);
        if (!hasRebuildDiskSpace(free, before)) {
          item.status = "skipped";
          item.message = `Not enough free disk: ${free} bytes free, ${before} bytes table.`;
          continue;
        }
        const percent = Math.min(95, 10 + Math.round((index - 1) / results.length * 85));
        await reportJobProgress(
          config,
          job.jobUUID,
          agentUUID,
          agentToken,
          "optimize",
          percent,
          `Rebuilding ${table} (${index}/${results.length}).`,
          { jobType },
        );
        const started = Date.now();
        try {
          const rows = await withProgressHeartbeat(
            runMaintenanceSql(
              env,
              `OPTIMIZE TABLE \`${env.database}\`.\`${table}\``,
              Math.max(config.commandTimeoutMs, 6 * 3_600_000),
            ),
            () =>
              reportJobProgress(
                config,
                job.jobUUID,
                agentUUID,
                agentToken,
                "optimize",
                percent,
                `Still rebuilding ${table}.`,
                { jobType },
              ),
            300_000,
          );
          const outcome = optimizeSucceeded(rows);
          const after = await tableFileBytes(datadir, env.database, table);
          item.status = outcome.ok ? "optimized" : "failed";
          item.message = outcome.message;
          item.fileBytesAfter = after;
          item.reclaimedBytes = after === null ? null : Math.max(0, before - after);
          item.durationMs = Date.now() - started;
        } catch (error) {
          item.status = "failed";
          item.message = error instanceof Error ? error.message.slice(0, 500) : String(error);
        }
      }
    }

    const optimized = results.filter((item) => item.status === "optimized");
    const freeAfter = await datadirFreeBytes(datadir);
    const result = {
      action,
      database: env.database,
      datadir,
      freeBytesBefore: Number.isFinite(freeBefore) ? freeBefore : null,
      freeBytesAfter: Number.isFinite(freeAfter) ? freeAfter : null,
      totalReclaimedBytes: optimized.reduce(
        (sum, item) => sum + Number(item.reclaimedBytes ?? 0),
        0,
      ),
      tables: results,
    };
    if (action === "optimize" && results.length && !optimized.length) {
      const reasons = results.map((item) => `${item.table}: ${item.message ?? item.status}`);
      await failJob(
        config,
        job.jobUUID,
        agentUUID,
        agentToken,
        "DATABASE_MAINTENANCE_NOTHING_OPTIMIZED",
        reasons.join("; ").slice(0, 2000),
        jobType,
      );
      return;
    }
    await jsonRequest(
      config,
      `/agent/jobs/${job.jobUUID}/complete`,
      agentToken,
      agentUUID,
      { jobType, result },
    );
    log("info", "Database table maintenance completed.", {
      jobUUID: job.jobUUID,
      action,
      optimized: optimized.length,
    });
  } catch (error) {
    await failJob(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "DATABASE_MAINTENANCE_FAILED",
      error instanceof Error ? error.message : String(error),
      jobType,
    );
  }
}

async function completeRuntimeReconcileJob(
  config: AgentConfig,
  jobUUID: string,
  agentUUID: string,
  agentToken: string,
  result: Record<string, unknown>,
) {
  // An apply may have restarted the database behind the API; retry the acknowledgement.
  let lastError: unknown = null;
  for (let attempt = 1; attempt <= 5; attempt++) {
    try {
      await jsonRequest(config, `/agent/jobs/${jobUUID}/complete`, agentToken, agentUUID, {
        jobType: RUNTIME_RECONCILE_JOB_TYPE,
        result,
      });
      return;
    } catch (error) {
      lastError = error;
      await new Promise((resolve) => setTimeout(resolve, attempt * 5_000));
    }
  }
  throw lastError instanceof Error ? lastError : new Error(String(lastError));
}

/** Dedicated database executor: secret material is fetched just in time and travels over stdin.
 * No request value can choose a command, path, environment file or SQL statement.
 */
/**
 * DNS module diagnosis: runs the fixed probe catalog against the requested target and reports the
 * result (or a fixed error code). The job carries only the target; nothing else can be chosen.
 */
async function executeDnsProbeJob(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
) {
  let body: Record<string, unknown>;
  try {
    const target = parseTarget(job.payload?.["target"]);
    const result = await runDnsProbe(
      target,
      denoProbeDeps(),
    );
    body = { jobType: DNS_PROBE_JOB_TYPE, result };
  } catch (error) {
    log("warn", "DNS probe could not run.", { jobUUID: job.jobUUID, error: String(error) });
    body = { jobType: DNS_PROBE_JOB_TYPE, errorCode: "DNS_PROBE_INVALID_TARGET" };
  }
  await jsonRequest(config, `/agent/jobs/${job.jobUUID}/complete`, agentToken, agentUUID, body);
  log("info", "DNS probe completed.", { jobUUID: job.jobUUID });
}

let dnsMonitorRunning = false;

/**
 * DNS continuous monitoring cycle: measured in the background so the job lane keeps leasing other
 * work; a cycle that arrives while the previous one still runs is dropped (the API offers the next
 * one 5 minutes later).
 */
function startDnsMonitorJob(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
) {
  if (dnsMonitorRunning) {
    log("warn", "DNS monitor cycle skipped: the previous one is still running.", {
      jobUUID: job.jobUUID,
    });
    return;
  }
  dnsMonitorRunning = true;
  (async () => {
    const started = Date.now();
    const cycle = await runDnsMonitor(job.payload?.["targets"], {
      ...denoProbeDeps(),
      query: denoMonitorQuery(),
    });
    await jsonRequest(config, `/agent/jobs/${job.jobUUID}/complete`, agentToken, agentUUID, {
      jobType: DNS_MONITOR_JOB_TYPE,
      ...cycle,
    });
    log("info", "DNS monitor cycle completed.", {
      jobUUID: job.jobUUID,
      targets: cycle.results.length,
      durationMs: Date.now() - started,
    });
  })().catch((error) =>
    log("warn", "DNS monitor cycle failed.", { jobUUID: job.jobUUID, error: String(error) })
  ).finally(() => {
    dnsMonitorRunning = false;
  });
}

/** Logs push revocation: start the node configuration pull now (the job carries no command). */
async function executeLogsRefreshJob(job: LeaseJob) {
  const started = await runLogsRefresh(async (args) => {
    const output = await new Deno.Command(args[0], {
      args: args.slice(1),
      stdout: "null",
      stderr: "null",
    }).output().catch(() => null);
    return Boolean(output?.success);
  });
  log(
    started ? "info" : "warn",
    started
      ? "Logs configuration refresh started."
      : "Logs configuration refresh unavailable on this host.",
    { jobUUID: job.jobUUID },
  );
}

async function executeAuthenticationLifecycleJob(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
) {
  const payload = job.payload ?? {};
  if (!["rotate", "uninstall"].includes(String(payload.action))) return;
  try {
    const child = new Deno.Command("python3", {
      args: ["/opt/mnscloud/mnscloud-authentication/scripts/lifecycle-authentication.py"],
      stdin: "piped",
      stdout: "null",
      stderr: "null",
    }).spawn();
    const timer = setTimeout(() => {
      try {
        child.kill("SIGKILL");
      } catch { /* exited */ }
    }, 900_000);
    try {
      const writer = child.stdin.getWriter();
      await writer.write(
        new TextEncoder().encode(
          JSON.stringify({
            api: config.apiBase,
            serverUUID: payload.serverUUID,
            installationUUID: job.jobUUID,
            leaseUUID: payload.leaseUUID,
            action: payload.action,
          }),
        ),
      );
      await writer.close();
      if (!(await child.status).success) throw new Error("Lifecycle adapter failed");
    } finally {
      clearTimeout(timer);
    }
    log("info", "Authentication lifecycle operation completed.", { jobUUID: job.jobUUID });
  } catch {
    await jsonRequest(
      config,
      `/authentication/runtime/installations/${job.jobUUID}/report`,
      agentToken,
      agentUUID,
      { state: "failed", leaseUUID: payload.leaseUUID },
    ).catch(() => undefined);
    log("warn", "Authentication lifecycle operation failed.", { jobUUID: job.jobUUID });
  }
}

async function executeAuthenticationDatabaseJob(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
) {
  const leaseUUID = String(job.payload?.leaseUUID ?? "");
  const identifier = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$|^[a-f0-9]{32}$/i;
  if (!identifier.test(job.jobUUID) || !identifier.test(leaseUUID)) return;
  const base = `/authentication/runtime/database-operations/${job.jobUUID}`;
  let adapterErrorCode: string | null = null;
  try {
    if (!config.capabilities["mnscloud.database.authentication.principal.v1"]) {
      throw new Error("Capability unavailable");
    }
    const material = await jsonRequest<{ data: Record<string, unknown> }>(
      config,
      `${base}/material`,
      agentToken,
      agentUUID,
      { leaseUUID },
    );
    const releaseDirectory = await prepareSchemaRelease(
      "/opt/mnscloud/mnscloud-db",
      String(material.data.dbReleaseTag ?? ""),
      String(material.data.schemaSha256 ?? ""),
      (args) => runLocalCommand("git", args, Math.max(config.commandTimeoutMs, 180_000)),
    );
    const child = new Deno.Command("python3", {
      args: [`${releaseDirectory}/scripts/authentication-principal.py`],
      stdin: "piped",
      stdout: "piped",
      stderr: "null",
    }).spawn();
    const timer = setTimeout(() => {
      try {
        child.kill("SIGKILL");
      } catch { /* already exited */ }
    }, 180_000);
    let output;
    try {
      const writer = child.stdin.getWriter();
      await writer.write(new TextEncoder().encode(JSON.stringify(material.data)));
      await writer.close();
      const [stdout, status] = await Promise.all([
        readCommandOutput(child.stdout, 70000),
        child.status,
      ]);
      output = { success: status.success, stdout };
    } catch (error) {
      try {
        child.kill("SIGKILL");
      } catch { /* exited */ }
      await child.status;
      throw error;
    } finally {
      clearTimeout(timer);
    }
    if (output.stdout.length > 70000) throw new Error("Provisioning adapter failed");
    let result: Record<string, unknown> = {};
    try {
      result = JSON.parse(output.stdout);
    } catch { /* treated as a generic failure below */ }
    if (!output.success || result.ok !== true) {
      // Only fixed adapter codes are forwarded; never adapter text.
      adapterErrorCode = result.errorCode === "AUTHENTICATION_DATABASE_HOST_MISMATCH"
        ? result.errorCode
        : null;
      throw new Error("Provisioning adapter failed");
    }
    await jsonRequest(config, `${base}/result`, agentToken, agentUUID, {
      leaseUUID,
      ...(result.caPem ? { caPem: result.caPem } : {}),
    });
    log("info", "Authentication database operation completed.", { jobUUID: job.jobUUID });
  } catch {
    // Do not forward adapter stderr, secret transport errors, SQL or response bodies.
    await jsonRequest(config, `${base}/result`, agentToken, agentUUID, {
      leaseUUID,
      errorCode: adapterErrorCode ?? "AUTHENTICATION_DATABASE_PROVISION_FAILED",
    }).catch(() => undefined);
    log("warn", "Authentication database operation failed.", {
      jobUUID: job.jobUUID,
      errorCode: adapterErrorCode ?? "AUTHENTICATION_DATABASE_PROVISION_FAILED",
    });
  }
}

async function runPrincipalAdapter(
  script: string,
  input: Record<string, unknown>,
  timeoutMs: number,
) {
  const child = new Deno.Command("python3", {
    args: [script],
    stdin: "piped",
    stdout: "piped",
    stderr: "null",
  }).spawn();
  const timer = setTimeout(() => {
    try {
      child.kill("SIGKILL");
    } catch { /* already exited */ }
  }, timeoutMs);
  try {
    const writer = child.stdin.getWriter();
    await writer.write(new TextEncoder().encode(JSON.stringify(input)));
    await writer.close();
    const [stdout, status] = await Promise.all([
      readCommandOutput(child.stdout, 70000),
      child.status,
    ]);
    let result: Record<string, unknown> = {};
    try {
      result = JSON.parse(stdout);
    } catch { /* generic failure below */ }
    return { ok: status.success && result.ok === true, errorCode: result.errorCode };
  } catch {
    try {
      child.kill("SIGKILL");
    } catch { /* exited */ }
    await child.status;
    return { ok: false, errorCode: undefined };
  } finally {
    clearTimeout(timer);
  }
}

async function executeDatabasePrincipalJob(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
) {
  let parsed;
  try {
    parsed = parseDatabasePrincipalJob(
      job as { jobUUID: string; payload?: Record<string, unknown> },
    );
  } catch {
    return;
  }
  const { leaseUUID, step } = parsed;
  const base = `/agent/database-principals/${job.jobUUID}`;
  let errorCode: string | null = null;
  try {
    const material = (await jsonRequest<{ data: Record<string, unknown> }>(
      config,
      `${base}/material`,
      agentToken,
      agentUUID,
      { leaseUUID },
    )).data;
    if (material.step !== step) throw new Error("Step changed");
    let outcome;
    if (step === "deliver") {
      const module = MODULE_DATABASE_CREDENTIAL_ADAPTERS[String(material.profile)];
      if (
        !config.capabilities[MODULE_DATABASE_CREDENTIAL_CAPABILITY] || !module ||
        !await fileExists(`${module.repo}/${module.adapter}`)
      ) {
        errorCode = "MODULE_DATABASE_MODULE_UNAVAILABLE";
        throw new Error("Module adapter unavailable");
      }
      // Restart, health proof and possible rollback of the module.
      outcome = await runPrincipalAdapter(
        `${module.repo}/${module.adapter}`,
        moduleAdapterInput(material),
        900_000,
      );
    } else {
      if (!config.capabilities[DATABASE_PRINCIPAL_CAPABILITY]) {
        throw new Error("Capability unavailable");
      }
      const releaseDirectory = await prepareSchemaRelease(
        "/opt/mnscloud/mnscloud-db",
        String(material.dbReleaseTag ?? ""),
        String(material.schemaSha256 ?? ""),
        (args) => runLocalCommand("git", args, Math.max(config.commandTimeoutMs, 180_000)),
      );
      outcome = await runPrincipalAdapter(
        `${releaseDirectory}/scripts/database-principal.py`,
        databaseAdapterInput(material, step),
        180_000,
      );
    }
    if (!outcome.ok) {
      errorCode = forwardedErrorCode(step, outcome.errorCode);
      throw new Error("Principal adapter failed");
    }
  } catch {
    // Never forward adapter output, secret transport errors, SQL or response bodies.
    const code = errorCode ?? genericErrorCode(step);
    await jsonRequest(config, `${base}/result`, agentToken, agentUUID, {
      leaseUUID,
      errorCode: code,
    })
      .catch(() => undefined);
    log("warn", "Database principal step failed.", { jobUUID: job.jobUUID, step, errorCode: code });
    return;
  }
  // After a successful step never report a failure: a failure would retire an account the module
  // already uses (an API node restarts its own API during delivery). Retry the success report; if
  // it never arrives, the lease expires and the idempotent adapters run the step again.
  for (let attempt = 1; attempt <= 12; attempt++) {
    try {
      await jsonRequest(config, `${base}/result`, agentToken, agentUUID, { leaseUUID });
      log("info", "Database principal step completed.", { jobUUID: job.jobUUID, step });
      return;
    } catch {
      await new Promise((resolve) => setTimeout(resolve, 10_000));
    }
  }
  log("warn", "Database principal result not delivered; the step will be retried.", {
    jobUUID: job.jobUUID,
    step,
  });
}

async function executeRuntimeReconcileJob(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
) {
  const jobType = RUNTIME_RECONCILE_JOB_TYPE;
  let workDir: string | null = null;
  try {
    if (!config.capabilities[RUNTIME_RECONCILE_CAPABILITY]) {
      throw new Error(`Agent capability is disabled: ${RUNTIME_RECONCILE_CAPABILITY}.`);
    }
    const request = parseRuntimeReconcileJob(job as unknown as Record<string, unknown>);
    const registry = RUNTIME_RECONCILE_PRODUCTS[request.product];
    const context = {
      jobType,
      stage: request.stage,
      product: request.product,
      resource: request.resource,
    };
    await reportJobProgress(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "prepare",
      10,
      `Runtime reconcile ${request.stage} started for ${request.resource}.`,
      context,
    );
    const release = await prepareModuleRelease(
      registry,
      request.releaseTag,
      (args) => runLocalCommand("git", args, Math.max(config.commandTimeoutMs, 180_000)),
    );
    workDir = await Deno.makeTempDir({ prefix: "mns-runtime-reconcile-" });
    await Deno.chmod(workDir, 0o700);
    let desiredPath: string | null = null;
    if (request.desired) {
      desiredPath = `${workDir}/desired.json`;
      await Deno.writeTextFile(desiredPath, JSON.stringify(request.desired), { mode: 0o600 });
    }
    const resultPath = `${workDir}/result.json`;
    const args = adapterArgs(
      request,
      registry,
      `${release}/${registry.adapter}`,
      desiredPath,
      resultPath,
    );
    const run = await withProgressHeartbeat(
      runLocalCommand("python3", args, Math.max(config.commandTimeoutMs, 900_000)),
      () =>
        reportJobProgress(
          config,
          job.jobUUID,
          agentUUID,
          agentToken,
          request.stage,
          50,
          `Runtime reconcile ${request.stage} is running.`,
          context,
        ),
      60_000,
    );
    let output: Record<string, unknown> | null = null;
    try {
      output = JSON.parse(await Deno.readTextFile(resultPath));
    } catch {
      output = null;
    }
    if (!output || output.ok !== true) {
      await failJob(
        config,
        job.jobUUID,
        agentUUID,
        agentToken,
        String(output?.errorCode ?? "RUNTIME_RECONCILE_FAILED"),
        String(output?.message ?? run.stderr ?? "Runtime reconcile adapter failed.").slice(0, 2000),
        jobType,
      );
      return;
    }
    // The edge env is the source of the ThemeDomain webapps paths: apply them to every domain.
    let themeDomains: string[] | undefined;
    if (
      request.product === "mnscloud-nginx" && request.stage === "apply" &&
      output.outcome === "applied"
    ) {
      try {
        themeDomains = await rerenderNginxEdgeDomains(config);
      } catch (error) {
        await failJob(
          config,
          job.jobUUID,
          agentUUID,
          agentToken,
          "THEME_DOMAIN_RENDER_FAILED",
          `Edge applied; ThemeDomain re-render failed and was restored: ${
            error instanceof Error ? error.message : String(error)
          }`.slice(0, 2000),
          jobType,
        );
        return;
      }
    }
    await completeRuntimeReconcileJob(config, job.jobUUID, agentUUID, agentToken, {
      ...output,
      ...(themeDomains ? { themeDomains } : {}),
      product: request.product,
      releaseTag: request.releaseTag,
    });
    log("info", "Runtime reconcile completed.", { jobUUID: job.jobUUID, ...context });
  } catch (error) {
    await failJob(
      config,
      job.jobUUID,
      agentUUID,
      agentToken,
      "RUNTIME_RECONCILE_FAILED",
      error instanceof Error ? error.message : String(error),
      jobType,
    );
  } finally {
    if (workDir) await Deno.remove(workDir, { recursive: true }).catch(() => undefined);
  }
}

async function executeLeasedJob(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
): Promise<void> {
  if (patchLaneJobs > 0 && waitsForPatchLane(job)) {
    enqueuePatchLane(
      job,
      config,
      agentUUID,
      agentToken,
      () => runLeasedJob(job, config, agentUUID, agentToken),
    );
    return;
  }
  await runLeasedJob(job, config, agentUUID, agentToken);
}

async function runLeasedJob(
  job: LeaseJob,
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
): Promise<void> {
  if (job.jobType === "filesystem.transfer") {
    await executeFilesystemTransfer(job, config, agentUUID, agentToken);
  } else if (job.jobType === "media.file.sync") {
    await syncMediaFileJob(job, config, agentUUID, agentToken);
  } else if (job.jobType === "pabx.command") {
    await executePabxCommandJob(job, config, agentUUID, agentToken);
  } else if (job.jobType === "cyber.security") {
    await executeCyberSecurityJob(job, config, agentUUID, agentToken);
  } else if (job.jobType === "nginx.edge") {
    await executeNginxEdgeJob(job, config, agentUUID, agentToken);
  } else if (job.jobType === "certbot") {
    await executeCertbotJob(job, config, agentUUID, agentToken);
  } else if (job.jobType === "website.site") {
    await executeWebsiteSiteJob(job, config, agentUUID, agentToken);
  } else if (job.jobType === "realtime.webrtc.edge") {
    await executeWebRtcEdgeJob(job, config, agentUUID, agentToken);
  } else if (job.jobType === "voip.sbc.runtime") {
    await executeSbcRuntimeJob(job, config, agentUUID, agentToken);
  } else if (job.jobType === "voip.softswitch.runtime") {
    await executeSoftswitchRuntimeJob(job, config, agentUUID, agentToken);
  } else if (job.jobType === "runtime.update") {
    await executeRuntimeUpdateJob(job, config, agentUUID, agentToken);
  } else if (job.jobType === "authentication.server.lifecycle") {
    await executeAuthenticationLifecycleJob(job, config, agentUUID, agentToken);
  } else if (job.jobType === "authentication.database.principal") {
    await executeAuthenticationDatabaseJob(job, config, agentUUID, agentToken);
  } else if (job.jobType === DATABASE_PRINCIPAL_JOB_TYPE) {
    await executeDatabasePrincipalJob(job, config, agentUUID, agentToken);
  } else if (job.jobType === "database.schema.reconcile") {
    // Same lock as the daily schema artifact prune: it never removes a checkout in use.
    await productLocks.run(
      "mnscloud-db",
      () => executeDatabaseSchemaReconcileJob(job, config, agentUUID, agentToken),
    );
  } else if (job.jobType === "database.table.maintenance") {
    await executeDatabaseTableMaintenanceJob(job, config, agentUUID, agentToken);
  } else if (job.jobType === RUNTIME_RECONCILE_JOB_TYPE) {
    // A product's housekeeping never runs while its configuration is being reconciled.
    const rawProduct = job.product ?? job.payload?.product;
    const product = typeof rawProduct === "string" ? rawProduct : "";
    await (/^mnscloud-[a-z0-9-]{1,48}$/.test(product)
      ? productLocks.run(
        product,
        () => executeRuntimeReconcileJob(job, config, agentUUID, agentToken),
      )
      : executeRuntimeReconcileJob(job, config, agentUUID, agentToken));
  } else if (job.jobType === LOGS_REFRESH_JOB_TYPE) {
    await executeLogsRefreshJob(job);
  } else if (job.jobType === DNS_PROBE_JOB_TYPE) {
    await executeDnsProbeJob(job, config, agentUUID, agentToken);
  } else if (job.jobType === DNS_MONITOR_JOB_TYPE) {
    startDnsMonitorJob(job, config, agentUUID, agentToken);
  } else {
    await uploadJob(job, config, agentUUID, agentToken);
  }
}

/** Leases and runs jobs; true when the API honored the long-poll, so the next lease can follow at once. */
async function pollJobs(
  config: AgentConfig,
  agentUUID: string,
  agentToken: string,
): Promise<boolean> {
  const waitSeconds = jobLongPollSeconds(config.jobWaitSeconds, config.requestTimeoutMs);
  const leaseConfig = waitSeconds > 0
    ? {
      ...config,
      requestTimeoutMs: jobLeaseRequestTimeoutMs(config.requestTimeoutMs, waitSeconds),
    }
    : config;
  const result = await jsonRequest<{ data?: { jobs?: LeaseJob[]; waitSeconds?: number } }>(
    leaseConfig,
    "/agent/jobs/lease",
    agentToken,
    agentUUID,
    waitSeconds > 0 ? { limit: 3, waitSeconds } : { limit: 3 },
  );
  for (const job of result.data?.jobs ?? []) {
    if (
      IS_WINDOWS && job.jobType === "runtime.update" &&
      (job.product ?? job.payload?.product ?? "mnscloud-agent") === "mnscloud-agent"
    ) {
      let updateState: string;
      try {
        updateState = await readWindowsUpdateState();
      } catch {
        continue;
      }
      const action = windowsUpdateReLeaseAction(updateState, job.jobUUID);
      if (action === "pending") {
        log(
          "info",
          "Windows update job was re-leased while still pending; leaving it in progress.",
          {
            jobUUID: job.jobUUID,
          },
        );
        continue;
      }
      if (action === "terminal") {
        await reportWindowsUpdateOutcome(config, agentUUID, agentToken);
        continue;
      }
    }
    // Serial execution bounds subprocesses and streams to one active leased job (a security patch
    // runs in its own lane, enqueuePatchLane, and DNS monitor cycles in the background).
    log("info", "Agent job leased.", {
      jobUUID: job.jobUUID,
      jobType: job.jobType ?? null,
      product: typeof job.product === "string"
        ? job.product
        : typeof job.payload?.product === "string"
        ? job.payload.product
        : null,
      capability: typeof job.capability === "string"
        ? job.capability
        : typeof job.payload?.capability === "string"
        ? job.payload.capability
        : null,
    });
    await executeLeasedJob(job, config, agentUUID, agentToken); // NOSONAR: intentional single-flight job lane.
  }
  return waitSeconds > 0 && Number(result.data?.waitSeconds ?? 0) > 0;
}

async function main() {
  if (IS_WINDOWS) {
    await enrollWindowsAgent({
      installJsonPath: `${PROGRAM_DATA}\\MNSCloud\\Agent\\install.json`,
      configPath: CONFIG_PATH,
      uuidPath: `${PROGRAM_DATA}\\MNSCloud\\Agent\\agent.uuid`,
      tokenPath: `${PROGRAM_DATA}\\MNSCloud\\Agent\\agent.token`,
      existingConfig: await optionalRead(CONFIG_PATH) ?? "",
    });
  }
  const config = await loadConfig();
  await applyRuntimeCapabilities(config);
  await ensureNginxEdgeRenderRevision(config).catch((error) =>
    log("warn", "ThemeDomain render revision update failed; vhosts kept.", String(error))
  );
  const agentUUID = await readText(config.agentUUIDFile);
  log("info", "Agent started.", {
    config: CONFIG_PATH,
    name: config.name,
    agentUUID,
  });
  await reportWindowsUpdateOutcome(config, agentUUID, await optionalRead(config.agentTokenFile));

  startPabxPresenceEvents(config, agentUUID);
  await securityInventory.load(inventoryCachePath(config.agentTokenFile));
  let lastHeartbeat = 0;
  let lastCyberSecuritySync = 0;
  let lastCapabilitiesRefresh = Date.now();
  let lastSelfObservation = 0;
  let lastSelfUpdateReportedAt: string | null = null;
  lastSelfUpdateReportedAt = await reportSelfUpdateOutcome(
    config,
    lastSelfUpdateReportedAt,
    Date.now(),
  );
  let jobPolling = false;
  let jobLongPoll = false;
  const reportError = (lane: string) => (error: unknown) =>
    log("warn", `Agent ${lane} failed.`, String(error));
  const eventlogRequest = eventLogDeps(async (body) => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), config.requestTimeoutMs);
    try {
      return await fetch(apiUrl(config, "/agent/eventlog"), {
        method: "POST",
        headers: bearerHeaders(await readText(config.agentTokenFile), agentUUID),
        body: JSON.stringify(body),
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }
  }, (level, message, extra) => log(level, message, extra));
  const journalShipManager = new JournalShipManager(config.agentTokenFile);
  const shutdownController = new AbortController();
  if (!IS_WINDOWS) {
    const shutdown = () => {
      journalShipManager.close();
      shutdownController.abort();
    };
    Deno.addSignalListener("SIGTERM", shutdown);
    Deno.addSignalListener("SIGINT", shutdown);
  }
  let lastJournalConfig = 0;
  let journalConfigBackoffMs = 60_000;
  let journalConfigFailureStep = 0;
  const housekeepingCycle = new HousekeepingCycle({
    products: () => installedRuntimeProducts(config),
    extra: () => schemaArtifactsHousekeeping(config),
    run: runLocalCommand,
    exists: pathExists,
    locks: productLocks,
    log,
    stateFile: HOUSEKEEPING_STATE_FILE,
  });
  await Promise.all([
    runLane(
      async () => {
        const now = Date.now();
        if (now - lastSelfObservation >= 300000) {
          lastSelfUpdateReportedAt = await reportSelfUpdateOutcome(
            config,
            lastSelfUpdateReportedAt,
            now,
          );
          const usage = Deno.memoryUsage();
          log("info", "Agent resource usage.", {
            rssBytes: usage.rss,
            heapUsedBytes: usage.heapUsed,
            heapTotalBytes: usage.heapTotal,
            externalBytes: usage.external,
            jobPolling,
            uptimeSeconds: Math.floor(performance.now() / 1000),
          });
          lastSelfObservation = now;
        }
        if (now - lastCapabilitiesRefresh >= 300000) {
          await applyRuntimeCapabilities(config);
          lastCapabilitiesRefresh = now;
        }
        const agentToken = await optionalRead(config.agentTokenFile);
        if (!agentToken) return;
        // A replacing MSI can leave update.json pending while rollback settles after this
        // process exits. Recheck the persisted terminal outcome on every periodic tick; the
        // marker makes successful reporting exactly once and failed requests retryable.
        await reportWindowsUpdateOutcome(config, agentUUID, agentToken);
        if (now - lastHeartbeat < config.heartbeatIntervalMs) return;
        let cyberSecurityStatus: Record<string, unknown> | null = null;
        if (now - lastCyberSecuritySync >= config.cyberSecuritySyncIntervalMs) {
          cyberSecurityStatus = await collectCyberSecurityStatus(config);
          lastCyberSecuritySync = now;
        }
        await heartbeat(config, agentUUID, agentToken, cyberSecurityStatus);
        lastHeartbeat = now;
      },
      Math.max(1000, Math.min(config.pollIntervalMs, config.heartbeatIntervalMs)),
      reportError("heartbeat"),
      shutdownController.signal,
    ),
    runLane(
      async () => {
        const agentToken = await optionalRead(config.agentTokenFile);
        if (!agentToken) return;
        jobPolling = true;
        try {
          jobLongPoll = await pollJobs(config, agentUUID, agentToken);
        } catch (error) {
          jobLongPoll = false;
          throw error;
        } finally {
          jobPolling = false;
        }
      },
      // The API long-poll already waited for work; an older API answers at once (normal interval).
      () => jobLongPoll ? 1000 : Math.max(1000, config.pollIntervalMs),
      reportError("jobs"),
      shutdownController.signal,
    ),
    runLane(
      async () => {
        if (!config.capabilities[JOURNAL_SHIP_CAPABILITY]) {
          journalShipManager.close();
          return;
        }
        const now = Date.now();
        if (now < lastJournalConfig) return;
        const agentToken = await optionalRead(config.agentTokenFile);
        if (!agentToken) return;
        try {
          const journalConfig = await fetchJournalConfig(
            config.apiBase,
            agentToken,
            agentUUID,
            config.requestTimeoutMs,
          );
          await journalShipManager.apply(journalConfig, agentToken);
          log("debug", "Journal shipper stats.", journalShipManager.stats());
          if (journalConfig.unavailable) {
            journalShipManager.close();
            lastJournalConfig = now + 15 * 60_000;
            journalConfigBackoffMs = 15 * 60_000;
            if (journalConfigFailureStep !== 15 * 60_000) {
              log("warn", "Journal config route is unavailable; journal shipping is stopped.");
              journalConfigFailureStep = 15 * 60_000;
            }
            return;
          }
          journalConfigBackoffMs = 60_000;
          journalConfigFailureStep = 0;
          lastJournalConfig = now + 60_000 +
            (crypto.getRandomValues(new Uint32Array(1))[0] % 20_001) -
            10_000;
        } catch (error) {
          const retryInMs = journalConfigBackoffMs;
          lastJournalConfig = now + retryInMs;
          journalConfigBackoffMs = Math.min(retryInMs * 2, 15 * 60_000);
          if (journalConfigFailureStep !== retryInMs) {
            log("warn", "Journal config fetch failed; retrying with backoff.", String(error));
            journalConfigFailureStep = retryInMs;
          }
        }
      },
      1000,
      reportError("journal shipper"),
      shutdownController.signal,
    ),
    // Daily (24 h + jitter) retention of every installed runtime product (Linux runtime hosts).
    ...(IS_WINDOWS || IS_MACOS ? [] : [
      runLane(
        async () => {
          await housekeepingCycle.tick();
        },
        60_000,
        reportError("housekeeping"),
        shutdownController.signal,
      ),
    ]),
    // Collects only when enabled and due (24 h + jitter or a package change); never in the heartbeat.
    runLane(
      async () => {
        await securityInventory.tick();
      },
      60_000,
      reportError("security inventory"),
      shutdownController.signal,
    ),
    ...(IS_WINDOWS
      ? [
        runLane(
          async () => {
            const agentToken = await optionalRead(config.agentTokenFile);
            if (!agentToken || !config.capabilities["windows.eventlog.read"]) return;
            await runEventLogCycle(config.eventlogStatePath, eventlogRequest);
          },
          config.eventlogIntervalMs,
          reportError("Windows Event Log"),
          shutdownController.signal,
        ),
      ]
      : []),
  ]);
}

if (import.meta.main) {
  main().catch((error) => {
    log("error", "Fatal agent error.", String(error));
    Deno.exit(1);
  });
}
