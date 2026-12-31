/**
 * Website edge serving (storefront S1b).
 *
 * - Platform nginx edge: `website.edge.ensure` keeps the `*.<base>` wildcard certificate (Let's Encrypt
 *   DNS-01) and one edge server for `*.<base>` that sends `/` to webapps with the original Host. The
 *   certbot hooks never see the Agent token: they only exchange files with the Agent process, which
 *   publishes the challenge through the API, waits for the authoritative TXT and releases it.
 * - Platform webapps hosts: `website.site` installs (download, SHA-256, site-install.sh) or removes
 *   (site-remove.sh) the static snapshot of one site.
 * - Tenant custom domains (S1b-2): `website.edge.domains` stores the ThemeDomains that serve a
 *   published site; their edge vhost sends `/` to webapps instead of the App.
 */

export const WEBSITE_SITE_CAPABILITY = "mnscloud.webapps.site.v1";
export const WEBSITE_RENEW_BEFORE_MS = 30 * 24 * 60 * 60 * 1000;
export const WEBSITE_SITE_MAX_ARCHIVE_BYTES = 100 * 1024 * 1024;

const LABEL = "[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?";
const HOST = new RegExp(`^(?=.{1,253}$)${LABEL}(\\.${LABEL})+$`);
const SITE_ID = /^[0-9a-f]{32}$/;
const VERSION = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const CHALLENGE_VALUE = /^[A-Za-z0-9_-]{20,128}$/;

export function websiteBase(value: unknown): string {
  const base = String(value ?? "").trim().toLowerCase().replace(/\.$/, "");
  if (!HOST.test(base)) throw new Error(`Invalid website base: ${String(value ?? "")}`);
  return base;
}

export function wildcardCertName(base: string) {
  return `wildcard.${websiteBase(base)}`;
}

export function websiteEdgeConfigFile(dir: string, base: string) {
  return `${dir.replace(/\/+$/, "")}/${websiteBase(base)}.conf`;
}

export const WEBSITE_SITE_DOMAINS_MAX = 5000;

/** State file of the site-mode ThemeDomains (JSON, not an nginx include: it does not end in .conf). */
export function websiteSiteDomainsFile(dir: string) {
  return `${dir.replace(/\/+$/, "")}/site-domains.json`;
}

/** The custom domains of a `website.edge.domains` job: valid hosts, lower case, unique, sorted. */
export function websiteSiteDomains(value: unknown): string[] {
  if (!Array.isArray(value)) throw new Error("Website site domains must be a list");
  if (value.length > WEBSITE_SITE_DOMAINS_MAX) {
    throw new Error(`Website site domains are limited to ${WEBSITE_SITE_DOMAINS_MAX}`);
  }
  const domains = new Set<string>();
  for (const item of value) {
    const domain = String(item ?? "").trim().toLowerCase().replace(/\.$/, "");
    if (!HOST.test(domain)) throw new Error(`Invalid website site domain: ${String(item ?? "")}`);
    domains.add(domain);
  }
  return [...domains].sort((a, b) => a.localeCompare(b));
}

/** Reads the stored state; a missing or damaged file means no site-mode domain (App mode). */
export function parseWebsiteSiteDomainsState(text: string | null): string[] {
  if (!text) return [];
  try {
    const parsed = JSON.parse(text);
    return websiteSiteDomains(Array.isArray(parsed) ? parsed : parsed?.domains);
  } catch {
    return [];
  }
}

/** WF1: the institutional website domains of a `website.edge.domains` job (optional list). */
export function websiteRootDomains(value: unknown): string[] {
  return value === undefined || value === null ? [] : websiteSiteDomains(value);
}

/** Root-mode (institutional website) domains of the stored state; missing or damaged = none. */
export function parseWebsiteRootDomainsState(text: string | null): string[] {
  if (!text) return [];
  try {
    const parsed = JSON.parse(text);
    return Array.isArray(parsed) ? [] : websiteRootDomains(parsed?.rootDomains);
  } catch {
    return [];
  }
}

/** How a ThemeDomain vhost serves `/`: the App, a tenant site snapshot or the institutional website. */
export type NginxEdgeRootMode = "app" | "site" | "website";

/** A tenant site wins over the institutional list (the database never lets both hold one domain). */
export function nginxEdgeRootMode(
  domain: string,
  site: Set<string>,
  root: Set<string>,
): NginxEdgeRootMode {
  if (site.has(domain)) return "site";
  return root.has(domain) ? "website" : "app";
}

export interface WebsiteEdgeRenderInput {
  base: string;
  sslEnabled: boolean;
  acmeRoot: string;
  apiUpstream: string;
  webappsUpstream: string;
  certificateDir: string;
  /** Headers of the site pages (`site` surface: snapshot or strict CSP, HSTS). */
  securityHeaders: string;
  /** http-level `map` the site headers use (`siteCspMap`); rendered before the servers. */
  siteCspMap?: string;
  /**
   * Edge locations of the webapps sub-path clients (`/customer-portal/`, `/pos/`, ...), rendered
   * with their own surface headers: the strict site CSP would break them.
   */
  appLocations?: string;
  /** `limit_req` on the public storefront API (only where the edge defines `mnscloud_api`). */
  publicApiRateLimit?: boolean;
}

/**
 * Public API routes reached from the sites (storefront, sign-up): throttled per client IP at the
 * edge with the shared `mnscloud_api` zone of the platform nginx edge, on top of the API limits.
 */
export function publicApiLocation(upstream: string, proto: string) {
  return `  location ^~ /api/v1/public/ {
    limit_req zone=mnscloud_api burst=60 nodelay;
    limit_req_status 429;
${proxyHeaders(proto)}
    proxy_pass ${upstream};
  }`;
}

/** The public storefront is served by the API on every site host, never by webapps. */
export function renderNginxEdgeStorefrontLocation(apiUpstream: string) {
  // The API router is mounted below /api/v1, while the public edge contract is /loja/.
  // Keep proxy_pass at the upstream origin because a URI suffix would otherwise replace the
  // rewritten request path (and api_upstream may be configured either as a variable or a URL).
  const apiOrigin = apiUpstreamOrigin(apiUpstream);
  return `  location = /loja { return 301 /loja/; }
  location ^~ /loja/ {
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Prefix /loja;
    rewrite ^/loja/(.*)$ /api/v1/loja/$1 break;
    proxy_pass ${apiOrigin};
  }`;
}

function apiUpstreamOrigin(apiUpstream: string) {
  const upstream = apiUpstream.trim();
  if (/^https?:\/\//i.test(upstream)) {
    return upstream.replace(/^(https?:\/\/[^/]+)(?:\/.*)?$/i, "$1");
  }
  if (upstream.startsWith("$")) return upstream.split("/", 1)[0];
  return upstream.replace(/\/.*$/, "");
}

function proxyHeaders(proto: string) {
  return [
    "    proxy_http_version 1.1;",
    "    proxy_set_header Host $host;",
    "    proxy_set_header X-Real-IP $remote_addr;",
    "    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
    `    proxy_set_header X-Forwarded-Proto ${proto};`,
  ].join("\n");
}

/**
 * Edge servers for `*.<base>`: port 80 answers ACME and redirects (or serves until the certificate
 * exists); 443 serves the wildcard certificate, `/api/` to the API and `/` to webapps (original Host).
 */
export function renderWebsiteEdgeConfig(input: WebsiteEdgeRenderInput) {
  const base = websiteBase(input.base);
  const storefrontLocation = renderNginxEdgeStorefrontLocation(input.apiUpstream);
  const site = `${
    proxyHeaders(input.sslEnabled ? "https" : "$scheme")
  }\n    proxy_pass ${input.webappsUpstream};`;
  const httpRoot = input.sslEnabled
    ? "  location / {\n    return 301 https://$host$request_uri;\n  }"
    : `  location / {\n${input.securityHeaders}\n${site}\n  }`;
  const common = `  if ($request_uri ~ "^//") {
    return 404;
  }

  location ^~ /.well-known/acme-challenge/ {
    root ${input.acmeRoot};
    default_type "text/plain";
    try_files $uri =404;
    access_log off;
  }`;
  const http = `# Generated by mnscloud-agent (website.edge.ensure) for *.${base}. Do not edit.
${input.siteCspMap ?? ""}server {
  listen 80;
  listen [::]:80;
  server_name *.${base};

${common}

${storefrontLocation}

${httpRoot}
}
`;
  if (!input.sslEnabled) return http;
  const cert = input.certificateDir.replace(/\/+$/, "");
  return `${http}
server {
  listen 443 ssl;
  listen [::]:443 ssl;
  http2 on;
  server_name *.${base};

  ssl_certificate ${cert}/fullchain.pem;
  ssl_certificate_key ${cert}/privkey.pem;
  ssl_protocols TLSv1.2 TLSv1.3;
  ssl_session_cache shared:SSL:10m;
  ssl_session_timeout 10m;
  add_header Strict-Transport-Security "max-age=31536000" always;

${common}

${
    input.publicApiRateLimit
      ? `${publicApiLocation(input.apiUpstream, "https")}\n\n`
      : ""
  }${storefrontLocation}

  location /api/ {
${proxyHeaders("https")}
    proxy_pass ${input.apiUpstream};
  }
${input.appLocations ? `\n  ${input.appLocations.trim()}\n` : ""}
  location / {
${input.securityHeaders}
${proxyHeaders("https")}
    proxy_pass ${input.webappsUpstream};
  }
}
`;
}

/**
 * certbot manual hooks: `auth` hands the validation to the Agent (request file) and waits for its
 * answer; `cleanup` asks the Agent to release it. No token or API call lives in the hook.
 */
export function websiteAcmeHookScript() {
  return `#!/usr/bin/env bash
# Generated by mnscloud-agent (website.edge.ensure). Exchanges DNS-01 challenges with the Agent process.
set -euo pipefail
dir="$(cd "$(dirname "$0")" && pwd)"
id="$(printf '%s' "\${CERTBOT_VALIDATION:?}" | sha256sum | cut -c1-32)"
umask 077
case "\${1:-}" in
  auth)
    printf '%s\\n%s\\n' "\${CERTBOT_DOMAIN:?}" "\${CERTBOT_VALIDATION}" > "$dir/req.$id.tmp"
    mv -f "$dir/req.$id.tmp" "$dir/req.$id"
    for _ in $(seq 1 900); do
      if [[ -f "$dir/ok.$id" ]]; then rm -f "$dir/ok.$id"; exit 0; fi
      if [[ -f "$dir/err.$id" ]]; then cat "$dir/err.$id" >&2; rm -f "$dir/err.$id"; exit 1; fi
      sleep 1
    done
    echo "the MNSCloud Agent did not publish the DNS-01 challenge in time" >&2
    exit 1
    ;;
  cleanup)
    printf '%s\\n' "\${CERTBOT_VALIDATION}" > "$dir/cleanup.$id.tmp"
    mv -f "$dir/cleanup.$id.tmp" "$dir/cleanup.$id"
    ;;
  *)
    echo "usage: $0 auth|cleanup" >&2
    exit 2
    ;;
esac
`;
}

export function certbotWildcardArgs(input: { base: string; hook: string; email?: string | null }) {
  const base = websiteBase(input.base);
  const email = String(input.email ?? "").trim();
  return [
    "certonly",
    "--manual",
    "--preferred-challenges",
    "dns",
    "--manual-auth-hook",
    `${input.hook} auth`,
    "--manual-cleanup-hook",
    `${input.hook} cleanup`,
    "--cert-name",
    wildcardCertName(base),
    "-d",
    `*.${base}`,
    // The Agent renews it (website.edge.ensure); certbot.timer and renew --webroot must skip it.
    "--no-autorenew",
    "--keep-until-expiring",
    "--agree-tos",
    "--non-interactive",
    ...(email ? ["--email", email] : ["--register-unsafely-without-email"]),
  ];
}

/** `notAfter=Jan 18 12:00:00 2027 GMT` from `openssl x509 -enddate -noout`. */
export function parseOpensslEndDate(output: string): Date | null {
  const match = output.match(/notAfter=(.+)$/m);
  if (!match) return null;
  const date = new Date(match[1].trim());
  return Number.isNaN(date.getTime()) ? null : date;
}

export function needsWildcardRenewal(expiresAt: Date | null, now = new Date()) {
  return !expiresAt || expiresAt.getTime() - now.getTime() < WEBSITE_RENEW_BEFORE_MS;
}

/** A hook request file: `<domain>\n<validation>\n`; the domain must be `*.<base>` or `<base>`. */
export function parseHookRequest(text: string, base: string) {
  const [domain = "", value = ""] = text.split("\n").map((line) => line.trim());
  const expected = websiteBase(base);
  const normalized = domain.toLowerCase().replace(/^\*\./, "");
  if (normalized !== expected) throw new Error(`DNS-01 domain ${domain} is not *.${expected}`);
  if (!CHALLENGE_VALUE.test(value)) throw new Error("DNS-01 validation value is invalid");
  return { name: `_acme-challenge.${expected}`, value };
}

export interface WebsiteChallengeApi {
  create(name: string, value: string): Promise<{ challengeUUID: string; state: string }>;
  get(challengeUUID: string): Promise<{ state: string; errorCode?: unknown }>;
  release(challengeUUID: string): Promise<void>;
}

export interface WebsiteChallengeDeps {
  api: WebsiteChallengeApi;
  /** True when every authoritative nameserver of the base answers the TXT value. */
  txtVisible(name: string, value: string): Promise<boolean>;
  sleep(ms: number): Promise<void>;
  now(): number;
}

/** Publishes one validation, waits for the platform DNS write and the authoritative TXT. */
export async function publishWebsiteChallenge(
  deps: WebsiteChallengeDeps,
  name: string,
  value: string,
  timeoutMs = 600_000,
) {
  const created = await deps.api.create(name, value);
  const deadline = deps.now() + timeoutMs;
  let state = created.state;
  while (state !== "published") {
    if (state === "failed" || state === "released") {
      throw new Error(`DNS-01 challenge ${state} by the platform DNS worker`);
    }
    if (deps.now() > deadline) throw new Error("DNS-01 challenge was not published in time");
    await deps.sleep(5000);
    state = (await deps.api.get(created.challengeUUID)).state;
  }
  while (!(await deps.txtVisible(name, value))) {
    if (deps.now() > deadline) {
      throw new Error("DNS-01 TXT is not visible on every authoritative nameserver");
    }
    await deps.sleep(5000);
  }
  return created.challengeUUID;
}

export interface WebsiteSiteCommand {
  script: "site-install.sh" | "site-remove.sh";
  args: string[];
  artifactUrl?: string;
  sha256?: string;
}

/**
 * Validated arguments of the webapps site scripts (the archive path is added after download). An
 * install names either an https `artifactUrl` or a `snapshot` rendered by the API (S1c), which is
 * downloaded from `apiUrl(path)` (the Agent's own API, so the Agent bearer is sent).
 */
export function websiteSiteCommand(
  command: string,
  payload: Record<string, unknown>,
  apiUrl?: (path: string) => string,
): WebsiteSiteCommand {
  const site = String(payload.site ?? "").trim().toLowerCase();
  if (!SITE_ID.test(site)) throw new Error("Website site id must be 32 hex characters");
  if (command === "remove") return { script: "site-remove.sh", args: ["--site", site] };
  if (command !== "install") throw new Error(`Unknown website site command: ${command}`);
  const version = String(payload.version ?? "").trim();
  const sha256 = String(payload.sha256 ?? "").trim().toLowerCase();
  const snapshot = String(payload.snapshot ?? "").trim().toLowerCase();
  if (snapshot && !SITE_ID.test(snapshot)) {
    throw new Error("Website snapshot id must be 32 hex characters");
  }
  if (snapshot && !apiUrl) throw new Error("Website snapshot download needs the Agent API");
  const artifactUrl = snapshot && apiUrl
    ? apiUrl(`/agent/website/snapshots/${snapshot}`)
    : String(payload.artifactUrl ?? "").trim();
  if (!VERSION.test(version)) throw new Error("Website snapshot version is invalid");
  if (!SHA256.test(sha256)) throw new Error("Website snapshot SHA-256 is invalid");
  let url: URL;
  try {
    url = new URL(artifactUrl);
  } catch {
    throw new Error("Website snapshot URL is invalid");
  }
  if (url.protocol !== "https:" || url.username || url.password) {
    throw new Error("Website snapshot URL must be https");
  }
  const hosts = Array.isArray(payload.hosts)
    ? payload.hosts.map((host) => String(host).trim().toLowerCase())
    : [];
  if (!hosts.length || hosts.length > 20 || !hosts.every((host) => HOST.test(host))) {
    throw new Error("Website snapshot hosts are invalid");
  }
  return {
    script: "site-install.sh",
    args: [
      "--site",
      site,
      "--version",
      version,
      "--sha256",
      sha256,
      ...hosts.flatMap((host) => ["--host", host]),
    ],
    artifactUrl: url.toString(),
    sha256,
  };
}

export async function sha256Hex(data: Uint8Array<ArrayBuffer>) {
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest)).map((byte) => byte.toString(16).padStart(2, "0")).join(
    "",
  );
}
