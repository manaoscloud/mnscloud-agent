// deno-lint-ignore-file no-import-prefix

import {
  assert,
  assertEquals,
  assertRejects,
  assertStringIncludes,
  assertThrows,
} from "jsr:@std/assert@1";
import {
  certbotWildcardArgs,
  needsWildcardRenewal,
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
  WEBSITE_SITE_DOMAINS_MAX,
  websiteAcmeHookScript,
  websiteBase,
  websiteEdgeConfigFile,
  websiteRootDomains,
  websiteSiteCommand,
  websiteSiteDomains,
  websiteSiteDomainsFile,
  wildcardCertName,
} from "./website-edge.ts";

const render = (sslEnabled: boolean, extra: Record<string, unknown> = {}) =>
  renderWebsiteEdgeConfig({
    base: "Prod.MNSCloud.Website.",
    sslEnabled,
    acmeRoot: "/var/www/certbot",
    apiUpstream: "$api_upstream",
    webappsUpstream: "$webapps_upstream",
    certificateDir: "/etc/letsencrypt/live/wildcard.prod.mnscloud.website/",
    securityHeaders: '    add_header X-Content-Type-Options "nosniff" always;',
    ...extra,
  });

Deno.test("website bases are normalized FQDNs; names derive from them", () => {
  assertEquals(websiteBase(" Prod.MNSCloud.Website. "), "prod.mnscloud.website");
  assertEquals(wildcardCertName("dev.mnscloud.website"), "wildcard.dev.mnscloud.website");
  assertEquals(
    websiteEdgeConfigFile("/etc/nginx/mnscloud/website/", "dev.mnscloud.website"),
    "/etc/nginx/mnscloud/website/dev.mnscloud.website.conf",
  );
  for (const bad of ["", "localhost", "*.x.com", "a..b", "x.com;include /etc", "../x.com"]) {
    assertThrows(() => websiteBase(bad));
  }
});

Deno.test("edge config serves *.<base>: HTTP only before the certificate, then redirect + 443 to webapps", () => {
  const http = render(false);
  assertStringIncludes(http, "server_name *.prod.mnscloud.website;");
  assertStringIncludes(http, "location ^~ /.well-known/acme-challenge/");
  assertStringIncludes(http, "proxy_pass $webapps_upstream;");
  assert(!http.includes("listen 443"), "no TLS server without a certificate");
  const https = render(true);
  assertStringIncludes(https, "return 301 https://$host$request_uri;");
  assertStringIncludes(https, "listen 443 ssl;");
  assertStringIncludes(
    https,
    "ssl_certificate /etc/letsencrypt/live/wildcard.prod.mnscloud.website/fullchain.pem;",
  );
  assertStringIncludes(https, "location /api/ {");
  assertStringIncludes(https, "proxy_pass $api_upstream;");
  assertStringIncludes(https, "proxy_set_header Host $host;");
  assertStringIncludes(https, "proxy_set_header X-Forwarded-Proto https;");
  assertStringIncludes(https, "location = /loja { return 301 /loja/; }");
  assertStringIncludes(https, "location ^~ /loja/");
  assertStringIncludes(https, "proxy_set_header X-Forwarded-Host $host;");
  assertStringIncludes(https, "proxy_set_header X-Forwarded-Prefix /loja;");
  assertEquals(https.split("proxy_pass $api_upstream;").length - 1, 3);
  assertEquals(
    https.match(/proxy_pass \$webapps_upstream;/g)?.length,
    1,
    "only 443 serves the sites",
  );
  assertStringIncludes(https, 'add_header X-Content-Type-Options "nosniff" always;');
});

Deno.test("storefront location overwrites forwarded host and always targets the API", () => {
  const location = renderNginxEdgeStorefrontLocation("http://api.internal:3000");
  assertEquals(
    location,
    `  location = /loja { return 301 /loja/; }
  location ^~ /loja/ {
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Prefix /loja;
    rewrite ^/loja/(.*)$ /api/v1/loja/$1 break;
    proxy_pass http://api.internal:3000;
  }`,
  );
  assert(!location.includes("$http_x_forwarded_host"));
});

Deno.test("storefront location rewrites to the API router with an upstream URI suffix", () => {
  const location = renderNginxEdgeStorefrontLocation("http://api.internal:3000/base/");
  assertStringIncludes(location, "rewrite ^/loja/(.*)$ /api/v1/loja/$1 break;");
  assertStringIncludes(location, "proxy_pass http://api.internal:3000;");
  assert(!location.includes("proxy_pass http://api.internal:3000/base/;"));

  const variableLocation = renderNginxEdgeStorefrontLocation("$api_upstream/base");
  assertStringIncludes(variableLocation, "proxy_pass $api_upstream;");
});

Deno.test("certbot runs DNS-01 with the local hooks and never auto-renews the wildcard", () => {
  const args = certbotWildcardArgs({
    base: "dev.mnscloud.website",
    hook: "/var/lib/x/hook.sh",
    email: "ops@example.com",
  });
  const text = args.join(" ");
  for (
    const part of [
      "certonly --manual --preferred-challenges dns",
      "--cert-name wildcard.dev.mnscloud.website",
      "-d *.dev.mnscloud.website",
      "--no-autorenew",
      "--non-interactive",
      "--email ops@example.com",
    ]
  ) {
    assertStringIncludes(text, part);
  }
  assertEquals(args[args.indexOf("--manual-auth-hook") + 1], "/var/lib/x/hook.sh auth");
  assertEquals(args[args.indexOf("--manual-cleanup-hook") + 1], "/var/lib/x/hook.sh cleanup");
  assert(
    certbotWildcardArgs({ base: "dev.mnscloud.website", hook: "/h" }).includes(
      "--register-unsafely-without-email",
    ),
  );
  const hook = websiteAcmeHookScript();
  assertStringIncludes(hook, '"$dir/req.$id"');
  assertStringIncludes(hook, '"$dir/cleanup.$id"');
  assert(!/token|curl|api\//i.test(hook), "the hook never calls the API");
});

Deno.test("renewal: missing or within 30 days", () => {
  const now = new Date("2026-10-24T00:00:00Z");
  assertEquals(
    parseOpensslEndDate("notAfter=Jan 18 12:00:00 2027 GMT\n")?.toISOString(),
    "2027-01-18T12:00:00.000Z",
  );
  assertEquals(parseOpensslEndDate("garbage"), null);
  assert(needsWildcardRenewal(null, now));
  assert(needsWildcardRenewal(new Date("2026-11-20T00:00:00Z"), now));
  assert(!needsWildcardRenewal(new Date("2026-12-01T00:00:00Z"), now));
});

Deno.test("hook requests must be the wildcard of the base with a valid value", () => {
  const value = "A".repeat(43);
  assertEquals(parseHookRequest(`*.dev.mnscloud.website\n${value}\n`, "dev.mnscloud.website"), {
    name: "_acme-challenge.dev.mnscloud.website",
    value,
  });
  assertThrows(
    () => parseHookRequest(`*.evil.example.com\n${value}\n`, "dev.mnscloud.website"),
    Error,
    "is not",
  );
  assertThrows(
    () => parseHookRequest("*.dev.mnscloud.website\nbad value\n", "dev.mnscloud.website"),
    Error,
    "invalid",
  );
});

Deno.test("a challenge is released for certbot only once published and visible on every nameserver", async () => {
  let clock = 0;
  const states = ["pending", "pending", "published"];
  let visible = 0;
  const id = await publishWebsiteChallenge(
    {
      api: {
        create: () => Promise.resolve({ challengeUUID: "c1", state: "pending" }),
        get: () => Promise.resolve({ state: states.shift() ?? "published" }),
        release: () => Promise.resolve(),
      },
      txtVisible: () => Promise.resolve(++visible >= 2),
      sleep: (ms) => Promise.resolve(void (clock += ms)),
      now: () => clock,
    },
    "_acme-challenge.dev.mnscloud.website",
    "A".repeat(43),
  );
  assertEquals(id, "c1");
  assertEquals(visible, 2);
  await assertRejects(
    () =>
      publishWebsiteChallenge(
        {
          api: {
            create: () => Promise.resolve({ challengeUUID: "c2", state: "failed" }),
            get: () => Promise.resolve({ state: "failed" }),
            release: () => Promise.resolve(),
          },
          txtVisible: () => Promise.resolve(true),
          sleep: () => Promise.resolve(),
          now: () => 0,
        },
        "n",
        "v",
      ),
    Error,
    "failed by the platform DNS worker",
  );
  await assertRejects(
    () =>
      publishWebsiteChallenge(
        {
          api: {
            create: () => Promise.resolve({ challengeUUID: "c3", state: "published" }),
            get: () => Promise.resolve({ state: "published" }),
            release: () => Promise.resolve(),
          },
          txtVisible: () => Promise.resolve(false),
          sleep: (ms) => Promise.resolve(void (clock += ms)),
          now: () => clock,
        },
        "n",
        "v",
        20_000,
      ),
    Error,
    "not visible",
  );
});

Deno.test("site commands are validated before the webapps scripts run", () => {
  const site = "0123456789abcdef0123456789abcdef";
  assertEquals(websiteSiteCommand("remove", { site }), {
    script: "site-remove.sh",
    args: ["--site", site],
  });
  const install = websiteSiteCommand("install", {
    site: site.toUpperCase(),
    version: "v3",
    sha256: "A".repeat(64),
    artifactUrl: "https://example.com/s.tar.gz",
    hosts: ["X.dev.mnscloud.website", "www.shop.test"],
  });
  assertEquals(install.args, [
    "--site",
    site,
    "--version",
    "v3",
    "--sha256",
    "a".repeat(64),
    "--host",
    "x.dev.mnscloud.website",
    "--host",
    "www.shop.test",
  ]);
  assertEquals([install.artifactUrl, install.sha256], [
    "https://example.com/s.tar.gz",
    "a".repeat(64),
  ]);
  const valid = {
    site,
    version: "v1",
    sha256: "a".repeat(64),
    artifactUrl: "https://example.com/s.tar.gz",
    hosts: ["a.example.com"],
  };
  for (
    const [change, message] of [
      [{ site: "xyz" }, "32 hex"],
      [{ version: "../x" }, "version"],
      [{ sha256: "1234" }, "SHA-256"],
      [{ artifactUrl: "http://example.com/s.tar.gz" }, "https"],
      [{ artifactUrl: "https://u:p@example.com/s" }, "https"],
      [{ hosts: [] }, "hosts"],
      [{ hosts: ["evil.test; include /etc/passwd"] }, "hosts"],
    ] as const
  ) {
    assertThrows(() => websiteSiteCommand("install", { ...valid, ...change }), Error, message);
  }
  assertThrows(() => websiteSiteCommand("purge", valid), Error, "Unknown");
});

Deno.test("sha256Hex matches the reference digest", async () => {
  assertEquals(
    await sha256Hex(new TextEncoder().encode("abc")),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  );
});

Deno.test("websiteSiteDomains normalizes, dedupes and sorts the site-mode ThemeDomains", () => {
  assertEquals(websiteSiteDomains(["Shop.Example.com.", "a.example.org", "shop.example.com"]), [
    "a.example.org",
    "shop.example.com",
  ]);
  assertEquals(websiteSiteDomains([]), []);
  assertThrows(() => websiteSiteDomains("shop.example.com"), Error, "list");
  assertThrows(() => websiteSiteDomains(["evil.test; include /etc/x"]), Error, "Invalid");
  assertThrows(() => websiteSiteDomains(["localhost"]), Error, "Invalid");
  assertThrows(
    () =>
      websiteSiteDomains(
        Array.from({ length: WEBSITE_SITE_DOMAINS_MAX + 1 }, (_, i) => `s${i}.example.com`),
      ),
    Error,
    "limited",
  );
});

Deno.test("site-mode state file is JSON beside the edge includes and tolerates damage", () => {
  assertEquals(
    websiteSiteDomainsFile("/etc/nginx/mnscloud/website/"),
    "/etc/nginx/mnscloud/website/site-domains.json",
  );
  assertEquals(
    parseWebsiteSiteDomainsState(JSON.stringify({ domains: ["b.example.com", "a.example.com"] })),
    [
      "a.example.com",
      "b.example.com",
    ],
  );
  assertEquals(parseWebsiteSiteDomainsState(null), []);
  assertEquals(parseWebsiteSiteDomainsState("{not json"), []);
  assertEquals(parseWebsiteSiteDomainsState(JSON.stringify({ domains: ["bad domain"] })), []);
});

Deno.test("websiteSiteCommand downloads an API-rendered snapshot from the Agent API", () => {
  const site = "0123456789abcdef0123456789abcdef";
  const base = {
    site,
    version: "v3-1a2b3c4d",
    sha256: "b".repeat(64),
    hosts: ["shop.example.com"],
  };
  const api = (path: string) => `https://nginx-dev1.publichost.cloud/api/v1${path}`;
  const command = websiteSiteCommand("install", {
    ...base,
    snapshot: "ABCDEF0123456789ABCDEF0123456789",
  }, api);
  assertEquals(
    command.artifactUrl,
    "https://nginx-dev1.publichost.cloud/api/v1/agent/website/snapshots/abcdef0123456789abcdef0123456789",
  );
  assertThrows(
    () => websiteSiteCommand("install", { ...base, snapshot: "../x" }, api),
    Error,
    "32 hex",
  );
  assertThrows(
    () => websiteSiteCommand("install", { ...base, snapshot: "a".repeat(32) }),
    Error,
    "Agent API",
  );
  assertThrows(
    () =>
      websiteSiteCommand(
        "install",
        { ...base, snapshot: "a".repeat(32) },
        () => "http://insecure/x",
      ),
    Error,
    "https",
  );
});

Deno.test("edge config: public API throttled only when asked, sub-path clients before the site", () => {
  const plain = render(true);
  assert(!plain.includes("limit_req"), "no limit_req without the edge zone");
  assert(!plain.includes("/api/v1/public/"));
  const hardened = render(true, {
    publicApiRateLimit: true,
    appLocations: "  location ^~ /customer-portal/ {\n    proxy_pass $webapps_upstream;\n  }",
  });
  assertStringIncludes(hardened, "location ^~ /api/v1/public/ {");
  assertStringIncludes(hardened, "limit_req zone=mnscloud_api burst=60 nodelay;");
  assertStringIncludes(hardened, "limit_req_status 429;");
  assert(
    hardened.indexOf("location ^~ /customer-portal/") <
      hardened.indexOf("  location / {\n    add_header"),
    "the sub-path clients come before the site location",
  );
  assertEquals(hardened.match(/limit_req zone=/g)?.length, 1, "only the 443 server throttles");
  const location = publicApiLocation("$api_upstream", "https");
  assertStringIncludes(location, "proxy_set_header X-Forwarded-Proto https;");
  assertStringIncludes(location, "proxy_pass $api_upstream;");
});

Deno.test("institutional root domains: optional list, stored beside the site domains", () => {
  assertEquals(websiteRootDomains(undefined), []);
  assertEquals(websiteRootDomains(null), []);
  assertEquals(websiteRootDomains(["WWW.Example.COM.", "www.example.com"]), ["www.example.com"]);
  assertThrows(() => websiteRootDomains("www.example.com"));
  const state = JSON.stringify({ domains: ["shop.example.net"], rootDomains: ["www.example.com"] });
  assertEquals(parseWebsiteRootDomainsState(state), ["www.example.com"]);
  assertEquals(parseWebsiteSiteDomainsState(state), ["shop.example.net"]);
  assertEquals(parseWebsiteRootDomainsState(JSON.stringify({ domains: [] })), []);
  assertEquals(parseWebsiteRootDomainsState(JSON.stringify(["a.example.com"])), []);
  assertEquals(parseWebsiteRootDomainsState("{not json"), []);
  const site = new Set(["shop.example.net", "both.example.org"]);
  const root = new Set(["www.example.com", "both.example.org"]);
  assertEquals(nginxEdgeRootMode("www.example.com", site, root), "website");
  assertEquals(nginxEdgeRootMode("shop.example.net", site, root), "site");
  assertEquals(nginxEdgeRootMode("both.example.org", site, root), "site");
  assertEquals(nginxEdgeRootMode("app.example.org", site, root), "app");
});
