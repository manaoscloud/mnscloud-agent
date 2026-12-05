import { assertEquals } from "https://deno.land/std@0.224.0/assert/mod.ts";
import {
  DEFAULT_NGINX_EDGE_WEBAPPS_PATHS,
  edgeSecurityHeaders,
  nginxEdgeWebapps,
  siteCspMap,
  siteCspVariable,
} from "./nginx-webapps.ts";

const legacyIni = {
  enabled: "false",
  upstream: "$webapps_upstream",
  paths: DEFAULT_NGINX_EDGE_WEBAPPS_PATHS,
};

Deno.test("an edge env with the proxy flag is authoritative for ThemeDomain paths", () => {
  const settings = nginxEdgeWebapps(legacyIni, {
    MNSCLOUD_ENABLE_WEBAPPS_PROXY: "true",
    MNSCLOUD_WEBAPPS_UPSTREAM: "http://webapps.internal:8080",
    MNSCLOUD_PHONEWEB_PATH: "/phoneweb/",
    MNSCLOUD_PULSE_PATH: "/pulse/",
  });
  assertEquals(settings.nginxEdgeWebappsEnabled, true);
  assertEquals(settings.nginxEdgeWebappsUpstream, "http://webapps.internal:8080");
  assertEquals(settings.nginxEdgeWebappsPaths, ["/phoneweb/", "/pulse/"]);
  const disabled = nginxEdgeWebapps(legacyIni, { MNSCLOUD_ENABLE_WEBAPPS_PROXY: "false" });
  assertEquals(disabled.nginxEdgeWebappsEnabled, false);
});

Deno.test("hosts without the proxy flag keep the legacy ini and env merge", () => {
  const settings = nginxEdgeWebapps({ ...legacyIni, enabled: "true" }, {
    MNSCLOUD_WEBAPPS_PATHS: "/extra/",
  });
  assertEquals(settings.nginxEdgeWebappsEnabled, true);
  assertEquals(settings.nginxEdgeWebappsPaths, [
    "/phoneweb/",
    "/pulse/",
    "/customer-portal/",
    "/pos/",
    "/conversations-app/",
    "/extra/",
  ]);
  assertEquals(nginxEdgeWebapps(legacyIni, {}).nginxEdgeWebappsEnabled, false);
});

Deno.test("the POS path is published once even when listed twice", () => {
  const settings = nginxEdgeWebapps(legacyIni, {
    MNSCLOUD_ENABLE_WEBAPPS_PROXY: "true",
    MNSCLOUD_CUSTOMER_PORTAL_PATH: "/customer-portal/",
    MNSCLOUD_POS_PATH: "/pos/",
    MNSCLOUD_WEBAPPS_PATHS: "/pos/",
  });
  assertEquals(settings.nginxEdgeWebappsPaths, ["/customer-portal/", "/pos/"]);
});

Deno.test("edge headers: App and softphone may use the microphone, only the softphone is framable", () => {
  const app = edgeSecurityHeaders("app", "");
  const softphone = edgeSecurityHeaders("softphone", "");
  const webapp = edgeSecurityHeaders("webapp", "");
  assertEquals(app.includes("frame-ancestors 'none'"), true);
  assertEquals(app.includes("microphone=(self)"), true);
  assertEquals(softphone.includes("frame-ancestors 'self'"), true);
  assertEquals(softphone.includes("microphone=(self)"), true);
  assertEquals(webapp.includes("frame-ancestors 'none'"), true);
  assertEquals(webapp.includes("microphone=()"), true);
  // POS web reads barcodes with the camera of its own origin.
  const scanner = edgeSecurityHeaders("scanner", "");
  assertEquals(scanner.includes("camera=(self)"), true);
  assertEquals(scanner.includes("microphone=()"), true);
  assertEquals(scanner.includes("frame-ancestors 'none'"), true);
  for (const other of [app, softphone, webapp]) assertEquals(other.includes("camera=()"), true);
  // Pulse records the punch position and its live photo with the geolocation and the camera of
  // its own origin; nobody else gets the geolocation.
  const timeclock = edgeSecurityHeaders("timeclock", "");
  assertEquals(timeclock.includes("geolocation=(self)"), true);
  assertEquals(timeclock.includes("camera=(self)"), true);
  assertEquals(timeclock.includes("microphone=()"), true);
  assertEquals(timeclock.includes("frame-ancestors 'none'"), true);
  for (const other of [app, softphone, webapp, scanner]) {
    assertEquals(other.includes("geolocation=()"), true);
  }
  // InfraGIS records the asset position and photographs assets: geolocation and camera.
  const field = edgeSecurityHeaders("field", "");
  assertEquals(field.includes("geolocation=(self)"), true);
  assertEquals(field.includes("camera=(self)"), true);
  assertEquals(field.includes("microphone=()"), true);
  assertEquals(field.includes("frame-ancestors 'none'"), true);
  assertEquals(app.split("\n").length, 5);
  // Tutorial videos: only the App frames youtube-nocookie.com.
  assertEquals(app.includes("frame-src 'self' https://www.youtube-nocookie.com;"), true);
  assertEquals(softphone.includes("frame-src"), false);
  assertEquals(webapp.includes("frame-src"), false);
});

Deno.test("the softphone path comes from MNSCLOUD_PHONEWEB_PATH, defaulting to /phoneweb/", () => {
  const custom = nginxEdgeWebapps(legacyIni, {
    MNSCLOUD_ENABLE_WEBAPPS_PROXY: "true",
    MNSCLOUD_PHONEWEB_PATH: "phone",
  });
  assertEquals(custom.nginxEdgeSoftphonePaths, ["/phone/", "/conversations-app/"]);
  assertEquals(nginxEdgeWebapps(legacyIni, {}).nginxEdgeSoftphonePaths, [
    "/phoneweb/",
    "/conversations-app/",
  ]);
  assertEquals(nginxEdgeWebapps(legacyIni, {}).nginxEdgeScannerPaths, ["/pos/"]);
  assertEquals(nginxEdgeWebapps(legacyIni, {}).nginxEdgeTimeclockPaths, ["/pulse/"]);
  assertEquals(nginxEdgeWebapps(legacyIni, {}).nginxEdgeFieldPaths, ["/infragis-mobile/"]);
  assertEquals(
    nginxEdgeWebapps(legacyIni, {
      MNSCLOUD_ENABLE_WEBAPPS_PROXY: "true",
      MNSCLOUD_PULSE_PATH: "ponto",
    }).nginxEdgeTimeclockPaths,
    ["/ponto/"],
  );
  assertEquals(
    nginxEdgeWebapps(legacyIni, {
      MNSCLOUD_ENABLE_WEBAPPS_PROXY: "true",
      MNSCLOUD_POS_PATH: "caixa",
    })
      .nginxEdgeScannerPaths,
    ["/caixa/"],
  );
});

Deno.test("edge headers carry HSTS per location (nginx drops the server-level add_header)", () => {
  for (
    const surface of [
      "app",
      "softphone",
      "scanner",
      "timeclock",
      "field",
      "webapp",
      "site",
      "website",
    ] as const
  ) {
    assertEquals(
      edgeSecurityHeaders(surface, "").includes(
        'add_header Strict-Transport-Security "max-age=31536000" always;',
      ),
      true,
      surface,
    );
  }
});

Deno.test("site surface: published snapshots run no script and post forms only to their origin", () => {
  const site = edgeSecurityHeaders("site", "  ");
  assertEquals(site.includes("script-src 'none'"), true);
  assertEquals(site.includes("style-src 'self';"), true);
  assertEquals(site.includes("'unsafe-inline'"), false);
  assertEquals(site.includes("form-action 'self'"), true);
  assertEquals(site.includes("frame-ancestors 'none'"), true);
  assertEquals(site.includes("geolocation=(), microphone=(), camera=()"), true);
  assertEquals(
    site.split("\n").every((line) =>
      line.startsWith("  add_header ") || line === "  proxy_hide_header X-Mnscloud-Site-Csp;"
    ),
    true,
  );
});

Deno.test("site surface: the snapshot policy goes through the file's map, with a fixed floor", () => {
  const variable = siteCspVariable("d_www.loja-exemplo.com.br");
  assertEquals(/^\$mns_site_csp_[0-9a-f]{16}$/.test(variable), true);
  // nginx builds one variables hash with 64-byte buckets: long names break the whole config.
  assertEquals(
    siteCspVariable(`d_${"a".repeat(60)}.${"b".repeat(60)}.example.com.br`).length,
    variable.length,
  );
  // Sanitized names alone would collide; the hash keeps them apart.
  assertEquals(siteCspVariable("d_a-b.com") === siteCspVariable("d_a.b.com"), false);
  assertEquals(siteCspVariable("d_A.com"), siteCspVariable("d_a.com"));
  const site = edgeSecurityHeaders("site", "  ", variable);
  assertEquals(site.includes("  proxy_hide_header X-Mnscloud-Site-Csp;"), true);
  assertEquals(site.includes(`add_header Content-Security-Policy "${variable}" always;`), true);
  assertEquals(
    site.includes(
      `add_header Content-Security-Policy "base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'" always;`,
    ),
    true,
  );
  const map = siteCspMap(variable);
  assertEquals(map.includes(`map $upstream_http_x_mnscloud_site_csp ${variable} {`), true);
  assertEquals(
    map.includes(
      `  "" "default-src 'none'; base-uri 'none'; object-src 'none'; script-src 'none';`,
    ),
    true,
  );
  assertEquals(map.includes("  default $upstream_http_x_mnscloud_site_csp;"), true);
});

Deno.test("website surface: the institutional site runs its own scripts, is never framed", () => {
  const website = edgeSecurityHeaders("website", "  ");
  assertEquals(website.includes("script-src 'self' 'unsafe-inline'"), true);
  assertEquals(website.includes("frame-ancestors 'none'"), true);
  assertEquals(website.includes("connect-src 'self';"), true);
  assertEquals(website.includes("script-src 'none'"), false);
  assertEquals(website.includes("geolocation=(), microphone=(), camera=()"), true);
  assertEquals(website.split("\n").every((line) => line.startsWith("  add_header ")), true);
});

Deno.test("the conversations app path is a default and an env path, published once", () => {
  assertEquals(DEFAULT_NGINX_EDGE_WEBAPPS_PATHS.split(",").includes("/conversations-app/"), true);
  const settings = nginxEdgeWebapps(legacyIni, {
    MNSCLOUD_ENABLE_WEBAPPS_PROXY: "true",
    MNSCLOUD_CONVERSATIONS_APP_PATH: "/conversations-app/",
    MNSCLOUD_WEBAPPS_PATHS: "/conversations-app/",
  });
  assertEquals(settings.nginxEdgeWebappsPaths, ["/conversations-app/"]);
});
