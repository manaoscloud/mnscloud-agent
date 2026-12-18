import { windowsRoleResources } from "./windows-roles.ts";

function assert(condition: unknown, message = "Assertion failed") {
  if (!condition) throw new Error(message);
}

Deno.test("normalizes every Windows role into bounded resources", () => {
  const resources = windowsRoleResources({
    roles: {
      iis_sites: [{ name: "Public site", up: 1, requests_per_sec: 12.5, connections: 3 }],
      iis_app_pools: [{ name: "Public pool", up: 0 }],
      sql_instances: [{ name: "MSSQLSERVER", up: 1, user_connections: 4, lock_waits_per_sec: 0 }],
      sql_databases: [{ name: "MSSQLSERVER/Inventory", online: 1 }],
      dhcp_scopes: [{ name: "scope-a", usage_percent: 42 }],
      hyperv_vms: [{ name: "app-vm", running: 1 }],
      certificates: [{ name: "CN=service [A1B2C3D4]", days_to_expiry: -2 }],
      scheduled_tasks: [{ name: "\\Ops\\Backup", last_run_failed: 1 }],
      ad_ds: [{ name: "domain.test", replication_failures: 2 }],
    },
  });
  assert(resources.length === 9);
  assert(
    resources.some((resource) =>
      resource.kind === "certificate" && resource.values.days_to_expiry === -2
    ),
  );
  assert(resources.every((resource) => resource.name.length <= 190));
});

Deno.test("ignores malformed values, duplicates, and excess entities", () => {
  const resources = windowsRoleResources({
    roles: {
      iis_sites: [
        null,
        { name: "ok", up: Number.NaN },
        { name: "ok", up: 1 },
        { name: "bad\nname", up: 1 },
        ...Array.from({ length: 30 }, (_, i) => ({ name: `site-${i}`, up: 1 })),
      ],
      certificates: [{ name: "x", days_to_expiry: Infinity }],
    },
  });
  assert(resources.length === 20);
  assert(resources.filter((resource) => resource.kind === "iis_site").length === 20);
  assert(!resources.some((resource) => resource.name === "bad\nname"));
  assert(windowsRoleResources(null).length === 0);
  assert(windowsRoleResources({ roles: [] }).length === 0);
  assert(windowsRoleResources({ roles: { iis_sites: "bad" } }).length === 0);
});
