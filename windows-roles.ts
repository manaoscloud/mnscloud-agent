import type { ResourceSample } from "./host-resources.ts";

const MAX_NAME = 190;
const MAX_PER_KIND = 20;
const roleKinds = [
  ["iis_sites", "iis_site", ["up", "requests_per_sec", "connections"]],
  ["iis_app_pools", "iis_app_pool", ["up"]],
  ["sql_instances", "sql_instance", ["up", "user_connections", "lock_waits_per_sec"]],
  ["sql_databases", "sql_database", ["online"]],
  ["dhcp_scopes", "dhcp_scope", ["usage_percent"]],
  ["hyperv_vms", "hyperv_vm", ["running"]],
  ["certificates", "certificate", ["days_to_expiry"]],
  ["scheduled_tasks", "scheduled_task", ["last_run_failed"]],
  ["ad_ds", "ad_ds", ["replication_failures"]],
] as const;

function boundedName(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const name = value.trim();
  if (!name || name.length > MAX_NAME) return null;
  if (
    [...name].some((character) => {
      const code = character.codePointAt(0) ?? 0;
      return code <= 0x1f || code === 0x7f;
    })
  ) return null;
  return name;
}

function boundedNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

/** Converts the bounded JSON emitted by windows-roles.ps1 into WN3 resources. */
export function windowsRoleResources(json: unknown): ResourceSample[] {
  if (!json || typeof json !== "object" || Array.isArray(json)) return [];
  const roles = (json as Record<string, unknown>).roles;
  if (!roles || typeof roles !== "object" || Array.isArray(roles)) return [];
  const result: ResourceSample[] = [];
  for (const [sourceKey, kind, metrics] of roleKinds) {
    const entries = (roles as Record<string, unknown>)[sourceKey];
    if (!Array.isArray(entries)) continue;
    const seen = new Set<string>();
    // Ignore malformed rows without allowing an unbounded script response to reach the
    // heartbeat. The helper already caps each kind, but keep this boundary defensive.
    for (const entry of entries.slice(0, 256)) {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
      const record = entry as Record<string, unknown>;
      const name = boundedName(record.name);
      if (!name || seen.has(name)) continue;
      const values: Record<string, number> = {};
      for (const metric of metrics) {
        const value = boundedNumber(record[metric]);
        if (value !== null) values[metric] = value;
      }
      if (!Object.keys(values).length) continue;
      seen.add(name);
      result.push({ kind, name, values });
      if (seen.size >= MAX_PER_KIND) break;
    }
  }
  return result;
}
