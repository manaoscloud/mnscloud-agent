import {
  anyWindowsFirewallProfileEnabled,
  FIREWALL_PROBE_FAILED,
  installerExit,
  installWindowsPackages,
  parsePackageInstallResult,
  runFirewallSafeguard,
  verifyWindowsInstaller,
  WINDOWS_INSTALLERS,
  windowsCollectionFromScript,
  windowsInstallOrder,
} from "./windows-installers.ts";

const assert = (value: unknown, message = "Assertion failed") => {
  if (!value) throw new Error(message);
};

Deno.test("pinned installer verification rejects size and hash mismatches", async () => {
  const installer = { ...WINDOWS_INSTALLERS.crowdsec, size: 1, hash: "00" };
  let rejected = false;
  try {
    await verifyWindowsInstaller(installer, new Uint8Array([1, 2]));
  } catch {
    rejected = true;
  }
  assert(rejected);
});

Deno.test("installer exit codes include reboot and already-installed results", () => {
  assert(
    JSON.stringify(installerExit(3010)) === JSON.stringify({ ok: true, rebootRequired: true }),
  );
  assert(installerExit(1638).ok);
  assert(!installerExit(1).ok);
  assert(
    JSON.stringify(parsePackageInstallResult({
      code: 0,
      stdout: JSON.stringify({ exitCode: 3010, rebootRequired: true }),
    })) === JSON.stringify({ code: 3010, rebootRequired: true }),
  );
});

Deno.test("package installation skips .NET when the runtime is present and handles 3010", async () => {
  const calls: string[] = [];
  const result = await installWindowsPackages({
    fetch: () => Promise.resolve(new Response(new Uint8Array())),
    fileSystem: { mkdir: async () => {}, write: async () => {}, remove: async () => {} },
    stateDir: "C:/ProgramData/MNSCloud/Agent/installers",
    dotnetRuntimePresent: () => Promise.resolve(true),
    installerPresent: (id) => Promise.resolve(id !== "dotnet-runtime-10"),
    helper: (id) => {
      calls.push(id);
      return Promise.resolve({
        code: 0,
        stdout: JSON.stringify({
          exitCode: id === "crowdsec" ? 3010 : 0,
          rebootRequired: id === "crowdsec",
        }),
        stderr: "",
      });
    },
  });
  assert(!result.rebootRequired);
  assert(!result.installed.includes("dotnet-runtime-10"));
  assert(result.skipped.includes("crowdsec"));
  assert(calls.length === 0);
});

Deno.test("firewall safeguard restores and stops the bouncer after a failed probe", async () => {
  const events: string[] = [];
  const result = await runFirewallSafeguard({
    snapshot: () => Promise.resolve("snapshot"),
    ensureManagementRules: () => {
      events.push("rules");
      return Promise.resolve();
    },
    change: () => {
      events.push("change");
      return Promise.resolve();
    },
    probe: () => Promise.resolve(false),
    sleep: () => Promise.resolve(),
    restore: () => {
      events.push("restore");
      return Promise.resolve();
    },
    stopBouncer: () => {
      events.push("stop");
      return Promise.resolve();
    },
  });
  assert(result.outcome === "rolled_back");
  assert(result.reason === FIREWALL_PROBE_FAILED);
  assert(events.join(",") === "rules,change,restore,stop");
});

Deno.test("firewall safeguard does not report rollback when recovery fails", async () => {
  let stopped = false;
  let rejected = false;
  try {
    await runFirewallSafeguard({
      snapshot: () => Promise.resolve("snapshot"),
      ensureManagementRules: () => Promise.resolve(),
      change: () => Promise.resolve(),
      probe: () => Promise.resolve(false),
      sleep: () => Promise.resolve(),
      restore: () => Promise.reject(new Error("restore failed")),
      stopBouncer: () => {
        stopped = true;
        return Promise.resolve();
      },
    });
  } catch {
    rejected = true;
  }
  assert(rejected);
  assert(stopped);
});

Deno.test("the .NET runtime installs before the firewall bouncer that needs it", () => {
  const order = windowsInstallOrder(false);
  assert(order.indexOf("dotnet-runtime-10") < order.indexOf("crowdsec-firewall-bouncer"));
  assert(!windowsInstallOrder(true).includes("dotnet-runtime-10"));
});

Deno.test("windowsCollectionFromScript reads quoted and bare collection names", () => {
  assert(
    windowsCollectionFromScript(
      "if (Get-Command cscli) { cscli hub update\ncscli collections install 'crowdsecurity/windows' --force }",
    ) === "crowdsecurity/windows",
  );
  assert(
    windowsCollectionFromScript("cscli collections install crowdsecurity/iis --force") ===
      "crowdsecurity/iis",
  );
  assert(windowsCollectionFromScript("Start-Service crowdsec") === null);
});

Deno.test("firewall safeguard retries the probe before rolling back", async () => {
  const events: string[] = [];
  let probes = 0;
  const result = await runFirewallSafeguard({
    snapshot: () => Promise.resolve("snapshot"),
    ensureManagementRules: () => Promise.resolve(),
    change: () => Promise.resolve(),
    probe: () => Promise.resolve(++probes === 3),
    restore: () => {
      events.push("restore");
      return Promise.resolve();
    },
    stopBouncer: () => {
      events.push("stop");
      return Promise.resolve();
    },
    sleep: (milliseconds) => {
      events.push(`sleep:${milliseconds}`);
      return Promise.resolve();
    },
  });
  assert(result.outcome === "changed");
  assert(probes === 3);
  assert(events.join(",") === "sleep:10000,sleep:10000");
});

Deno.test("firewall safeguard reports why it rolled back", async () => {
  const result = await runFirewallSafeguard({
    snapshot: () => Promise.resolve("snapshot"),
    ensureManagementRules: () => Promise.resolve(),
    change: () => Promise.reject(new Error("Could not start CrowdSec services")),
    probe: () => Promise.resolve(true),
    restore: () => Promise.resolve(),
    stopBouncer: () => Promise.resolve(),
  });
  assert(result.outcome === "rolled_back");
  assert(result.reason === "Could not start CrowdSec services");
});

Deno.test("Windows firewall profiles count as enabled for GpoBoolean 1 and true", () => {
  assert(anyWindowsFirewallProfileEnabled(
    '[{"Name":"Domain","Enabled":1},{"Name":"Public","Enabled":0}]',
  ));
  assert(anyWindowsFirewallProfileEnabled('[{"Name":"Domain","Enabled":true}]'));
  assert(
    !anyWindowsFirewallProfileEnabled(
      '[{"Name":"Domain","Enabled":0},{"Name":"Public","Enabled":false}]',
    ),
  );
  assert(!anyWindowsFirewallProfileEnabled('[{"Name":"Domain","Enabled":10}]'));
});
