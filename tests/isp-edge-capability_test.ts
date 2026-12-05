import { assertEquals } from "https://deno.land/std@0.224.0/assert/mod.ts";
import { ispEdgeEnabled } from "../main.ts";

Deno.test({
  name: "network.access.provision.v1 needs executable updater and ISP_EDGE_ENABLED=1",
  // The capability is Linux-only (executable bit; the Windows Agent never declares it).
  ignore: Deno.build.os === "windows",
}, async () => {
  const dir = await Deno.makeTempDir();
  try {
    const script = `${dir}/update-isp-edge.sh`;
    const env = `${dir}/isp-edge.env`;
    assertEquals(await ispEdgeEnabled(script, env), false);
    await Deno.writeTextFile(script, "#!/bin/bash\n", { mode: 0o755 });
    assertEquals(await ispEdgeEnabled(script, env), false);
    await Deno.writeTextFile(env, "ISP_EDGE_ENABLED=0\n");
    assertEquals(await ispEdgeEnabled(script, env), false);
    await Deno.writeTextFile(env, "ISP_EDGE_ENABLED=1\n");
    assertEquals(await ispEdgeEnabled(script, env), true);
    await Deno.chmod(script, 0o644);
    assertEquals(await ispEdgeEnabled(script, env), false);
  } finally {
    await Deno.remove(dir, { recursive: true });
  }
});
