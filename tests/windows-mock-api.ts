const output = Deno.args[0] ?? "windows-mock-api.json";
const requests: Array<Record<string, unknown>> = [];
async function record(request: Request, body: unknown) {
  requests.push({
    at: new Date().toISOString(),
    method: request.method,
    path: new URL(request.url).pathname,
    body,
  });
  await Deno.writeTextFile(output, JSON.stringify(requests, null, 2));
}

const server = Deno.serve({ port: 0 }, async (request) => {
  const url = new URL(request.url);
  let body: unknown = null;
  if (request.method !== "GET") {
    const text = await request.text();
    try {
      body = text ? JSON.parse(text) : null;
    } catch {
      body = text;
    }
  }
  await record(request, body);
  if (url.pathname.endsWith("/agent/enroll")) {
    return Response.json({
      data: { agentUUID: "00000000-0000-0000-0000-000000000001", agentToken: "mock-agent-token" },
    });
  }
  if (url.pathname.endsWith("/agent/heartbeat")) {
    return Response.json({ data: { jobs: [] } });
  }
  if (url.pathname.endsWith("/agent/jobs/lease")) {
    return Response.json({ data: { jobs: [], waitSeconds: 0 } });
  }
  if (url.pathname.includes("/agent/jobs/") && url.pathname.endsWith("/complete")) {
    return Response.json({ data: {} });
  }
  if (url.pathname.endsWith("/agent/capabilities")) return Response.json({ data: {} });
  return Response.json({ data: {} });
});

console.log(`http://127.0.0.1:${server.addr.port}`);
await server.finished;
