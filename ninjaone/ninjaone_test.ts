/**
 * Unit tests for the `@dougschaefer/ninjaone` model. No network and no real
 * processes: `fetch`, `Deno.serve` and `Deno.Command` are replaced inside each
 * test and restored afterwards. Every value here is a placeholder.
 */
import {
  assert,
  assertEquals,
  assertMatch,
  assertRejects,
  assertStringIncludes,
} from "jsr:@std/assert@1.0.13";
import { stub } from "jsr:@std/testing@1.0.16/mock";
import {
  buildRunnerArgs,
  classifyCompletion,
  encodeArgValues,
  encodeRunnerArgs,
  model,
  resetTokenCache,
  RUNNER_SCRIPT,
  scrubSecrets,
  secretForms,
  tuning,
} from "./ninjaone.ts";
// Imported as text so the README runner is checked without file permissions.
import README from "../README.md" with { type: "text" };

const BASE = "https://ninja.example.com";

type Globals = ReturnType<typeof model.globalArguments.parse>;

// ------------------------------------------------------------- fixtures ---

interface Call {
  method: string;
  url: URL;
  headers: Record<string, string>;
  body: string;
}

type Route = (call: Call, n: number) => Response | Promise<Response>;

const json = (body: unknown, status = 200, headers: HeadersInit = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });

const TOKEN_OK = () => json({ access_token: "access-test", expires_in: 3600 });

/**
 * Replace global fetch with a router. `routes` keys are "METHOD /path"
 * (pathname only); the token endpoint answers by default. Unrouted calls fail
 * the test loudly.
 */
function mockFetch(routes: Record<string, Route>) {
  const calls: Call[] = [];
  const counts = new Map<string, number>();
  const original = globalThis.fetch;
  globalThis.fetch = (async (
    input: string | URL | Request,
    init: RequestInit = {},
  ) => {
    const url = new URL(typeof input === "string" ? input : input.toString());
    const method = (init.method ?? "GET").toUpperCase();
    const headers: Record<string, string> = {};
    new Headers(init.headers).forEach((v, k) => headers[k] = v);
    const call: Call = {
      method,
      url,
      headers,
      body: typeof init.body === "string" ? init.body : "",
    };
    calls.push(call);
    const key = `${method} ${url.pathname}`;
    const route = routes[key] ??
      (key === "POST /ws/oauth/token" ? TOKEN_OK : undefined);
    if (!route) throw new Error(`unrouted fetch: ${key}`);
    const n = counts.get(key) ?? 0;
    counts.set(key, n + 1);
    return await route(call, n);
  }) as typeof fetch;
  return {
    calls,
    apiCalls: (path: string) =>
      calls.filter((c) => c.url.pathname === `/api${path}`),
    restore: () => {
      globalThis.fetch = original;
    },
  };
}

/** A method context that records writes and logs; writes are readable back. */
function fakeContext(
  overrides: Partial<Globals> = {},
  stored: Record<string, Record<string, unknown>> = {},
) {
  const globalArgs = model.globalArguments.parse({
    baseUrl: BASE,
    clientId: "client-id-test",
    clientSecret: "fake-secret",
    timeoutMs: 1000,
    runnerScriptName: "Test Runner",
    ...overrides,
  });
  const store = new Map(Object.entries(stored));
  const writes: {
    spec: string;
    name: string;
    data: Record<string, unknown>;
  }[] = [];
  const logs: { msg: string; props?: Record<string, unknown> }[] = [];
  const context = {
    globalArgs,
    logger: {
      info: (msg: string, props?: Record<string, unknown>) =>
        logs.push({ msg, props }),
    },
    readResource: (name: string) => Promise.resolve(store.get(name) ?? null),
    writeResource: (
      spec: string,
      name: string,
      data: Record<string, unknown>,
    ) => {
      writes.push({ spec, name, data });
      store.set(name, data);
      return Promise.resolve({ name });
    },
  };
  const logText = () =>
    logs.map((l) => `${l.msg} ${JSON.stringify(l.props ?? {})}`).join("\n");
  return { context, writes, logs, logText, store };
}

const USER_AUTH = {
  "user-auth": {
    baseUrl: BASE,
    refreshToken: "fake-rt-1",
    scope: "monitoring management control offline_access",
    signedInAt: "2026-01-01T00:00:00.000Z",
  },
};

/** Defaults each test relies on: no cached tokens, no real waiting. */
function setup() {
  resetTokenCache();
  tuning.pollMs = 0;
  tuning.maxPages = 1000;
  tuning.maxAttempts = 3;
  tuning.maxRetryAfterMs = 0;
}

function form(body: string): Record<string, string> {
  return Object.fromEntries(new URLSearchParams(body));
}

const nowSec = () => Math.floor(Date.now() / 1000);

async function gunzipB64(b64: string): Promise<Uint8Array> {
  const bin = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  return new Uint8Array(
    await new Response(
      new Blob([bin]).stream().pipeThrough(new DecompressionStream("gzip")),
    ).arrayBuffer(),
  );
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const d = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new Uint8Array(bytes)),
  );
  return Array.from(d).map((b) => b.toString(16).padStart(2, "0")).join("")
    .toUpperCase();
}

const deviceRow = (id: number, systemName: string) => ({
  id,
  systemName,
  displayName: systemName,
  dnsName: `${systemName}.example.com`,
  organizationId: 5,
  locationId: 7,
  nodeClass: "WINDOWS_WORKSTATION",
  approvalStatus: "APPROVED",
  offline: false,
  lastContact: 1700000000,
});

// -------------------------------------------------------------- schemas ---

Deno.test("schema: credential and secret fields are sensitive and vaulted", () => {
  const r = model.resources;
  assertEquals(r.userAuth.schema.shape.refreshToken.meta()?.sensitive, true);
  assertEquals(r.userAuth.vaultName, "ninjaone");
  assertEquals(r.installer.schema.shape.url.meta()?.sensitive, true);
  assertEquals(r.installer.vaultName, "ninjaone");
  const g = model.globalArguments.shape;
  assertEquals(g.clientId.meta()?.sensitive, true);
  assertEquals(g.clientSecret.meta()?.sensitive, true);
  const ps = model.methods.runPowerShell.arguments.shape;
  assertEquals(ps.secretArgs.meta()?.sensitive, true);
});

Deno.test("schema: baseUrl must be https", () => {
  const bad = model.globalArguments.safeParse({ baseUrl: "http://x.example" });
  assertEquals(bad.success, false);
});

Deno.test("check credentials-configured fails without client credentials", async () => {
  const check = model.checks["credentials-configured"];
  const missing = await check.execute({
    globalArgs: model.globalArguments.parse({}),
  });
  assertEquals(missing.pass, false);
  assertStringIncludes(missing.errors![0], "clientId and clientSecret");
  const ok = await check.execute({
    globalArgs: model.globalArguments.parse({
      clientId: "a",
      clientSecret: "b",
    }),
  });
  assertEquals(ok.pass, true);
});

// ------------------------------------------------------- organizations ---

Deno.test("listOrganizations: client-credentials token, one detailed call", async () => {
  setup();
  const f = mockFetch({
    "GET /api/v2/organizations-detailed": () =>
      json([{
        id: 5,
        name: "Acme",
        description: "Placeholder org",
        nodeApprovalMode: "AUTOMATIC",
        locations: [{ id: 7, name: "Main Office" }],
      }]),
  });
  try {
    const { context, writes } = fakeContext();
    await model.methods.listOrganizations.execute({}, context);
    const tok = f.calls[0];
    assertEquals(tok.url.toString(), `${BASE}/ws/oauth/token`);
    assertEquals(form(tok.body), {
      grant_type: "client_credentials",
      client_id: "client-id-test",
      client_secret: "fake-secret",
      scope: "monitoring management",
    });
    const call = f.apiCalls("/v2/organizations-detailed")[0];
    assertEquals(call.headers.authorization, "Bearer access-test");
    assertEquals(call.url.searchParams.get("pageSize"), "1000");
    assertEquals(writes[0].spec, "organizations");
    assertEquals(writes[0].data.count, 1);
    assertEquals(writes[0].data.truncated, false);
    assertEquals(
      (writes[0].data.organizations as { locations: unknown[] }[])[0]
        .locations,
      [{ id: 7, name: "Main Office" }],
    );
  } finally {
    f.restore();
  }
});

Deno.test("token failure surfaces status and hint, writes nothing", async () => {
  setup();
  const f = mockFetch({
    "POST /ws/oauth/token": () => json({ error: "invalid_client" }, 401),
  });
  try {
    const { context, writes } = fakeContext();
    const err = await assertRejects(() =>
      model.methods.listOrganizations.execute({}, context)
    );
    assertStringIncludes((err as Error).message, "HTTP 401");
    assertStringIncludes((err as Error).message, "invalid_client");
    assertStringIncludes((err as Error).message, "check clientId");
    assert(!(err as Error).message.includes("fake-secret"));
    assertEquals(writes.length, 0);
  } finally {
    f.restore();
  }
});

Deno.test("missing credentials throw before any request", async () => {
  setup();
  const f = mockFetch({});
  try {
    const { context } = fakeContext({ clientId: "", clientSecret: "" });
    await assertRejects(
      () => model.methods.listOrganizations.execute({}, context),
      Error,
      "No credentials configured",
    );
    assertEquals(f.calls.length, 0);
  } finally {
    f.restore();
  }
});

Deno.test("request timeout is reported as a timeout", async () => {
  setup();
  const original = globalThis.fetch;
  globalThis.fetch =
    ((_i: unknown, init: RequestInit = {}) =>
      new Promise((_res, rej) => {
        init.signal?.addEventListener("abort", () => rej(new Error("aborted")));
      })) as typeof fetch;
  try {
    const { context } = fakeContext({ timeoutMs: 20 });
    await assertRejects(
      () => model.methods.listOrganizations.execute({}, context),
      Error,
      "timed out after 20 ms",
    );
  } finally {
    globalThis.fetch = original;
  }
});

Deno.test("429 is retried honoring Retry-After; non-JSON array shape is rejected", async () => {
  setup();
  const f = mockFetch({
    "GET /api/v2/organizations-detailed": (_c, n) =>
      n === 0
        ? json({ error: "rate" }, 429, { "retry-after": "1" })
        : json({ not: "an array" }),
  });
  try {
    const { context } = fakeContext();
    await assertRejects(
      () => model.methods.listOrganizations.execute({}, context),
      Error,
      "unexpected shape",
    );
    assertEquals(f.apiCalls("/v2/organizations-detailed").length, 2);
  } finally {
    f.restore();
  }
});

Deno.test("getOrganization: name resolution, ambiguity and not-found", async () => {
  setup();
  const orgs = [
    { id: 5, name: "Acme" },
    { id: 6, name: "Acme Labs" },
    { id: 8, name: "Contoso" },
    { id: 9, name: "contoso" },
  ];
  const f = mockFetch({
    "GET /api/v2/organizations": () => json(orgs),
    "GET /api/v2/organization/5": () =>
      json({
        id: 5,
        name: "Acme",
        nodeApprovalMode: "MANUAL",
        locations: [{ id: 7, name: "Main Office" }],
      }),
  });
  try {
    const { context, writes } = fakeContext();
    await model.methods.getOrganization.execute(
      { organizationId: 0, organizationName: " acme " },
      context,
    );
    assertEquals(writes[0].name, "org-5");
    assertEquals(writes[0].data.nodeApprovalMode, "MANUAL");
    await assertRejects(
      () =>
        model.methods.getOrganization.execute(
          { organizationId: 0, organizationName: "Contoso" },
          context,
        ),
      Error,
      "2 organizations are named",
    );
    await assertRejects(
      () =>
        model.methods.getOrganization.execute(
          { organizationId: 0, organizationName: "Acm" },
          context,
        ),
      Error,
      "Close matches: Acme (5), Acme Labs (6)",
    );
    await assertRejects(
      () =>
        model.methods.getOrganization.execute(
          { organizationId: 0, organizationName: "" },
          context,
        ),
      Error,
      "Provide organizationId or organizationName",
    );
  } finally {
    f.restore();
  }
});

// ----------------------------------------------------------- installer ---

Deno.test("generateInstaller: request body, ranged verify, URL never logged", async () => {
  setup();
  const secretUrl = "https://download.example.com/agent.msi?token=SECRET-TEST";
  const f = mockFetch({
    "GET /api/v2/organization/5": () =>
      json({
        id: 5,
        name: "Acme",
        locations: [{ id: 7, name: "Main Office" }, { id: 8, name: "Branch" }],
      }),
    "POST /api/v2/organization/generate-installer": () =>
      json({ url: secretUrl }),
    "GET /agent.msi": () =>
      new Response("x", {
        status: 206,
        headers: { "content-range": "bytes 0-0/1234" },
      }),
  });
  try {
    const { context, writes, logText } = fakeContext();
    await model.methods.generateInstaller.execute({
      organizationId: 5,
      organizationName: "",
      locationId: 0,
      locationName: "branch",
      installerType: "WINDOWS_MSI",
      nodeRoleId: "auto",
      verify: true,
    }, context);
    const post = f.apiCalls("/v2/organization/generate-installer")[0];
    assertEquals(JSON.parse(post.body), {
      organizationId: 5,
      locationId: 8,
      installerType: "WINDOWS_MSI",
      content: { nodeRoleId: "auto" },
    });
    const verify = f.calls.find((c) => c.url.pathname === "/agent.msi")!;
    assertEquals(verify.headers.range, "bytes=0-0");
    assert(!verify.headers.authorization, "bearer must not go to the CDN");
    assertEquals(writes[0].spec, "installer");
    assertEquals(writes[0].name, "org5-loc8-windows-msi");
    assertEquals(writes[0].data.url, secretUrl);
    assertEquals(writes[0].data.verifiedStatus, 206);
    assert(!logText().includes("SECRET-TEST"));
  } finally {
    f.restore();
  }
});

Deno.test("generateInstaller: ambiguous location and missing url fail before writing", async () => {
  setup();
  const f = mockFetch({
    "GET /api/v2/organization/5": () =>
      json({
        id: 5,
        name: "Acme",
        locations: [{ id: 7, name: "Main Office" }, { id: 8, name: "Branch" }],
      }),
    "POST /api/v2/organization/generate-installer": () => json({}),
  });
  try {
    const { context, writes } = fakeContext();
    const base = {
      organizationId: 5,
      organizationName: "",
      locationId: 0,
      locationName: "",
      installerType: "WINDOWS_MSI" as const,
      nodeRoleId: "auto",
      verify: false,
    };
    await assertRejects(
      () => model.methods.generateInstaller.execute(base, context),
      Error,
      "has 2 locations",
    );
    await assertRejects(
      () =>
        model.methods.generateInstaller.execute(
          { ...base, locationId: 99 },
          context,
        ),
      Error,
      "Location 99 is not in organization",
    );
    await assertRejects(
      () =>
        model.methods.generateInstaller.execute(
          { ...base, locationId: 7 },
          context,
        ),
      Error,
      "returned no https url",
    );
    assertEquals(writes.length, 0);
  } finally {
    f.restore();
  }
});

Deno.test("checkInstaller: records status, size and a URL fingerprint", async () => {
  setup();
  const url = "https://download.example.com/agent.msi?a=1&b=2";
  const f = mockFetch({
    "GET /agent.msi": (c) => {
      assertEquals(c.headers["user-agent"], "TestAgent/1.0");
      return new Response("x", {
        status: 206,
        headers: { "content-range": "bytes 0-0/4096" },
      });
    },
  });
  try {
    const { context, writes, logText } = fakeContext({}, {
      "org5-loc7-windows-msi": {
        url,
        generatedAt: new Date(Date.now() - 10 * 60000).toISOString(),
      },
    });
    await model.methods.checkInstaller.execute(
      { instanceName: "org5-loc7-windows-msi", userAgent: "TestAgent/1.0" },
      context,
    );
    const w = writes[0];
    assertEquals(w.spec, "installerCheck");
    assertEquals(w.data.status, 206);
    assertEquals(w.data.sizeBytes, 4096);
    assertEquals(w.data.ageMinutes, 10);
    const shape = w.data.urlShape as {
      length: number;
      sha256Prefix: string;
      counts: Record<string, number>;
    };
    assertEquals(shape.length, url.length);
    assertEquals(shape.counts["&"], 1);
    assertMatch(shape.sha256Prefix, /^[0-9a-f]{8}$/);
    assert(!JSON.stringify(w.data).includes("download.example.com"));
    assert(!logText().includes("download.example.com"));
  } finally {
    f.restore();
  }
});

Deno.test("checkInstaller: network failure records -1; unknown instance throws", async () => {
  setup();
  const original = globalThis.fetch;
  globalThis.fetch =
    (() => Promise.reject(new TypeError("dns"))) as typeof fetch;
  try {
    const { context, writes } = fakeContext({}, {
      "org5-loc7-mac-pkg": { url: "https://download.example.com/a.pkg" },
    });
    await model.methods.checkInstaller.execute(
      { instanceName: "org5-loc7-mac-pkg", userAgent: "" },
      context,
    );
    assertEquals(writes[0].data.status, -1);
    assertEquals(writes[0].data.ageMinutes, -1);
    await assertRejects(
      () =>
        model.methods.checkInstaller.execute(
          { instanceName: "nope", userAgent: "" },
          context,
        ),
      Error,
      "No installer data named nope",
    );
  } finally {
    globalThis.fetch = original;
  }
});

// -------------------------------------------------------------- devices ---

Deno.test("listDevices: id-cursor paging, org scoping and truncation flag", async () => {
  setup();
  const page1 = Array.from(
    { length: 1000 },
    (_, i) => deviceRow(i + 1, `ws-${i + 1}`),
  );
  const f = mockFetch({
    "GET /api/v2/organization/5": () => json({ id: 5, name: "Acme" }),
    "GET /api/v2/devices": (c) =>
      json(
        c.url.searchParams.get("after") === "1000"
          ? [deviceRow(1001, "ws-1001")]
          : page1,
      ),
  });
  try {
    const { context, writes } = fakeContext();
    await model.methods.listDevices.execute({
      organizationId: 5,
      organizationName: "",
      df: "class in (WINDOWS_WORKSTATION)",
    }, context);
    const pages = f.apiCalls("/v2/devices");
    assertEquals(pages.length, 2);
    assertEquals(
      pages[0].url.searchParams.get("df"),
      "org = 5 AND class in (WINDOWS_WORKSTATION)",
    );
    assertEquals(pages[0].url.searchParams.get("after"), null);
    assertEquals(pages[1].url.searchParams.get("after"), "1000");
    assertEquals(writes[0].data.count, 1001);
    assertEquals(writes[0].data.truncated, false);

    tuning.maxPages = 1;
    await model.methods.listDevices.execute(
      { organizationId: 0, organizationName: "", df: "" },
      context,
    );
    assertEquals(writes[1].name, "devices-all");
    assertEquals(writes[1].data.count, 1000);
    assertEquals(writes[1].data.truncated, true);
  } finally {
    f.restore();
  }
});

Deno.test("findDevice: exact-name filter, limit truncation, failIfNotFound", async () => {
  setup();
  const f = mockFetch({
    "GET /api/v2/devices/search": () =>
      json({
        devices: [deviceRow(1, "ws-alpha"), deviceRow(2, "ws-alpha-2")],
      }),
  });
  try {
    const { context, writes } = fakeContext();
    await model.methods.findDevice.execute({
      query: "WS-ALPHA",
      exactSystemName: true,
      failIfNotFound: true,
      limit: 2,
    }, context);
    const call = f.apiCalls("/v2/devices/search")[0];
    assertEquals(call.url.searchParams.get("q"), "WS-ALPHA");
    assertEquals(call.url.searchParams.get("limit"), "2");
    assertEquals(writes[0].name, "search-ws-alpha");
    assertEquals(
      (writes[0].data.devices as { id: number }[]).map((d) => d.id),
      [1],
    );
    assertEquals(writes[0].data.truncated, true);
    await assertRejects(
      () =>
        model.methods.findDevice.execute({
          query: "ws-missing",
          exactSystemName: true,
          failIfNotFound: true,
          limit: 100,
        }, context),
      Error,
      'No NinjaOne device matches "ws-missing"',
    );
    assertEquals(writes.length, 1);
  } finally {
    f.restore();
  }
});

Deno.test("getDevice: summary written; malformed response throws", async () => {
  setup();
  const f = mockFetch({
    "GET /api/v2/device/1": () => json(deviceRow(1, "ws-alpha")),
    "GET /api/v2/device/2": () => json({ message: "odd" }),
    "GET /api/v2/device/3": () => json({ error: "not found" }, 404),
  });
  try {
    const { context, writes } = fakeContext();
    await model.methods.getDevice.execute({ id: 1 }, context);
    assertEquals(writes[0].spec, "device");
    assertEquals(writes[0].data.systemName, "ws-alpha");
    assertEquals(writes[0].data.dnsName, "ws-alpha.example.com");
    await assertRejects(
      () => model.methods.getDevice.execute({ id: 2 }, context),
      Error,
      "no numeric id",
    );
    await assertRejects(
      () => model.methods.getDevice.execute({ id: 3 }, context),
      Error,
      "GET /v2/device/3 -> HTTP 404",
    );
    assertEquals(writes.length, 1);
  } finally {
    f.restore();
  }
});

Deno.test("approveDevices: POST body and result record", async () => {
  setup();
  const f = mockFetch({
    "POST /api/v2/devices/approval/REJECT": () =>
      new Response(null, { status: 204 }),
  });
  try {
    const { context, writes } = fakeContext();
    await model.methods.approveDevices.execute(
      { mode: "REJECT", deviceIds: [11, 12] },
      context,
    );
    const call = f.apiCalls("/v2/devices/approval/REJECT")[0];
    assertEquals(JSON.parse(call.body), { devices: [11, 12] });
    assertEquals(call.headers["content-type"], "application/json");
    assertEquals(writes[0].name, "approval-reject");
    assertEquals(writes[0].data.status, 204);
    assertEquals(writes[0].data.target, "11,12");
  } finally {
    f.restore();
  }
});

// ---------------------------------------------------------- fleet sweeps ---

Deno.test("searchServices: walks the cursor by reported total, joins names", async () => {
  setup();
  const f = mockFetch({
    "GET /api/v2/queries/windows-services": (c, n) => {
      if (n === 0) {
        assertEquals(c.url.searchParams.get("cursor"), null);
        assertEquals(c.url.searchParams.get("state"), "RUNNING");
        return json({
          cursor: { name: "cur-a", offset: 0, count: 3 },
          results: [
            { deviceId: 1, name: "RemoteToolSvc", displayName: "Remote Tool" },
            { deviceId: 2, name: "Spooler", displayName: "Print Spooler" },
          ],
        });
      }
      // The cursor name does not change between pages.
      assertEquals(c.url.searchParams.get("cursor"), "cur-a");
      return json({
        cursor: { name: "cur-a", offset: 2, count: 3 },
        results: [{ deviceId: 2, name: "x", userName: "remotetool-svc" }],
      });
    },
    "GET /api/v2/devices": () =>
      json([deviceRow(1, "ws-alpha"), deviceRow(2, "ws-bravo")]),
  });
  try {
    const { context, writes } = fakeContext();
    await model.methods.searchServices.execute(
      { pattern: "remote ?tool", state: "RUNNING", df: "" },
      context,
    );
    assertEquals(f.apiCalls("/v2/queries/windows-services").length, 2);
    const w = writes[0];
    assertEquals(w.spec, "fleetMatches");
    assertEquals(w.name, "windows-services-remote-tool");
    assertEquals(w.data.scanned, 3);
    assertEquals(w.data.count, 2);
    assertEquals(w.data.deviceCount, 2);
    assertEquals(w.data.truncated, false);
    assertEquals(
      (w.data.matches as { systemName: string }[]).map((m) => m.systemName),
      ["ws-alpha", "ws-bravo"],
    );
  } finally {
    f.restore();
  }
});

Deno.test("searchSoftware: stops on an empty page, flags the page cap, validates input", async () => {
  setup();
  const full = Array.from({ length: 1000 }, () => ({
    deviceId: 1,
    name: "Other App",
  }));
  const f = mockFetch({
    "GET /api/v2/queries/software": (c, n) => {
      assertEquals(c.url.searchParams.get("installedAfter"), "2026-01-01");
      // No total reported: a full page continues, an empty page ends.
      return json(
        n === 1
          ? { cursor: { name: "cur-s" }, results: [] }
          : { cursor: { name: "cur-s" }, results: full },
      );
    },
    "GET /api/v2/devices": () => json([deviceRow(1, "ws-alpha")]),
  });
  try {
    const { context, writes } = fakeContext();
    await model.methods.searchSoftware.execute(
      { pattern: "nothing-matches", installedAfter: "2026-01-01", df: "" },
      context,
    );
    assertEquals(f.apiCalls("/v2/queries/software").length, 2);
    assertEquals(writes[0].data.count, 0);
    assertEquals(writes[0].data.scanned, 1000);
    assertEquals(writes[0].data.truncated, false);
    // No hits: no device index is fetched.
    assertEquals(f.apiCalls("/v2/devices").length, 0);

    tuning.maxPages = 1;
    await model.methods.searchSoftware.execute(
      { pattern: "other", installedAfter: "2026-01-01", df: "" },
      context,
    );
    // The cap stopped the walk after one full page: flagged as truncated.
    assertEquals(f.apiCalls("/v2/queries/software").length, 3);
    assertEquals(writes[1].data.truncated, true);
    assertEquals(writes[1].data.count, 1000);

    await assertRejects(
      () =>
        model.methods.searchSoftware.execute(
          { pattern: "(", installedAfter: "", df: "" },
          context,
        ),
      Error,
      "Invalid pattern",
    );
    await assertRejects(
      () =>
        model.methods.searchSoftware.execute(
          { pattern: "x", installedAfter: "01/02/2026", df: "" },
          context,
        ),
      Error,
      "installedAfter must be YYYY-MM-DD",
    );
  } finally {
    f.restore();
  }
});

Deno.test("searchServices: truncated is set when the page cap stops the walk", async () => {
  setup();
  tuning.maxPages = 1;
  const f = mockFetch({
    "GET /api/v2/queries/windows-services": () =>
      json({
        cursor: { name: "cur-a", count: 5 },
        results: [{ deviceId: 1, name: "match" }],
      }),
    "GET /api/v2/devices": () => json([deviceRow(1, "ws-alpha")]),
  });
  try {
    const { context, writes, logText } = fakeContext();
    await model.methods.searchServices.execute(
      { pattern: "match", state: "", df: "" },
      context,
    );
    assertEquals(writes[0].data.truncated, true);
    assertStringIncludes(logText(), "TRUNCATED");
  } finally {
    f.restore();
  }
});

// ----------------------------------------------------------- activities ---

Deno.test("getActivities: client-side time cut, source regex, output split", async () => {
  setup();
  const t0 = Date.parse("2026-03-01T12:00:00Z") / 1000;
  const f = mockFetch({
    "GET /api/v2/device/1/activities": (c) => {
      assertEquals(c.url.searchParams.get("pageSize"), "3");
      assertEquals(c.url.searchParams.get("activityType"), "ACTION");
      // The time cut is client-side: no startTime goes to the API.
      assertEquals(c.url.searchParams.get("startTime"), null);
      return json({
        activities: [
          {
            id: 3,
            activityTime: t0 + 60,
            activityType: "ACTION",
            statusCode: "COMPLETED",
            sourceName: "Test Runner",
            userId: 9,
            activityResult: "SUCCESS",
            message: "Script finished Output: hello world",
          },
          {
            id: 2,
            activityTime: t0 + 30,
            sourceName: "Other Script",
            message: "skip",
          },
          {
            id: 1,
            activityTime: t0 - 3600,
            sourceName: "Test Runner",
            message: "too old",
          },
        ],
      });
    },
  });
  try {
    const { context, writes } = fakeContext();
    await model.methods.getActivities.execute({
      deviceId: 1,
      activityType: "ACTION",
      sourceName: "^test runner$",
      since: "2026-03-01T12:00:00Z",
      limit: 3,
    }, context);
    const w = writes[0];
    assertEquals(w.data.count, 1);
    assertEquals(w.data.truncated, true);
    assertEquals(w.data.filter, {
      activityType: "ACTION",
      sourceName: "^test runner$",
      since: "2026-03-01T12:00:00Z",
    });
    const a = (w.data.activities as Record<string, unknown>[])[0];
    assertEquals(a.id, 3);
    assertEquals(a.message, "Script finished");
    assertEquals(a.output, "hello world");
    assertEquals(a.userId, 9);
    assertEquals(a.time, new Date((t0 + 60) * 1000).toISOString());
  } finally {
    f.restore();
  }
});

Deno.test("getActivities: bad since throws before any request", async () => {
  setup();
  const f = mockFetch({});
  try {
    const { context } = fakeContext();
    await assertRejects(
      () =>
        model.methods.getActivities.execute({
          deviceId: 1,
          activityType: "",
          sourceName: "",
          since: "yesterday",
          limit: 10,
        }, context),
      Error,
      "since is not an ISO-8601 time",
    );
    assertEquals(f.calls.length, 0);
  } finally {
    f.restore();
  }
});

// -------------------------------------------------------- authorizeUser ---

type ServeHandler = (req: Request) => Response | Promise<Response>;

/** Replace Deno.serve with a fake that captures the callback handler. */
function mockServe(failHosts: string[] = []) {
  const state: {
    handler?: ServeHandler;
    options?: { hostname?: string; port?: number };
    hosts: string[];
    shutdown: number;
  } = { shutdown: 0, hosts: [] };
  const s = stub(
    Deno,
    "serve",
    // deno-lint-ignore no-explicit-any
    ((options: any, handler: ServeHandler) => {
      if (failHosts.includes(options.hostname)) {
        throw new Error("Address not available");
      }
      state.hosts.push(options.hostname);
      state.options ??= options;
      state.handler ??= handler;
      return {
        shutdown: () => {
          state.shutdown++;
          return Promise.resolve();
        },
      };
    }) as unknown as typeof Deno.serve,
  );
  return { state, restore: () => s.restore() };
}

function loggedAuthUrl(logs: { props?: Record<string, unknown> }[]): URL {
  const entry = logs.find((l) => typeof l.props?.url === "string");
  assert(entry, "authorize URL was not logged");
  return new URL(entry.props!.url as string);
}

Deno.test("authorizeUser: catches the callback and stores the refresh token", async () => {
  setup();
  const serve = mockServe();
  const f = mockFetch({
    "POST /ws/oauth/token": (c) => {
      const body = form(c.body);
      assertEquals(body.grant_type, "authorization_code");
      assertEquals(body.code, "code-test");
      assertEquals(body.redirect_uri, "http://localhost:8765/callback");
      assertEquals(body.client_secret, "fake-secret");
      return json({
        access_token: "user-access",
        refresh_token: "refresh-new",
        scope: "monitoring management control offline_access",
      });
    },
  });
  try {
    const { context, writes, logs } = fakeContext();
    const run = model.methods.authorizeUser.execute(
      { timeoutSeconds: 5, openBrowser: false },
      context,
    );
    // "localhost" may resolve to either loopback address: listen on both.
    assertEquals(serve.state.hosts, ["127.0.0.1", "::1"]);
    assertEquals(serve.state.options?.port, 8765);
    const auth = loggedAuthUrl(logs);
    assertEquals(auth.origin + auth.pathname, `${BASE}/ws/oauth/authorize`);
    assertEquals(auth.searchParams.get("response_type"), "code");
    assert(!auth.toString().includes("fake-secret"));
    // clientId is sensitive: the logged URL carries a placeholder instead.
    assertEquals(auth.searchParams.get("client_id"), "<clientId>");
    assert(
      !logs.some((l) => JSON.stringify(l).includes("client-id-test")),
      "client id must not be logged",
    );
    const state = auth.searchParams.get("state")!;

    const other = await serve.state.handler!(
      new Request("http://localhost:8765/favicon.ico"),
    );
    assertEquals(other.status, 404);
    const page = await serve.state.handler!(
      new Request(
        `http://localhost:8765/callback?code=code-test&state=${state}`,
      ),
    );
    assertEquals(page.status, 200);
    await run;

    assertEquals(writes.length, 1);
    assertEquals(writes[0].spec, "userAuth");
    assertEquals(writes[0].name, "user-auth");
    assertEquals(writes[0].data.refreshToken, "refresh-new");
    assertEquals(serve.state.shutdown, 2);
    assert(
      !logs.some((l) => JSON.stringify(l).includes("refresh-new")),
      "refresh token must not be logged",
    );
  } finally {
    f.restore();
    serve.restore();
  }
});

Deno.test("authorizeUser: forged state, provider error, no refresh token, timeout", async () => {
  setup();
  const cases: {
    query: (state: string) => string | null;
    tokenBody?: unknown;
    expect: string;
  }[] = [
    // A forged or stale state is ignored and waited past, so the sign-in
    // only ends at the timeout.
    { query: () => "code=c&state=forged", expect: "no sign-in within" },
    {
      query: (s) => `error=access_denied&error_description=nope&state=${s}`,
      expect: "access_denied: nope",
    },
    {
      query: (s) => `code=c&state=${s}`,
      tokenBody: { access_token: "a" },
      expect: "returned no refresh token",
    },
    { query: () => null, expect: "no sign-in within" },
  ];
  for (const tc of cases) {
    const serve = mockServe();
    const f = mockFetch({
      "POST /ws/oauth/token": () => json(tc.tokenBody ?? {}),
    });
    try {
      const { context, writes, logs } = fakeContext();
      const run = model.methods.authorizeUser.execute(
        { timeoutSeconds: 0.02, openBrowser: false },
        context,
      );
      const q = tc.query(loggedAuthUrl(logs).searchParams.get("state")!);
      if (q) {
        await serve.state.handler!(
          new Request(`http://localhost:8765/callback?${q}`),
        );
      }
      await assertRejects(() => run, Error, tc.expect);
      assertEquals(writes.length, 0);
      assertEquals(serve.state.shutdown, 2);
    } finally {
      f.restore();
      serve.restore();
    }
  }
});

Deno.test("authorizeUser: refuses a non-localhost redirect and opens the browser without a shell", async () => {
  setup();
  {
    const { context } = fakeContext({
      redirectUri: "https://callback.example.com/cb",
    });
    await assertRejects(
      () =>
        model.methods.authorizeUser.execute(
          { timeoutSeconds: 1, openBrowser: false },
          context,
        ),
      Error,
      "redirectUri must point at localhost",
    );
  }
  const serve = mockServe();
  const spawned: { cmd: string; args: string[] }[] = [];
  const commandStub = stub(
    Deno,
    "Command",
    // A plain function, not a class: the stub's spy calls it with apply().
    function (cmd: string, opts: { args: string[] }) {
      spawned.push({ cmd, args: opts.args });
      return { output: () => Promise.resolve({ code: 0, success: true }) };
    } as never,
  );
  try {
    const { context, logs } = fakeContext();
    const run = model.methods.authorizeUser.execute(
      { timeoutSeconds: 0.02, openBrowser: true },
      context,
    );
    await assertRejects(() => run, Error, "no sign-in within");
    assertEquals(spawned.length, 1);
    // The browser gets the real URL; the log has the client id replaced.
    const opened = new URL(spawned[0].args[spawned[0].args.length - 1]);
    assertEquals(opened.searchParams.get("client_id"), "client-id-test");
    const logged = loggedAuthUrl(logs);
    assertEquals(logged.searchParams.get("client_id"), "<clientId>");
    logged.searchParams.set("client_id", "client-id-test");
    assertEquals(opened.toString(), logged.toString());
    assert(!["cmd", "sh", "bash"].includes(spawned[0].cmd));
  } finally {
    commandStub.restore();
    serve.restore();
  }
});

Deno.test("authorizeUser: a stale-state callback is ignored and the real one still completes", async () => {
  setup();
  const serve = mockServe();
  const f = mockFetch({
    "POST /ws/oauth/token": () =>
      json({ access_token: "user-access", refresh_token: "refresh-new" }),
  });
  try {
    const { context, writes, logs } = fakeContext();
    const run = model.methods.authorizeUser.execute(
      { timeoutSeconds: 5, openBrowser: false },
      context,
    );
    const state = loggedAuthUrl(logs).searchParams.get("state")!;
    const stale = await serve.state.handler!(
      new Request("http://localhost:8765/callback?code=old&state=stale-tab"),
    );
    assertEquals(stale.status, 400);
    assertStringIncludes(
      logs.map((l) => l.msg).join("\n"),
      "Ignored a callback with a stale or unknown state",
    );
    const page = await serve.state.handler!(
      new Request(
        `http://localhost:8765/callback?code=code-test&state=${state}`,
      ),
    );
    assertEquals(page.status, 200);
    await run;
    assertEquals(form(f.calls[0].body).code, "code-test");
    assertEquals(writes[0].data.refreshToken, "refresh-new");
  } finally {
    f.restore();
    serve.restore();
  }
});

Deno.test("authorizeUser: listener matches the redirect host; ::1 bind failure tolerated", async () => {
  setup();
  for (
    const [uri, hosts, fail] of [
      ["http://127.0.0.1:8765/callback", ["127.0.0.1"], []],
      ["http://[::1]:8765/callback", ["::1"], []],
      ["http://localhost:8765/callback", ["127.0.0.1"], ["::1"]],
    ] as [string, string[], string[]][]
  ) {
    const serve = mockServe(fail);
    try {
      const { context } = fakeContext({ redirectUri: uri });
      await assertRejects(
        () =>
          model.methods.authorizeUser.execute(
            { timeoutSeconds: 0.02, openBrowser: false },
            context,
          ),
        Error,
        "no sign-in within",
      );
      assertEquals(serve.state.hosts, hosts, uri);
      assertEquals(serve.state.shutdown, hosts.length);
    } finally {
      serve.restore();
    }
  }
  const serve = mockServe(["127.0.0.1", "::1"]);
  try {
    const { context } = fakeContext();
    await assertRejects(
      () =>
        model.methods.authorizeUser.execute(
          { timeoutSeconds: 0.02, openBrowser: false },
          context,
        ),
      Error,
      "Could not listen for the sign-in callback on port 8765",
    );
  } finally {
    serve.restore();
  }
});

// ------------------------------------------------------------ runScript ---

const SCRIPT_OPTIONS = {
  scripts: [
    { type: "SCRIPT", id: 42, name: "Test Runner" },
    { type: "ACTION", uid: "uid-reboot", name: "Reboot" },
  ],
};

Deno.test("runScript: refresh rotation, request body, completion matched by activity id", async () => {
  setup();
  let polls = 0;
  const f = mockFetch({
    "POST /ws/oauth/token": (c) => {
      const body = form(c.body);
      // Reads use the client-credentials token; the run uses the user's.
      if (body.grant_type === "client_credentials") return TOKEN_OK();
      assertEquals(body.grant_type, "refresh_token");
      assertEquals(body.refresh_token, "fake-rt-1");
      return json({
        access_token: "user-access",
        refresh_token: "fake-rt-2",
      });
    },
    "GET /api/v2/device/1/scripting/options": () => json(SCRIPT_OPTIONS),
    "POST /api/v2/device/1/script/run": (c) => {
      assertEquals(c.headers.authorization, "Bearer user-access");
      return new Response(null, { status: 204 });
    },
    "GET /api/v2/device/1/activities": (c) => {
      if (c.url.searchParams.get("pageSize") === "1") {
        return json({ activities: [{ id: 100 }] }); // baseline
      }
      polls++;
      const done = (id: number, out: string) => ({
        id,
        activityTime: nowSec(),
        sourceName: "Test Runner",
        statusCode: "COMPLETED",
        activityResult: "SUCCESS",
        message: `Script finished Output: ${out}`,
      });
      // First poll: only an entry at the baseline id (an earlier run with
      // the same name and a current timestamp) — it must not be taken.
      return json({
        activities: polls === 1
          ? [done(100, "stale")]
          : [done(101, "fresh"), done(100, "stale")],
      });
    },
  });
  try {
    const { context, writes } = fakeContext({}, USER_AUTH);
    await model.methods.runScript.execute({
      deviceIds: [1],
      scriptId: 0,
      scriptName: "test runner",
      parameters: "-Mode Check",
      runAs: "system",
      waitSeconds: 30,
    }, context);
    // Rotated refresh token written back first.
    assertEquals(writes[0].spec, "userAuth");
    assertEquals(writes[0].data.refreshToken, "fake-rt-2");
    assert(writes[0].data.rotatedAt);
    const post = f.apiCalls("/v2/device/1/script/run")[0];
    assertEquals(JSON.parse(post.body), {
      type: "SCRIPT",
      runAs: "system",
      id: 42,
      parameters: "-Mode Check",
    });
    assertEquals(polls, 2);
    const rec = writes[1];
    assertEquals(rec.spec, "scriptRun");
    assertEquals(rec.name, "run-test-runner");
    const run = (rec.data.runs as Record<string, unknown>[])[0];
    assertEquals(run.status, "COMPLETED");
    assertEquals(run.output, "fresh");
  } finally {
    f.restore();
  }
});

Deno.test("runScript: built-in action by uid; timeout marks TIMED_OUT_WAITING", async () => {
  setup();
  const f = mockFetch({
    "POST /ws/oauth/token": () => json({ access_token: "user-access" }),
    "GET /api/v2/device/1/scripting/options": () => json(SCRIPT_OPTIONS),
    "POST /api/v2/device/1/script/run": () =>
      new Response(null, { status: 204 }),
    "GET /api/v2/device/1/activities": () => json({ activities: [] }),
  });
  try {
    const { context, writes } = fakeContext({}, USER_AUTH);
    await model.methods.runScript.execute({
      deviceIds: [1],
      scriptId: 0,
      scriptName: "Reboot",
      parameters: "",
      runAs: "system",
      waitSeconds: 0.05,
    }, context);
    const post = f.apiCalls("/v2/device/1/script/run")[0];
    assertEquals(JSON.parse(post.body), {
      type: "ACTION",
      runAs: "system",
      uid: "uid-reboot",
    });
    // No rotation returned, so only the run record is written.
    assertEquals(writes.length, 1);
    const run = (writes[0].data.runs as Record<string, unknown>[])[0];
    assertEquals(run.status, "TIMED_OUT_WAITING");
  } finally {
    f.restore();
  }
});

Deno.test("runScript: user_context_required is recorded, explained and thrown", async () => {
  setup();
  const f = mockFetch({
    "POST /ws/oauth/token": () => json({ access_token: "user-access" }),
    "GET /api/v2/device/1/scripting/options": () => json(SCRIPT_OPTIONS),
    "GET /api/v2/device/2/scripting/options": () => json({ scripts: [] }),
    "GET /api/v2/device/1/activities": () => json({ activities: [] }),
    "POST /api/v2/device/1/script/run": () =>
      json({ error: "user_context_required" }, 403),
  });
  try {
    const { context, writes } = fakeContext({}, USER_AUTH);
    const err = await assertRejects(() =>
      model.methods.runScript.execute({
        deviceIds: [1, 2],
        scriptId: 42,
        scriptName: "",
        parameters: "",
        runAs: "system",
        waitSeconds: 0,
      }, context)
    );
    assertStringIncludes((err as Error).message, "2 device(s) did not start");
    // POST is not retried on 403.
    assertEquals(f.apiCalls("/v2/device/1/script/run").length, 1);
    const runs = writes[0].data.runs as { started: boolean; error: string }[];
    assertEquals(runs.map((r) => r.started), [false, false]);
    assertStringIncludes(runs[0].error, "HTTP 403");
    assertStringIncludes(runs[0].error, "run authorizeUser");
    assertStringIncludes(runs[1].error, "not available to this device");
  } finally {
    f.restore();
  }
});

Deno.test("runScript: no stored sign-in fails before touching any device", async () => {
  setup();
  const f = mockFetch({});
  try {
    const { context, writes } = fakeContext();
    await assertRejects(
      () =>
        model.methods.runScript.execute({
          deviceIds: [1],
          scriptId: 42,
          scriptName: "",
          parameters: "",
          runAs: "system",
          waitSeconds: 0,
        }, context),
      Error,
      "No user sign-in stored",
    );
    assertEquals(f.calls.length, 0);
    assertEquals(writes.length, 0);
    await assertRejects(
      () =>
        model.methods.runScript.execute({
          deviceIds: [1],
          scriptId: 0,
          scriptName: "",
          parameters: "",
          runAs: "system",
          waitSeconds: 0,
        }, context),
      Error,
      "Provide scriptId or scriptName",
    );
  } finally {
    f.restore();
  }
});

Deno.test("runScript: revoked refresh token says to rerun authorizeUser", async () => {
  setup();
  const f = mockFetch({
    "POST /ws/oauth/token": () => json({ error: "invalid_grant" }, 400),
  });
  try {
    const { context } = fakeContext({}, USER_AUTH);
    await assertRejects(
      () =>
        model.methods.runScript.execute({
          deviceIds: [1],
          scriptId: 42,
          scriptName: "",
          parameters: "",
          runAs: "system",
          waitSeconds: 0,
        }, context),
      Error,
      "rerun authorizeUser",
    );
  } finally {
    f.restore();
  }
});

Deno.test("runScript: GET 503 is retried, a failed poll does not abort the wait", async () => {
  setup();
  let polls = 0;
  const f = mockFetch({
    "POST /ws/oauth/token": () => json({ access_token: "user-access" }),
    "GET /api/v2/device/1/scripting/options": (_c, n) =>
      n === 0 ? json({ error: "busy" }, 503) : json(SCRIPT_OPTIONS),
    "POST /api/v2/device/1/script/run": () =>
      new Response(null, { status: 204 }),
    "GET /api/v2/device/1/activities": (c) => {
      if (c.url.searchParams.get("pageSize") === "1") {
        return json({ activities: [] });
      }
      polls++;
      if (polls === 1) return json({ error: "bad" }, 400);
      return json({
        activities: [{
          id: 5,
          activityTime: nowSec(),
          sourceName: "Run Test Runner",
          statusCode: "COMPLETED",
          message: "done Output: ok",
        }],
      });
    },
  });
  try {
    const { context, writes, logText } = fakeContext({}, USER_AUTH);
    await model.methods.runScript.execute({
      deviceIds: [1],
      scriptId: 42,
      scriptName: "",
      parameters: "",
      runAs: "system",
      waitSeconds: 30,
    }, context);
    assertEquals(f.apiCalls("/v2/device/1/scripting/options").length, 2);
    assertStringIncludes(logText(), "poll failed");
    const run = (writes[0].data.runs as Record<string, unknown>[])[0];
    assertEquals(run.output, "ok");
  } finally {
    f.restore();
  }
});

// --------------------------------------------------------- runPowerShell ---

interface PsRun {
  params: string;
  payload: Uint8Array;
  sha: string;
}

const fromB64 = (b64: string) =>
  new TextDecoder().decode(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)));

type ArgVal = string | number | boolean;

/**
 * Decode -ArgsB64 exactly as the runner's ConvertFrom-SwampArgs does: every
 * value must be a { t, v } pair whose v is a string; names are validated and
 * Keys/Values/Count refused; s is base64 UTF-8, n an integer or a float
 * (invariant), b exactly "true" or "false".
 */
function decodeWire(b64: string): Record<string, ArgVal> {
  const o = JSON.parse(fromB64(b64)) as Record<
    string,
    { t: string; v: unknown }
  >;
  const out: Record<string, ArgVal> = {};
  for (const [k, e] of Object.entries(o)) {
    assertMatch(k, /^[A-Za-z][A-Za-z0-9_]*$/);
    assert(!["keys", "values", "count"].includes(k.toLowerCase()), k);
    assertEquals(typeof e.v, "string", `${k}: v must be a string on the wire`);
    const v = e.v as string;
    if (e.t === "s") out[k] = fromB64(v);
    else if (e.t === "n" && /^-?[0-9]+$/.test(v)) out[k] = Number(v);
    else if (e.t === "n") out[k] = Number.parseFloat(v);
    else if (e.t === "b" && (v === "true" || v === "false")) {
      out[k] = v === "true";
    } else throw new Error(`invalid argument value for '${k}'`);
  }
  return out;
}

/** Split a runner parameter string into its parts. */
function parseRunnerParams(p: string) {
  // Every value is base64 or hex: nothing in the string is special to
  // cmd.exe or PowerShell, and there is nothing after -ArgsB64.
  const m = p.match(
    /^-Payload ([A-Za-z0-9+/=]+) -PayloadSha256 ([0-9A-F]{64}) -ArgsB64 ([A-Za-z0-9+/=]+)$/,
  );
  assert(m, `unexpected runner parameters: ${p.slice(0, 120)}`);
  return { b64: m[1], sha: m[2], argsB64: m[3], args: decodeWire(m[3]) };
}

/**
 * Simulated devices: each script/run decodes the payload, and the next poll
 * returns a completion whose output carries the runner's hash line plus the
 * stager's confirmation when the payload is the chunk stager.
 */
/**
 * What a simulated device reports for one runner start. Returning undefined
 * keeps the default (hash line, plus the stager's confirmation for a chunk);
 * returning null reports nothing, so the run times out.
 */
type DeviceReply = (ctx: {
  deviceId: number;
  params: string;
  text: string;
  args: Record<string, unknown>;
  sha: string;
  isStager: boolean;
}) =>
  | { output: string; statusCode?: string; result?: string }
  | null
  | undefined;

function mockRunnerFleet(deviceIds: number[], reply?: DeviceReply) {
  const runs: PsRun[] = [];
  let nextId = 1000;
  const pending = new Map<number, Record<string, unknown>[]>();
  const routes: Record<string, Route> = {
    "POST /ws/oauth/token": () => json({ access_token: "user-access" }),
  };
  for (const id of deviceIds) {
    pending.set(id, []);
    routes[`GET /api/v2/device/${id}/scripting/options`] = () =>
      json(SCRIPT_OPTIONS);
    routes[`GET /api/v2/device/${id}/activities`] = (c) => {
      const list = pending.get(id)!;
      if (c.url.searchParams.get("pageSize") === "1") {
        return json({ activities: list.slice(0, 1) });
      }
      return json({ activities: list });
    };
    routes[`POST /api/v2/device/${id}/script/run`] = async (c) => {
      const body = JSON.parse(c.body) as { parameters: string };
      const p = parseRunnerParams(body.parameters);
      const payload = await gunzipB64(p.b64);
      const sha = await sha256Hex(payload);
      assertEquals(sha, p.sha, "runner hash must match the payload bytes");
      if (id === deviceIds[0]) {
        runs.push({ params: body.parameters, payload, sha });
      }
      const text = new TextDecoder().decode(payload);
      let out = `RUNNER v2: payload sha256=${sha}`;
      // A staged launcher prints its own versioned line for the payload.
      const launched = text.match(/if \(\$h -ne '([0-9A-F]{64})'\)/);
      if (launched && "PayloadArgsB64" in p.args) {
        out += ` LAUNCHER v2: staged payload verified sha256=${
          launched[1]
        } bytes=1`;
      }
      const stage = text.match(/stage-([0-9A-F]+)\.b64/);
      const isStager = !!(stage && "Index" in p.args &&
        text.includes("$Chunk"));
      if (isStager) {
        out += ` STAGED ${stage![1]} chunk ${p.args.Index} total 1`;
      }
      const custom = reply?.({
        deviceId: id,
        params: body.parameters,
        text,
        args: p.args,
        sha,
        isStager,
      });
      if (custom === null) return new Response(null, { status: 204 });
      pending.get(id)!.unshift({
        id: ++nextId,
        activityTime: nowSec(),
        sourceName: "Test Runner",
        statusCode: custom?.statusCode ?? "COMPLETED",
        activityResult: custom?.result ?? "SUCCESS",
        message: `Script completed Output: ${custom?.output ?? out}`,
      });
      return new Response(null, { status: 204 });
    };
  }
  return { routes, runs };
}

Deno.test("runPowerShell: BOM+gzip+base64 payload, SHA256, secretArgs redacted", async () => {
  setup();
  const fleet = mockRunnerFleet([1]);
  const f = mockFetch(fleet.routes);
  const script = 'param($Name, $UploadUrl)\nWrite-Output "hi $Name"\n';
  const secret = "https://upload.example.com/drop?sig=SECRET-SIG-TEST";
  try {
    const { context, writes, logText } = fakeContext({}, USER_AUTH);
    await model.methods.runPowerShell.execute({
      deviceIds: [1],
      path: "",
      script,
      arguments: { Name: "Alice Example" },
      secretArgs: { UploadUrl: secret },
      runnerName: "",
      runAs: "system",
      waitSeconds: 30,
    }, context);
    assertEquals(fleet.runs.length, 1);
    const sent = fleet.runs[0];
    // UTF-8 BOM, then the script bytes.
    assertEquals(Array.from(sent.payload.slice(0, 3)), [0xef, 0xbb, 0xbf]);
    assertEquals(new TextDecoder().decode(sent.payload.slice(3)), script);
    const p = parseRunnerParams(sent.params);
    const secretB64 = p.argsB64;
    assertEquals(p.args, { Name: "Alice Example", UploadUrl: secret });

    const rec = writes[writes.length - 1];
    assertEquals(rec.spec, "scriptRun");
    assertEquals(rec.name, "ps-inline");
    const stored = JSON.stringify(rec.data);
    assert(!stored.includes(secret), "secret leaked into the record");
    assert(
      !stored.includes(secretB64),
      "encoded secret leaked into the record",
    );
    assert(!logText().includes(secretB64));
    assertStringIncludes(
      rec.data.parameters as string,
      '-ArgsB64 <{"Name":"Alice Example","UploadUrl":"<secret>"}>',
    );
    assertStringIncludes(
      rec.data.parameters as string,
      `-PayloadSha256 ${sent.sha}`,
    );
    const payload = rec.data.payload as Record<string, unknown>;
    assertEquals(payload.sha256, sent.sha);
    assertEquals(payload.bytes, sent.payload.length);
    assertEquals(payload.script, script);
    assertEquals(
      payload.arguments,
      '{"Name":"Alice Example","UploadUrl":"<secret>"}',
    );
    const run = (rec.data.runs as Record<string, unknown>[])[0];
    assertEquals(run.status, "COMPLETED");
  } finally {
    f.restore();
  }
});

Deno.test("runPowerShell: large payload is staged in chunks under the command-line limit", async () => {
  setup();
  const fleet = mockRunnerFleet([1, 2]);
  const f = mockFetch(fleet.routes);
  // Incompressible content so the base64 payload is well past 7,000 chars.
  const rnd = crypto.getRandomValues(new Uint8Array(12000));
  const script = "# " +
    Array.from(rnd).map((b) => b.toString(16).padStart(2, "0")).join("") +
    "\nWrite-Output done\n";
  // Stubbed so the test needs no file-system permission.
  const path = "/scripts/Big Payload.ps1";
  const readStub = stub(
    Deno,
    "readTextFile",
    ((p: string | URL) => {
      assertEquals(p, path);
      return Promise.resolve(script);
    }) as typeof Deno.readTextFile,
  );
  try {
    const { context, writes } = fakeContext({}, USER_AUTH);
    await model.methods.runPowerShell.execute({
      deviceIds: [1, 2],
      path,
      script: "",
      arguments: {},
      secretArgs: {},
      runnerName: "",
      runAs: "system",
      waitSeconds: 30,
    }, context);
    const runs = fleet.runs;
    assert(runs.length >= 3, "expected chunk runs plus a launcher run");
    for (const r of runs) assert(r.params.length <= 7000, "parameter too long");
    const chunkRuns = runs.slice(0, -1);
    const chunks = chunkRuns.map((r) => {
      const a = parseRunnerParams(r.params).args;
      return a.Chunk as string;
    });
    chunkRuns.forEach((r, i) =>
      assertEquals(parseRunnerParams(r.params).args.Index, i)
    );
    // Reassembled chunks decode to exactly the script (with its BOM).
    const whole = await gunzipB64(chunks.join(""));
    assertEquals(new TextDecoder().decode(whole.slice(3)), script);
    const scriptSha = await sha256Hex(whole);
    // The launcher verifies the full hash and the staged length.
    const launcher = new TextDecoder().decode(runs[runs.length - 1].payload);
    assertStringIncludes(launcher, scriptSha);
    assertStringIncludes(launcher, `-ne ${chunks.join("").length}`);

    const rec = writes[writes.length - 1];
    assertEquals(rec.name, "ps-big-payload");
    assertStringIncludes(
      rec.data.parameters as string,
      `staged in ${chunks.length} chunks`,
    );
    assertEquals((rec.data.payload as { sha256: string }).sha256, scriptSha);
    assertEquals(
      (rec.data.runs as { status: string }[]).map((r) => r.status),
      ["COMPLETED", "COMPLETED"],
    );
  } finally {
    readStub.restore();
    f.restore();
  }
});

Deno.test("runPowerShell: input validation fails before any request", async () => {
  setup();
  const f = mockFetch({});
  const base = {
    deviceIds: [1],
    path: "",
    script: "Write-Output 1",
    arguments: {},
    secretArgs: {},
    runnerName: "",
    runAs: "system",
    waitSeconds: 0,
  };
  try {
    const { context } = fakeContext({}, USER_AUTH);
    await assertRejects(
      () =>
        model.methods.runPowerShell.execute(
          { ...base, path: "x.ps1" },
          context,
        ),
      Error,
      "exactly one of path or script",
    );
    await assertRejects(
      () =>
        model.methods.runPowerShell.execute(
          { ...base, arguments: { "Name; whoami": "x" } },
          context,
        ),
      Error,
      'arguments name "Name; whoami" is not a valid parameter name',
    );
    await assertRejects(
      () =>
        model.methods.runPowerShell.execute(
          { ...base, arguments: { Url: "a" }, secretArgs: { url: "b" } },
          context,
        ),
      Error,
      'parameter "url" is given more than once',
    );
    await assertRejects(
      () =>
        model.methods.runPowerShell.execute(
          { ...base, arguments: { N: Number.NaN } },
          context,
        ),
      Error,
      "must be a finite number",
    );
    await assertRejects(
      () =>
        model.methods.runPowerShell.execute(
          { ...base, secretArgs: { "bad-name": "x" } },
          context,
        ),
      Error,
      "is not a valid parameter name",
    );
    const huge = { Pad: "a".repeat(8000) };
    await assertRejects(
      () =>
        model.methods.runPowerShell.execute(
          { ...base, arguments: huge },
          context,
        ),
      Error,
      "too long for one command line",
    );
    assertEquals(f.calls.length, 0);
  } finally {
    f.restore();
  }
});

Deno.test("runPowerShell: an injection string in arguments is sent as data, not code", async () => {
  setup();
  const fleet = mockRunnerFleet([1]);
  const f = mockFetch(fleet.routes);
  const evil = "x'; whoami; '\"$(whoami)`n%PATH%\r\nexit";
  try {
    const { context, writes } = fakeContext({}, USER_AUTH);
    await model.methods.runPowerShell.execute({
      deviceIds: [1],
      path: "",
      script: "param($Who, $N, [switch]$Force)\n$Who\n",
      arguments: { Who: evil, N: 3, Force: true },
      secretArgs: {},
      runnerName: "",
      runAs: "system",
      waitSeconds: 30,
    }, context);
    const params = fleet.runs[0].params;
    // The whole command line is three base64 values: no quote, semicolon,
    // dollar, backtick, percent or newline can reach cmd.exe or PowerShell.
    assert(!/[';"$`%\r\n]/.test(params));
    assert(!params.includes("whoami"));
    const p = parseRunnerParams(params);
    // Decoded, the value is the literal string with its types intact.
    assertEquals(p.args, { Who: evil, N: 3, Force: true });
    // The runner splats a decoded hashtable; it never evaluates text.
    assert(!/Invoke-Expression|\biex\b/i.test(RUNNER_SCRIPT));
    assertStringIncludes(RUNNER_SCRIPT, "foreach ($k in @($o.PSBase.Keys))");
    assertStringIncludes(
      RUNNER_SCRIPT,
      "$splat = ConvertFrom-SwampArgs $ArgsB64",
    );
    assertStringIncludes(RUNNER_SCRIPT, "& $sb @splat");
    // The record shows the literal value as data.
    const rec = writes[writes.length - 1];
    assertEquals(
      JSON.parse((rec.data.payload as { arguments: string }).arguments),
      { Who: evil, N: 3, Force: true },
    );
  } finally {
    f.restore();
  }
});

Deno.test("buildRunnerArgs: merges plain and secret values, redacts secrets, validates names", () => {
  const r = buildRunnerArgs({ A_1: "x", B: false }, { Key: "s3cret" });
  assertEquals(r.all, { A_1: "x", B: false, Key: "s3cret" });
  assertEquals(JSON.parse(r.shown), { A_1: "x", B: false, Key: "<secret>" });
  for (const bad of ["1A", "_a", "a-b", "a b", "a;b", ""]) {
    let threw = false;
    try {
      buildRunnerArgs({ [bad]: "x" }, {});
    } catch (e) {
      threw = (e as Error).message.includes("is not a valid parameter name");
    }
    assert(threw, `name ${JSON.stringify(bad)} must be refused`);
  }
});

/**
 * A pre-v2 library runner: `param([string]$Payload, [string]$Sha256,
 * [string]$Arguments = "")` with no [CmdletBinding()]. PowerShell's parameter
 * binder matches a named parameter by exact name or unique prefix. For a
 * script without [CmdletBinding()], a -Name that matches nothing is not an
 * error: the binder treats it as an unbound argument and, when the next token
 * is not itself a -Name, consumes that next token with it, so both land in
 * $args and neither binds positionally (here: -PayloadSha256 <hex> and
 * -ArgsB64 <b64>). An unbound [string] parameter is "". The runner then
 * hashes the payload, compares to $Sha256.ToUpper(), prints its unversioned
 * success line and runs the payload with only $Arguments.
 */
async function simulateOldRunner(params: string) {
  const declared = ["Payload", "Sha256", "Arguments"];
  const tokens = params.split(" ");
  const bound: Record<string, string> = {};
  const extra: string[] = [];
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.startsWith("-") && i + 1 < tokens.length) {
      const hits = declared.filter((d) =>
        d.toLowerCase().startsWith(t.slice(1).toLowerCase())
      );
      if (hits.length === 1) {
        bound[hits[0]] = tokens[++i];
        continue;
      }
    }
    extra.push(t);
  }
  const h = await sha256Hex(await gunzipB64(bound.Payload));
  if (h !== (bound.Sha256 ?? "").toUpperCase()) {
    return { output: `RUNNER: SHA256 mismatch ${h}`, ran: false, extra };
  }
  return {
    output: `RUNNER: payload sha256=${h}`,
    ran: true,
    ranWith: bound.Arguments ?? "",
    extra,
  };
}

Deno.test("runPowerShell: a pre-v2 library runner never runs the payload", async () => {
  setup();
  const outcomes: { ran: boolean; extra: string[] }[] = [];
  const fleet = mockRunnerFleet([1]);
  const orig = fleet.routes["POST /api/v2/device/1/script/run"];
  const pending: Record<string, unknown>[] = [];
  // The device runs the old runner on whatever parameters it is sent.
  fleet.routes["POST /api/v2/device/1/script/run"] = async (c, n) => {
    await orig(c, n); // records the run for inspection
    const params = (JSON.parse(c.body) as { parameters: string }).parameters;
    const r = await simulateOldRunner(params);
    outcomes.push(r);
    pending.unshift({
      id: 9000 + n,
      activityTime: nowSec(),
      sourceName: "Test Runner",
      statusCode: "COMPLETED",
      activityResult: r.ran ? "SUCCESS" : "FAILURE",
      message: `Script completed Output: ${r.output}`,
    });
    return new Response(null, { status: 204 });
  };
  fleet.routes["GET /api/v2/device/1/activities"] = (c) =>
    json({
      activities: c.url.searchParams.get("pageSize") === "1"
        ? pending.slice(0, 1)
        : pending,
    });
  const f = mockFetch(fleet.routes);
  try {
    const { context, writes } = fakeContext({}, USER_AUTH);
    const err = await assertRejects(
      () =>
        model.methods.runPowerShell.execute({
          deviceIds: [1],
          path: "",
          script: "param($Who)\nWrite-Output $Who",
          arguments: { Who: "Alice Example" },
          secretArgs: {},
          runnerName: "",
          runAs: "system",
          waitSeconds: 30,
        }, context),
      Error,
      "1 HASH_MISMATCH",
    );
    assertStringIncludes(err.message, "pre-v2 library runner");
    // The old runner bound nothing to -Sha256, so it refused to run, and the
    // v2 parameters landed in $args.
    assertEquals(outcomes.length, 1);
    assertEquals(outcomes[0].ran, false);
    assert(outcomes[0].extra.includes("-PayloadSha256"));
    assert(outcomes[0].extra.includes("-ArgsB64"));
    const run = (writes[writes.length - 1].data.runs as Record<
      string,
      unknown
    >[])[0];
    assertEquals(run.outcome, "HASH_MISMATCH");
  } finally {
    f.restore();
  }
});

Deno.test("old-runner simulator reproduces the hole the v2 wire format closes", async () => {
  // With the earlier wire format (-Sha256 ... -ArgsB64 ...) an old runner
  // verified the hash and ran the payload with no arguments; even then its
  // unversioned success line is not counted as a success.
  const raw = new TextEncoder().encode("Write-Output 1");
  const gz = new Uint8Array(
    await new Response(
      new Blob([raw]).stream().pipeThrough(new CompressionStream("gzip")),
    ).arrayBuffer(),
  );
  const b64 = btoa(String.fromCharCode(...gz));
  const sha = await sha256Hex(raw);
  const r = await simulateOldRunner(
    `-Payload ${b64} -Sha256 ${sha} -ArgsB64 e30=`,
  );
  assertEquals(r.ran, true);
  assertEquals(r.ranWith, "");
  assertEquals(
    classifyCompletion(
      "COMPLETED",
      "SUCCESS",
      r.output,
      `RUNNER v2: payload sha256=${sha}`,
    ),
    "FAILED",
  );
  // The same payload under the v2 parameter names is refused.
  const v2 = await simulateOldRunner(
    `-Payload ${b64} -PayloadSha256 ${sha} -ArgsB64 e30=`,
  );
  assertEquals(v2.ran, false);
});

Deno.test("argument names Keys, Values and Count are refused in the model and the runner", async () => {
  for (const name of ["Keys", "values", "COUNT"]) {
    for (
      const [plain, secret] of [[{ [name]: "x" }, {}], [{}, { [name]: "x" }]]
    ) {
      let msg = "";
      try {
        buildRunnerArgs(plain, secret as Record<string, string>);
      } catch (e) {
        msg = (e as Error).message;
      }
      assertStringIncludes(msg, "is reserved");
    }
  }
  // The runner and launcher refuse them as well, and read keys via PSBase so
  // an entry named Keys could not shadow the member anyway.
  assertStringIncludes(RUNNER_SCRIPT, "$k -in @('Keys', 'Values', 'Count')");
  assertStringIncludes(RUNNER_SCRIPT, "@($o.PSBase.Keys)");
  assert(!/@\(\$\w+\.Keys\)/.test(RUNNER_SCRIPT));
  setup();
  const f = mockFetch({});
  try {
    const { context } = fakeContext({}, USER_AUTH);
    await assertRejects(
      () =>
        model.methods.runPowerShell.execute({
          deviceIds: [1],
          path: "",
          script: "Write-Output 1",
          arguments: { Keys: "x" },
          secretArgs: {},
          runnerName: "",
          runAs: "system",
          waitSeconds: 0,
        }, context),
      Error,
      "is reserved",
    );
    assertEquals(f.calls.length, 0);
  } finally {
    f.restore();
  }
});

Deno.test("typed argument encoding round-trips; only strings reach the JSON", () => {
  const args = {
    When: "2026-12-14T00:00:00Z",
    Num: "42",
    Bool: "true",
    Text: "Alice Example é中 \"q\" 'a' $(x)",
    Empty: "",
    N: 42,
    Neg: -7,
    F: 1.5,
    Tiny: 1.5e-7,
    Max: Number.MAX_SAFE_INTEGER,
    Yes: true,
    No: false,
  };
  const wire = encodeArgValues(args);
  for (const [k, e] of Object.entries(wire)) {
    assertEquals(typeof e.v, "string", k);
  }
  // A date-like or numeric string travels as base64, so PowerShell 7's
  // ConvertFrom-Json has nothing to reinterpret.
  assertEquals(wire.When, { t: "s", v: btoa("2026-12-14T00:00:00Z") });
  assertEquals(wire.Num.t, "s");
  assertEquals(wire.N, { t: "n", v: "42" });
  assertEquals(wire.F, { t: "n", v: "1.5" });
  assertEquals(wire.Tiny, { t: "n", v: "1.5e-7" });
  assertEquals(wire.Max, { t: "n", v: "9007199254740991" });
  assertEquals(wire.No, { t: "b", v: "false" });
  const decoded = decodeWire(encodeRunnerArgs(args));
  assertEquals(decoded, args);
  assertEquals(typeof decoded.When, "string");
  assertEquals(typeof decoded.Num, "string");
  assertEquals(typeof decoded.Bool, "string");
  // The runner converts each tag explicitly, with the invariant culture.
  assertStringIncludes(RUNNER_SCRIPT, "[long]::Parse($v, $inv)");
  assertStringIncludes(RUNNER_SCRIPT, "[double]::Parse($v, $inv)");
  assertStringIncludes(
    RUNNER_SCRIPT,
    "if ($t -ceq 's') { $r[$k] = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($v)) }",
  );
});

Deno.test("integers outside the safe range are refused before any run", async () => {
  for (const big of [2 ** 53, -(2 ** 53), 1e20, 2 ** 63]) {
    let msg = "";
    try {
      buildRunnerArgs({ N: big }, {});
    } catch (e) {
      msg = (e as Error).message;
    }
    assertStringIncludes(msg, "is an integer outside");
    assertStringIncludes(msg, "pass it as a string");
    let encMsg = "";
    try {
      encodeArgValues({ N: big });
    } catch (e) {
      encMsg = (e as Error).message;
    }
    assertStringIncludes(encMsg, "is an integer outside");
  }
  // The boundary and non-integers are fine.
  buildRunnerArgs({
    A: Number.MAX_SAFE_INTEGER,
    B: -Number.MAX_SAFE_INTEGER,
    C: 0.5,
  }, {});
  setup();
  const f = mockFetch({});
  try {
    const { context } = fakeContext({}, USER_AUTH);
    await assertRejects(
      () =>
        model.methods.runPowerShell.execute({
          deviceIds: [1],
          path: "",
          script: "Write-Output 1",
          arguments: { N: 1e20 },
          secretArgs: {},
          runnerName: "",
          runAs: "system",
          waitSeconds: 0,
        }, context),
      Error,
      "is an integer outside",
    );
    assertEquals(f.calls.length, 0);
  } finally {
    f.restore();
  }
});

Deno.test("runner and launcher invoke the payload plainly and fail only on a non-zero LASTEXITCODE", async () => {
  setup();
  const fleet = mockRunnerFleet([1]);
  const f = mockFetch(fleet.routes);
  const rnd = crypto.getRandomValues(new Uint8Array(12000));
  const script = "# " +
    Array.from(rnd).map((b) => b.toString(16).padStart(2, "0")).join("");
  try {
    const { context } = fakeContext({}, USER_AUTH);
    await model.methods.runPowerShell.execute({
      deviceIds: [1],
      path: "",
      script,
      arguments: {},
      secretArgs: {},
      runnerName: "",
      runAs: "system",
      waitSeconds: 30,
    }, context);
    const launcher = new TextDecoder().decode(
      fleet.runs[fleet.runs.length - 1].payload,
    );
    for (
      const [label, ps, prefix, okLine] of [
        [
          "runner",
          RUNNER_SCRIPT,
          "RUNNER v2:",
          '"RUNNER v2: payload sha256=$h"',
        ],
        [
          "launcher",
          launcher,
          "LAUNCHER v2:",
          '"LAUNCHER v2: staged payload verified sha256=$h',
        ],
      ]
    ) {
      const tail = [
        "$ErrorActionPreference = 'Continue'",
        "$global:LASTEXITCODE = 0",
        "& $sb @splat",
        `if ($LASTEXITCODE) { "${prefix} payload failed: exit code $LASTEXITCODE"; exit $LASTEXITCODE }`,
      ].join("\n");
      // The invocation is the last thing, right after the success line, with
      // nothing wrapped around it.
      assert(ps.trimEnd().endsWith(tail), `${label}: tail`);
      assert(at(ps, okLine) < at(ps, tail), label);
      assert(
        !/\btry\s*\{|\bcatch\s*\{|\$ok\b|\$\?/.test(ps),
        `${label}: no try/catch or $? check`,
      );
      // The argument-name pattern anchors with \z, not $.
      assertStringIncludes(ps, "'^[A-Za-z][A-Za-z0-9_]*\\z'");
      assert(!ps.includes("[A-Za-z0-9_]*$'"), label);
    }
  } finally {
    f.restore();
  }
});

/** One runPowerShell call whose device answers with `reply`. */
async function runWithReply(reply: DeviceReply, script = "Write-Output 1") {
  setup();
  const fleet = mockRunnerFleet([1], reply);
  const f = mockFetch(fleet.routes);
  try {
    const { context, writes, logText } = fakeContext({}, USER_AUTH);
    let error: Error | undefined;
    try {
      await model.methods.runPowerShell.execute({
        deviceIds: [1],
        path: "",
        script,
        arguments: {},
        secretArgs: {},
        runnerName: "",
        runAs: "system",
        waitSeconds: 30,
      }, context);
    } catch (e) {
      error = e as Error;
    }
    const run = (writes[writes.length - 1].data.runs as Record<
      string,
      unknown
    >[])[0];
    return { error, run, writes, logText, fleet };
  } finally {
    f.restore();
  }
}

Deno.test("payload exit codes: exit 2 via NinjaOne status, cmd /c exit 2 via the runner line", async () => {
  const ok = "RUNNER v2: payload sha256=AB";
  assertEquals(
    classifyCompletion(
      "COMPLETED",
      "SUCCESS",
      `${ok} RUNNER v2: payload failed: exit code 2`,
      ok,
    ),
    "FAILED",
  );
  assertEquals(
    classifyCompletion(
      "COMPLETED",
      "SUCCESS",
      `${ok} LAUNCHER v2: staged payload verified sha256=CD bytes=1 LAUNCHER v2: payload failed: exit code 1`,
      ok,
    ),
    "FAILED",
  );
  // `exit 2` in the payload ends the process before the runner's check, so
  // the real output is the success line alone; NinjaOne's FAILURE status is
  // what marks it.
  const exit2 = await runWithReply((c) => ({
    output: `RUNNER v2: payload sha256=${c.sha}`,
    result: "FAILURE",
  }), "exit 2");
  assertStringIncludes(
    exit2.error!.message,
    "1 FAILED (RUNNER v2: payload sha256=",
  );
  assertEquals(exit2.run.outcome, "FAILED");
  // `cmd /c exit 2` leaves $LASTEXITCODE = 2 and the payload returns, so the
  // runner prints its own line and exits 2.
  const native = await runWithReply((c) => ({
    output:
      `RUNNER v2: payload sha256=${c.sha} RUNNER v2: payload failed: exit code 2`,
    result: "FAILURE",
  }), "cmd /c exit 2");
  assertStringIncludes(native.error!.message, "payload failed: exit code 2");
  assertEquals(native.run.outcome, "FAILED");
  // Even if NinjaOne reported success, the runner's line decides.
  const lenient = await runWithReply((c) => ({
    output:
      `RUNNER v2: payload sha256=${c.sha} RUNNER v2: payload failed: exit code 2`,
    result: "SUCCESS",
  }), "cmd /c exit 2");
  assertEquals(lenient.run.outcome, "FAILED");
});

Deno.test("runScript scrubs every form of a secret from device output before storing, classifying or quoting it", async () => {
  setup();
  const secret = "https://upload.example.com/drop?sig=SECRET-SIG-TEST";
  const fleet = mockRunnerFleet([1], (c) => ({
    // A parameter-binding error that echoes the whole command line, plus the
    // raw value and its UTF-8 base64 as a payload might print them.
    output:
      `Cannot process argument transformation on parameter 'UploadUrl'. ${c.params} raw=${secret} b64=${
        btoa(secret)
      }`,
    result: "FAILURE",
  }));
  const f = mockFetch(fleet.routes);
  try {
    const { context, writes, logText } = fakeContext({}, USER_AUTH);
    const err = await assertRejects(
      () =>
        model.methods.runPowerShell.execute({
          deviceIds: [1],
          path: "",
          script: "param($UploadUrl)",
          arguments: { Who: "Alice Example" },
          secretArgs: { UploadUrl: secret },
          runnerName: "",
          runAs: "system",
          waitSeconds: 30,
        }, context),
      Error,
      "1 FAILED",
    );
    const argsB64 = parseRunnerParams(fleet.runs[0].params).argsB64;
    const stored = JSON.stringify(writes);
    for (
      const [form, text] of [
        ["record", stored],
        ["error", err.message],
        ["log", logText()],
      ]
    ) {
      assert(!text.includes(secret), `${form}: raw secret`);
      assert(!text.includes(btoa(secret)), `${form}: base64 secret`);
      assert(!text.includes(argsB64), `${form}: encoded arguments`);
    }
    const run = (writes[writes.length - 1].data.runs as Record<
      string,
      unknown
    >[])[0];
    assertStringIncludes(run.output as string, "raw=<secret> b64=<secret>");
    assertStringIncludes(run.output as string, "-ArgsB64 <secret>");
    assertEquals(run.outcome, "FAILED");
  } finally {
    f.restore();
  }
});

Deno.test("secretForms: raw, UTF-8 base64, Latin-1 base64 and the encoded argument strings", () => {
  assertEquals(secretForms({}, { A: "x" }, "-ArgsB64 e30="), []);
  const all = { A: "x", K: "sécret" };
  const params = `-Payload P -PayloadSha256 H -ArgsB64 ${
    encodeRunnerArgs(all)
  }`;
  const forms = secretForms({ K: "sécret" }, all, params);
  assert(forms.includes("sécret"));
  assert(
    forms.includes(
      btoa(String.fromCharCode(...new TextEncoder().encode("sécret"))),
    ),
  );
  assert(forms.includes(btoa("sécret")));
  assert(forms.includes(encodeRunnerArgs(all)));
  // A non-Latin-1 value has no Latin-1 base64 form and must not throw.
  assert(secretForms({ K: "中" }, { K: "中" }, params).includes("中"));
});

Deno.test("scrubSecrets: exact forms, then a trailing fragment of 8+ characters", () => {
  const forms = ["ABCDEFGHIJKLMNOP", "sig=XYZ"];
  assertEquals(scrubSecrets("a ABCDEFGHIJKLMNOP b", forms), "a <secret> b");
  // A cut that leaves a prefix of 8+ characters at the end is caught...
  assertEquals(scrubSecrets("tail ABCDEFGH", forms), "tail <secret>");
  assertEquals(scrubSecrets("tail ABCDEFGHIJKLMNO", forms), "tail <secret>");
  // ...a shorter one is not, and neither is a fragment mid-text.
  assertEquals(scrubSecrets("tail ABCDEFG", forms), "tail ABCDEFG");
  assertEquals(scrubSecrets("ABCDEFGH tail", forms), "ABCDEFGH tail");
  assertEquals(scrubSecrets("nothing here", []), "nothing here");
});

Deno.test("runScript: an echoing 4xx never exposes a secret or its encoded arguments at any cut", async () => {
  const secret =
    "https://upload.example.com/drop?sv=2024&sig=AAAABBBBCCCCDDDDEEEEFFFF";
  let cutInside = 0;
  let lastParams = "";
  for (let n = 0; n < 700; n += 11) {
    setup();
    let seed = 7;
    const filler = Array.from(
      { length: n },
      () =>
        String.fromCharCode(65 + ((seed = (seed * 48271) % 2147483647) % 26)),
    ).join("");
    let sentArgs = "";
    const f = mockFetch({
      "POST /ws/oauth/token": () => json({ access_token: "user-access" }),
      "GET /api/v2/device/1/scripting/options": () => json(SCRIPT_OPTIONS),
      "GET /api/v2/device/1/activities": () => json({ activities: [] }),
      "POST /api/v2/device/1/script/run": (c) => {
        const p = (JSON.parse(c.body) as { parameters: string }).parameters;
        sentArgs = parseRunnerParams(p).argsB64;
        lastParams = p;
        // NinjaOne-style validation error echoing the whole parameter string.
        return json({ error: "invalid request", parameters: p }, 400);
      },
    });
    try {
      const { context, writes, logText } = fakeContext({}, USER_AUTH);
      const err = await assertRejects(
        () =>
          model.methods.runPowerShell.execute({
            deviceIds: [1],
            path: "",
            script: `Write-Output '${filler}'`,
            arguments: {},
            secretArgs: { Url: secret },
            runnerName: "",
            runAs: "system",
            waitSeconds: 0,
          }, context),
        Error,
        "did not start",
      );
      for (
        const [where, text] of [
          ["error", err.message],
          ["record", JSON.stringify(writes)],
          ["log", logText()],
        ]
      ) {
        assert(!text.includes(secret), `n=${n} ${where}: raw secret`);
        // No run of 8+ characters of the encoded arguments survives.
        for (let i = 0; i + 8 <= sentArgs.length; i += 4) {
          assert(
            !text.includes(sentArgs.slice(i, i + 8)),
            `n=${n} ${where}: encoded-argument fragment at ${i}`,
          );
        }
      }
      // Count runs whose 400-character cut fell inside the encoded arguments.
      const echoed = JSON.stringify({
        error: "invalid request",
        parameters: lastParams,
      });
      const at0 = echoed.indexOf(sentArgs);
      if (at0 < 400 && at0 + sentArgs.length > 400) cutInside++;
    } finally {
      f.restore();
    }
  }
  // The lengths above must actually put the 400-character cut inside the
  // encoded arguments, or this test would prove nothing about truncation.
  assert(cutInside >= 3, `only ${cutInside} cut(s) fell inside -ArgsB64`);
});

Deno.test("classification uses the raw output, so a secret overlapping a marker cannot hide a failure", async () => {
  for (const word of ["failed", "ail", "exit code"]) {
    const r = await runWithReplyArgs(
      (c) => ({
        output:
          `RUNNER v2: payload sha256=${c.sha} RUNNER v2: payload failed: exit code 2`,
        result: "SUCCESS",
      }),
      { Word: word },
    );
    assertEquals(r.run.outcome, "FAILED", word);
    assert(r.error, `${word}: the run must fail`);
    // The stored and quoted text is scrubbed.
    assertStringIncludes(r.run.output as string, "<secret>");
    assert(!(r.run.output as string).includes(` ${word} `));
  }
});

/** runWithReply with secret arguments. */
async function runWithReplyArgs(
  reply: DeviceReply,
  secretArgs: Record<string, string>,
) {
  setup();
  const fleet = mockRunnerFleet([1], reply);
  const f = mockFetch(fleet.routes);
  try {
    const { context, writes } = fakeContext({}, USER_AUTH);
    let error: Error | undefined;
    try {
      await model.methods.runPowerShell.execute({
        deviceIds: [1],
        path: "",
        script: "cmd /c exit 2",
        arguments: {},
        secretArgs,
        runnerName: "",
        runAs: "system",
        waitSeconds: 30,
      }, context);
    } catch (e) {
      error = e as Error;
    }
    const run = (writes[writes.length - 1].data.runs as Record<
      string,
      unknown
    >[])[0];
    return { error, run };
  } finally {
    f.restore();
  }
}

Deno.test("runner prints its v2 success line only after decoding, right before running", () => {
  const decode = at(RUNNER_SCRIPT, "$splat = ConvertFrom-SwampArgs $ArgsB64");
  const ok = at(RUNNER_SCRIPT, '"RUNNER v2: payload sha256=$h"');
  const run = at(RUNNER_SCRIPT, "& $sb @splat");
  assert(decode < ok && ok < run);
  assertEquals(RUNNER_SCRIPT.match(/RUNNER v2: payload sha256/g)?.length, 1);
  assert(RUNNER_SCRIPT.startsWith("[CmdletBinding()]\nparam("));
  assertStringIncludes(
    RUNNER_SCRIPT,
    "param([string]$Payload, [string]$PayloadSha256, [string]$ArgsB64)",
  );
});

// ------------------------------------------------- runner security model ---

/** Index of `needle` in `hay`, failing the test when it is absent. */
function at(hay: string, needle: string): number {
  const i = hay.indexOf(needle);
  assert(i >= 0, `expected to find: ${needle}`);
  return i;
}

/** Anything that would put script text or arguments on disk. */
const DISK_WRITE =
  /WriteAllBytes|Set-Content|Add-Content|Out-File|New-Item|Copy-Item|Export-Clixml|>\s*\$|\s-File\b/;

/** The runner, staged-payload launcher and the payload must share one $bytes. */
function assertRunsVerifiedBytesFromMemory(ps: string, label: string) {
  assertEquals(
    ps.match(/\$bytes\s*=/g)?.length,
    1,
    `${label}: $bytes must be assigned exactly once`,
  );
  const hash = at(ps, "ComputeHash($bytes)");
  const compare = ps.search(/if \(\$h -ne /);
  assert(compare > hash, `${label}: hash compared after it is computed`);
  const create = at(
    ps,
    "[ScriptBlock]::Create([Text.Encoding]::UTF8.GetString($bytes)",
  );
  assert(create > compare, `${label}: script block built after verification`);
  assert(!/& '\$p'|& \$p\b|ReadAllBytes/.test(ps), `${label}: runs a file`);
}

Deno.test("README runner executes the verified bytes from memory and writes nothing", () => {
  const start = at(README, "```powershell\n[CmdletBinding()]");
  const runner = README.slice(start, README.indexOf("```\n", start + 10));
  assertRunsVerifiedBytesFromMemory(runner, "README runner");
  assert(!DISK_WRITE.test(runner), "README runner writes to disk");
  assert(!/ProgramData|WriteAllText|Remove-Item/.test(runner));
  assertStringIncludes(runner, `"RUNNER v2: SHA256 mismatch $h"; exit 3`);
  // The README prints exactly the runner the model was built against.
  assertStringIncludes(README, "```powershell\n" + RUNNER_SCRIPT + "\n```");
  assert(
    !/Invoke-Expression|\biex\b|AddScript|\$ExecutionContext/i.test(runner),
  );
  assertStringIncludes(runner, "$splat = ConvertFrom-SwampArgs $ArgsB64");
  assertStringIncludes(runner, "[CmdletBinding()]");
  assertStringIncludes(runner, "& $sb @splat");
  // The README documents the guarantees.
  assertStringIncludes(README, "## Security model of the runner");
  assertStringIncludes(README, "**Staging is ACL-guarded.**");
});

Deno.test("runPowerShell: stager and launcher are ACL-guarded, run from memory, keep secrets off disk", async () => {
  setup();
  const fleet = mockRunnerFleet([1]);
  const f = mockFetch(fleet.routes);
  const rnd = crypto.getRandomValues(new Uint8Array(12000));
  const script = "# " +
    Array.from(rnd).map((b) => b.toString(16).padStart(2, "0")).join("") +
    "\nparam($UploadUrl)\n";
  const secret = "https://upload.example.com/drop?sig=SECRET-SIG-TEST";
  try {
    const { context } = fakeContext({}, USER_AUTH);
    await model.methods.runPowerShell.execute({
      deviceIds: [1],
      path: "",
      script,
      arguments: {},
      secretArgs: { UploadUrl: secret },
      runnerName: "",
      runAs: "system",
      waitSeconds: 30,
    }, context);
    const runs = fleet.runs;
    assert(runs.length >= 3);
    const dec = (r: PsRun) => new TextDecoder().decode(r.payload);
    const stager = dec(runs[0]);
    const launcher = dec(runs[runs.length - 1]);

    for (const [label, ps] of [["stager", stager], ["launcher", launcher]]) {
      // Directory created in one call with a protected SYSTEM+Administrators
      // ACL, and validated whether it was created or found.
      assertStringIncludes(ps, "'D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)'");
      assertStringIncludes(ps, "[IO.Directory]::CreateDirectory($d, $sec)");
      assertStringIncludes(ps, "$trusted = @('S-1-5-18', 'S-1-5-32-544')");
      // Foreign owner, inherited ACL, reparse point or a foreign write ACE
      // each produce a refusal reason.
      assertStringIncludes(
        ps,
        'if ($trusted -notcontains $owner) { return "$Path is owned by $owner',
      );
      assertStringIncludes(ps, "-not $acl.AreAccessRulesProtected");
      assertStringIncludes(ps, "[IO.FileAttributes]::ReparsePoint");
      assertStringIncludes(ps, "-band 0x500D0156");
      assertMatch(
        ps,
        new RegExp(`"${label.toUpperCase()}: refusing: \\$bad"; exit 5`),
      );
      assert(!ps.includes(secret), label);
      assert(!/Invoke-Expression|\biex\b/i.test(ps), `${label} evaluates text`);
      assert(!DISK_WRITE.test(ps), `${label} has an unexpected disk write`);
    }

    // Stager: refuses before writing, writes only the chunk, rechecks the file.
    const dirCheck = at(stager, "$bad = Test-SwampAcl $d $true");
    const refuse = at(stager, '"STAGER: refusing: $bad"; exit 5');
    const write = at(stager, "[IO.File]::WriteAllText($f, $Chunk,");
    assert(dirCheck < refuse && refuse < write, "stager checks before writing");
    assertStringIncludes(stager, "[IO.File]::AppendAllText($f, $Chunk,");
    assertEquals(stager.match(/WriteAllText|AppendAllText/g)?.length, 2);
    assert(at(stager, "Test-SwampAcl $f $false") > write);

    // Launcher: checks dir and file, reads the file once, deletes it, then
    // verifies and executes the same in-memory bytes.
    const lCheck = at(
      launcher,
      "if (-not $bad) { $bad = Test-SwampAcl $f $false }",
    );
    const read = at(launcher, "$b64 = [IO.File]::ReadAllText($f)");
    assertEquals(launcher.match(/ReadAll/g)?.length, 1, "read once");
    assert(lCheck < read, "launcher checks the ACL before reading");
    assert(read < at(launcher, "Remove-Item -LiteralPath $f -Force"));
    assert(!/WriteAllText|AppendAllText/.test(launcher), "launcher writes");
    assertRunsVerifiedBytesFromMemory(launcher, "launcher");
    assert(
      at(launcher, "& $sb @splat") > at(launcher, "[ScriptBlock]::Create"),
    );
    assertStringIncludes(
      launcher,
      "[CmdletBinding()]\nparam([string]$PayloadArgsB64)",
    );
    assertStringIncludes(launcher, "foreach ($k in @($o.PSBase.Keys))");
    // The launcher's success line comes after decoding, right before the run.
    const decode = at(
      launcher,
      "$splat = ConvertFrom-SwampArgs $PayloadArgsB64",
    );
    const okLine = at(
      launcher,
      '"LAUNCHER v2: staged payload verified sha256=$h',
    );
    assert(decode < okLine && okLine < at(launcher, "& $sb @splat"));

    // Secrets travel only on the final launcher's command line, never with a
    // staged chunk (the only thing written to disk).
    for (const r of runs.slice(0, -1)) {
      const a = parseRunnerParams(r.params).args;
      assertEquals(Object.keys(a).sort(), ["Chunk", "Index"]);
      assert(!JSON.stringify(a).includes(secret), "secret sent with a chunk");
    }
    const outer = parseRunnerParams(runs[runs.length - 1].params).args;
    assertEquals(Object.keys(outer), ["PayloadArgsB64"]);
    assertEquals(decodeWire(outer.PayloadArgsB64 as string), {
      UploadUrl: secret,
    });
  } finally {
    f.restore();
  }
});

Deno.test("runPowerShell: a stager refusing a foreign-owned directory stops the run", async () => {
  setup();
  const fleet = mockRunnerFleet([1], (c) =>
    c.isStager
      ? {
        output:
          "STAGER: refusing: C:\\ProgramData\\swamp-runner is owned by S-1-5-21-0-0-0-1001, not SYSTEM or Administrators",
        result: "FAILURE",
      }
      : undefined);
  const f = mockFetch(fleet.routes);
  const rnd = crypto.getRandomValues(new Uint8Array(12000));
  const script = "# " +
    Array.from(rnd).map((b) => b.toString(16).padStart(2, "0")).join("");
  try {
    const { context, writes } = fakeContext({}, USER_AUTH);
    const started = Date.now();
    await assertRejects(
      () =>
        model.methods.runPowerShell.execute({
          deviceIds: [1],
          path: "",
          script,
          arguments: {},
          secretArgs: {},
          runnerName: "",
          runAs: "system",
          waitSeconds: 30,
        }, context),
      Error,
      "REFUSED_UNSAFE_STAGING",
    );
    assert(
      Date.now() - started < 5000,
      "refusal must not wait out the deadline",
    );
    // Only the first chunk was sent; the launcher never ran.
    assertEquals(fleet.runs.length, 1);
    const rec = writes[writes.length - 1];
    assertMatch(rec.name, /^ps-stage-/);
    const run = (rec.data.runs as Record<string, unknown>[])[0];
    assertEquals(run.outcome, "REFUSED_UNSAFE_STAGING");
    assertStringIncludes(run.output as string, "owned by S-1-5-21");
  } finally {
    f.restore();
  }
});

Deno.test("runPowerShell: a runner hash mismatch is matched and reported, not waited out", async () => {
  setup();
  const fleet = mockRunnerFleet([1], () => ({
    output: "RUNNER: SHA256 mismatch 0000",
    result: "FAILURE",
  }));
  const f = mockFetch(fleet.routes);
  try {
    const { context, writes } = fakeContext({}, USER_AUTH);
    const started = Date.now();
    await assertRejects(
      () =>
        model.methods.runPowerShell.execute({
          deviceIds: [1],
          path: "",
          script: "Write-Output 1",
          arguments: {},
          secretArgs: {},
          runnerName: "",
          runAs: "system",
          waitSeconds: 30,
        }, context),
      Error,
      "1 HASH_MISMATCH (RUNNER: SHA256 mismatch 0000)",
    );
    assert(Date.now() - started < 5000);
    // The record is written before the throw, with the diagnostic kept.
    const rec = writes[writes.length - 1];
    assertEquals(rec.spec, "scriptRun");
    const run = (rec.data.runs as Record<string, unknown>[])[0];
    assertEquals(run.outcome, "HASH_MISMATCH");
    assertEquals(run.output, "RUNNER: SHA256 mismatch 0000");
    assert(run.completedAt);
  } finally {
    f.restore();
  }
});

Deno.test("runPowerShell: a staged run whose launcher fails throws after recording it", async () => {
  setup();
  const fleet = mockRunnerFleet([1], (c) =>
    c.isStager ? undefined : {
      output:
        `RUNNER v2: payload sha256=${c.sha} LAUNCHER: SHA256 mismatch 0000`,
      result: "FAILURE",
    });
  const f = mockFetch(fleet.routes);
  const rnd = crypto.getRandomValues(new Uint8Array(12000));
  const script = "# " +
    Array.from(rnd).map((b) => b.toString(16).padStart(2, "0")).join("");
  try {
    const { context, writes } = fakeContext({}, USER_AUTH);
    await assertRejects(
      () =>
        model.methods.runPowerShell.execute({
          deviceIds: [1],
          path: "",
          script,
          arguments: {},
          secretArgs: {},
          runnerName: "",
          runAs: "system",
          waitSeconds: 30,
        }, context),
      Error,
      "HASH_MISMATCH",
    );
    const rec = writes[writes.length - 1];
    assertEquals(rec.name, "ps-inline");
    assertEquals(
      (rec.data.runs as Record<string, unknown>[])[0].outcome,
      "HASH_MISMATCH",
    );
  } finally {
    f.restore();
  }
});

Deno.test("runPowerShell: failOnIncomplete fails on any timed-out or failed device; false records only", async () => {
  setup();
  const reply: DeviceReply = (c) =>
    c.deviceId === 2
      ? { output: "boom", result: "FAILURE" }
      : c.deviceId === 3
      ? null
      : undefined;
  const base = {
    deviceIds: [1, 2, 3],
    path: "",
    script: "Write-Output 1",
    arguments: {},
    secretArgs: {},
    runnerName: "",
    runAs: "system",
    waitSeconds: 0.05,
  };
  {
    const fleet = mockRunnerFleet([1, 2, 3], reply);
    const f = mockFetch(fleet.routes);
    try {
      const { context, writes } = fakeContext({}, USER_AUTH);
      const err = await assertRejects(
        () => model.methods.runPowerShell.execute(base, context),
        Error,
        "2/3 device(s) did not succeed",
      );
      assertStringIncludes(err.message, "2 FAILED (boom)");
      assertStringIncludes(err.message, "3 TIMED_OUT");
      assert(!err.message.includes("1 SUCCEEDED"));
      const runs = writes[writes.length - 1].data.runs as Record<
        string,
        unknown
      >[];
      assertEquals(runs.map((r) => r.outcome), [
        "SUCCEEDED",
        "FAILED",
        "TIMED_OUT",
      ]);
    } finally {
      f.restore();
    }
  }
  {
    const fleet = mockRunnerFleet([1, 2, 3], reply);
    const f = mockFetch(fleet.routes);
    try {
      const { context, writes } = fakeContext({}, USER_AUTH);
      await model.methods.runPowerShell.execute(
        { ...base, failOnIncomplete: false },
        context,
      );
      const runs = writes[writes.length - 1].data.runs as Record<
        string,
        unknown
      >[];
      assertEquals(runs[2].status, "TIMED_OUT_WAITING");
    } finally {
      f.restore();
    }
  }
});

Deno.test("runScript: failOnIncomplete throws after writing the record; default only records", async () => {
  setup();
  const routes = {
    "POST /ws/oauth/token": () => json({ access_token: "user-access" }),
    "GET /api/v2/device/1/scripting/options": () => json(SCRIPT_OPTIONS),
    "POST /api/v2/device/1/script/run": () =>
      new Response(null, { status: 204 }),
    "GET /api/v2/device/1/activities": () => json({ activities: [] }),
  };
  const args = {
    deviceIds: [1],
    scriptId: 42,
    scriptName: "",
    parameters: "",
    runAs: "system",
    waitSeconds: 0.05,
  };
  const f = mockFetch(routes);
  try {
    const quiet = fakeContext({}, USER_AUTH);
    await model.methods.runScript.execute(args, quiet.context);
    assertEquals(
      (quiet.writes[0].data.runs as Record<string, unknown>[])[0].outcome,
      "TIMED_OUT",
    );
    const strict = fakeContext({}, USER_AUTH);
    await assertRejects(
      () =>
        model.methods.runScript.execute(
          { ...args, failOnIncomplete: true },
          strict.context,
        ),
      Error,
      "1 TIMED_OUT",
    );
    assertEquals(strict.writes.length, 1);
    assertEquals(strict.writes[0].spec, "scriptRun");
  } finally {
    f.restore();
  }
});

Deno.test("classifyCompletion: output diagnostics first, then status, then the expected line", () => {
  const ok = "RUNNER v2: payload sha256=AB";
  // A pre-v2 runner's unversioned success line is never a success.
  assertEquals(
    classifyCompletion("COMPLETED", "SUCCESS", "RUNNER: payload sha256=AB"),
    "FAILED",
  );
  assertEquals(
    classifyCompletion("COMPLETED", "SUCCESS", "RUNNER v2: SHA256 mismatch 0"),
    "HASH_MISMATCH",
  );
  assertEquals(classifyCompletion("COMPLETED", "SUCCESS", ok, ok), "SUCCEEDED");
  assertEquals(classifyCompletion("COMPLETED", "", "fine"), "SUCCEEDED");
  assertEquals(
    classifyCompletion(
      "COMPLETED",
      "SUCCESS",
      "RUNNER: SHA256 mismatch 00",
      ok,
    ),
    "HASH_MISMATCH",
  );
  assertEquals(
    classifyCompletion(
      "COMPLETED",
      "FAILURE",
      `${ok} LAUNCHER: SHA256 mismatch 00`,
      ok,
    ),
    "HASH_MISMATCH",
  );
  assertEquals(
    classifyCompletion("COMPLETED", "FAILURE", "LAUNCHER: refusing: x", ok),
    "REFUSED_UNSAFE_STAGING",
  );
  assertEquals(
    classifyCompletion(
      "COMPLETED",
      "SUCCESS",
      "LAUNCHER: staged length 1 != 2",
    ),
    "FAILED",
  );
  assertEquals(classifyCompletion("COMPLETED", "FAILURE", ok, ok), "FAILED");
  assertEquals(classifyCompletion("FAILED", "", ok, ok), "FAILED");
  assertEquals(
    classifyCompletion("COMPLETED", "SUCCESS", "other run", ok),
    "FAILED",
  );
});

// ----------------------------------------------------------- apiRequest ---

Deno.test("apiRequest: passthrough request and guards", async () => {
  setup();
  const f = mockFetch({
    "GET /api/v2/policies": () => json([{ id: 1, name: "Default" }]),
    "PATCH /api/v2/device/1": () => json({ error: "nope" }, 422),
  });
  try {
    const { context, writes } = fakeContext();
    await model.methods.apiRequest.execute({
      method: "GET",
      path: "/v2/policies",
      query: { pageSize: "5" },
      body: { ignored: true },
    }, context);
    const get = f.apiCalls("/v2/policies")[0];
    assertEquals(get.url.searchParams.get("pageSize"), "5");
    assertEquals(get.body, "");
    assertEquals(writes[0].spec, "apiResult");
    assertEquals(writes[0].name, "get-v2-policies");
    assertEquals(writes[0].data.status, 200);

    await assertRejects(
      () =>
        model.methods.apiRequest.execute({
          method: "PATCH",
          path: "/v2/device/1",
          query: {},
          body: { displayName: "ws-alpha" },
        }, context),
      Error,
      "PATCH /v2/device/1 -> HTTP 422",
    );
    assertEquals(
      JSON.parse(f.apiCalls("/v2/device/1")[0].body),
      { displayName: "ws-alpha" },
    );
    await assertRejects(
      () =>
        model.methods.apiRequest.execute({
          method: "GET",
          path: "/v2/organization/5/installer/WINDOWS_MSI",
          query: {},
          body: {},
        }, context),
      Error,
      "use generateInstaller",
    );
    await assertRejects(
      () =>
        model.methods.apiRequest.execute({
          method: "GET",
          path: "https://elsewhere.example.com/v2/x",
          query: {},
          body: {},
        }, context),
      Error,
      "must be API-relative",
    );
    assertEquals(writes.length, 1);
  } finally {
    f.restore();
  }
});
