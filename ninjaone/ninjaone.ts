import { z } from "npm:zod@4.3.6";

/**
 * `@dougschaefer/ninjaone` model — reads and drives a NinjaOne (NinjaRMM)
 * tenant over the NinjaOne Public API v2.
 *
 * The seam it exists for is agent enrollment as part of a provisioning
 * pipeline. A NinjaOne agent installer is bound to exactly one organization
 * and one location — every device it enrolls lands there — so an installer is
 * a per-customer, per-site credential. `generateInstaller` mints one for an
 * organization/location addressed by id or name and stores the URL as a
 * sensitive field, so swamp keeps the value in vault and a workflow can hand
 * it to the next step (for example a ZEDEDA app-instance custom config, or a
 * Cloudbase-Init / cloud-init user-data template) through a CEL reference
 * without the link ever being pasted or persisted in the clear.
 *
 * Read methods: `listOrganizations` (organizations with their locations in
 * one call), `getOrganization`, `listDevices` (paged fan-out, optional device
 * filter or organization scope), `findDevice` (the API's free-text search,
 * optionally narrowed to an exact system name — the post-deploy "did it
 * enroll?" check), and `getDevice`. `approveDevices` approves or rejects
 * devices waiting in an organization whose approval mode is MANUAL.
 * `apiRequest` is an authenticated passthrough for the rest of the API.
 *
 * Fleet triage: `searchServices` and `searchSoftware` run the tenant-wide
 * `/v2/queries/*` endpoints once (cursor-paged) and keep the rows matching a
 * case-insensitive pattern, joined to device names — the "is this anywhere
 * else?" sweep in one call rather than a per-device loop. `getActivities`
 * reads a device's activity log, including the output a script run leaves in
 * its completion entry. Watch services, not just software: an app that deletes
 * its own Add/Remove Programs entry disappears from the software inventory
 * while its service keeps running.
 *
 * Authentication. Reads use OAuth 2.0 client credentials against the
 * instance's own host (`<baseUrl>/ws/oauth/token`); tokens are minted per run
 * and never persisted. Running scripts and actions is refused to a
 * client-credentials token (HTTP 403 `user_context_required`), because
 * NinjaOne attributes every run to a person. `authorizeUser` performs the
 * one-time authorization-code sign-in: it prints the NinjaOne login URL,
 * catches the redirect on a localhost listener, exchanges the code, and stores
 * the refresh token as a sensitive (vault-held) field. `runScript` then mints
 * a user token from it on each run, writing back a rotated refresh token when
 * NinjaOne returns one. Create the client under Administration → Apps → API →
 * Client App IDs as a Web app with the Client Credentials, Authorization Code
 * and Refresh Token grants, the monitoring + management + control scopes, and
 * the redirect URI set to `redirectUri` (default
 * http://localhost:8765/callback). NinjaOne is regional: the base URL is
 * app.ninjarmm.com (US), us2.ninjarmm.com, ca.ninjarmm.com, eu.ninjarmm.com,
 * or oc.ninjarmm.com.
 */

const GlobalArgsSchema = z.object({
  baseUrl: z.string().regex(
    /^https:\/\//i,
    "baseUrl must be an https:// URL (credentials are sent to it)",
  ).default("https://app.ninjarmm.com").describe(
    "NinjaOne instance URL: https://app.ninjarmm.com (US), https://us2.ninjarmm.com, https://ca.ninjarmm.com, https://eu.ninjarmm.com or https://oc.ninjarmm.com",
  ),
  clientId: z.string().default("").meta({ sensitive: true }).describe(
    "API client id (client_credentials app). Use: ${{ vault.get(<vault>, ninjaone-client-id) }}",
  ),
  clientSecret: z.string().default("").meta({ sensitive: true }).describe(
    "API client secret. Use: ${{ vault.get(<vault>, ninjaone-client-secret) }}",
  ),
  scope: z.string().default("monitoring management").describe(
    "Space-separated OAuth scopes to request (monitoring, management, control)",
  ),
  timeoutMs: z.number().int().default(60000).describe(
    "Per-request timeout in milliseconds",
  ),
  redirectUri: z.string().default("http://localhost:8765/callback").describe(
    "Redirect URI registered on the client app for the authorization-code sign-in; authorizeUser listens on its host port",
  ),
  runnerScriptName: z.string().default("Swamp PowerShell Runner").describe(
    "Automation Library name of the generic runner script runPowerShell sends payloads through",
  ),
  userScope: z.string().default(
    "monitoring management control offline_access",
  ).describe(
    "Scopes requested for the user (authorization-code) token; offline_access yields the refresh token",
  ),
});

type GlobalArgs = z.infer<typeof GlobalArgsSchema>;

interface DataHandle {
  name: string;
}

interface MethodContext {
  globalArgs: GlobalArgs;
  // Operator-facing problems are logged at info: swamp's default renderer
  // does not show warning-level lines, and these must not be missed.
  logger: {
    info: (msg: string, props?: Record<string, unknown>) => void;
  };
  readResource: (
    instanceName: string,
  ) => Promise<Record<string, unknown> | null>;
  writeResource: (
    specName: string,
    name: string,
    data: Record<string, unknown>,
  ) => Promise<DataHandle>;
}

const INSTALLER_TYPES = [
  "WINDOWS_MSI",
  "WINDOWS_ARM64_MSI",
  "MAC_DMG",
  "MAC_PKG",
  "LINUX_DEB",
  "LINUX_RPM",
  "LINUX_ARM64_DEB",
  "LINUX_ARMV7A_DEB",
  "LINUX_ARM64_RPM",
  "LINUX_ARMV7A_RPM",
] as const;

// ---------------------------------------------------------------- client ---

function baseOf(g: GlobalArgs): string {
  return g.baseUrl.replace(/\/+$/, "");
}

/**
 * Pacing knobs. Exported so unit tests can shorten the poll interval and the
 * page cap; production code never changes them.
 */
export const tuning = {
  /** Interval between activity-log polls while waiting on a script run. */
  pollMs: 10000,
  /** Hard stop on page walks; hitting it sets `truncated` on the output. */
  maxPages: 1000,
  /** Attempts for a rate-limited (429) or, on GET, a 502/503/504 response. */
  maxAttempts: 3,
  /** Upper bound on a honored Retry-After, in milliseconds. */
  maxRetryAfterMs: 30000,
};

/** Bearer token for this process, minted once per method run. */
let cachedToken: { key: string; token: string; expiresAt: number } | null =
  null;

/** Drop cached access tokens (used by tests; harmless otherwise). */
export function resetTokenCache(): void {
  cachedToken = null;
  cachedUserToken = null;
}

/** fetch with the per-request timeout; a timeout throws a descriptive error. */
async function timedFetch(
  g: GlobalArgs,
  url: string,
  init: RequestInit,
  label = `${init.method ?? "GET"} request`,
): Promise<Response> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), g.timeoutMs);
  try {
    return await fetch(url, { ...init, signal: ctrl.signal });
  } catch (e) {
    if (ctrl.signal.aborted) {
      throw new Error(
        `NinjaOne ${label} timed out after ${g.timeoutMs} ms (transient; retry, or raise timeoutMs)`,
      );
    }
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * timedFetch with retry. A 429 means the request was not processed, so it is
 * retried for any method; 502/503/504 are retried only for GET, because a
 * retried POST could start a script twice. Retry-After is honored (capped).
 */
async function sendWithRetry(
  g: GlobalArgs,
  url: string,
  init: RequestInit,
  label: string,
): Promise<Response> {
  const method = (init.method ?? "GET").toUpperCase();
  for (let attempt = 1;; attempt++) {
    const res = await timedFetch(g, url, init, label);
    const retryable = res.status === 429 ||
      (method === "GET" && [502, 503, 504].includes(res.status));
    if (!retryable || attempt >= tuning.maxAttempts) return res;
    const ra = Number(res.headers.get("retry-after"));
    const waitMs = Math.min(
      tuning.maxRetryAfterMs,
      Number.isFinite(ra) && ra > 0 ? ra * 1000 : 1000 * 2 ** (attempt - 1),
    );
    await res.body?.cancel();
    await sleep(waitMs);
  }
}

/** Status-specific guidance appended to HTTP error messages. */
function statusHint(status: number, body: string): string {
  if (body.includes("user_context_required")) {
    return " (this call needs a user-context token: run authorizeUser, and keep the control scope in userScope)";
  }
  if (status === 429 || status >= 500) {
    return " (transient; retry later)";
  }
  if (status === 401) return " (check clientId/clientSecret and scope)";
  if (status === 403) return " (the API client or user lacks permission)";
  return "";
}

/** Parse a JSON body, naming the call when the response is not JSON. */
function parseJson<T>(text: string, label: string): T {
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new Error(
      `NinjaOne ${label} returned a non-JSON body: ${text.slice(0, 200)}`,
    );
  }
}

/**
 * Client-credentials exchange. The token is cached in memory for its lifetime
 * (minus a minute) and is never written to a resource or a log line.
 */
async function getToken(g: GlobalArgs): Promise<string> {
  if (!g.clientId || !g.clientSecret) {
    throw new Error(
      "No credentials configured. Set globalArguments.clientId and clientSecret from vault.",
    );
  }
  const key = `${baseOf(g)}|${g.clientId}|${g.scope}`;
  if (
    cachedToken && cachedToken.key === key && cachedToken.expiresAt > Date.now()
  ) {
    return cachedToken.token;
  }
  const form = new URLSearchParams({
    grant_type: "client_credentials",
    client_id: g.clientId,
    client_secret: g.clientSecret,
    scope: g.scope,
  });
  const res = await sendWithRetry(g, `${baseOf(g)}/ws/oauth/token`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      accept: "application/json",
    },
    body: form.toString(),
  }, "token request");
  const text = await res.text();
  if (!res.ok) {
    // The error body names the OAuth error (invalid_client, invalid_scope);
    // it never echoes the secret.
    throw new Error(
      `NinjaOne token request -> HTTP ${res.status}: ${text.slice(0, 300)}${
        statusHint(res.status, text)
      }`,
    );
  }
  const body = parseJson<{
    access_token?: string;
    expires_in?: number;
  }>(text, "token request");
  if (!body.access_token) {
    throw new Error("NinjaOne token response carried no access_token");
  }
  cachedToken = {
    key,
    token: body.access_token,
    expiresAt: Date.now() + Math.max(60, (body.expires_in ?? 3600) - 60) * 1000,
  };
  return body.access_token;
}

/**
 * An error body for an exception message: redacted in full first, then
 * shortened to 400 characters, then any trailing fragment of a redacted value
 * is caught again by the redactor (so the cut can never expose a prefix).
 */
function errorBody(
  data: unknown,
  redact: (text: string) => string = (t) => t,
): { full: string; short: string } {
  const full = redact(typeof data === "string" ? data : JSON.stringify(data));
  return { full, short: redact(full.slice(0, 400)) };
}

/** Authenticated request against `<baseUrl>/api<path>`; throws on non-2xx. */
async function api(
  g: GlobalArgs,
  method: string,
  path: string,
  opts: {
    query?: Record<string, string | number | undefined>;
    body?: unknown;
    /** Applied to the full error body before it is shortened and quoted. */
    redact?: (text: string) => string;
  } = {},
): Promise<{ status: number; data: unknown }> {
  const url = new URL(`${baseOf(g)}/api${path}`);
  for (const [k, v] of Object.entries(opts.query ?? {})) {
    if (v !== undefined && v !== "") url.searchParams.set(k, String(v));
  }
  const headers: Record<string, string> = {
    accept: "application/json",
    authorization: `Bearer ${await getToken(g)}`,
  };
  let payload: string | undefined;
  if (opts.body !== undefined) {
    headers["content-type"] = "application/json";
    payload = JSON.stringify(opts.body);
  }
  const res = await sendWithRetry(g, url.toString(), {
    method,
    headers,
    body: payload,
  }, `${method} ${path}`);
  const text = await res.text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
  }
  if (!res.ok) {
    const d = errorBody(data, opts.redact);
    throw new Error(
      `NinjaOne ${method} ${path} -> HTTP ${res.status}: ${d.short}${
        statusHint(res.status, d.full)
      }`,
    );
  }
  return { status: res.status, data };
}

// ------------------------------------------------------ user (3-legged) ---

/** Internal options runPowerShell passes through to runScript. */
interface RunScriptOptions {
  instanceName?: string;
  /**
   * A successful completion's output must contain this (e.g. the runner's
   * payload SHA256 line). It does not gate matching: a completion is matched
   * by activity id and source name, then classified by its output.
   */
  expectOutput?: string;
  recordParameters?: string;
  /**
   * Secret values in every form they could appear in device output (raw,
   * base64 of UTF-8, the encoded argument strings). Each is replaced with
   * <secret> in the output before it is classified, stored or quoted.
   */
  secrets?: string[];
  payload?: {
    source: string;
    sha256: string;
    bytes: number;
    arguments: string;
    script: string;
  };
}

/** A runPowerShell argument value: sent as JSON data, never as code. */
const ArgValueSchema = z.union([z.string(), z.number(), z.boolean()]);
type ArgValue = z.infer<typeof ArgValueSchema>;

/** PowerShell parameter names the runner will splat. */
const PARAM_NAME = /^[A-Za-z][A-Za-z0-9_]*$/;

/**
 * Names refused because they collide with dictionary members (a key named
 * Keys would shadow .Keys on a PowerShell hashtable); the runner refuses them
 * too.
 */
const RESERVED_NAMES = ["keys", "values", "count"];

/**
 * Merge plain and secret arguments into the one object the runner splats,
 * and a redacted JSON rendering for the record and log. Names are validated
 * (case-insensitively unique, as PowerShell binds them) so a bad name fails
 * here instead of on every device.
 */
export function buildRunnerArgs(
  plain: Record<string, ArgValue>,
  secret: Record<string, string>,
): { all: Record<string, ArgValue>; shown: string } {
  const all: Record<string, ArgValue> = {};
  const shownObj: Record<string, ArgValue> = {};
  const seen = new Set<string>();
  const add = (kind: string, name: string, value: ArgValue, show: ArgValue) => {
    if (!PARAM_NAME.test(name)) {
      throw new Error(
        `${kind} name "${name}" is not a valid parameter name (letters, digits and _; starts with a letter)`,
      );
    }
    if (RESERVED_NAMES.includes(name.toLowerCase())) {
      throw new Error(
        `${kind} name "${name}" is reserved (Keys, Values and Count collide with dictionary members)`,
      );
    }
    if (seen.has(name.toLowerCase())) {
      throw new Error(`parameter "${name}" is given more than once`);
    }
    if (typeof value === "number" && !Number.isFinite(value)) {
      throw new Error(`${kind} "${name}" must be a finite number`);
    }
    assertSafeNumber(`${kind} "${name}"`, value);
    seen.add(name.toLowerCase());
    all[name] = value;
    shownObj[name] = show;
  };
  for (const [n, v] of Object.entries(plain)) add("arguments", n, v, v);
  for (const [n, v] of Object.entries(secret)) {
    add("secretArgs", n, v, "<secret>");
  }
  return { all, shown: JSON.stringify(shownObj) };
}

/** Base64 of the UTF-8 encoding of a string. */
function utf8B64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

/** One argument on the wire: a type tag and a string, never a JSON scalar. */
export interface WireArg {
  t: "s" | "n" | "b";
  v: string;
}

/**
 * Integers beyond ±(2^53 - 1) lose precision in JavaScript, and those from
 * 2^63 up print without an exponent and would overflow the runner's
 * [long]::Parse on every device, so they are refused before any run.
 */
function assertSafeNumber(label: string, value: ArgValue): void {
  if (
    typeof value === "number" && Number.isInteger(value) &&
    !Number.isSafeInteger(value)
  ) {
    throw new Error(
      `${label} is an integer outside ±${Number.MAX_SAFE_INTEGER} (${value}); pass it as a string`,
    );
  }
}

/**
 * Encode arguments for the runner as `{ name: { t, v } }` with every `v` a
 * string: a string is base64 of its UTF-8 bytes (`s`), a number its decimal
 * text (`n`), a boolean `true`/`false` (`b`). Because the JSON carries only
 * strings, PowerShell 7's ConvertFrom-Json has nothing to reinterpret (it
 * turns ISO-8601 strings into DateTime and picks its own number types), and
 * the runner converts each value explicitly, so both editions bind the same
 * types: a string always arrives as [string], a number as [long] or
 * [double], a boolean as [bool].
 */
export function encodeArgValues(
  args: Record<string, ArgValue>,
): Record<string, WireArg> {
  const out: Record<string, WireArg> = {};
  for (const [name, value] of Object.entries(args)) {
    assertSafeNumber(`argument "${name}"`, value);
    if (typeof value === "number" && !Number.isFinite(value)) {
      throw new Error(`argument "${name}" must be a finite number`);
    }
    out[name] = typeof value === "string"
      ? { t: "s", v: utf8B64(value) }
      : typeof value === "number"
      ? { t: "n", v: String(value) }
      : { t: "b", v: value ? "true" : "false" };
  }
  return out;
}

/** Shortest trailing fragment of a secret form that is still redacted. */
const MIN_SECRET_FRAGMENT = 8;

/**
 * Replace every secret form in `text` with <secret> (longest first, so a
 * secret inside a longer encoded form is not half-replaced), then, because
 * output can be truncated upstream or by an error message, replace a trailing
 * fragment of 8 or more characters that is a prefix of any form.
 */
export function scrubSecrets(text: string, forms: string[]): string {
  const list = [...new Set(forms)].filter((x) => x)
    .sort((a, b) => b.length - a.length);
  let out = list.reduce((t, x) => t.split(x).join("<secret>"), text);
  let cut = out.length;
  for (const f of list) {
    const from = Math.max(0, out.length - (f.length - 1));
    for (let i = from; i <= out.length - MIN_SECRET_FRAGMENT; i++) {
      if (out.charCodeAt(i) === f.charCodeAt(0) && f.startsWith(out.slice(i))) {
        cut = Math.min(cut, i);
        break;
      }
    }
  }
  if (cut < out.length) out = out.slice(0, cut) + "<secret>";
  return out;
}

/**
 * Every form a secret value could take in device output: the raw value, its
 * UTF-8 base64 (the wire form), a Latin-1 base64 where one exists, and, when
 * there are secrets at all, the encoded argument strings that contain them
 * (the -ArgsB64 value on the command line and, for a staged run, the inner
 * PayloadArgsB64), which a parameter-binding error can echo.
 */
export function secretForms(
  secret: Record<string, string>,
  all: Record<string, ArgValue>,
  parameters: string,
): string[] {
  const values = Object.values(secret).filter((v) => v);
  if (!values.length) return [];
  const out: string[] = [];
  for (const v of values) {
    out.push(v, utf8B64(v));
    try {
      out.push(btoa(v));
    } catch {
      // Not Latin-1: no such form exists.
    }
  }
  const inner = encodeRunnerArgs(all);
  // The inner string, and its wire form when it rides inside a launcher's
  // -ArgsB64 as a typed string value.
  out.push(inner, utf8B64(inner));
  const m = parameters.match(/-ArgsB64 (\S+)$/);
  if (m) out.push(m[1]);
  return out;
}

/** The -ArgsB64 value: base64 of the JSON of the typed argument map. */
export function encodeRunnerArgs(args: Record<string, ArgValue>): string {
  return utf8B64(JSON.stringify(encodeArgValues(args)));
}

/**
 * The runner's parameter string. Every value is base64 or hex, so nothing in
 * it is special to cmd.exe or PowerShell. The hash travels as -PayloadSha256
 * and the arguments as -ArgsB64 (always sent, even when empty). A pre-v2
 * runner (param Payload, Sha256, Arguments, no [CmdletBinding()]) leaves its
 * $Sha256 empty and puts the unknown parameters in $args, so its hash check
 * fails and it exits without running the payload.
 */
function runnerParameters(
  enc: { b64: string; sha256: string },
  args: Record<string, ArgValue>,
): string {
  return `-Payload ${enc.b64} -PayloadSha256 ${enc.sha256} -ArgsB64 ${
    encodeRunnerArgs(args)
  }`;
}

/**
 * PowerShell that runs the verified script block with plain invocation
 * semantics (no try/catch, no $? check, so a payload that tolerates a failing
 * step behaves as it would run directly). $LASTEXITCODE is reset first; if
 * the payload leaves it non-zero, the runner prints "<prefix> payload failed:
 * exit code N" and exits N. An unhandled throw or an `exit N` inside the
 * payload ends the process with a non-zero code on its own, and the model
 * then relies on NinjaOne's activity status.
 */
function invokePayloadPs(prefix: string): string[] {
  return [
    "$ErrorActionPreference = 'Continue'",
    "$global:LASTEXITCODE = 0",
    "& $sb @splat",
    `if ($LASTEXITCODE) { "${prefix} payload failed: exit code $LASTEXITCODE"; exit $LASTEXITCODE }`,
  ];
}

/** Success line prefixes; a completion must carry the versioned line. */
const RUNNER_OK = "RUNNER v2: payload";
const LAUNCHER_OK = "LAUNCHER v2: staged payload verified";

/**
 * PowerShell that decodes -ArgsB64 into a hashtable, shared by the runner and
 * the launcher. JSON is parsed with .NET on Windows PowerShell 5.1 and with
 * ConvertFrom-Json -AsHashtable on PowerShell 7; keys are read through
 * .PSBase.Keys so an entry named Keys cannot shadow the member, names are
 * validated (Keys, Values and Count are refused), and each value is
 * converted from its type tag. Any problem throws before the payload runs.
 */
const ARGS_DECODE_PS = [
  "function ConvertFrom-SwampArgs([string]$B64) {",
  "  $json = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($B64))",
  "  if ($PSVersionTable.PSEdition -eq 'Core') { $o = ConvertFrom-Json -InputObject $json -AsHashtable }",
  "  else { Add-Type -AssemblyName System.Web.Extensions; $o = (New-Object Web.Script.Serialization.JavaScriptSerializer).DeserializeObject($json) }",
  "  $inv = [Globalization.CultureInfo]::InvariantCulture",
  "  $r = @{}",
  "  foreach ($k in @($o.PSBase.Keys)) {",
  "    if ($k -notmatch '^[A-Za-z][A-Za-z0-9_]*\\z' -or $k -in @('Keys', 'Values', 'Count')) { throw \"invalid argument name '$k'\" }",
  "    $e = $o[$k]; $t = [string]$e['t']; $v = [string]$e['v']",
  "    if ($t -ceq 's') { $r[$k] = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($v)) }",
  "    elseif ($t -ceq 'n' -and $v -match '^-?[0-9]+$') { $r[$k] = [long]::Parse($v, $inv) }",
  "    elseif ($t -ceq 'n') { $r[$k] = [double]::Parse($v, $inv) }",
  "    elseif ($t -ceq 'b' -and ($v -ceq 'true' -or $v -ceq 'false')) { $r[$k] = ($v -ceq 'true') }",
  "    else { throw \"invalid argument value for '$k'\" }",
  "  }",
  "  return $r",
  "}",
];

/**
 * The generic runner to add to the NinjaOne Automation Library (also printed
 * in the README). [CmdletBinding()] makes an unknown parameter an error. It
 * verifies the payload hash, decodes -ArgsB64 into a hashtable, prints the
 * versioned success line, and runs the verified bytes from memory with the
 * hashtable splatted. Arguments are data throughout: no Invoke-Expression
 * and no string is ever concatenated into code.
 */
export const RUNNER_SCRIPT = [
  "[CmdletBinding()]",
  "param([string]$Payload, [string]$PayloadSha256, [string]$ArgsB64)",
  "$ErrorActionPreference = 'Stop'",
  "if (-not $Payload -or -not $PayloadSha256 -or -not $ArgsB64) { 'RUNNER v2: -Payload, -PayloadSha256 and -ArgsB64 are required'; exit 6 }",
  "$in = New-Object IO.MemoryStream(, [Convert]::FromBase64String($Payload))",
  "$gz = New-Object IO.Compression.GZipStream($in, [IO.Compression.CompressionMode]::Decompress)",
  "$out = New-Object IO.MemoryStream; $gz.CopyTo($out); $gz.Dispose()",
  "$bytes = $out.ToArray()",
  "$sha = [Security.Cryptography.SHA256]::Create()",
  "$h = ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '')",
  'if ($h -ne $PayloadSha256.ToUpper()) { "RUNNER v2: SHA256 mismatch $h"; exit 3 }',
  "# Arguments are data: a JSON map of name -> {t, v}, decoded into a hashtable",
  "# and splatted. Nothing from the command line is parsed as code.",
  ...ARGS_DECODE_PS,
  "$splat = ConvertFrom-SwampArgs $ArgsB64",
  "# Run the verified bytes from memory: nothing is written to disk, so the",
  "# script cannot be swapped after the hash check.",
  "$sb = [ScriptBlock]::Create([Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF))",
  `"${RUNNER_OK} sha256=$h"`,
  ...invokePayloadPs("RUNNER v2:"),
].join("\n");

/**
 * Encode a script for the runner: UTF-8 with a BOM, gzip, base64. The runner
 * decodes the bytes as UTF-8 and strips the BOM; the BOM is kept so the hashed
 * bytes are also a well-formed .ps1 file if an operator saves and inspects
 * them (Windows PowerShell 5.1 reads a BOM-less file as ANSI). The SHA256
 * covers exactly the bytes the runner verifies and executes from memory.
 */
async function encodePayload(
  script: string,
): Promise<{ b64: string; sha256: string; bytes: number }> {
  const text = new TextEncoder().encode(script.replace(/^\uFEFF/, ""));
  const raw = new Uint8Array(text.length + 3);
  raw.set([0xef, 0xbb, 0xbf]);
  raw.set(text, 3);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", raw));
  const sha256 = Array.from(digest).map((b) => b.toString(16).padStart(2, "0"))
    .join("").toUpperCase();
  const gz = new Uint8Array(
    await new Response(
      new Blob([raw]).stream().pipeThrough(new CompressionStream("gzip")),
    ).arrayBuffer(),
  );
  let bin = "";
  for (let i = 0; i < gz.length; i += 0x8000) {
    bin += String.fromCharCode(...gz.subarray(i, i + 0x8000));
  }
  return { b64: btoa(bin), sha256, bytes: raw.length };
}

/** Per-device outcome of a run, as stored in scriptRun.runs[].outcome. */
type RunOutcome =
  | "SUCCEEDED"
  | "FAILED"
  | "HASH_MISMATCH"
  | "REFUSED_UNSAFE_STAGING"
  | "TIMED_OUT"
  | "NOT_STARTED"
  | "STARTED";

/**
 * Classify a matched completion from its output and status. The runner,
 * launcher and stager print a prefixed diagnostic before a non-zero exit
 * (3 = hash mismatch, 4 = staged file missing or wrong length, 5 = unsafe
 * staging directory), so the output decides first; then the activity's own
 * status and result; then, when given, the line a success must contain.
 */
export function classifyCompletion(
  statusCode: string,
  result: string,
  output: string,
  expectOutput?: string,
): RunOutcome {
  if (/\b(RUNNER|LAUNCHER)( v2)?: SHA256 mismatch\b/.test(output)) {
    return "HASH_MISMATCH";
  }
  // The payload ran but left a non-zero $LASTEXITCODE, even though the
  // success line was printed before it ran.
  if (/\b(RUNNER|LAUNCHER) v2: payload failed\b/.test(output)) {
    return "FAILED";
  }
  // A pre-v2 runner's unversioned success line never counts: that runner
  // drops the arguments.
  if (
    /\bRUNNER: payload sha256=/.test(output) && !/\bRUNNER v2: /.test(output)
  ) {
    return "FAILED";
  }
  if (/\b(STAGER|LAUNCHER): refusing\b/.test(output)) {
    return "REFUSED_UNSAFE_STAGING";
  }
  if (/\bLAUNCHER: staged (length|file missing)\b/.test(output)) {
    return "FAILED";
  }
  if (
    /FAIL|ERROR|CANCEL|TIMEOUT|TIMED_OUT/i.test(statusCode) ||
    /FAIL|ERROR|UNSUPPORTED|UNCOMPLETED|CANCEL/i.test(result)
  ) {
    return "FAILED";
  }
  if (expectOutput && !output.includes(expectOutput)) return "FAILED";
  return "SUCCEEDED";
}

/**
 * NinjaOne launches scripts through a command line, so a parameter string
 * past cmd.exe's 8,191-character limit fails before the runner starts (a
 * ~9.5 KB string fails with no output at all). Payloads whose
 * parameters exceed this are staged in chunks instead.
 */
const MAX_PARAM_CHARS = 7000;
// Chunks travel inside -ArgsB64 as a typed string value (base64 inside JSON
// inside base64: about 16/9 larger) next to the stager payload, so this keeps
// a chunk run well under MAX_PARAM_CHARS.
const STAGE_CHUNK_CHARS = 2500;

/**
 * PowerShell shared by the stager and launcher: creates (or validates) the
 * staging directory under %ProgramData%. BUILTIN\Users may create folders in
 * ProgramData, so a directory that already exists is trusted only when it is
 * not a reparse point, is owned by SYSTEM or Administrators, does not inherit
 * permissions, and grants no write-class right to any other principal. A new
 * directory is created in one call with a protected ACL (SYSTEM and
 * Administrators only, inheritance disabled) and is then validated the same
 * way, which also catches a directory created by someone else in between.
 * Files written inside inherit that ACL and are validated the same way.
 */
const STAGING_ACL_PS = [
  "$d = Join-Path $env:ProgramData 'swamp-runner'",
  "$trusted = @('S-1-5-18', 'S-1-5-32-544')",
  "function Test-SwampAcl([string]$Path, [bool]$IsDir) {",
  "  $item = Get-Item -LiteralPath $Path -Force",
  '  if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { return "$Path is a reparse point" }',
  "  $acl = Get-Acl -LiteralPath $Path",
  "  $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value",
  '  if ($trusted -notcontains $owner) { return "$Path is owned by $owner, not SYSTEM or Administrators" }',
  '  if ($IsDir -and -not $acl.AreAccessRulesProtected) { return "$Path inherits permissions" }',
  "  foreach ($r in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {",
  "    $sid = $r.IdentityReference.Value",
  "    if ($r.AccessControlType -eq 'Allow' -and $trusted -notcontains $sid -and (([int64]$r.FileSystemRights) -band 0x500D0156)) { return \"$sid can write to $Path\" }",
  "  }",
  "  return $null",
  "}",
  "if (-not (Test-Path -LiteralPath $d)) {",
  "  $sec = New-Object Security.AccessControl.DirectorySecurity",
  "  $sec.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)')",
  "  if ($PSVersionTable.PSEdition -eq 'Core') { [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]$d, $sec) | Out-Null }",
  "  else { [IO.Directory]::CreateDirectory($d, $sec) | Out-Null }",
  "}",
];

/**
 * Appends one base64 chunk of the payload (script text only, never
 * arguments) to the staging file; Index 0 starts it fresh. Refuses (exit 5)
 * if the staging directory or file fails the ACL check.
 */
function stagerScript(stageId: string): string {
  return [
    "param([string]$Chunk, [int]$Index)",
    "$ErrorActionPreference = 'Stop'",
    ...STAGING_ACL_PS,
    "$bad = Test-SwampAcl $d $true",
    'if ($bad) { "STAGER: refusing: $bad"; exit 5 }',
    `$f = Join-Path $d 'stage-${stageId}.b64'`,
    "if ($Index -eq 0) { [IO.File]::WriteAllText($f, $Chunk, [Text.Encoding]::ASCII) }",
    "else { [IO.File]::AppendAllText($f, $Chunk, [Text.Encoding]::ASCII) }",
    "$bad = Test-SwampAcl $f $false",
    'if ($bad) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue; "STAGER: refusing: $bad"; exit 5 }',
    `"STAGED ${stageId} chunk $Index total $((Get-Item -LiteralPath $f).Length)"`,
  ].join("\n");
}

/**
 * Checks the staging directory and file ACLs, reads the staged payload into
 * memory once, deletes the file, checks its length and full SHA256 over the
 * decompressed in-memory bytes, then runs those same bytes from memory as a
 * script block. The runner passes the caller's arguments as one string,
 * -PayloadArgsB64, in the same typed encoding the runner itself decodes; the
 * launcher decodes it with the same function and splats the result into the
 * payload. Its success line is printed only after decoding, immediately
 * before the payload runs. Nothing is written back to disk, so there is no
 * window to swap the script after verification, and the arguments are only
 * ever data, never code.
 */
function launcherScript(
  stageId: string,
  sha256: string,
  expectChars: number,
): string {
  return [
    "[CmdletBinding()]",
    "param([string]$PayloadArgsB64)",
    "$ErrorActionPreference = 'Stop'",
    ...STAGING_ACL_PS,
    `$f = Join-Path $d 'stage-${stageId}.b64'`,
    'if (-not (Test-Path -LiteralPath $f)) { "LAUNCHER: staged file missing"; exit 4 }',
    "$bad = Test-SwampAcl $d $true",
    "if (-not $bad) { $bad = Test-SwampAcl $f $false }",
    'if ($bad) { "LAUNCHER: refusing: $bad"; exit 5 }',
    "$b64 = [IO.File]::ReadAllText($f).Trim()",
    "Remove-Item -LiteralPath $f -Force",
    `if ($b64.Length -ne ${expectChars}) { "LAUNCHER: staged length $($b64.Length) != ${expectChars}"; exit 4 }`,
    "$in = New-Object IO.MemoryStream(, [Convert]::FromBase64String($b64))",
    "$gz = New-Object IO.Compression.GZipStream($in, [IO.Compression.CompressionMode]::Decompress)",
    "$out = New-Object IO.MemoryStream; $gz.CopyTo($out); $gz.Dispose(); $bytes = $out.ToArray()",
    "$h = ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($bytes))).Replace('-', '')",
    `if ($h -ne '${sha256}') { "LAUNCHER: SHA256 mismatch $h"; exit 3 }`,
    ...ARGS_DECODE_PS,
    "$splat = ConvertFrom-SwampArgs $PayloadArgsB64",
    "$sb = [ScriptBlock]::Create([Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF))",
    `"${LAUNCHER_OK} sha256=$h bytes=$($bytes.Length)"`,
    ...invokePayloadPs("LAUNCHER v2:"),
  ].join("\n");
}

/** Data instance holding the refresh token from authorizeUser. */
const USER_AUTH_INSTANCE = "user-auth";

let cachedUserToken: { key: string; token: string; expiresAt: number } | null =
  null;

/** POST a form to the token endpoint; returns the parsed body or throws. */
async function tokenRequest(
  g: GlobalArgs,
  form: Record<string, string>,
): Promise<
  {
    access_token?: string;
    refresh_token?: string;
    expires_in?: number;
    scope?: string;
  }
> {
  const label = `token request (${form.grant_type})`;
  const res = await sendWithRetry(g, `${baseOf(g)}/ws/oauth/token`, {
    method: "POST",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      accept: "application/json",
    },
    body: new URLSearchParams(form).toString(),
  }, label);
  const text = await res.text();
  if (!res.ok) {
    // OAuth error bodies name the error (invalid_grant, invalid_client); they
    // never echo the secret, code, or refresh token.
    throw new Error(
      `NinjaOne ${label} -> HTTP ${res.status}: ${text.slice(0, 300)}${
        res.status === 400 && form.grant_type === "refresh_token"
          ? " (the stored sign-in was revoked or expired: rerun authorizeUser)"
          : statusHint(res.status, text)
      }`,
    );
  }
  return parseJson(text, label);
}

/**
 * User-context access token from the stored refresh token. A rotated refresh
 * token is written back before returning, so the next run uses the live one.
 */
async function getUserToken(context: MethodContext): Promise<string> {
  const g = context.globalArgs;
  const key = `${baseOf(g)}|${g.clientId}|user`;
  if (
    cachedUserToken && cachedUserToken.key === key &&
    cachedUserToken.expiresAt > Date.now()
  ) {
    return cachedUserToken.token;
  }
  const rec = await context.readResource(USER_AUTH_INSTANCE) as
    | { refreshToken?: string; signedInAt?: string; scope?: string }
    | null;
  if (!rec?.refreshToken) {
    throw new Error(
      "No user sign-in stored. Run authorizeUser once (it opens the NinjaOne login and stores a refresh token); script and action runs need a user-context token.",
    );
  }
  const body = await tokenRequest(g, {
    grant_type: "refresh_token",
    client_id: g.clientId,
    client_secret: g.clientSecret,
    refresh_token: rec.refreshToken,
  });
  if (!body.access_token) {
    throw new Error("NinjaOne refresh response carried no access_token");
  }
  if (body.refresh_token && body.refresh_token !== rec.refreshToken) {
    await context.writeResource("userAuth", USER_AUTH_INSTANCE, {
      baseUrl: baseOf(g),
      refreshToken: body.refresh_token,
      scope: body.scope ?? rec.scope ?? g.userScope,
      signedInAt: rec.signedInAt ?? now(),
      rotatedAt: now(),
    });
  }
  cachedUserToken = {
    key,
    token: body.access_token,
    expiresAt: Date.now() + Math.max(60, (body.expires_in ?? 3600) - 60) * 1000,
  };
  return body.access_token;
}

/** Like api(), but authenticated as the signed-in user. */
async function userApi(
  context: MethodContext,
  method: string,
  path: string,
  body?: unknown,
  redact?: (text: string) => string,
): Promise<{ status: number; data: unknown }> {
  const g = context.globalArgs;
  const token = await getUserToken(context);
  const res = await sendWithRetry(g, `${baseOf(g)}/api${path}`, {
    method,
    headers: {
      accept: "application/json",
      authorization: `Bearer ${token}`,
      ...(body === undefined ? {} : { "content-type": "application/json" }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  }, `${method} ${path} (user)`);
  const text = await res.text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
  }
  if (!res.ok) {
    const d = errorBody(data, redact);
    throw new Error(
      `NinjaOne ${method} ${path} (user) -> HTTP ${res.status}: ${d.short}${
        statusHint(res.status, d.full)
      }`,
    );
  }
  return { status: res.status, data };
}

/**
 * Walk a `/v2/queries/*` endpoint to the end. These return
 * `{ cursor: { name, offset, count }, results: [] }`. The cursor NAME stays
 * the same across pages (only the server-side offset advances), so stop on
 * the reported total or an empty page — never on "same cursor name", which
 * ends the walk after page two. The server also enforces its own minimum
 * page size, so a short page is not a reliable end signal either.
 */
async function queryAll(
  g: GlobalArgs,
  path: string,
  query: Record<string, string | number | undefined> = {},
  pageSize = 1000,
): Promise<{ rows: Record<string, unknown>[]; truncated: boolean }> {
  const out: Record<string, unknown>[] = [];
  let cursor: string | undefined;
  for (let i = 0; i < tuning.maxPages; i++) {
    const { data } = await api(g, "GET", path, {
      query: { ...query, pageSize, cursor },
    });
    if (data === null || typeof data !== "object" || Array.isArray(data)) {
      throw new Error(
        `NinjaOne GET ${path} returned an unexpected shape (expected { cursor, results })`,
      );
    }
    const d = data as {
      results?: unknown;
      cursor?: { name?: string; count?: number };
    };
    if (d.results !== undefined && !Array.isArray(d.results)) {
      throw new Error(`NinjaOne GET ${path}: results is not an array`);
    }
    const rows = (d.results ?? []) as Record<string, unknown>[];
    out.push(...rows);
    const total = d.cursor?.count;
    const next = d.cursor?.name;
    if (rows.length === 0 || !next) return { rows: out, truncated: false };
    if (
      typeof total === "number" ? out.length >= total : rows.length < pageSize
    ) {
      return { rows: out, truncated: false };
    }
    cursor = next;
  }
  return { rows: out, truncated: true };
}

/** id -> summary for every device, for joining query rows to names. */
async function deviceIndex(
  g: GlobalArgs,
): Promise<Map<number, ReturnType<typeof deviceSummary>>> {
  const { rows } = await pageAll(g, "/v2/devices");
  return new Map(rows.map((r) => {
    const s = deviceSummary(r);
    return [s.id, s];
  }));
}

/** Join fleet query hits to device names and store them as fleetMatches. */
async function writeFleetMatches(
  context: MethodContext,
  r: {
    source: string;
    pattern: string;
    df: string;
    scanned: number;
    truncated: boolean;
    hits: Record<string, unknown>[];
  },
): Promise<{ dataHandles: DataHandle[] }> {
  const g = context.globalArgs;
  const index = r.hits.length ? await deviceIndex(g) : new Map();
  const matches = r.hits.map((row) => {
    const id = Number(row.deviceId ?? 0);
    const d = index.get(id);
    return {
      deviceId: id,
      systemName: d?.systemName ?? "",
      displayName: d?.displayName ?? "",
      offline: d ? d.offline : null,
      row,
    };
  });
  const deviceCount = new Set(matches.map((m) => m.deviceId)).size;
  const handle = await context.writeResource(
    "fleetMatches",
    `${r.source}-${slug(r.pattern).slice(0, 60) || "all"}`,
    {
      baseUrl: baseOf(g),
      source: r.source,
      pattern: r.pattern,
      df: r.df,
      scanned: r.scanned,
      truncated: r.truncated,
      deviceCount,
      count: matches.length,
      matches,
      capturedAt: now(),
    },
  );
  context.logger.info(
    "{source} /{pattern}/: {n} match(es) on {d} device(s) of {scanned} row(s) scanned{t}",
    {
      source: r.source,
      pattern: r.pattern,
      n: matches.length,
      d: deviceCount,
      scanned: r.scanned,
      t: r.truncated
        ? " — TRUNCATED at the page cap, so the count is a floor"
        : "",
    },
  );
  return { dataHandles: [handle] };
}

function compilePattern(p: string): RegExp {
  try {
    return new RegExp(p, "i");
  } catch (e) {
    throw new Error(`Invalid pattern "${p}": ${(e as Error).message}`);
  }
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** Activity rows for one device, newest first. */
async function deviceActivities(
  g: GlobalArgs,
  deviceId: number,
  query: Record<string, string | number | undefined>,
): Promise<Record<string, unknown>[]> {
  const { data } = await api(g, "GET", `/v2/device/${deviceId}/activities`, {
    query,
  });
  const acts = (data ?? {}) as { activities?: unknown };
  if (acts.activities !== undefined && !Array.isArray(acts.activities)) {
    throw new Error(
      `NinjaOne activities for device ${deviceId}: activities is not an array`,
    );
  }
  return (acts.activities ?? []) as Record<string, unknown>[];
}

function activitySummary(a: Record<string, unknown>) {
  const message = String(a.message ?? "");
  const t = Number(a.activityTime ?? 0);
  const idx = message.indexOf(" Output: ");
  return {
    id: Number(a.id ?? 0),
    time: t ? new Date(t * 1000).toISOString() : "",
    activityType: String(a.activityType ?? ""),
    statusCode: String(a.statusCode ?? ""),
    sourceName: String(a.sourceName ?? ""),
    userId: a.userId === undefined || a.userId === null
      ? null
      : Number(a.userId),
    result: String(a.activityResult ?? ""),
    message: idx >= 0 ? message.slice(0, idx) : message,
    output: idx >= 0 ? message.slice(idx + " Output: ".length) : "",
  };
}

/**
 * Walk an id-cursor list endpoint (`pageSize` + `after` = last id seen) to the
 * end. NinjaOne list endpoints return a bare JSON array.
 */
async function pageAll(
  g: GlobalArgs,
  path: string,
  query: Record<string, string | number | undefined> = {},
  pageSize = 1000,
): Promise<{ rows: Record<string, unknown>[]; truncated: boolean }> {
  const out: Record<string, unknown>[] = [];
  let after: number | undefined;
  for (let i = 0; i < tuning.maxPages; i++) {
    const { data } = await api(g, "GET", path, {
      query: { ...query, pageSize, after },
    });
    if (!Array.isArray(data)) {
      throw new Error(
        `NinjaOne GET ${path} returned an unexpected shape (expected an array)`,
      );
    }
    const rows = data as Record<string, unknown>[];
    out.push(...rows);
    if (rows.length < pageSize) return { rows: out, truncated: false };
    const last = rows[rows.length - 1]?.id;
    if (typeof last !== "number") {
      throw new Error(
        `NinjaOne GET ${path}: full page without a numeric id to page after`,
      );
    }
    after = last;
  }
  return { rows: out, truncated: true };
}

interface Org {
  id: number;
  name: string;
  description?: string;
  nodeApprovalMode?: string;
  locations?: { id: number; name: string }[];
}

/** Resolve an organization by id or exact (case-insensitive) name. */
async function resolveOrg(
  g: GlobalArgs,
  ref: { id?: number; name?: string },
): Promise<Org> {
  if (ref.id) {
    const { data } = await api(g, "GET", `/v2/organization/${ref.id}`);
    return asOrg(data, `organization ${ref.id}`);
  }
  if (!ref.name) {
    throw new Error("Provide organizationId or organizationName");
  }
  const want = ref.name.trim().toLowerCase();
  const orgs = (await pageAll(g, "/v2/organizations")).rows as unknown as Org[];
  const hits = orgs.filter((o) => o.name?.trim().toLowerCase() === want);
  if (hits.length !== 1) {
    const close = orgs.filter((o) => o.name?.toLowerCase().includes(want))
      .map((o) => `${o.name} (${o.id})`).slice(0, 10);
    throw new Error(
      hits.length === 0
        ? `No NinjaOne organization named "${ref.name}". Close matches: ${
          close.join(", ") || "none"
        }`
        : `${hits.length} organizations are named "${ref.name}"; pass organizationId`,
    );
  }
  const { data } = await api(g, "GET", `/v2/organization/${hits[0].id}`);
  return asOrg(data, `organization ${hits[0].id}`);
}

/** Check an organization record has the fields the methods rely on. */
function asOrg(data: unknown, label: string): Org {
  const o = data as Partial<Org> | null;
  if (!o || typeof o.id !== "number" || typeof o.name !== "string") {
    throw new Error(`NinjaOne ${label}: response has no numeric id and name`);
  }
  if (o.locations !== undefined && !Array.isArray(o.locations)) {
    throw new Error(`NinjaOne ${label}: locations is not an array`);
  }
  return o as Org;
}

/** Resolve a location within an organization by id or exact name. */
async function resolveLocation(
  g: GlobalArgs,
  org: Org,
  ref: { id?: number; name?: string },
): Promise<{ id: number; name: string }> {
  let locs = org.locations;
  if (!locs) {
    const { data } = await api(
      g,
      "GET",
      `/v2/organization/${org.id}/locations`,
    );
    locs = Array.isArray(data) ? data as { id: number; name: string }[] : [];
  }
  if (ref.id) {
    const hit = locs.find((l) => l.id === ref.id);
    if (!hit) {
      throw new Error(
        `Location ${ref.id} is not in organization "${org.name}" (${org.id})`,
      );
    }
    return hit;
  }
  if (!ref.name) {
    if (locs.length === 1) return locs[0];
    throw new Error(
      `Organization "${org.name}" has ${locs.length} locations; pass locationId or locationName (${
        locs.map((l) => `${l.name} (${l.id})`).join(", ")
      })`,
    );
  }
  const want = ref.name.trim().toLowerCase();
  const hit = locs.filter((l) => l.name?.trim().toLowerCase() === want);
  if (hit.length !== 1) {
    throw new Error(
      `${hit.length} locations named "${ref.name}" in "${org.name}"; available: ${
        locs.map((l) => `${l.name} (${l.id})`).join(", ")
      }`,
    );
  }
  return hit[0];
}

function deviceSummary(d: Record<string, unknown>) {
  return {
    id: Number(d.id ?? 0),
    systemName: String(d.systemName ?? ""),
    displayName: String(d.displayName ?? ""),
    dnsName: String(d.dnsName ?? ""),
    organizationId: Number(d.organizationId ?? 0),
    locationId: Number(d.locationId ?? 0),
    nodeClass: String(d.nodeClass ?? ""),
    approvalStatus: String(d.approvalStatus ?? ""),
    offline: Boolean(d.offline ?? false),
    lastContact: d.lastContact === undefined ? null : Number(d.lastContact),
  };
}

const slug = (s: string) =>
  s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");

const now = () => new Date().toISOString();

// ----------------------------------------------------------------- model ---

const DeviceSummarySchema = z.object({
  id: z.number(),
  systemName: z.string(),
  displayName: z.string(),
  dnsName: z.string(),
  organizationId: z.number(),
  locationId: z.number(),
  nodeClass: z.string(),
  approvalStatus: z.string(),
  offline: z.boolean(),
  lastContact: z.number().nullable(),
});

export const model = {
  type: "@dougschaefer/ninjaone",
  version: "2026.12.14.1",
  globalArguments: GlobalArgsSchema,
  checks: {
    "credentials-configured": {
      description:
        "The API client id and secret are set before anything that changes the tenant or its devices runs",
      labels: ["policy"],
      appliesTo: [
        "generateInstaller",
        "approveDevices",
        "authorizeUser",
        "runScript",
        "runPowerShell",
        "apiRequest",
      ],
      execute: (
        context: { globalArgs: GlobalArgs },
      ): Promise<{ pass: boolean; errors?: string[] }> => {
        const g = context.globalArgs;
        const missing = [
          g.clientId ? "" : "clientId",
          g.clientSecret ? "" : "clientSecret",
        ].filter(Boolean);
        return Promise.resolve(
          missing.length
            ? {
              pass: false,
              errors: [
                `globalArguments ${
                  missing.join(" and ")
                } not set; supply them with vault.get()`,
              ],
            }
            : { pass: true },
        );
      },
    },
  },
  resources: {
    organizations: {
      description: "Every organization in the tenant with its locations",
      schema: z.object({
        baseUrl: z.string(),
        count: z.number(),
        truncated: z.boolean().describe(
          "True when the page walk stopped at its cap, so the list is incomplete",
        ),
        organizations: z.array(z.object({
          id: z.number(),
          name: z.string(),
          description: z.string(),
          nodeApprovalMode: z.string(),
          locations: z.array(z.object({ id: z.number(), name: z.string() })),
        })),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "7d",
      garbageCollection: 10,
    },
    organization: {
      description:
        "One organization's full record: locations, policies, and settings",
      schema: z.object({
        baseUrl: z.string(),
        id: z.number(),
        name: z.string(),
        nodeApprovalMode: z.string(),
        locations: z.array(z.object({ id: z.number(), name: z.string() })),
        raw: z.unknown(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "7d",
      garbageCollection: 10,
    },
    installer: {
      description:
        "An agent installer URL bound to one organization + location. The URL enrolls devices into that site, so it is stored as a sensitive (vault-held) field.",
      // Without vaultName swamp parks sensitive values in an arbitrary repo vault.
      vaultName: "ninjaone",
      schema: z.object({
        baseUrl: z.string(),
        organizationId: z.number(),
        organizationName: z.string(),
        locationId: z.number(),
        locationName: z.string(),
        installerType: z.string(),
        nodeRoleId: z.string(),
        url: z.string().meta({ sensitive: true }),
        verifiedStatus: z.number().describe(
          "HTTP status of a 1-byte ranged GET against the URL right after generation (0 = not checked)",
        ),
        generatedAt: z.iso.datetime(),
      }),
      lifetime: "90d",
      garbageCollection: 10,
    },
    devices: {
      description: "A device listing or search result",
      schema: z.object({
        baseUrl: z.string(),
        query: z.string(),
        count: z.number(),
        truncated: z.boolean().describe(
          "True when the result hit the page cap or the search limit, so more devices may exist",
        ),
        devices: z.array(DeviceSummarySchema),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "7d",
      garbageCollection: 10,
    },
    device: {
      description: "One device's full record",
      schema: DeviceSummarySchema.extend({
        baseUrl: z.string(),
        raw: z.unknown(),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "7d",
      garbageCollection: 10,
    },
    installerCheck: {
      description:
        "Re-test of a stored installer URL: HTTP status, link age and a non-revealing fingerprint of the URL",
      schema: z.object({
        baseUrl: z.string(),
        instanceName: z.string(),
        status: z.number().describe(
          "HTTP status of the 1-byte ranged GET (-1 = network failure)",
        ),
        sizeBytes: z.number().describe(
          "Full installer size from Content-Range (-1 = not reported)",
        ),
        ageMinutes: z.number().describe(
          "Minutes since generation (-1 = unknown)",
        ),
        urlShape: z.object({
          length: z.number(),
          sha256Prefix: z.string(),
          counts: z.record(z.string(), z.number()),
        }),
        userAgent: z.string(),
        checkedAt: z.iso.datetime(),
      }),
      lifetime: "30d",
      garbageCollection: 10,
    },
    mutationResult: {
      description: "Result of an approval or other state change",
      schema: z.object({
        baseUrl: z.string(),
        action: z.string(),
        target: z.string(),
        status: z.number(),
        data: z.unknown(),
        appliedAt: z.iso.datetime(),
      }),
      lifetime: "90d",
      garbageCollection: 20,
    },
    userAuth: {
      description:
        "The signed-in user's refresh token from authorizeUser (sensitive, vault-held). runScript reads it and writes back rotations.",
      // Without vaultName swamp parks sensitive values in an arbitrary repo vault.
      vaultName: "ninjaone",
      schema: z.object({
        baseUrl: z.string(),
        refreshToken: z.string().meta({ sensitive: true }),
        scope: z.string(),
        signedInAt: z.iso.datetime(),
        rotatedAt: z.iso.datetime().optional(),
      }),
      lifetime: "365d",
      garbageCollection: 5,
    },
    fleetMatches: {
      description:
        "Tenant-wide inventory rows (services or software) matching a pattern, joined to device names",
      schema: z.object({
        baseUrl: z.string(),
        source: z.string(),
        pattern: z.string(),
        df: z.string(),
        scanned: z.number(),
        truncated: z.boolean().describe(
          "True when the page walk stopped at its cap, so the list is incomplete",
        ),
        deviceCount: z.number(),
        count: z.number(),
        matches: z.array(z.object({
          deviceId: z.number(),
          systemName: z.string(),
          displayName: z.string(),
          offline: z.boolean().nullable(),
          row: z.record(z.string(), z.unknown()),
        })),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "30d",
      garbageCollection: 20,
    },
    activities: {
      description:
        "A device's activity log entries; script runs carry their output in the output field",
      schema: z.object({
        baseUrl: z.string(),
        deviceId: z.number(),
        filter: z.record(z.string(), z.string()),
        count: z.number(),
        truncated: z.boolean().describe(
          "True when the API returned the full requested limit, so older entries may exist",
        ),
        activities: z.array(z.object({
          id: z.number(),
          time: z.string(),
          activityType: z.string(),
          statusCode: z.string(),
          sourceName: z.string(),
          userId: z.number().nullable(),
          result: z.string(),
          message: z.string(),
          output: z.string(),
        })),
        capturedAt: z.iso.datetime(),
      }),
      lifetime: "30d",
      garbageCollection: 20,
    },
    scriptRun: {
      description:
        "A script or built-in action started on one or more devices as the signed-in user, with each device's completion output when waited for",
      schema: z.object({
        baseUrl: z.string(),
        scriptName: z.string(),
        type: z.string(),
        runAs: z.string(),
        parameters: z.string(),
        payload: z.object({
          source: z.string(),
          sha256: z.string(),
          bytes: z.number(),
          arguments: z.string(),
          script: z.string(),
        }).optional().describe(
          "For runPowerShell runs: the exact script sent through the runner, with its hash",
        ),
        requestedAt: z.iso.datetime(),
        runs: z.array(z.object({
          deviceId: z.number(),
          started: z.boolean(),
          error: z.string(),
          status: z.string(),
          result: z.string(),
          completedAt: z.string(),
          output: z.string(),
          outcome: z.string().optional().describe(
            "SUCCEEDED, FAILED, HASH_MISMATCH, REFUSED_UNSAFE_STAGING, TIMED_OUT, NOT_STARTED, or STARTED (not waited for)",
          ),
        })),
      }),
      lifetime: "90d",
      garbageCollection: 50,
    },
    apiResult: {
      description: "Result of a generic authenticated API passthrough call",
      schema: z.object({
        method: z.string(),
        path: z.string(),
        status: z.number(),
        data: z.unknown(),
        requestedAt: z.iso.datetime(),
      }),
      lifetime: "7d",
      garbageCollection: 10,
    },
  },
  methods: {
    listOrganizations: {
      description:
        "List every organization with its locations (id, name, device approval mode). The cheapest check that the API client works, and the lookup for the ids generateInstaller needs.",
      arguments: z.object({}),
      execute: async (
        _args: Record<string, never>,
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const g = context.globalArgs;
        context.logger.info("Listing organizations on {base}", {
          base: baseOf(g),
        });
        // organizations-detailed carries locations inline: one call, not N+1.
        const { rows, truncated } = await pageAll(
          g,
          "/v2/organizations-detailed",
        );
        const organizations = rows.map((o) => ({
          id: Number(o.id),
          name: String(o.name ?? ""),
          description: String(o.description ?? ""),
          nodeApprovalMode: String(o.nodeApprovalMode ?? ""),
          locations: (Array.isArray(o.locations) ? o.locations : []).map(
            (l: Record<string, unknown>) => ({
              id: Number(l.id),
              name: String(l.name ?? ""),
            }),
          ),
        }));
        const handle = await context.writeResource(
          "organizations",
          "organizations",
          {
            baseUrl: baseOf(g),
            count: organizations.length,
            truncated,
            organizations,
            capturedAt: now(),
          },
        );
        context.logger.info("{n} organization(s){t}", {
          n: organizations.length,
          t: truncated ? " — TRUNCATED at the page cap" : "",
        });
        return { dataHandles: [handle] };
      },
    },

    getOrganization: {
      description:
        "Fetch one organization — locations, policies, settings — addressed by id or exact name.",
      arguments: z.object({
        organizationId: z.number().int().default(0).describe(
          "Organization id",
        ),
        organizationName: z.string().default("").describe(
          "Exact organization name (case-insensitive)",
        ),
      }),
      execute: async (
        args: { organizationId: number; organizationName: string },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const g = context.globalArgs;
        context.logger.info("Fetching organization {ref}", {
          ref: args.organizationId || args.organizationName,
        });
        const org = await resolveOrg(g, {
          id: args.organizationId || undefined,
          name: args.organizationName || undefined,
        });
        const handle = await context.writeResource(
          "organization",
          `org-${org.id}`,
          {
            baseUrl: baseOf(g),
            id: org.id,
            name: org.name,
            nodeApprovalMode: String(org.nodeApprovalMode ?? ""),
            locations: (org.locations ?? []).map((l) => ({
              id: l.id,
              name: l.name,
            })),
            raw: org,
            capturedAt: now(),
          },
        );
        context.logger.info("Organization {name} ({id})", {
          name: org.name,
          id: org.id,
        });
        return { dataHandles: [handle] };
      },
    },

    generateInstaller: {
      description:
        "Generate an agent installer URL for one organization + location (each addressed by id or exact name). The URL is stored as a sensitive field — swamp keeps it in vault — under the instance name org<id>-loc<id>-<type>, so a workflow can pass it to a provisioning step via CEL without exposing it.",
      arguments: z.object({
        organizationId: z.number().int().default(0).describe(
          "Organization id",
        ),
        organizationName: z.string().default("").describe(
          "Exact organization name (case-insensitive)",
        ),
        locationId: z.number().int().default(0).describe("Location id"),
        locationName: z.string().default("").describe(
          "Exact location name; may be omitted when the organization has one location",
        ),
        installerType: z.enum(INSTALLER_TYPES).default("WINDOWS_MSI").describe(
          "Installer package type",
        ),
        nodeRoleId: z.string().default("auto").describe(
          "Device role the installer assigns: a role id, or auto",
        ),
        verify: z.boolean().default(true).describe(
          "Fetch the first byte of the installer right after generating it and record the HTTP status (the URL itself is never logged)",
        ),
      }),
      execute: async (
        args: {
          organizationId: number;
          organizationName: string;
          locationId: number;
          locationName: string;
          installerType: typeof INSTALLER_TYPES[number];
          nodeRoleId: string;
          verify: boolean;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const g = context.globalArgs;
        context.logger.info("Generating {type} installer for {org}", {
          type: args.installerType,
          org: args.organizationId || args.organizationName,
        });
        const org = await resolveOrg(g, {
          id: args.organizationId || undefined,
          name: args.organizationName || undefined,
        });
        const loc = await resolveLocation(g, org, {
          id: args.locationId || undefined,
          name: args.locationName || undefined,
        });
        const { data } = await api(
          g,
          "POST",
          "/v2/organization/generate-installer",
          {
            body: {
              organizationId: org.id,
              locationId: loc.id,
              installerType: args.installerType,
              content: { nodeRoleId: args.nodeRoleId || "auto" },
            },
          },
        );
        const url = (data as { url?: unknown } | null)?.url;
        if (typeof url !== "string" || !/^https:\/\//i.test(url)) {
          throw new Error("generate-installer returned no https url");
        }
        let verifiedStatus = 0;
        if (args.verify) {
          // A failed check is recorded (-1 / the status), not thrown: the
          // installer was generated either way and the record says so.
          try {
            const r = await timedFetch(g, url, {
              method: "GET",
              headers: { range: "bytes=0-0" },
            }, "installer URL check");
            verifiedStatus = r.status;
            await r.body?.cancel();
          } catch {
            verifiedStatus = -1;
          }
          if (verifiedStatus < 200 || verifiedStatus >= 400) {
            context.logger.info(
              "Installer URL check returned HTTP {status} immediately after generation",
              { status: verifiedStatus },
            );
          }
        }
        const handle = await context.writeResource(
          "installer",
          `org${org.id}-loc${loc.id}-${slug(args.installerType)}`,
          {
            baseUrl: baseOf(g),
            organizationId: org.id,
            organizationName: org.name,
            locationId: loc.id,
            locationName: loc.name,
            installerType: args.installerType,
            nodeRoleId: args.nodeRoleId || "auto",
            url,
            verifiedStatus,
            generatedAt: now(),
          },
        );
        // Never log the URL — it is an enrollment credential.
        context.logger.info(
          "{type} installer generated for {org} / {loc} (URL check: HTTP {status})",
          {
            type: args.installerType,
            org: org.name,
            loc: loc.name,
            status: verifiedStatus,
          },
        );
        return { dataHandles: [handle] };
      },
    },

    listDevices: {
      description:
        'List devices (paged to the end), optionally scoped to one organization or narrowed by a NinjaOne device filter expression (df), e.g. "class in (WINDOWS_WORKSTATION)" or "status = PENDING".',
      arguments: z.object({
        organizationId: z.number().int().default(0).describe(
          "Limit to this organization",
        ),
        organizationName: z.string().default("").describe(
          "Limit to this organization (exact name)",
        ),
        df: z.string().default("").describe("NinjaOne device filter"),
      }),
      execute: async (
        args: { organizationId: number; organizationName: string; df: string },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const g = context.globalArgs;
        context.logger.info("Listing devices", {});
        const filters: string[] = [];
        if (args.organizationId || args.organizationName) {
          const org = await resolveOrg(g, {
            id: args.organizationId || undefined,
            name: args.organizationName || undefined,
          });
          filters.push(`org = ${org.id}`);
        }
        if (args.df) filters.push(args.df);
        const df = filters.join(" AND ");
        const { rows, truncated } = await pageAll(g, "/v2/devices", {
          df: df || undefined,
        });
        const devices = rows.map(deviceSummary);
        const handle = await context.writeResource(
          "devices",
          df ? `devices-${slug(df)}` : "devices-all",
          {
            baseUrl: baseOf(g),
            query: df,
            count: devices.length,
            truncated,
            devices,
            capturedAt: now(),
          },
        );
        context.logger.info("{n} device(s){q}{t}", {
          n: devices.length,
          q: df ? ` matching ${df}` : "",
          t: truncated ? " — TRUNCATED at the page cap" : "",
        });
        return { dataHandles: [handle] };
      },
    },

    findDevice: {
      description:
        'Search devices by name, logged-on user, or IP (the API\'s free-text search). Set exactSystemName to keep only devices whose system or DNS name matches exactly — the post-provisioning "did the agent enroll?" check; failIfNotFound makes it a workflow gate.',
      arguments: z.object({
        query: z.string().describe("Search text"),
        exactSystemName: z.boolean().default(false).describe(
          "Keep only exact (case-insensitive) systemName / dnsName / displayName matches",
        ),
        failIfNotFound: z.boolean().default(false).describe(
          "Throw when nothing matches",
        ),
        limit: z.number().int().default(100).describe("Maximum results"),
      }),
      execute: async (
        args: {
          query: string;
          exactSystemName: boolean;
          failIfNotFound: boolean;
          limit: number;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const g = context.globalArgs;
        context.logger.info("Searching devices for {q}", { q: args.query });
        const { data } = await api(g, "GET", "/v2/devices/search", {
          query: { q: args.query, limit: args.limit },
        });
        const found = (data as { devices?: unknown } | null)?.devices;
        if (found !== undefined && !Array.isArray(found)) {
          throw new Error("NinjaOne device search: devices is not an array");
        }
        const raw = (found ?? []) as Record<string, unknown>[];
        const truncated = raw.length >= args.limit;
        let devices = raw.map(deviceSummary);
        if (args.exactSystemName) {
          const want = args.query.trim().toLowerCase();
          devices = devices.filter((d) =>
            [d.systemName, d.dnsName, d.displayName].some((n) =>
              n.toLowerCase() === want ||
              n.toLowerCase().split(".")[0] === want
            )
          );
        }
        if (args.failIfNotFound && devices.length === 0) {
          throw new Error(`No NinjaOne device matches "${args.query}"`);
        }
        const handle = await context.writeResource(
          "devices",
          `search-${slug(args.query)}`,
          {
            baseUrl: baseOf(g),
            query: args.query,
            count: devices.length,
            truncated,
            devices,
            capturedAt: now(),
          },
        );
        context.logger.info("{n} device(s) match {q}{t}", {
          n: devices.length,
          q: args.query,
          t: truncated ? ` — the search hit its limit of ${args.limit}` : "",
        });
        return { dataHandles: [handle] };
      },
    },

    checkInstaller: {
      // Reads stored data and issues a ranged GET; it changes nothing.
      kind: "read",
      description:
        "Re-test a previously generated installer URL (by its data instance name, e.g. org12-loc34-windows-msi) with a 1-byte ranged GET and report the HTTP status and the link's age. The URL is read from vault-held data and never logged. Use it to tell an expired link from a blocked client (pass a userAgent such as PowerShell's).",
      arguments: z.object({
        instanceName: z.string().describe(
          "Installer data instance name, org<id>-loc<id>-<type>",
        ),
        userAgent: z.string().default("").describe(
          "Optional User-Agent to send, to mimic the real downloader",
        ),
      }),
      execute: async (
        args: { instanceName: string; userAgent: string },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const g = context.globalArgs;
        context.logger.info("Checking installer {name}", {
          name: args.instanceName,
        });
        const rec = await context.readResource(args.instanceName) as
          | { url?: string; generatedAt?: string }
          | null;
        if (!rec?.url) {
          throw new Error(`No installer data named ${args.instanceName}`);
        }
        const url = rec.url;
        const headers: Record<string, string> = { range: "bytes=0-0" };
        if (args.userAgent) headers["user-agent"] = args.userAgent;
        let status = -1;
        let sizeBytes = -1;
        // A network failure is the answer being sought here (status -1), so it
        // is recorded rather than thrown.
        try {
          const r = await timedFetch(
            g,
            url,
            { method: "GET", headers },
            "installer URL check",
          );
          status = r.status;
          // "bytes 0-0/<total>" on a 206 carries the full installer size.
          const cr = r.headers.get("content-range") ?? "";
          const m = cr.match(/\/(\d+)$/);
          if (m) sizeBytes = Number(m[1]);
          await r.body?.cancel();
        } catch { /* network failure leaves -1 */ }
        const ageMinutes = rec.generatedAt
          ? Math.round((Date.now() - Date.parse(rec.generatedAt)) / 60000)
          : -1;
        const digest = new Uint8Array(
          await crypto.subtle.digest("SHA-256", new TextEncoder().encode(url)),
        );
        const handle = await context.writeResource(
          "installerCheck",
          `check-${slug(args.instanceName)}`,
          {
            baseUrl: baseOf(g),
            instanceName: args.instanceName,
            status,
            sizeBytes,
            ageMinutes,
            // Shape of the URL without revealing it: which characters a
            // template engine might escape, plus a fingerprint to compare.
            urlShape: {
              length: url.length,
              sha256Prefix: Array.from(digest).map((b) =>
                b.toString(16).padStart(2, "0")
              ).join("").slice(0, 8),
              counts: Object.fromEntries(
                ["&", "=", "%", "+", "?", "#", "'", "/"].map((c) => [
                  c,
                  url.split(c).length - 1,
                ]),
              ),
            },
            userAgent: args.userAgent || "default",
            checkedAt: now(),
          },
        );
        context.logger.info(
          "Installer {name}: HTTP {status} at {age} min old (UA {ua})",
          {
            name: args.instanceName,
            status,
            age: ageMinutes,
            ua: args.userAgent || "default",
          },
        );
        return { dataHandles: [handle] };
      },
    },

    getDevice: {
      description: "Fetch one device's full record by id.",
      arguments: z.object({
        id: z.number().int().describe("Device (node) id"),
      }),
      execute: async (
        args: { id: number },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const g = context.globalArgs;
        context.logger.info("Fetching device {id}", { id: args.id });
        const { data } = await api(g, "GET", `/v2/device/${args.id}`);
        const d = data as Record<string, unknown> | null;
        if (!d || typeof d !== "object" || typeof d.id !== "number") {
          throw new Error(
            `NinjaOne device ${args.id}: response has no numeric id`,
          );
        }
        const handle = await context.writeResource(
          "device",
          `device-${args.id}`,
          {
            ...deviceSummary(d),
            baseUrl: baseOf(g),
            raw: d,
            capturedAt: now(),
          },
        );
        context.logger.info("Device {id}: {name}", {
          id: args.id,
          name: d.systemName ?? "",
        });
        return { dataHandles: [handle] };
      },
    },

    approveDevices: {
      description:
        'Approve or reject devices waiting for approval (organizations with nodeApprovalMode MANUAL). Verify the ids with listDevices df "status = PENDING" first.',
      arguments: z.object({
        mode: z.enum(["APPROVE", "REJECT"]).describe("Approval decision"),
        deviceIds: z.array(z.number().int()).min(1).describe("Device ids"),
      }),
      execute: async (
        args: { mode: "APPROVE" | "REJECT"; deviceIds: number[] },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const g = context.globalArgs;
        context.logger.info("{mode} {n} device(s): {ids}", {
          mode: args.mode,
          n: args.deviceIds.length,
          ids: args.deviceIds.join(","),
        });
        const { status, data } = await api(
          g,
          "POST",
          `/v2/devices/approval/${args.mode}`,
          { body: { devices: args.deviceIds } },
        );
        const handle = await context.writeResource(
          "mutationResult",
          `approval-${args.mode.toLowerCase()}`,
          {
            baseUrl: baseOf(g),
            action: `approval/${args.mode}`,
            target: args.deviceIds.join(","),
            status,
            data,
            appliedAt: now(),
          },
        );
        context.logger.info("{mode}: {n} device(s)", {
          mode: args.mode,
          n: args.deviceIds.length,
        });
        return { dataHandles: [handle] };
      },
    },

    searchServices: {
      description:
        'Tenant-wide Windows service sweep in one call: every service row whose name, display name, description or account matches a case-insensitive regex, joined to device names. Use it to ask "is this service anywhere else?" — e.g. pattern "teamviewer|anydesk".',
      arguments: z.object({
        pattern: z.string().describe(
          "Case-insensitive regex tested against name, displayName, description and userName",
        ),
        state: z.string().default("").describe(
          "Only services in this state (RUNNING, STOPPED, ...)",
        ),
        df: z.string().default("").describe(
          "NinjaOne device filter to scope the sweep",
        ),
      }),
      execute: async (
        args: { pattern: string; state: string; df: string },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const g = context.globalArgs;
        const re = compilePattern(args.pattern);
        context.logger.info("Sweeping Windows services for /{pattern}/", {
          pattern: args.pattern,
        });
        const { rows, truncated } = await queryAll(
          g,
          "/v2/queries/windows-services",
          {
            df: args.df || undefined,
            state: args.state || undefined,
          },
        );
        const hits = rows.filter((r) =>
          ["name", "displayName", "description", "userName"].some((k) =>
            re.test(String(r[k] ?? ""))
          )
        );
        return await writeFleetMatches(context, {
          source: "windows-services",
          pattern: args.pattern,
          df: args.df,
          scanned: rows.length,
          truncated,
          hits,
        });
      },
    },

    searchSoftware: {
      description:
        "Tenant-wide installed-software sweep in one call: every software row whose name, publisher, version or install location matches a case-insensitive regex, joined to device names. Apps that hide their Add/Remove Programs entry are invisible here — pair it with searchServices.",
      arguments: z.object({
        pattern: z.string().describe(
          "Case-insensitive regex tested against name, publisher, version and location",
        ),
        installedAfter: z.string().default("").describe(
          "Only software installed after this date (YYYY-MM-DD)",
        ),
        df: z.string().default("").describe(
          "NinjaOne device filter to scope the sweep",
        ),
      }),
      execute: async (
        args: { pattern: string; installedAfter: string; df: string },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const g = context.globalArgs;
        const re = compilePattern(args.pattern);
        if (
          args.installedAfter &&
          !/^\d{4}-\d{2}-\d{2}$/.test(args.installedAfter)
        ) {
          throw new Error(
            `installedAfter must be YYYY-MM-DD (got ${args.installedAfter})`,
          );
        }
        context.logger.info("Sweeping installed software for /{pattern}/", {
          pattern: args.pattern,
        });
        const { rows, truncated } = await queryAll(g, "/v2/queries/software", {
          df: args.df || undefined,
          installedAfter: args.installedAfter || undefined,
        });
        const hits = rows.filter((r) =>
          ["name", "publisher", "version", "location"].some((k) =>
            re.test(String(r[k] ?? ""))
          )
        );
        return await writeFleetMatches(context, {
          source: "software",
          pattern: args.pattern,
          df: args.df,
          scanned: rows.length,
          truncated,
          hits,
        });
      },
    },

    getActivities: {
      description:
        "Read one device's activity log (newest first), optionally narrowed by activity type, a source-name regex, and a start time. Script and action runs carry their console output in each entry's output field.",
      arguments: z.object({
        deviceId: z.number().int().describe("Device (node) id"),
        activityType: z.string().default("").describe(
          "Activity type, e.g. ACTION, MONITOR, NINJA_REMOTE",
        ),
        sourceName: z.string().default("").describe(
          "Case-insensitive regex on the activity's source name, e.g. the script name",
        ),
        since: z.string().default("").describe(
          "ISO-8601 start time; omit for the most recent entries",
        ),
        limit: z.number().int().min(1).max(1000).default(200).describe(
          "Maximum entries to request",
        ),
      }),
      execute: async (
        args: {
          deviceId: number;
          activityType: string;
          sourceName: string;
          since: string;
          limit: number;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const g = context.globalArgs;
        // Validate inputs before any API call.
        const sinceMs = args.since ? Date.parse(args.since) : NaN;
        if (args.since && Number.isNaN(sinceMs)) {
          throw new Error(`since is not an ISO-8601 time: ${args.since}`);
        }
        const re = args.sourceName ? compilePattern(args.sourceName) : null;
        context.logger.info("Reading activity log of device {id}", {
          id: args.deviceId,
        });
        const rows = await deviceActivities(g, args.deviceId, {
          pageSize: args.limit,
          activityType: args.activityType || undefined,
        });
        const truncated = rows.length >= args.limit;
        // The API's startTime parameter is not applied reliably (it returned an
        // older window in testing), so the time cut is made here.
        const activities = rows.map(activitySummary).filter((a) =>
          (!re || re.test(a.sourceName)) &&
          (Number.isNaN(sinceMs) || Date.parse(a.time) >= sinceMs)
        );
        const filter: Record<string, string> = {};
        for (const k of ["activityType", "sourceName", "since"] as const) {
          if (args[k]) filter[k] = args[k];
        }
        const handle = await context.writeResource(
          "activities",
          `activities-${args.deviceId}`,
          {
            baseUrl: baseOf(g),
            deviceId: args.deviceId,
            filter,
            count: activities.length,
            truncated,
            activities,
            capturedAt: now(),
          },
        );
        context.logger.info("Device {id}: {n} activit(ies){t}", {
          id: args.deviceId,
          n: activities.length,
          t: truncated
            ? ` — the API returned its full limit of ${args.limit}; older entries may exist`
            : "",
        });
        return { dataHandles: [handle] };
      },
    },

    authorizeUser: {
      description:
        "One-time interactive sign-in (OAuth authorization code) that lets runScript act as you. Opens the NinjaOne login in your browser, catches the redirect on the localhost port of redirectUri, exchanges the code, and stores the refresh token as a sensitive (vault-held) field. Run it in your own terminal; rerun if the refresh token is revoked or expires.",
      arguments: z.object({
        timeoutSeconds: z.number().int().min(30).max(900).default(300)
          .describe("How long to wait for the browser sign-in"),
        openBrowser: z.boolean().default(true).describe(
          "Open the login URL with the system browser (macOS open / xdg-open / start)",
        ),
      }),
      execute: async (
        args: { timeoutSeconds: number; openBrowser: boolean },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const g = context.globalArgs;
        if (!g.clientId || !g.clientSecret) {
          throw new Error(
            "No credentials configured. Set globalArguments.clientId and clientSecret from vault.",
          );
        }
        context.logger.info("Starting the NinjaOne user sign-in", {});
        const redirect = new URL(g.redirectUri);
        // Listen on exactly the loopback address(es) the redirect host can
        // resolve to, so the browser's callback always reaches the listener:
        // "localhost" may resolve to ::1 before 127.0.0.1.
        const listenHosts: Record<string, string[]> = {
          "localhost": ["127.0.0.1", "::1"],
          "127.0.0.1": ["127.0.0.1"],
          "[::1]": ["::1"],
        };
        const hosts = listenHosts[redirect.hostname];
        if (!hosts) {
          throw new Error(
            `redirectUri must point at localhost, 127.0.0.1 or [::1] to be caught here (got ${redirect.hostname})`,
          );
        }
        const port = Number(redirect.port || 80);
        const state = crypto.randomUUID();
        const authUrl = new URL(`${baseOf(g)}/ws/oauth/authorize`);
        authUrl.searchParams.set("response_type", "code");
        authUrl.searchParams.set("client_id", g.clientId);
        authUrl.searchParams.set("redirect_uri", g.redirectUri);
        authUrl.searchParams.set("scope", g.userScope);
        authUrl.searchParams.set("state", state);

        let settle!: (v: { code?: string; error?: string }) => void;
        const callback = new Promise<{ code?: string; error?: string }>((r) =>
          settle = r
        );
        const handler = (req: Request): Response => {
          const u = new URL(req.url);
          if (u.pathname !== redirect.pathname) {
            return new Response("Not found", { status: 404 });
          }
          if (u.searchParams.get("state") !== state) {
            // A stale tab or a forged request: ignore it and keep waiting for
            // the callback that carries this sign-in's state.
            context.logger.info(
              "Ignored a callback with a stale or unknown state; still waiting",
              {},
            );
            return new Response(
              "This sign-in link is stale. Finish the sign-in in the newest browser tab.",
              { status: 400, headers: { "content-type": "text/plain" } },
            );
          }
          const err = u.searchParams.get("error");
          const code = u.searchParams.get("code");
          if (err) {
            settle({
              error: `${err}: ${u.searchParams.get("error_description") ?? ""}`,
            });
          } else if (code) {
            settle({ code });
          } else {
            settle({ error: "callback carried no code" });
          }
          return new Response(
            '<html><body style="font-family:sans-serif"><h3>NinjaOne sign-in received.</h3><p>You can close this tab and return to the terminal.</p></body></html>',
            { headers: { "content-type": "text/html; charset=utf-8" } },
          );
        };
        const servers: { shutdown: () => Promise<void> }[] = [];
        const bindErrors: string[] = [];
        for (const hostname of hosts) {
          try {
            servers.push(
              Deno.serve({ hostname, port, onListen: () => {} }, handler),
            );
          } catch (e) {
            // ::1 is unavailable where IPv6 is disabled; one listener is
            // enough as long as at least one address bound.
            bindErrors.push(`${hostname}: ${(e as Error).message}`);
          }
        }
        if (!servers.length) {
          throw new Error(
            `Could not listen for the sign-in callback on port ${port} (${
              bindErrors.join("; ")
            })`,
          );
        }
        const server = {
          shutdown: () =>
            Promise.all(servers.map((x) => x.shutdown())).then(() => {}),
        };
        try {
          // clientId is declared sensitive, so the logged URL carries a
          // placeholder in its place; the browser is given the real URL.
          const shownUrl = authUrl.toString().replace(
            /([?&]client_id=)[^&]*/,
            "$1<clientId>",
          );
          context.logger.info(
            "Sign in to NinjaOne in your browser. If it did not open, visit this URL with <clientId> replaced by your client id: {url}",
            { url: shownUrl },
          );
          if (args.openBrowser) {
            const os = Deno.build.os;
            // Fixed launcher per OS plus the https authorize URL built above,
            // passed as one argv element with no shell in between (cmd's
            // "start" would split the URL at each &).
            const cmd = os === "darwin"
              ? ["open", authUrl.toString()]
              : os === "windows"
              ? ["rundll32", "url.dll,FileProtocolHandler", authUrl.toString()]
              : ["xdg-open", authUrl.toString()];
            try {
              // swamp-quality-ignore deno-command: opens the system browser for the one-time interactive OAuth sign-in; argv is a fixed launcher plus the authorize URL, no shell
              await new Deno.Command(cmd[0], {
                args: cmd.slice(1),
                stdout: "null",
                stderr: "null",
              }).output();
            } catch {
              // No browser launcher available; the logged URL still works.
              context.logger.info(
                "Could not open a browser; use the URL above",
                {},
              );
            }
          }
          let timer: ReturnType<typeof setTimeout> | undefined;
          const result = await Promise.race([
            callback,
            new Promise<{ error: string }>((r) => {
              timer = setTimeout(
                () => r({ error: `no sign-in within ${args.timeoutSeconds}s` }),
                args.timeoutSeconds * 1000,
              );
            }),
          ]);
          clearTimeout(timer);
          if (!("code" in result) || !result.code) {
            throw new Error(`NinjaOne sign-in failed: ${result.error}`);
          }
          const body = await tokenRequest(g, {
            grant_type: "authorization_code",
            client_id: g.clientId,
            client_secret: g.clientSecret,
            code: result.code,
            redirect_uri: g.redirectUri,
          });
          if (!body.refresh_token) {
            throw new Error(
              "Sign-in succeeded but NinjaOne returned no refresh token: enable the Refresh Token grant on the client app and keep offline_access in userScope.",
            );
          }
          const handle = await context.writeResource(
            "userAuth",
            USER_AUTH_INSTANCE,
            {
              baseUrl: baseOf(g),
              refreshToken: body.refresh_token,
              scope: body.scope ?? g.userScope,
              signedInAt: now(),
            },
          );
          cachedUserToken = null;
          context.logger.info("User sign-in stored (scope: {scope})", {
            scope: body.scope ?? g.userScope,
          });
          return { dataHandles: [handle] };
        } finally {
          await server.shutdown();
        }
      },
    },

    runScript: {
      description:
        "Run a library script or built-in action on one or more devices as the signed-in user (needs authorizeUser once). Addressed by script id or exact name, resolved per device from its scripting options. With waitSeconds > 0 it polls each device's activity log and records the completion result and console output.",
      arguments: z.object({
        deviceIds: z.array(z.number().int()).min(1).describe("Device ids"),
        scriptId: z.number().int().default(0).describe("Library script id"),
        scriptName: z.string().default("").describe(
          "Exact (case-insensitive) script or built-in action name",
        ),
        parameters: z.string().default("").describe(
          "Script parameters / preset parameter string",
        ),
        runAs: z.string().default("system").describe(
          "Credential role or identifier: system, loggedonuser, or a credential id",
        ),
        waitSeconds: z.number().int().min(0).max(1800).default(0).describe(
          "Wait up to this long for completion and capture the output (0 = start and return)",
        ),
        failOnIncomplete: z.boolean().default(false).describe(
          "With waitSeconds > 0: after writing the run record, fail if any started device timed out or completed with a failure",
        ),
      }),
      execute: async (
        args: {
          deviceIds: number[];
          scriptId: number;
          scriptName: string;
          parameters: string;
          runAs: string;
          waitSeconds: number;
          failOnIncomplete?: boolean;
        },
        context: MethodContext,
        opts: RunScriptOptions = {},
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const g = context.globalArgs;
        // Longest first, so a secret inside a longer encoded form is not
        // half-replaced.
        const scrub = (text: string) => scrubSecrets(text, opts.secrets ?? []);
        if (!args.scriptId && !args.scriptName) {
          throw new Error("Provide scriptId or scriptName");
        }
        context.logger.info("Running {script} on {n} device(s) as {runAs}", {
          script: args.scriptName || args.scriptId,
          n: args.deviceIds.length,
          runAs: args.runAs,
        });
        // Fail fast, before touching any device, if no user sign-in exists.
        await getUserToken(context);
        const startedAt = Math.floor(Date.now() / 1000) - 5;
        const requestedAt = now();
        let resolvedName = args.scriptName;
        let resolvedType = "";
        const runs: {
          deviceId: number;
          started: boolean;
          error: string;
          status: string;
          result: string;
          completedAt: string;
          output: string;
          outcome: RunOutcome;
        }[] = [];
        const baseline = new Map<number, number>();
        for (const deviceId of args.deviceIds) {
          const run = {
            deviceId,
            started: false,
            error: "",
            status: "",
            result: "",
            completedAt: "",
            output: "",
            outcome: "NOT_STARTED" as RunOutcome,
          };
          runs.push(run);
          try {
            const { data } = await api(
              g,
              "GET",
              `/v2/device/${deviceId}/scripting/options`,
            );
            const scripts = ((data ?? {}) as {
              scripts?: {
                type?: string;
                id?: number;
                uid?: string;
                name?: string;
              }[];
            }).scripts ?? [];
            const want = args.scriptName.trim().toLowerCase();
            const hits = scripts.filter((s) =>
              args.scriptId
                ? s.id === args.scriptId
                : (s.name ?? "").trim().toLowerCase() === want
            );
            if (hits.length !== 1) {
              throw new Error(
                hits.length === 0
                  ? `script ${
                    args.scriptId || `"${args.scriptName}"`
                  } is not available to this device`
                  : `${hits.length} scripts match "${args.scriptName}"; pass scriptId`,
              );
            }
            const s = hits[0];
            resolvedName = s.name ?? resolvedName;
            resolvedType = s.type ?? "SCRIPT";
            const body: Record<string, unknown> = {
              type: resolvedType,
              runAs: args.runAs,
            };
            if (resolvedType === "ACTION") body.uid = s.uid;
            else body.id = s.id;
            if (args.parameters) body.parameters = args.parameters;
            // Baseline: only activity newer than this can be this run's result.
            // Time alone is not enough: device clocks skew, and staged chunks
            // of one payload share a source name.
            const before = await deviceActivities(g, deviceId, {
              pageSize: 1,
            });
            baseline.set(deviceId, Number(before[0]?.id ?? 0));
            await userApi(
              context,
              "POST",
              `/v2/device/${deviceId}/script/run`,
              body,
              scrub,
            );
            run.started = true;
            run.status = "STARTED";
            run.outcome = "STARTED";
          } catch (e) {
            run.error = scrub((e as Error).message);
            context.logger.info("Device {id} did not start: {err}", {
              id: deviceId,
              err: run.error,
            });
          }
        }

        if (args.waitSeconds > 0) {
          const deadline = Date.now() + args.waitSeconds * 1000;
          // Console-started runs are logged as "Run <name>", API-started runs
          // as "<name>"; accept either.
          const names = [
            resolvedName.toLowerCase(),
            `run ${resolvedName}`.toLowerCase(),
          ];
          while (
            Date.now() < deadline &&
            runs.some((r) => r.started && !r.completedAt)
          ) {
            await sleep(tuning.pollMs);
            for (const r of runs.filter((x) => x.started && !x.completedAt)) {
              // A failed poll must not abort the wait: the scripts are already
              // running, and the record below is the only account of them.
              let rows: Record<string, unknown>[];
              try {
                rows = await deviceActivities(g, r.deviceId, {
                  pageSize: 50,
                  activityType: "ACTION",
                });
              } catch (e) {
                context.logger.info(
                  "Device {id}: poll failed, retrying: {err}",
                  {
                    id: r.deviceId,
                    err: scrub((e as Error).message),
                  },
                );
                continue;
              }
              const floor = baseline.get(r.deviceId) ?? 0;
              // Matched on activity id and source name only, so a failure
              // (hash mismatch, refused staging, script error) is captured
              // with its diagnostic instead of waiting out the deadline.
              const candidates = rows.filter((a) =>
                Number(a.id ?? 0) > floor &&
                Number(a.activityTime ?? 0) >= startedAt - 300 &&
                names.includes(String(a.sourceName ?? "").toLowerCase()) &&
                !["STARTED", "START_REQUESTED"].includes(
                  String(a.statusCode ?? ""),
                )
              );
              // Prefer the completion that carries the expected line; else
              // the earliest one after the baseline, which is this run's.
              const done = (opts.expectOutput
                ? candidates.find((a) =>
                  String(a.message ?? "").includes(opts.expectOutput!)
                )
                : undefined) ??
                candidates.sort((a, b) =>
                  Number(a.id) - Number(b.id)
                )[0];
              if (done) {
                // Classify on the raw message (the outcome is only an enum,
                // and a secret that overlaps a marker must not hide it);
                // store and quote only the scrubbed text.
                const raw = String(done.message ?? "");
                const s = activitySummary({ ...done, message: scrub(raw) });
                r.status = s.statusCode;
                r.result = s.result;
                r.completedAt = s.time;
                r.output = s.output || s.message;
                r.outcome = classifyCompletion(
                  s.statusCode,
                  s.result,
                  raw,
                  opts.expectOutput,
                );
              }
            }
          }
          for (const r of runs) {
            if (r.started && !r.completedAt) {
              r.status = "TIMED_OUT_WAITING";
              r.outcome = "TIMED_OUT";
            }
          }
        }

        // Written before the not-started check below on purpose: devices that
        // did start are running the script, and this record is the account of
        // what was sent where.
        const handle = await context.writeResource(
          "scriptRun",
          opts.instanceName ??
            `run-${slug(resolvedName || String(args.scriptId))}`,
          {
            baseUrl: baseOf(g),
            scriptName: resolvedName,
            type: resolvedType,
            runAs: args.runAs,
            parameters: opts.recordParameters ?? args.parameters,
            ...(opts.payload ? { payload: opts.payload } : {}),
            requestedAt,
            runs,
          },
        );
        const failed = runs.filter((r) => !r.started);
        context.logger.info(
          "{name}: started on {ok}/{n} device(s){waited}",
          {
            name: resolvedName,
            ok: runs.length - failed.length,
            n: runs.length,
            waited: args.waitSeconds
              ? `, ${runs.filter((r) => r.completedAt).length} completed`
              : "",
          },
        );
        if (failed.length) {
          throw new Error(
            `${failed.length} device(s) did not start: ${
              failed.map((r) => `${r.deviceId} (${r.error})`).join("; ")
            }`,
          );
        }
        if (args.failOnIncomplete && args.waitSeconds > 0) {
          const incomplete = runs.filter((r) => r.outcome !== "SUCCEEDED");
          if (incomplete.length) {
            throw new Error(
              `${resolvedName}: ${incomplete.length}/${runs.length} device(s) did not succeed: ${
                incomplete.map((r) =>
                  `${r.deviceId} ${r.outcome}${
                    r.output ? ` (${r.output.slice(0, 200)})` : ""
                  }`
                ).join("; ")
              } (the scriptRun record has the full output)${
                incomplete.some((r) =>
                    /\bRUNNER: SHA256 mismatch\b/.test(r.output)
                  )
                  ? ". A 'RUNNER: SHA256 mismatch' without 'v2' comes from a pre-v2 library runner, which never runs the payload: replace it with the runner in the README"
                  : ""
              }`,
            );
          }
        }
        return { dataHandles: [handle] };
      },
    },

    runPowerShell: {
      description:
        "Run an ad-hoc PowerShell script (a local .ps1 file or inline text) on one or more devices without adding it to the Automation Library: " +
        "the script is gzip+base64 encoded with its SHA256 and passed, with its arguments as one base64 JSON object, to a generic runner script already in the library, " +
        "which verifies the hash and runs the verified bytes from memory with the arguments splatted as data. The script runs under runAs (system by default). " +
        "Payloads too long for one command line are staged under an ACL-guarded %ProgramData% folder, which needs SYSTEM or an administrator: " +
        "with runAs loggedonuser (or another non-admin credential) a staged run fails closed with a refusal instead of running. " +
        "Runs as the signed-in user (authorizeUser), so Ninja attributes each run to you; the exact script and hash are kept in the scriptRun record.",
      arguments: z.object({
        deviceIds: z.array(z.number().int()).min(1).describe("Device ids"),
        path: z.string().default("").describe(
          "Local path of the .ps1 to run (on the machine running swamp)",
        ),
        script: z.string().default("").describe(
          "Inline PowerShell, instead of path",
        ),
        arguments: z.record(z.string(), ArgValueSchema).default({}).describe(
          'Named parameters for the script, e.g. { "ServiceName": "Spooler", "Force": true }. Values are strings, numbers or booleans, sent as JSON data and splatted, never parsed as code',
        ),
        secretArgs: z.record(z.string(), z.string()).default({}).meta({
          sensitive: true,
        }).describe(
          "Named parameters with secret values (e.g. a short-lived upload URL), sent with the other arguments and redacted from the run record and logs; pass a vault.get() expression as the value",
        ),
        runnerName: z.string().default("").describe(
          "Library name of the runner script; empty uses globalArguments.runnerScriptName",
        ),
        runAs: z.string().default("system").describe(
          "Credential role or identifier: system, loggedonuser, or a credential id. Staged (large) payloads need system or an administrator credential and fail closed otherwise",
        ),
        waitSeconds: z.number().int().min(0).max(1800).default(300).describe(
          "Wait up to this long for completion and capture the output",
        ),
        failOnIncomplete: z.boolean().default(true).describe(
          "With waitSeconds > 0: after writing the run record, fail if any device timed out, failed, or reported a hash mismatch or unsafe staging directory",
        ),
      }),
      execute: async (
        args: {
          deviceIds: number[];
          path: string;
          script: string;
          arguments: Record<string, ArgValue>;
          secretArgs: Record<string, string>;
          runnerName: string;
          runAs: string;
          waitSeconds: number;
          failOnIncomplete?: boolean;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        if (!!args.path === !!args.script) {
          throw new Error("Provide exactly one of path or script");
        }
        context.logger.info("Preparing PowerShell {src} for {n} device(s)", {
          src: args.path ? args.path.split(/[\\/]/).pop() : "inline",
          n: args.deviceIds.length,
        });
        const { all, shown } = buildRunnerArgs(args.arguments, args.secretArgs);
        const text = args.path
          ? await Deno.readTextFile(args.path)
          : args.script;
        const source = args.path
          ? args.path.split(/[\\/]/).pop() ?? args.path
          : "inline";
        const runner = args.runnerName || context.globalArgs.runnerScriptName;
        const enc = await encodePayload(text);
        let parameters = runnerParameters(enc, all);
        let staged = 0;
        // The runner (or, for a staged run, the launcher) prints a versioned
        // line with the SHA256 of what it executes, after decoding the
        // arguments and immediately before running it; a completion is
        // classified as successful only when it carries that exact line.
        let expectOutput = `${RUNNER_OK} sha256=${enc.sha256}`;
        if (parameters.length > MAX_PARAM_CHARS) {
          // Too long for one command line: append the payload to a staging
          // file in chunks, then run a launcher that verifies and executes it.
          const stageId = enc.sha256.slice(0, 16);
          // Build the launcher first: if even its command line is too long
          // (very long arguments), refuse before staging anything on a device.
          const launcher = await encodePayload(
            launcherScript(stageId, enc.sha256, enc.b64.length),
          );
          const launchParams = runnerParameters(launcher, {
            PayloadArgsB64: encodeRunnerArgs(all),
          });
          if (launchParams.length > MAX_PARAM_CHARS) {
            throw new Error(
              `arguments are too long for one command line (${launchParams.length} > ${MAX_PARAM_CHARS} characters with the launcher); shorten them or move data into the script`,
            );
          }
          const stager = await encodePayload(stagerScript(stageId));
          const chunks: string[] = [];
          for (let i = 0; i < enc.b64.length; i += STAGE_CHUNK_CHARS) {
            chunks.push(enc.b64.slice(i, i + STAGE_CHUNK_CHARS));
          }
          for (let i = 0; i < chunks.length; i++) {
            await model.methods.runScript.execute(
              {
                deviceIds: args.deviceIds,
                scriptId: 0,
                scriptName: runner,
                parameters: runnerParameters(stager, {
                  Index: i,
                  Chunk: chunks[i],
                }),
                runAs: args.runAs,
                waitSeconds: 300,
                // A chunk that is not confirmed everywhere stops the run
                // before the launcher is started.
                failOnIncomplete: true,
              },
              context,
              {
                instanceName: `ps-stage-${stageId}`,
                expectOutput: `STAGED ${stageId} chunk ${i} `,
                recordParameters: `stage ${stageId} chunk ${
                  i + 1
                }/${chunks.length}`,
              },
            );
            const rec = await context.readResource(`ps-stage-${stageId}`) as
              | { runs?: { deviceId: number; output: string }[] }
              | null;
            const bad = (rec?.runs ?? []).filter((r) =>
              !r.output.includes(`STAGED ${stageId} chunk ${i} `)
            );
            if (bad.length) {
              throw new Error(
                `Staging chunk ${
                  i + 1
                }/${chunks.length} not confirmed on device(s) ${
                  bad.map((r) => r.deviceId).join(", ")
                }`,
              );
            }
          }
          staged = chunks.length;
          parameters = launchParams;
          expectOutput = `${LAUNCHER_OK} sha256=${enc.sha256} `;
        }
        context.logger.info(
          "{source}: {bytes} bytes, sha256 {sha}, parameter length {len}",
          {
            source,
            bytes: enc.bytes,
            sha: enc.sha256.slice(0, 16),
            len: parameters.length,
          },
        );
        return await model.methods.runScript.execute(
          {
            deviceIds: args.deviceIds,
            scriptId: 0,
            scriptName: runner,
            parameters,
            runAs: args.runAs,
            waitSeconds: args.waitSeconds,
            failOnIncomplete: args.failOnIncomplete ?? true,
          },
          context,
          {
            instanceName: `ps-${slug(source.replace(/\.ps1$/i, ""))}`,
            expectOutput,
            secrets: secretForms(args.secretArgs, all, parameters),
            recordParameters: `-Payload <${enc.b64.length} chars${
              staged ? `, staged in ${staged} chunks` : ""
            }> -PayloadSha256 ${enc.sha256} -ArgsB64 <${shown}>`,
            payload: {
              source,
              sha256: enc.sha256,
              bytes: enc.bytes,
              arguments: shown,
              script: text,
            },
          },
        );
      },
    },

    apiRequest: {
      description:
        "Generic authenticated passthrough to any NinjaOne Public API v2 path (API-relative, beginning with /v2). Do not use it to fetch installer URLs — generateInstaller stores those as sensitive.",
      arguments: z.object({
        method: z.enum(["GET", "POST", "PUT", "PATCH", "DELETE"]).default(
          "GET",
        ).describe("HTTP method"),
        path: z.string().describe("API-relative path, e.g. /v2/policies"),
        query: z.record(z.string(), z.string()).default({}).describe(
          "Query parameters",
        ),
        body: z.record(z.string(), z.unknown()).default({}).describe(
          "JSON body for POST/PUT/PATCH",
        ),
      }),
      execute: async (
        args: {
          method: string;
          path: string;
          query: Record<string, string>;
          body: Record<string, unknown>;
        },
        context: MethodContext,
      ): Promise<{ dataHandles: DataHandle[] }> => {
        const g = context.globalArgs;
        if (/installer/i.test(args.path)) {
          throw new Error(
            "Installer endpoints return enrollment credentials; use generateInstaller, which stores the URL as sensitive.",
          );
        }
        if (!args.path.startsWith("/v2/")) {
          throw new Error(
            `path must be API-relative and begin with /v2/ (got ${args.path})`,
          );
        }
        context.logger.info("{method} {path}", {
          method: args.method,
          path: args.path,
        });
        const withBody = ["POST", "PUT", "PATCH"].includes(args.method);
        const { status, data } = await api(g, args.method, args.path, {
          query: args.query,
          body: withBody ? args.body : undefined,
        });
        const handle = await context.writeResource(
          "apiResult",
          `${args.method.toLowerCase()}-${slug(args.path)}`,
          {
            method: args.method,
            path: args.path,
            status,
            data,
            requestedAt: now(),
          },
        );
        context.logger.info("{method} {path} -> {status}", {
          method: args.method,
          path: args.path,
          status,
        });
        return { dataHandles: [handle] };
      },
    },
  },
};
