# @dougschaefer/ninjaone

A [swamp](https://github.com/swamp-club/swamp) model for a
[NinjaOne](https://www.ninjaone.com) (NinjaRMM) tenant, over the NinjaOne Public
API v2.

I built it for two jobs. The first is agent enrollment inside a provisioning
pipeline: a NinjaOne installer is bound to exactly one organization and one
location, so it is effectively a per-site credential, and I wanted a workflow to
mint one and hand it to the next step without the link ever being pasted or
stored in the clear. The second is fleet triage: asking "is this service or this
piece of software anywhere else?" across every managed device in one call, and
then running a PowerShell check or fix on the devices that turn up, with a
record of exactly what was sent.

## Installation

The extension is published to the swamp registry, so a single pull installs both
the model type and its methods into your repository:

```bash
swamp extension pull @dougschaefer/ninjaone
```

## Setting up the API client

In NinjaOne, go to Administration → Apps → API → Client App IDs and create a
**Web** application with:

- grants: Client Credentials, Authorization Code, and Refresh Token
- scopes: Monitoring, Management, and Control
- redirect URI: `http://localhost:8765/callback` (or whatever you set as
  `redirectUri`)

If you only need the read methods and `generateInstaller`, the Client
Credentials grant with Monitoring and Management is enough.

Store the client id and secret in a vault, piped from stdin so they never land
in shell history, and create an instance that reads them:

```bash
pbpaste | swamp vault put my-vault ninjaone-client-id
pbpaste | swamp vault put my-vault ninjaone-client-secret

swamp model create @dougschaefer/ninjaone ninjaone \
  --global-arg 'clientId=${{ vault.get(my-vault, ninjaone-client-id) }}' \
  --global-arg 'clientSecret=${{ vault.get(my-vault, ninjaone-client-secret) }}'
```

NinjaOne is regional. Set `baseUrl` to your instance: `https://app.ninjarmm.com`
(US, the default), `https://us2.ninjarmm.com`, `https://ca.ninjarmm.com`,
`https://eu.ninjarmm.com`, or `https://oc.ninjarmm.com`. It must be https.

### The `ninjaone` vault

Two outputs hold secrets: the installer URL from `generateInstaller` and the
refresh token from `authorizeUser`. Both are sensitive fields, and both specs
name a vault called `ninjaone` to keep them in, so create one before using
either method:

```bash
swamp vault create local_encryption ninjaone
```

### Global arguments

Every instance takes the arguments below. Only `clientId` and `clientSecret`
have no default, and both are sensitive, so wire them from a vault as shown
above rather than passing literal values:

| Argument           | Default                                        | Purpose                                                         |
| ------------------ | ---------------------------------------------- | --------------------------------------------------------------- |
| `baseUrl`          | `https://app.ninjarmm.com`                     | Regional instance URL                                           |
| `clientId`         | none                                           | API client id (sensitive; from vault)                           |
| `clientSecret`     | none                                           | API client secret (sensitive; from vault)                       |
| `scope`            | `monitoring management`                        | Scopes for the client-credentials token used by reads           |
| `userScope`        | `monitoring management control offline_access` | Scopes for the signed-in user token used to run scripts         |
| `redirectUri`      | `http://localhost:8765/callback`               | Must match the client app; `authorizeUser` listens on it        |
| `runnerScriptName` | `Swamp PowerShell Runner`                      | Library name of the runner script `runPowerShell` sends through |
| `timeoutMs`        | `60000`                                        | Per-request timeout                                             |

## Methods

The methods fall into three groups: organization, installer and device-approval
methods for enrollment, device and inventory reads for triage, and the user-authorized
methods that run scripts on endpoints. `apiRequest` covers any endpoint the
others do not wrap.

| Method              | What it does                                                                                                           |
| ------------------- | ---------------------------------------------------------------------------------------------------------------------- |
| `listOrganizations` | Every organization with its locations in one call. The cheapest test that the client works.                            |
| `getOrganization`   | One organization's full record, by id or exact name.                                                                   |
| `generateInstaller` | Mints an agent installer for one organization + location and stores the URL as a sensitive field.                      |
| `checkInstaller`    | Re-tests a stored installer URL with a 1-byte ranged GET; records the status, the link's age and a URL fingerprint.    |
| `listDevices`       | Every device, paged to the end, optionally scoped to an organization or a device filter (`df`).                        |
| `findDevice`        | The API's free-text device search, optionally narrowed to an exact system name; this is the "did it enroll?" check.  |
| `getDevice`         | One device's full record.                                                                                              |
| `approveDevices`    | Approves or rejects devices waiting in an organization whose approval mode is MANUAL.                                  |
| `searchServices`    | Tenant-wide Windows service sweep: every service row matching a regex, joined to device names.                         |
| `searchSoftware`    | Tenant-wide installed-software sweep, the same way.                                                                    |
| `getActivities`     | One device's activity log, filtered by type, source name and start time; script runs carry their console output.       |
| `authorizeUser`     | One-time interactive sign-in that lets `runScript` and `runPowerShell` act as you.                                     |
| `runScript`         | Runs a library script or built-in action on one or more devices as you, and optionally waits for each device's output. |
| `runPowerShell`     | Runs an ad-hoc local `.ps1` (or inline text) on devices through a runner script, with hash verification.               |
| `apiRequest`        | Authenticated passthrough to any other `/v2/...` path.                                                                 |

A few examples:

```bash
# Which organizations and locations exist?
swamp model method run ninjaone listOrganizations

# Mint a Windows installer for one site; the URL goes to the ninjaone vault
swamp model method run ninjaone generateInstaller \
  --input organizationName=Acme --input locationName='Main Office'

# Post-deploy gate: fail unless the device has enrolled
swamp model method run ninjaone findDevice \
  --input query=ws-0001 --input exactSystemName=true --input failIfNotFound=true

# Is a remote-access tool installed or running anywhere?
swamp model method run ninjaone searchServices --input pattern='teamviewer|anydesk'
swamp model method run ninjaone searchSoftware --input pattern='teamviewer|anydesk'
```

In a workflow, a later step reads the installer URL through CEL, for example
`${{ data.latest("ninjaone", "org5-loc7-windows-msi").attributes.url }}`, and
swamp resolves it from the vault at run time.

Watch services as well as software. An application that removes its own
Add/Remove Programs entry disappears from the software inventory while its
service keeps running, so I run both sweeps together.

### Completeness flags

Every listing records a `truncated` field. Page walks stop at a hard cap of
1,000 pages, `findDevice` stops at its `limit`, and `getActivities` asks for at
most `limit` entries; when any of those is reached, `truncated` is `true` and
the count is a floor rather than a total. Branch on that field in a workflow
instead of trusting a count.

## Running scripts

NinjaOne refuses to run scripts or actions for a client-credentials token (HTTP
403 `user_context_required`), because it attributes every run to a person.
`authorizeUser` handles that once:

```bash
swamp model method run ninjaone authorizeUser
```

It starts a listener on the port of `redirectUri`, bound to every loopback
address the redirect host can mean (`localhost` listens on both `127.0.0.1` and
`::1`; `127.0.0.1` or `[::1]` listen on that address only), opens the NinjaOne
login in your default browser (and logs the URL in case no browser opens),
catches the redirect, checks the `state` value (a callback with a stale or
unknown state, such as one from an older browser tab, is answered with an error
page and ignored while it keeps waiting), exchanges the code, and stores the
refresh token as a sensitive field in the `ninjaone` vault. After that,
`runScript` and `runPowerShell` mint a user token from it on each run and write
back a rotated refresh token whenever NinjaOne issues one. Run `authorizeUser`
in your own terminal; it waits up to `timeoutSeconds` (default 300) for you to
sign in. Rerun it if the refresh token is revoked or expires.

This is the one place the model starts a subprocess: `open` on macOS, `xdg-open`
on Linux, or `rundll32 url.dll,FileProtocolHandler` on Windows, each given only
the authorize URL as a single argument with no shell in between. Pass
`--input openBrowser=false` to skip it and open the logged URL yourself. The
client id is a sensitive field, so the logged URL shows `client_id=<clientId>`;
put your client id in its place before opening it.

`runScript` addresses a script by library id or exact name, resolved per device
from that device's scripting options. With `waitSeconds` above zero it polls
each device's activity log and records the completion status and console output.
It only accepts an activity newer than the last one it saw before starting, so
an earlier run of the same script is never mistaken for this one.

**These methods execute code on real endpoints.** Check the device ids first
(`listDevices`, `findDevice`) and start with one device.

### runPowerShell and the runner script

`runPowerShell` runs a PowerShell file from my machine on managed devices
without adding it to the Automation Library each time. It sends the script
through one generic runner that you add to the library once, under the name in
`runnerScriptName` (or pass `runnerName`):

1. The script is encoded as UTF-8 with a BOM, gzipped, and base64-encoded, and
   its SHA256 is taken over exactly those bytes. The runner decodes the bytes as
   UTF-8 and strips the BOM before running them; the BOM is kept so the hashed
   bytes are also a well-formed `.ps1` if someone saves them for inspection
   (Windows PowerShell 5.1 reads a BOM-less file as ANSI).
2. The runner receives
   `-Payload <base64> -PayloadSha256 <hex> -ArgsB64 <base64>`. `-ArgsB64` is
   always sent: it is base64 of a JSON map from parameter name to
   `{ "t": type, "v": text }`, where every `v` is a string. A string is `t: "s"`
   with `v` the base64 of its UTF-8 bytes, a number is `t: "n"` with its decimal
   text (integers must be within ±9,007,199,254,740,991, JavaScript's safe
   range; larger ones are refused before any run, so pass them as strings), and
   a boolean is `t: "b"` with `true` or `false`. The runner verifies the payload
   hash, decodes the map (with .NET's JavaScriptSerializer on Windows PowerShell
   5.1, `ConvertFrom-Json -AsHashtable` on PowerShell 7), and converts each
   value explicitly: `s` to `[string]`, `n` to `[long]` (or `[double]` when it
   has a fraction or exponent, parsed with the invariant culture), `b` to
   `[bool]`. Because the JSON carries only strings, PowerShell 7 cannot turn a
   date-like string into a `DateTime` or choose its own number type, so a script
   receives the same types on both editions. Only then does the runner print
   `RUNNER v2: payload sha256=<hex>` and run the verified bytes with the
   hashtable splatted (`& $sb @splat`); a decoding problem stops it before that
   line and before the payload. The payload is invoked plainly, with no
   try/catch around it, so it behaves exactly as it would run directly (a
   collection script that tolerates a failing step keeps going). The runner
   resets `$global:LASTEXITCODE` to 0 first; if the payload leaves it non-zero,
   the runner prints `RUNNER v2: payload failed: exit code <N>` and exits `N`.
   An unhandled `throw` or an `exit N` in the payload ends the process with a
   non-zero code on its own. The launcher does the same with `LAUNCHER v2:`. The
   runner is declared with `[CmdletBinding()]`, so an unknown parameter is an
   error.
3. The model matches each device's completion by activity id (only activity
   newer than the run's start) and source name, then classifies it from the
   output: the exact versioned line (`RUNNER v2: payload sha256=<hex>`, or
   `LAUNCHER v2: staged payload verified sha256=<hex>` for a staged run) means
   the payload this call sent started, while a `RUNNER: SHA256 mismatch`, a
   `LAUNCHER:`/`STAGER: refusing` line, a `payload failed` line or a failed
   activity status is recorded as `HASH_MISMATCH`, `REFUSED_UNSAFE_STAGING` or
   `FAILED` with the device's output. Each run in the record carries that
   `outcome`.

`SUCCEEDED` means exactly this: the verified payload ran (its versioned line is
in the output), it did not leave a non-zero `$LASTEXITCODE`, and NinjaOne did
not report the activity as failed. It does not mean every command inside
succeeded: the payload runs under `$ErrorActionPreference = 'Continue'`, so a
non-terminating error is printed and the script carries on. A payload that ends
with an unhandled `throw` or `exit N` is detected only through NinjaOne marking
that activity failed. I confirmed this on one Windows 11 endpoint running
Windows PowerShell 5.1 as SYSTEM: `exit 3` and an unhandled `throw` were both
recorded as `FAILED`, and a short script and a staged one both as `SUCCEEDED`. I
have not tested PowerShell 7, or how much output NinjaOne keeps before cutting
it. Scripts that must fail on any error should set
`$ErrorActionPreference = 'Stop'` themselves or `exit` with a non-zero code.

A payload that runs native tools with benign non-zero exit codes (`robocopy`
returns 1 to 7 on success, `findstr` returns 1 when nothing matches, `ping`
returns 1 for an unreachable host) leaves `$LASTEXITCODE` non-zero, which the
runner reports as a failure. End such a payload with `exit 0`, or set
`$global:LASTEXITCODE = 0` after the tool; `$LASTEXITCODE = 0` on its own only
creates a local variable in the payload's scope and does not clear the one the
runner checks.

With `failOnIncomplete` (default `true` for `runPowerShell`, `false` for
`runScript`) and `waitSeconds` above zero, the method writes the run record and
then fails if any device timed out or did not succeed, so a workflow step can
gate on the script having worked everywhere.

`arguments` is a map of parameter name to a string, number or boolean, for
example `{ "ServiceName": "Spooler", "Force": true }` (a boolean binds a
`[switch]`). Names must match `^[A-Za-z][A-Za-z0-9_]*$` (the runner checks
`^[A-Za-z][A-Za-z0-9_]*\z`, which also refuses a trailing newline), be unique
regardless of case, and not be `Keys`, `Values` or `Count` (in any case), which
collide with dictionary members; the runner refuses those names too. Values are
data: they are serialized as JSON, base64-encoded and splatted, never parsed as
PowerShell, so a value such as `x'; whoami; '` reaches the script as that
literal string. It is safe to feed sweep data into `arguments`. `secretArgs`
takes the same form for values such as a signed upload URL; secret values arrive
in the script as plain parameter values, are marked sensitive, are never logged,
and are replaced with `<secret>` in the stored run record. Pass them with
`vault.get()`.

Scripts run under `runAs` (`system` by default). Staged payloads (below) need
SYSTEM or an administrator: with `loggedonuser` or another non-admin credential
the stager cannot create or validate the protected staging folder, so a staged
run fails closed with a refusal and nothing runs.

NinjaOne launches scripts through a command line, and a parameter string past
cmd.exe's 8,191-character limit fails before the runner even starts. When the
encoded payload is too long, `runPowerShell` stages it: it sends the payload in
2,500-character chunks, each appended to a file under
`%ProgramData%\swamp-runner` by a small stager script and confirmed per device,
then runs a launcher that checks the staging directory and file are safe (see
below), reads the file into memory once, deletes it, checks its length and full
SHA256, and runs the verified bytes from memory with your arguments splatted.
Arguments that would still be too long with the launcher are refused before
anything is staged.

The stored `scriptRun` record keeps the source file name, the exact script text,
its SHA256 and size, the redacted arguments, and each device's status and
output.

Here is the runner. Add it to the Automation Library as a PowerShell script with
no preset parameters. The model counts a run as successful only when it sees
this runner's `RUNNER v2:` line, so use it as is.

```powershell
[CmdletBinding()]
param([string]$Payload, [string]$PayloadSha256, [string]$ArgsB64)
$ErrorActionPreference = 'Stop'
if (-not $Payload -or -not $PayloadSha256 -or -not $ArgsB64) { 'RUNNER v2: -Payload, -PayloadSha256 and -ArgsB64 are required'; exit 6 }
$in = New-Object IO.MemoryStream(, [Convert]::FromBase64String($Payload))
$gz = New-Object IO.Compression.GZipStream($in, [IO.Compression.CompressionMode]::Decompress)
$out = New-Object IO.MemoryStream; $gz.CopyTo($out); $gz.Dispose()
$bytes = $out.ToArray()
$sha = [Security.Cryptography.SHA256]::Create()
$h = ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '')
if ($h -ne $PayloadSha256.ToUpper()) { "RUNNER v2: SHA256 mismatch $h"; exit 3 }
# Arguments are data: a JSON map of name -> {t, v}, decoded into a hashtable
# and splatted. Nothing from the command line is parsed as code.
function ConvertFrom-SwampArgs([string]$B64) {
  $json = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($B64))
  if ($PSVersionTable.PSEdition -eq 'Core') { $o = ConvertFrom-Json -InputObject $json -AsHashtable }
  else { Add-Type -AssemblyName System.Web.Extensions; $o = (New-Object Web.Script.Serialization.JavaScriptSerializer).DeserializeObject($json) }
  $inv = [Globalization.CultureInfo]::InvariantCulture
  $r = @{}
  foreach ($k in @($o.PSBase.Keys)) {
    if ($k -notmatch '^[A-Za-z][A-Za-z0-9_]*\z' -or $k -in @('Keys', 'Values', 'Count')) { throw "invalid argument name '$k'" }
    $e = $o[$k]; $t = [string]$e['t']; $v = [string]$e['v']
    if ($t -ceq 's') { $r[$k] = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($v)) }
    elseif ($t -ceq 'n' -and $v -match '^-?[0-9]+$') { $r[$k] = [long]::Parse($v, $inv) }
    elseif ($t -ceq 'n') { $r[$k] = [double]::Parse($v, $inv) }
    elseif ($t -ceq 'b' -and ($v -ceq 'true' -or $v -ceq 'false')) { $r[$k] = ($v -ceq 'true') }
    else { throw "invalid argument value for '$k'" }
  }
  return $r
}
$splat = ConvertFrom-SwampArgs $ArgsB64
# Run the verified bytes from memory: nothing is written to disk, so the
# script cannot be swapped after the hash check.
$sb = [ScriptBlock]::Create([Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF))
"RUNNER v2: payload sha256=$h"
$ErrorActionPreference = 'Continue'
$global:LASTEXITCODE = 0
& $sb @splat
if ($LASTEXITCODE) { "RUNNER v2: payload failed: exit code $LASTEXITCODE"; exit $LASTEXITCODE }
```

## Security model of the runner

The runner, launcher and stager usually run as SYSTEM, so the design assumes a
local non-admin user on the endpoint is hostile, and that callers may pass data
they do not control (for example values from a fleet sweep) as arguments.

**The verified bytes are the executed bytes.** The runner decompresses the
payload into memory, hashes those bytes, and on a match turns the same in-memory
bytes into a script block and invokes it. It never writes the script to disk and
never reads it back, so there is no window between the hash check and execution
in which a file could be replaced. The launcher does the same with a staged
payload: it reads the staging file into memory once, deletes it, verifies length
and SHA256 on the in-memory copy, and executes that copy.

**Arguments are data, never code.** There is no `Invoke-Expression` and no
string concatenated into code anywhere in the runner, stager or launcher. All
arguments travel as one base64 JSON object, are decoded with .NET calls into a
hashtable with explicit type conversion, and are splatted. The runner and
launcher read keys through `.PSBase.Keys`, so an argument cannot shadow a
dictionary member, and both declare `[CmdletBinding()]`, so an unexpected
parameter is an error rather than silently landing in `$args`. The only code
that runs is the hash-verified payload (and the fixed launcher or stager, which
are themselves hash-verified payloads).

**Staging is ACL-guarded.** Payloads too long for one command line are staged
under `%ProgramData%\swamp-runner`. Because ordinary users may create folders
under `%ProgramData%`, the stager creates that directory in one call with a
protected ACL that grants Full Control to SYSTEM and Administrators only, with
inheritance disabled. Both the stager and launcher then validate the directory,
whether they created it or found it, and refuse (exit 5, printing
`STAGER: refusing: ...` or `LAUNCHER: refusing: ...`) if it is a reparse point,
is owned by anyone other than SYSTEM or Administrators, inherits permissions, or
grants any write, delete, permission-change or ownership right to another
principal. Staging files inherit the directory's ACL and are checked the same
way before they are used. Only payload text is staged; arguments are never
written to the staging folder.

**What still sees secret values.** `secretArgs` are kept out of this model's
logs and stored records and out of the endpoint's disk, but they are not
end-to-end secret. The base64 arguments object is readable by anything that
sees:

- the NinjaOne API request and NinjaOne's own record of the script run's
  parameters;
- the endpoint process command line, which process-creation auditing (event
  4688), Sysmon and EDR products commonly record;
- device output: the model replaces each secret value (raw, its UTF-8 base64,
  and the encoded argument strings that carry it) with `<secret>` before it
  classifies, stores or quotes the output, but this is an exact-match scrub, so
  a payload that transforms the value (prints part of it, re-encodes it, or
  URL-decodes it) can still expose it there;
- output truncated upstream: NinjaOne may cut long output, and the model
  shortens API error bodies to 400 characters (after redacting the full body). A
  cut can leave the start of a secret form at the end of the text; the model
  replaces a trailing fragment of 8 or more characters that begins any secret
  form, but a shorter fragment, or a cut that NinjaOne makes elsewhere in the
  text, is not caught;
- the payload itself, which receives the plain value and can log it; and, under
  PowerShell 7 with module logging (event 4103) enabled, the `ConvertFrom-Json`
  call the runner uses there.

Script block logging (event 4104) records the text of compiled script blocks:
the runner, launcher, stager and payload text, none of which contain argument
values, because the values are never compiled as code. (Under Windows PowerShell
5.1 the runner decodes with .NET only, so module logging does not see the values
either.) Use secrets that are short-lived and narrowly scoped, such as a
write-only, short-expiry upload SAS for one container, and never a long-lived
credential.

A payload runs as a script block, not a script file, so `$PSScriptRoot` and
`$MyInvocation.MyCommand.Path` are empty, and `exit` in the payload ends the
runner with that exit code.

## Errors and retries

Every request has a timeout (`timeoutMs`). A 429 is retried for any method,
honoring `Retry-After`; a 502, 503 or 504 is retried only for GET, because
retrying a POST could start a script twice. Errors name the call, the HTTP
status and the start of the response body, with a hint where one helps (for
example, to rerun `authorizeUser` when the stored sign-in has been revoked).
`runScript` writes its run record before it reports devices that failed to
start, so the record always shows what was sent where.

Methods that change the tenant or its devices run a `credentials-configured`
pre-flight check first.

## License

MIT. See [LICENSE.txt](LICENSE.txt).
