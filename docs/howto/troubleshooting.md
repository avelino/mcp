# Troubleshooting

Common issues and how to fix them.

## Connection errors

### "server closed stdout (EOF)"

The server process exited unexpectedly. Common causes:

- **Missing dependencies** — The server needs npm packages that aren't installed. Try running the command manually to see the error:
  ```bash
  npx -y @anthropic/fs-mcp-server
  ```
- **Bad arguments** — Check `args` in your config. Some servers need specific flags.
- **Environment variables** — A required env var might be missing or empty.

### "timeout waiting for server response"

The server took too long to respond.

**Fix:** Increase the timeout:

```bash
MCP_TIMEOUT=120 mcp slack --list
```

Some servers (especially npm-based ones) take a long time on first run because they need to download packages. Subsequent runs are faster.

### "command not found in PATH: <command>"

### "command does not exist: <path>"

### "command is not executable: <path>"

The command in your config can't be executed here. `mcp` checks this before spawning, so you get the reason instead of the OS error. `mcp --list` reports the same thing for every backend at once, without running any of them.

- **not found in PATH** — a bare name (`npx`, `uvx`, `gh`) that no `PATH` entry provides. Install it, or use an absolute path.
- **does not exist** — an absolute or relative path pointing at nothing. Check for a typo or a tool that moved.
- **is not executable** — the file is there but is a directory, or has no execute bit. `chmod +x` it.

**If the command works in your shell but not here**, the process running `mcp` has a different `PATH` than your shell. GUI clients (Claude Desktop, Cursor) are the usual case: they launch with a minimal environment. Pin the `PATH` for that backend:

```json
{
  "mcpServers": {
    "mytool": {
      "command": "mytool",
      "env": { "PATH": "/opt/homebrew/bin:/usr/bin:/bin" }
    }
  }
}
```

`mcp` resolves the command against that `PATH`, the same one the spawn will use.

**Inside a container**, a backend whose `command` is a binary from your host isn't in the image. See the [Docker guide](./docker.md) for which image carries which runtime.

### "failed to spawn process: <command>"

The command resolved, but the OS refused to run it — wrong architecture, missing shared library, or a permission the execute bit doesn't cover.

**Check:**

```bash
which npx          # Is npx installed?
which node         # Is Node.js installed?
```

For `npx` servers, make sure Node.js is installed.

## Authentication errors

### "Server returned 401"

The token is invalid, expired, or missing.

**Fixes:**

1. **Clear saved tokens** — Delete the entry from `~/.config/mcp/auth.json` or the whole file:
   ```bash
   rm ~/.config/mcp/auth.json
   ```
   Next request will trigger a fresh auth flow.

2. **Check config headers** — If you have an `Authorization` header in config, make sure the env var is set:
   ```bash
   echo $MY_TOKEN   # Should print your token
   ```

3. **Re-authenticate** — Just call any command, the auth flow will start:
   ```bash
   mcp sentry --list
   ```

### "OAuth registration not available"

The server doesn't support OAuth Dynamic Client Registration. `mcp` will fall back to asking for a manual token. Follow the instructions it prints.

### "could not bind to any port in range 8085-8099"

Another process is using the ports `mcp` needs for the OAuth callback. Close any other `mcp` instances or processes on those ports.

## Config errors

### "server not found in config"

The server name you used doesn't match any entry in `servers.json`.

```bash
mcp --list    # See what's configured
```

Check for typos. Server names are case-sensitive.

### "conflicts with a reserved command name"

You named a server with a reserved name. Rename it in `servers.json`:

```
warning: server "search" conflicts with a reserved command name
```

Reserved names: `search`, `add`, `remove`, `list`, `help`, `version`, `reload`.

### "failed to parse config file"

Your `servers.json` has invalid JSON. Common issues:

- Trailing comma after the last entry
- Missing quotes around keys
- Unescaped special characters

Validate your JSON:

```bash
python3 -m json.tool ~/.config/mcp/servers.json
```

## Proxy mode errors

### I added or edited a server and the proxy does not see it

`mcp serve` reads `servers.json` once, at boot. `mcp add`, `mcp remove`, `mcp update` and manual edits do not reach a proxy that is already running.

**Fix:** reload it. No restart needed, and running backends are left alone:

```bash
mcp reload
```

For a proxy on another host:

```bash
MCP_ADMIN_TOKEN=... mcp reload --url https://mcp.example.com
```

To confirm it worked:

```bash
mcp reload --json                      # instances[].reloaded, remote.body.added/changed/removed
curl -s http://127.0.0.1:8080/health   # backends_configured and tools should have moved
```

If it still does not show up:

- **`requires_restart` is not empty.** The change is one that is fixed at boot (`oauth_as` on or off, `audit.output`, bind address). Restart the proxy.
- **The proxy was started with `--only` or `--exclude`.** A reload keeps that filter, so a server it hides stays hidden.
- **The proxy rejected the new config.** It keeps serving the old one and logs why on stderr. A `SIGHUP` reload gives no error back to `mcp reload`, so check the proxy log. `--url` returns it as a `500`.
- **`POST /reload` answers `404`, `401` or `403`.** `404`: `serverAuth.adminRoles` is empty. `401`: missing or wrong `MCP_ADMIN_TOKEN`. `403`: the token's roles are not in `adminRoles`.

### Backend stuck in discovery retry

When a backend fails to connect during `mcp serve`, the proxy applies exponential backoff before retrying: 30s → 60s → 120s → 240s (capped at 300s). This prevents a flaky backend from stealing the discovery lock and blocking healthy backends.

If you see repeated discovery failures in stderr:

```
[serve] backend "slack" discovery failed: timeout waiting for server response
```

**Fixes:**

1. **Check the backend command works standalone:**
   ```bash
   mcp slack --list
   ```
2. **Increase timeout for slow backends:**
   ```bash
   MCP_TIMEOUT=120 mcp serve --http
   ```
3. **Check credentials** — a backend stuck on an auth prompt will hang until timeout.

After fixing the issue, restart `mcp serve` — the backoff state is in-memory and resets on restart.

### A backend silently disappears from `tools/list`

The proxy discovers each backend independently, so one that dies on startup just stops appearing. Everything else keeps working: the process stays up, `/health` returns 200, the container never restarts. Nothing surfaces the loss until someone asks where a tool went.

**1. Get the roll call.** One line per backend, healthy and broken:

```bash
mcp serve --http 2>&1 \
  | grep -E "discovered capabilities|failed to discover|discovery timed out"
```

`discovered capabilities server=X tools=N` means it came up. `failed to discover` or `discovery timed out` names your culprit.

**2. Read the backend's own stderr.** The proxy captures it and replays it inside the failure message, which is where the real cause lives. The proxy-level error only tells you the pipe closed:

```
failed to discover server=slack error=backend 'slack-mcp-server' failed
during the server/discover compatibility probe (server closed stdout (EOF)

server stderr:
{"level":"error","message":"Failed to fetch channels","error":"missing_scope"}
{"level":"fatal","message":"Error booting provider"}
```

The `EOF` is the symptom. `missing_scope` is the bug.

**3. Call the backend's API directly** with the same credentials and from the same network the proxy uses. In a container, exec into it and reference the env var so the secret never leaves the process:

```bash
kubectl exec deploy/mcp-proxy -- sh -c \
  'curl -s -H "Authorization: Bearer $MY_TOKEN" https://api.example.com/v1/thing'
```

This separates "the credential is wrong" from "the wrapper is broken", which the proxy log alone can't tell you apart.

**Common causes:**

| What the backend stderr says | Actual cause |
|---|---|
| A permission or scope error, then a fatal exit | The backend refuses to boot without some API call succeeding. Grant the scope; the API response usually names the missing one. |
| Nothing — it just times out | Discovery is capped at 30s per backend and is not configurable. If the endpoint answers fast when you curl it, the wrapper process is the problem, not the network. |
| `invalid character '<' looking for beginning of value` | It got HTML, not JSON. See below. |

### Backend returns HTML instead of JSON

A parse error pointing at `<` or at "line 1 column 1" means an auth gateway (Cloudflare Access, an SSO proxy, a captive portal) answered instead of the MCP server. Your token was never evaluated.

For backends declared with `url`, `mcp` refuses to follow redirects precisely so this reports as a redirect rather than a confusing parse error. Backends that speak to their own API over HTTP do their own requests, so they surface the raw parse failure instead.

Confirm by looking at the status code rather than the body:

```bash
curl -s -o /dev/null -w "http=%{http_code} type=%{content_type}\n" \
  -H "Authorization: Bearer $TOKEN" https://backend.example.com/api/thing
```

A `302` with `text/html` is the gateway. Fix it at the gateway: issue a service token for machine traffic, or allow the proxy's egress range. No amount of backend config gets past it.

### "access denied" on tools/call

The ACL blocks both `tools/call` requests **and** filters `tools/list` responses. If a tool doesn't appear in `tools/list`, the identity doesn't have access to it. If a tool appears but `tools/call` returns access denied, the ACL rules may have changed between the list and the call, or the tool's read/write classification doesn't match the identity's access level.

**Debug:** Check what the classifier thinks about the tool:

```bash
mcp acl classify --server <backend>
```

Tools marked `[!]` (ambiguous) are treated as write by default. Add explicit `tool_acl` overrides in `servers.json` if the classifier is wrong.

### Request timeout in proxy mode

Each client request has a hard timeout of 120 seconds (configurable via `MCP_PROXY_REQUEST_TIMEOUT`). If a backend takes longer than this, the client gets a JSON-RPC error with code `-32000`. Other concurrent requests are unaffected.

```bash
MCP_PROXY_REQUEST_TIMEOUT=300 mcp serve --http
```

### Every backend reports a stale cache on each reload

The tool cache stores one document per backend under the key
`cache:tools:<backend>`. ChronDB before 0.3.0 resolved a document id by
substring rather than by the whole id, so a read for any backend could return
whichever `cache:tools:*` document came first in the store. The `config_hash` on
that document never matched the backend being loaded, so every backend but one
missed its cache and re-discovered on each reload. The symptom is a cache that
never seems to warm up, with no error anywhere.

`mcp` depends on ChronDB 0.3.0 or newer, where a read matches the whole id. If
the symptom survives the upgrade, the native library on disk is almost certainly
older than the dependency, because it is never refreshed automatically. Check
which library is loaded and reinstall it as described in
[Native library variables](../reference/environment-variables.md#native-library-variables).

### The audit trail stops growing while the proxy keeps serving

`mcp logs` returns rows but none newer than some point in the past, and
`GET /health` answers:

```json
{ "status": "degraded", "store": "failed" }
```

The store failed to open at startup. The proxy keeps serving every request, the
tool cache falls back to its file copy, and audit reaches only the stream
`MCP_AUDIT_OUTPUT` names. Nothing is written to ChronDB. The reason is in the
startup log, at error level:

```
ERROR audit store unavailable — serving without a persisted audit trail error="failed to open db: OpenFailed(...)"
```

The usual cause is two proxies sharing one store. ChronDB's index admits a single
writer, so when two `mcp serve` processes resolve the same
`MCP_AUDIT_PATH`/`MCP_AUDIT_INDEX_PATH`, one opens it and the other fails here.
Check for a second process holding the store:

```bash
lsof +D ~/.config/mcp/db
```

Three ways out, in order of how much they give up:

- Give each proxy its own store with `MCP_AUDIT_PATH` and
  `MCP_AUDIT_INDEX_PATH`. Both keep a persisted trail, in separate stores.
- Leave the store to one proxy and set `MCP_AUDIT_OUTPUT=stdout` on the other.
  Its audit then lives in whatever collects its stdout, and it stops competing
  for the lock.
- Run one proxy.

A stale `write.lock` left by a process killed with `SIGKILL` produces the same
failure with nothing holding the store. Confirm `lsof` finds no owner, then
remove the lock file and restart.

On stdio there is no `/health`, so the error line is the only notice.

## Tool errors

### "tools/call failed: ..."

The tool returned an error. This is a server-side error — the tool itself failed. Check:

- **Arguments** — Use `mcp <server> --info` to see the expected input schema
- **Permissions** — Your token might not have the required scopes
- **Server-specific** — Check the server's documentation

### Response has `"isError": true`

The tool executed but returned an error result. This is different from a protocol error — the tool ran but the operation failed. Read the `content[0].text` for details.

## Debug tips

### See what config is loaded

```bash
mcp --list
```

### Check if a server is reachable

```bash
mcp sentry --list 2>&1
```

Watch stderr for auth messages and connection errors.

### Run the server command manually

For stdio servers, run the command directly to see what happens:

```bash
npx -y @anthropic/fs-mcp-server /home/me
```

If it prints errors to stderr, that's your problem.

### Check env var resolution

If you suspect env vars aren't being set, add a test server:

```json
{
  "mcpServers": {
    "debug": {
      "command": "echo",
      "args": [],
      "env": {
        "MY_TOKEN": "${MY_TOKEN}"
      }
    }
  }
}
```

```bash
mcp --list   # Will show the config with resolved values
```

### Network issues with HTTP servers

Check if you can reach the server:

```bash
curl -I https://mcp.sentry.dev/sse
```

If you get a 401, that's expected — auth will be handled by `mcp`. If you get a connection error, it's a network problem.
