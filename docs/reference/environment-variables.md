# Environment variables

## CLI variables

These variables configure `mcp` behavior:

| Variable | Default | Description |
|---|---|---|
| `MCP_SERVERS_CONFIG` | — | Inline JSON config (entire `servers.json` content). Highest priority — skips file read entirely. |
| `MCP_CONFIG_PATH` | `~/.config/mcp/servers.json` | Path to the config file |
| `MCP_CONFIG_DIR` | `~/.config/mcp` | Config directory. Falls back to `/tmp/mcp` when `HOME` is not set (the official images pin `HOME=/root`, so there it is `/root/.config/mcp`). |
| `MCP_TIMEOUT` | `60` | Timeout in seconds for server responses (stdio, CLI, and HTTP transports) |
| `MCP_MAX_OUTPUT` | `1048576` | Maximum output bytes from CLI server commands |
| `MCP_PROXY_REQUEST_TIMEOUT` | `120` | (proxy mode) Hard upper bound, in seconds, that any single client request can spend inside `mcp serve` before the proxy returns a JSON-RPC error. Acts as a belt-and-suspenders boundary on top of the per-transport `MCP_TIMEOUT`. |
| `MCP_CLASSIFIER_CACHE` | `~/.config/mcp/tool-classification.json` | Path to the persistent tool read/write classification cache (see [`mcp acl classify`](./cli.md#mcp-acl-classify)). Override this in CI/containers that cannot write to `$HOME`. |
| `MCP_DISCOVERY_CONCURRENCY` | `10` | Max parallel `--help` calls during CLI subcommand discovery (see [CLI as MCP](../guides/cli-as-mcp.md)) |
| `MCP_AUDIT_OUTPUT` | unset (→ `file` for CLI, `file+stdout` for `serve --http`, `file+stderr` for `serve` stdio) | Audit output destination: `file` (ChronDB, queryable via `mcp logs`), `stdout`, `stderr` (JSON lines for container log drivers), `file+stdout`, `file+stderr` (ChronDB **and** JSON lines for both `mcp logs` and a log driver), or `none` (disable). Setting this env var marks the value as **explicit** and skips the per-context auto-promotion (so `MCP_AUDIT_OUTPUT=file` reliably forces chrondb-only output, including in `mcp serve`). Leaving it unset (and the config field absent) lets each context pick its safe default — `file` for CLI to keep stdout clean for command output, dual-sink for `mcp serve` so audit shows up in `docker logs`/`kubectl logs`. |
| `MCP_AUDIT_ENABLED` | `true` | Set to `false` or `0` to disable audit logging and database initialization. Overrides `audit.enabled` in the config file. |
| `MCP_AUDIT_PATH` | `~/.config/mcp/db/data` | Override the ChronDB data directory. Overrides `audit.path` in the config file. |
| `MCP_AUDIT_INDEX_PATH` | `~/.config/mcp/db/index` | Override the ChronDB index directory. Overrides `audit.index_path` in the config file. |
| `MCP_LOG_LEVEL` | `info` | Log verbosity: `trace`, `debug`, `info`, `warn`, `error`. Uses `tracing` `EnvFilter` syntax — you can also set per-module levels like `mcp=debug,hyper=warn`. |
| `MCP_LOG_FORMAT` | `text` | Log output format: `text` (human-readable) or `json` (structured, for container log drivers). |
| `MCP_OAUTH_CALLBACK_PORT` | `8085-8099` | Port or range for the OAuth callback listener. Single port (`9000`), range (`9000-9010`), or `0` for OS-assigned. |
| `MCP_AUTH_CONFIG` | — | Inline JSON content of `auth.json` (read-only). Highest priority for auth — skips file read. Writes are no-ops with a single `warn` log. Intended for k8s/Docker Secrets. |
| `MCP_AUTH_PATH` | `~/.config/mcp/auth.json` | Override the OAuth token storage location (file path) |
| `MCP_AUTH_SERVER_CONFIG` | — | Inline JSON of the OAuth Authorization Server state (`auth_server.json`). Same precedence model as `MCP_AUTH_CONFIG`: read-only on disk, mutable in memory. Used when `serverAuth.providers` includes `"oauth_as"`. |
| `MCP_AUTH_SERVER_PATH` | `~/.config/mcp/auth_server.json` | File path for AS state (registered DCR clients + refresh tokens). Used when `serverAuth.providers` includes `"oauth_as"`. |
| `MCP_OAUTH_AS_JWT_SECRET` | — | HMAC-SHA256 signing key for issued JWTs when running the OAuth Authorization Server. Must be ≥ 32 bytes. Typically referenced from `serverAuth.oauthAs.jwtSecret` via `${MCP_OAUTH_AS_JWT_SECRET}`. Rotation invalidates every previously issued token. |
| `MCP_ADMIN_TOKEN` | — | Bearer token sent by `mcp reload --url` to `POST /reload`. Must belong to an identity with a role listed in `serverAuth.adminRoles`. |

### Config loading priority

`mcp` resolves its configuration in this order:

1. **`MCP_SERVERS_CONFIG`** — inline JSON string, parsed directly (no file read)
2. **`MCP_CONFIG_PATH`** — path to a config file
3. **`MCP_CONFIG_DIR`/servers.json** — config directory override
4. **`~/.config/mcp/servers.json`** — default file location
5. **`/tmp/mcp/servers.json`** — last-resort fallback when `HOME` is not set (not reachable in the official images, which set `HOME`)

Environment variable substitution (`${VAR_NAME}`) works in all cases, including inline config.

### `MCP_SERVERS_CONFIG`

Provide the entire config as a JSON string. This is the recommended approach for containers — no file mounts required:

```bash
export MCP_SERVERS_CONFIG='{
  "mcpServers": {
    "sentry": {
      "url": "https://mcp.sentry.dev/sse",
      "headers": {"Authorization": "Bearer ${SENTRY_TOKEN}"}
    }
  }
}'
mcp serve --http 0.0.0.0:8080
```

Load from an existing file with `$(cat ...)`:

```bash
MCP_SERVERS_CONFIG="$(cat servers.json)" mcp serve --http 0.0.0.0:8080
```

`MCP_SERVERS_CONFIG` takes priority over `MCP_CONFIG_PATH`. If both are set, the inline config wins.

### `MCP_CONFIG_PATH`

Override the default config file location. Useful for maintaining multiple configs or testing.

```bash
MCP_CONFIG_PATH=./test-servers.json mcp --list
```

### `MCP_CONFIG_DIR`

Override the base config directory (default `~/.config/mcp`). All default paths (`servers.json`, `auth.json`, `db/`, `tool-classification.json`) resolve relative to this directory.

```bash
MCP_CONFIG_DIR=/data/mcp mcp serve --http 0.0.0.0:8080
```

When `HOME` is not set, `mcp` falls back to `/tmp/mcp` with a warning. Docker leaves `HOME` at `/` for an image with no `/etc/passwd`, which is why `ghcr.io/avelino/mcp` pins `HOME=/root` — so the config resolves at `/root/.config/mcp` and that is the path to mount:

```bash
docker run --rm -v ~/.config/mcp:/root/.config/mcp ghcr.io/avelino/mcp --list
```

The `/tmp/mcp` fallback only applies to a derived image that clears `HOME`. If your base is read-only except for a writable `/tmp`, set `MCP_CONFIG_DIR=/tmp/mcp` explicitly rather than relying on the fallback.

### `MCP_TIMEOUT`

How long to wait for a server to respond, in seconds. Applies to all transports: stdio, CLI, and HTTP. Increase this for servers that take a long time to initialize (like some npm packages on first run) or slow HTTP backends.

```bash
MCP_TIMEOUT=120 mcp slack --list
```

One request is deliberately not covered by it: the `server/discover` probe `mcp` sends on connect to detect an MCP 2026-07-28 server. A backend that predates that revision usually just never answers, and waiting `MCP_TIMEOUT` for a reply we expect to fail would cost that much on *every* connection, so the probe is capped at 3 seconds and then falls back to the `initialize` handshake.

Note that `mcp serve` also bounds the **whole** discovery of one backend (probe, handshake, `tools/list`, `resources/list`, `prompts/list`) at a fixed 30 seconds. That ceiling is not configurable, and raising `MCP_TIMEOUT` above it has no effect on discovery: the backend is dropped from `tools/list` at 30s regardless. It still applies to `tools/call` afterwards.

### `MCP_MAX_OUTPUT`

Maximum number of bytes to capture from a CLI server's stdout. Commands that exceed this limit have their output truncated. Default is 1 MB.

```bash
MCP_MAX_OUTPUT=5242880 mcp my-cli some-tool '{"query": "large dataset"}'
```

### `MCP_PROXY_REQUEST_TIMEOUT`

Only applies to `mcp serve`. Bounds how long the proxy will wait for any single client JSON-RPC request to complete end-to-end (auth + routing + backend I/O). If the bound is hit, the client receives a JSON-RPC error with code `-32000` and the in-flight request is dropped — other concurrent clients are unaffected. Set lower for tighter SLAs, higher for backends that legitimately take a long time.

```bash
MCP_PROXY_REQUEST_TIMEOUT=60 mcp serve --http :7332
```

### `MCP_CLASSIFIER_CACHE`

Override the path of the tool read/write classification cache. The cache is
a JSON file populated lazily by `mcp serve` and `mcp acl classify`, keyed
by `(server, tool, hash(description))`. If the description changes, that
tool's entry is transparently invalidated.

Useful when `$HOME` is read-only (CI workers, containers) — point the
cache at an ephemeral path:

```bash
MCP_CLASSIFIER_CACHE=/tmp/classify.json mcp acl classify
```

Corrupt or unreadable cache files are non-fatal: a warning is logged and
the process proceeds with fresh in-memory classifications.

### `MCP_DISCOVERY_CONCURRENCY`

Only applies to CLI servers (`cli: true`). Limits how many `--help` calls run in parallel during subcommand discovery. Lower this if your machine struggles with many concurrent child processes, or raise it to speed up discovery for deeply nested CLIs.

```bash
MCP_DISCOVERY_CONCURRENCY=5 mcp kubectl --list
```

### `MCP_AUDIT_ENABLED`

Disable audit logging entirely. When set to `false` or `0`, the database is not initialized and no filesystem writes occur. This overrides `"enabled": true` in the config file's `audit` section.

The default Docker image sets `MCP_AUDIT_ENABLED=false` because `scratch` images have no writable filesystem. Override it when you mount a volume:

```bash
docker run --rm \
  -e MCP_AUDIT_ENABLED=true \
  -e MCP_AUDIT_PATH=/data/audit/data \
  -e MCP_AUDIT_INDEX_PATH=/data/audit/index \
  -v audit-data:/data/audit \
  ghcr.io/avelino/mcp serve --http 0.0.0.0:8080
```

### `MCP_AUDIT_PATH` / `MCP_AUDIT_INDEX_PATH`

Override the ChronDB data and index directories. These take priority over the `audit.path` and `audit.index_path` fields in the config file.

```bash
MCP_AUDIT_PATH=/var/lib/mcp/data MCP_AUDIT_INDEX_PATH=/var/lib/mcp/index mcp serve --http 0.0.0.0:8080
```

### `MCP_LOG_LEVEL`

Controls verbosity of `tracing` events emitted by the proxy and CLI. Output goes to **stderr** (so `stdout` stays clean for `mcp logs --json`, `MCP_AUDIT_OUTPUT=stdout`, and stdio JSON-RPC).

Accepts the full [`tracing` `EnvFilter`](https://docs.rs/tracing-subscriber/latest/tracing_subscriber/filter/struct.EnvFilter.html) syntax — not just a single level:

```bash
# Global level
MCP_LOG_LEVEL=debug mcp serve --http :7332

# Per-module: keep mcp at debug, silence noisy HTTP-stack libs
MCP_LOG_LEVEL='mcp=debug,hyper=warn,reqwest=warn,h2=warn' mcp serve --http :7332

# Trace a single module
MCP_LOG_LEVEL='mcp::server_auth=trace,info' mcp serve --http :7332
```

The per-module pattern is the one to reach for in containers. A bare `debug` floods logs with HTTP framing noise from `hyper`/`h2`/`reqwest` — scoping `mcp` to `debug` and the rest to `warn` keeps the signal-to-noise ratio usable.

Invalid filter strings fall back silently to `info`.

### `MCP_LOG_FORMAT`

Selects between human-readable and structured logging. Defaults to `text` (color, indented multiline events). Set to `json` for newline-delimited JSON — one complete event per line, drop-in for any log driver:

```bash
MCP_LOG_FORMAT=json mcp serve --http 0.0.0.0:8080
```

Each event is a self-contained JSON object:

```json
{"timestamp":"2026-04-14T12:00:00.123Z","level":"INFO","fields":{"message":"backend connected","server":"sentry"}}
{"timestamp":"2026-04-14T12:00:01.456Z","level":"WARN","fields":{"message":"discovery failed","server":"grafana","error":"connection refused"}}
```

Combined with [`MCP_AUDIT_OUTPUT=stdout`](#mcp_audit_enabled), every byte the container emits is JSON: tracing on stderr, audit on stdout. No mixed formats, no parse rules to maintain.

```bash
# Container-friendly logging recipe:
docker run -d \
  -e MCP_LOG_LEVEL='mcp=debug,hyper=warn,reqwest=warn,h2=warn' \
  -e MCP_LOG_FORMAT=json \
  -e MCP_AUDIT_OUTPUT=stdout \
  ghcr.io/avelino/mcp serve --http 0.0.0.0:8080 --insecure
```

### `MCP_AUTH_CONFIG`

Inline JSON content of `auth.json`, equivalent to [`MCP_SERVERS_CONFIG`](#mcp_servers_config) but for OAuth tokens and dynamic-client registrations. Highest priority — when set, the file at `MCP_AUTH_PATH` (or the default location) is **not** read.

```bash
export MCP_AUTH_CONFIG='{
  "clients": {
    "https://mcp.sentry.dev": {"client_id": "abc123"}
  },
  "tokens": {
    "https://mcp.sentry.dev": {
      "access_token": "${SENTRY_ACCESS_TOKEN}",
      "refresh_token": "${SENTRY_REFRESH_TOKEN}"
    }
  }
}'
mcp serve --http 0.0.0.0:8080
```

`${VAR}` placeholders are expanded the same way as in [`MCP_SERVERS_CONFIG`](#mcp_servers_config), so you can split tokens across multiple Secret keys.

**Read-only on disk; mutable in memory.** When `MCP_AUTH_CONFIG` is set, the env var seeds an in-memory auth store on first load. Subsequent OAuth flows — token refresh, dynamic-client registration — update the cache so refreshed tokens are visible to later calls within the same process. Nothing is ever written back to disk (the source of truth is the Secret), and a single `warn` log is emitted on the first save attempt. On pod restart, the Secret is read again — any in-memory mutations are discarded.

**Use cases:**

- Kubernetes deployments where the pod has a read-only filesystem and OAuth tokens come from a Secret (see [Deploying on Kubernetes](../howto/kubernetes.md))
- Docker containers where mounting a writable `auth.json` is undesirable
- CI environments that need pre-provisioned tokens for ephemeral runs

**Not recommended for:**

- Local development on a workstation — use the default `auth.json` and let `mcp add` handle the OAuth flow.
- Any environment where you expect `mcp add <server>` to register a new client and persist the result. That flow requires a writable file.

`MCP_AUTH_CONFIG` takes priority over `MCP_AUTH_PATH`. If both are set, the inline content wins. An empty or whitespace-only value falls through to the file path.

### `MCP_AUTH_PATH`

Override the OAuth token storage location (file path). Default is `~/.config/mcp/auth.json`. Useful in containers where `$HOME` doesn't exist, or to share an auth store across multiple `mcp` invocations.

```bash
MCP_AUTH_PATH=/data/auth.json mcp add sentry --remote https://mcp.sentry.dev
```

For container deployments where the filesystem is read-only or you want tokens injected from a secret manager, use [`MCP_AUTH_CONFIG`](#mcp_auth_config) instead.

### Auth loading priority

`mcp` resolves the auth store in this order:

1. **`MCP_AUTH_CONFIG`** — inline JSON (read-only, no file I/O)
2. **`MCP_AUTH_PATH`** — file path override
3. **`MCP_CONFIG_DIR`/auth.json** — config directory override
4. **`~/.config/mcp/auth.json`** — default file location

### `MCP_AUTH_SERVER_CONFIG`

Inline JSON for the OAuth Authorization Server state — registered clients (Dynamic Client Registration / RFC 7591) and persisted refresh tokens. Equivalent to `MCP_AUTH_CONFIG` but for the *server-side* AS state file (`auth_server.json`), used only when `serverAuth.providers` contains `"oauth_as"`.

Same precedence model: inline content takes priority, writes during runtime stay in memory only (the on-disk source is treated as read-only, matching how Kubernetes Secrets behave).

```bash
export MCP_AUTH_SERVER_CONFIG='{
  "clients": {},
  "refresh_tokens": {}
}'
```

Authorization codes are intentionally **not** persisted — restart drops them, which is the safer default than letting captured codes resume post-restart.

### `MCP_AUTH_SERVER_PATH`

Override the file location for AS state. Default is `~/.config/mcp/auth_server.json`. The file is rewritten atomically via tempfile-then-rename, so a crash mid-write cannot leave a partial JSON behind.

```bash
MCP_AUTH_SERVER_PATH=/var/lib/mcp/auth_server.json mcp serve --http 0.0.0.0:8080
```

`MCP_AUTH_SERVER_CONFIG` takes priority over `MCP_AUTH_SERVER_PATH`. Both apply only when `oauth_as` is in `serverAuth.providers`; otherwise they're ignored.

### `MCP_OAUTH_AS_JWT_SECRET`

HMAC-SHA256 signing key for the JWTs issued by the OAuth Authorization Server. Must be at least 32 bytes — boot fails otherwise. Generate with:

```bash
export MCP_OAUTH_AS_JWT_SECRET=$(openssl rand -hex 32)
```

Reference it from `serverAuth.oauthAs.jwtSecret` via `${MCP_OAUTH_AS_JWT_SECRET}` so the secret never lives in the config file.

> Rotation invalidates every previously issued access and refresh token. v1 has no in-place rotation — plan for a forced re-login when changing the secret.

### `MCP_ADMIN_TOKEN`

Bearer token that [`mcp reload --url`](./cli.md#mcp-reload) sends to the remote proxy. It is an env var and not a flag on purpose: a token on the command line shows up in `ps` and in your shell history.

```bash
MCP_ADMIN_TOKEN=secret-ops mcp reload --url https://mcp.example.com
```

The token has to resolve to an identity holding a role from [`serverAuth.adminRoles`](./config-file.md#admin-roles-adminroles). Without it the proxy answers `401`. Unset or empty, no `Authorization` header is sent. Only `--url` reads it.

Sending it over plain HTTP to a host that is not loopback is refused, because the token administers a proxy fronting every configured backend. Use `https`, or pass `--insecure` to accept the risk.

## Native library variables

The audit trail and the tool cache live in ChronDB, a Clojure engine compiled to
a native library. The crate on crates.io ships Rust source only, so the build
downloads a release archive from the matching ChronDB GitHub release (around
30 MB compressed, 89 MB once extracted) and installs it under `~/.chrondb/lib/`.
A build without network access needs that file in place beforehand.

These two variables belong to the ChronDB binding rather than to `mcp`, and they
are read both at build time and at startup.

| Variable | Default | Purpose |
| --- | --- | --- |
| `CHRONDB_LIB_DIR` | `~/.chrondb/lib` | Directory holding the library: `libchrondb.dylib` on macOS, `libchrondb.so` on Linux, `chrondb.dll` on Windows. Checked ahead of the default, and used as the download target. |
| `CHRONDB_SKIP_DOWNLOAD` | unset | Any value skips the download. The library has to be present already, or startup fails. |

### The installed library is never refreshed

The binding decides whether to download by checking only whether the file
exists. It compares no version, no hash and no timestamp. Once
`~/.chrondb/lib/libchrondb.dylib` is there it stays, so raising the `chrondb`
dependency does not change the library that loads at runtime.

To move to a new ChronDB version, delete the installed library, build again, and
confirm by hash instead of by version number:

```bash
rm ~/.chrondb/lib/libchrondb.dylib
cargo build
shasum -a 256 ~/.chrondb/lib/libchrondb.dylib
```

An interrupted download leaves `~/.chrondb/lib/.tmp-extract-runtime/` behind,
and the installer treats a library sitting at the root of that directory as the
one to install. Delete the whole directory before rebuilding. Otherwise the next
build reinstalls the old library and still prints
`Library installed successfully!`.

## Config variables

Environment variables referenced in `servers.json` with `${VAR_NAME}` syntax. These are user-defined and depend on which servers you've configured.

Common examples:

| Variable | Service | Description |
|---|---|---|
| `GITHUB_TOKEN` | GitHub | Personal access token |
| `SLACK_TOKEN` | Slack | Bot or user OAuth token (`xoxb-` or `xoxp-`) |
| `SENTRY_TOKEN` | Sentry | Auth token |
| `GRAFANA_TOKEN` | Grafana | Service account token |
| `ROAM_TOKEN` | Roam Research | Graph API token |

Set them in your shell profile (`~/.bashrc`, `~/.zshrc`, etc.):

```bash
export GITHUB_TOKEN="ghp_..."
export SLACK_TOKEN="xoxb-..."
```

Or pass them inline:

```bash
GITHUB_TOKEN="ghp_..." mcp github --list
```
