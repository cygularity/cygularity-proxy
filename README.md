# cygularity-proxy

The open-source data plane of **Cygularity**, the AI Action Firewall. It runs on your laptop or in your VPC and checks what AI agents try to do (MCP tool calls, shell commands, agent hooks) against security policy in well under a millisecond.

**Privacy:** raw prompts, query results, secrets and code never leave your machine. The only thing ever recorded or (in a later release) sent to the cloud is a sanitized event: a structural summary such as `DELETE users` or `curl | bash`, plus a workspace-salted SHA-256 hash of the full target.

## Install

```bash
npm install -g @cygularity/proxy           # macOS, Linux, Windows (or: npx -y @cygularity/proxy ...)
brew install cygularity/tap/cygularity     # macOS, Linux
docker pull cygularity/proxy               # linux/amd64, linux/arm64
```

Prebuilt archives and `SHA256SUMS` for every platform are attached to each [GitHub Release](https://github.com/cygularity/cygularity-proxy/releases). All channels ship the same binaries. Linux builds are fully static (musl) and run on any distribution.

**Docker.** The image is distroless and runs as a non-root user. You can run it directly (`docker run --rm -i cygularity/proxy --mode enforce hook`), or copy the binary into your own image so it can wrap MCP servers that live there:

```dockerfile
COPY --from=cygularity/proxy:0.1 /usr/local/bin/cygularity /usr/local/bin/cygularity
```

## Modes

| Mode | Behaviour |
|---|---|
| `monitor` (default) | Matching actions are flagged and logged but always run. |
| `enforce` | Actions matching `block` rules are refused. |

Set the mode with `--mode enforce` or `CYGULARITY_MODE=enforce`.

## Usage

```bash
# Wrap an MCP stdio server (use this as the server command in your MCP client config)
cygularity mcp -- npx -y @modelcontextprotocol/server-postgres postgres://localhost/db

# Check, then run, a shell command (blocked commands exit with 126)
cygularity exec -- git push --force

# Claude Code PreToolUse hook (reads hook JSON on stdin, prints a deny decision when blocked)
cygularity --mode enforce hook

# Run any program behind a local HTTP proxy (see "HTTP traffic" below)
cygularity http -- python agent.py

# Fetch the latest workspace policy and upload spooled telemetry once
cygularity sync

# List the active rules (built-in, workspace and your own) and the current mode
cygularity rules

# Show effective mode, policy version, plan and cache state
cygularity status
```

`cygularity --help` lists every command with examples; `cygularity <command> --help` explains one.

Example Claude Code hook config (`.claude/settings.json`):

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "*", "hooks": [{ "type": "command", "command": "cygularity --mode enforce hook" }] }
    ]
  }
}
```

### Options

| Flag | Env | Description |
|---|---|---|
| `--mode` | `CYGULARITY_MODE` | `monitor` (default) or `enforce` |
| `--key` | `CYGULARITY_API_KEY` | Workspace key. Optional; without it the proxy runs fully offline. |
| `--api-url` | `CYGULARITY_API_URL` | Control-plane URL |
| `--actor` | `CYGULARITY_ACTOR` | Identity recorded on events (default `$USER`, or `%USERNAME%` on Windows) |
| `--rules` | `CYGULARITY_RULES` | Add your own rules from a JSON file (see "Your own rules" below) |
| `--audit-log` | `CYGULARITY_AUDIT_LOG` | Append sanitized events to a hash-chained JSONL audit log (see below) |
| `--workspace-salt` | `CYGULARITY_WORKSPACE_SALT` | Override the salt for target hashes (normally comes from the workspace policy) |
| | `CYGULARITY_POLICY_PUBKEY` | Extra trusted policy-signing keys, `key_id:base64[,...]` (dev / self-hosted) |
| | `CYGULARITY_CACHE_DIR` | Cache location (default `~/.cache/cygularity`; on Windows `%USERPROFILE%\.cache\cygularity`) |

The mode is chosen in this order: `--mode` / `CYGULARITY_MODE` if set, then the workspace mode from the dashboard (only if the plan includes blocking), then `monitor`.

## Audit ledger

`--audit-log <file>` writes each sanitized event as one JSON line carrying `seq`, `prev_hash` and
`entry_hash`, where

```text
entry_hash = hex(SHA-256(prev_hash + ":" + canonical_json(entry without entry_hash)))
```

The first entry has `seq` 1 and `prev_hash` of 64 zeros. Canonical JSON means sorted keys, compact
separators, UTF-8, integers only and explicit `null`s. The workspace ledger exported from the control
plane uses the same format.

The log and its `<file>.lock` are `0600`. Parallel `hook`/`exec` processes take turns through the lock,
so the chain never forks. If the last line is damaged (for example after a crash), the file is moved
to `<file>.corrupt-<ms>` and a new chain starts. Writing the log never blocks an action.

```bash
cygularity verify-ledger audit.jsonl                        # exit 0 = valid, 1 = failed, 2 = usage error
cygularity verify-ledger export.jsonl --from-checkpoint     # export that starts mid-chain (after retention)
cygularity verify-ledger audit.jsonl --expect-head 42:<hash>   # also detect entries removed from the end
```

A failure names the first bad line and why (changed field, missing or reordered entry, broken link,
truncated or malformed line).

**What this proves:** the chain uses no secret. It shows a ledger is self-consistent and catches
accidental damage and naive edits. It does not prove that nobody rewrote the whole history and
recomputed every hash; that needs external signed checkpoints, which are not built yet. Entries removed
from the end are only detected with `--expect-head`, using a head obtained independently of the file.

## HTTP traffic (beta)

`cygularity http -- <command>` covers agents and scripts that call APIs directly (Python `requests`/`urllib`/`httpx`, Node `fetch`, curl, Go) instead of through MCP or a shell hook:

- It starts a proxy on `127.0.0.1` on a random port, sets `HTTP_PROXY`/`HTTPS_PROXY` (both spellings) for that command only, and stops when the command exits. Nothing global changes, and no port is left open. This loopback listener is the proxy's only listening socket, and it exists only while the command runs.
- **Plain HTTP:** method, host and path are checked. Secret rules also see the request headers locally, so a token sent over plain HTTP is caught. The event records `GET api.example.com/v1/users/{id}`: IDs, tokens and emails in the path become `{id}`, and query strings, headers and bodies are never sent.
- **HTTPS:** handled as a `CONNECT` tunnel and **not decrypted**. Only the destination is known and recorded (`CONNECT api.stripe.com:443`).
- **Blocking:** a blocked request gets `403` with the rule id in the body and in the `X-Cygularity-Rule` header. A blocked tunnel is never opened.
- **Host rules:** `{"type":"host","hosts":[...]}` (denylist) and `{"type":"host_not_in","hosts":[...]}` (allowlist), with patterns `example.com`, `*.example.com` (subdomains, not the apex), `*` and `<public-ip>`. They apply only to HTTP events. Workspace host rules arrive in the signed bundle like any other rule.
- **Telemetry volume:** allowed requests with the same summary are recorded at most once a minute; flagged and blocked ones are always recorded.
- **Corporate proxies:** if `HTTPS_PROXY`, `HTTP_PROXY` or `ALL_PROXY` is already set when you run `cygularity http`, each request is checked first and then forwarded **through that proxy**, honouring your original `NO_PROXY` (hosts, `.domain`, `host:port`, CIDR ranges and `*`). Credentials in the proxy URL (`http://user:password@proxy:8080`) are sent only to that proxy and never recorded. Only `http://` proxy URLs are supported; with an `https://` or SOCKS proxy URL the command is **not started**, so the proxy is never silently bypassed.

Limits (by design, phase 1):

- Only programs that honour proxy environment variables are covered. The wrapper sets `NODE_USE_ENV_PROXY=1` for Node's built-in `fetch` (Node 24+); older Node versions and code that disables proxies or opens raw sockets are not covered.
- Loopback destinations (`localhost`, `127.0.0.1`, `::1`) bypass the proxy so local services keep working. Existing `NO_PROXY` entries are kept.
- HTTPS contents (path, headers, body) are not visible without TLS interception, which is not implemented.
- WebSocket upgrades over plain `http://` are not supported; over HTTPS they pass through the tunnel.
- It records what cooperating programs do. A program can unset the variables and go around it.
- Upstream proxies are reached over `http://` only (no TLS to the proxy, no SOCKS), with Basic credentials only (no NTLM or Kerberos).

Troubleshooting:

| Symptom | Likely cause and fix |
|---|---|
| `502` with `cannot reach host:443 (...)` | The network blocks direct connections. If you normally use a proxy, set `HTTPS_PROXY` and `HTTP_PROXY` to it before running `cygularity http`. |
| `502` with `requires authentication (HTTP 407)` | Your proxy needs credentials: `HTTPS_PROXY=http://user:password@proxy:8080` (URL-encode special characters, e.g. `@` as `%40`). |
| `unsupported upstream proxy scheme` and the command did not run | Your proxy URL starts with `https://` or `socks5://`. Most corporate proxies also accept `http://proxy:port` for HTTPS traffic; use that form. |
| `403` with `X-Cygularity-Rule` | A rule blocked the destination (enforce mode). The rule id is in the response and on the dashboard. |
| Nothing recorded for a program | It ignores proxy variables (older Node: use Node 24+; some SDKs need a proxy option), or it only talks to `localhost`. |
| Fewer events than requests | Allowed requests are sampled once a minute per endpoint; flags and blocks are always recorded. |

## Cloud sync and telemetry

With an API key the proxy makes two kinds of outbound HTTPS call. The cloud never connects to the proxy; the only listening socket is the loopback-only proxy of `cygularity http`, which exists only while its command runs.

- **Policy sync** (`GET /v1/policies/sync`, every 30s): the response is a bundle signed with Ed25519. The proxy applies it only if the signature verifies against a trusted key and the version is not older than the one it already has. Verified bundles are cached, so the proxy keeps enforcing them offline. If anything fails (network, auth, signature, parsing), the current rules stay in place.
- **Telemetry** (`POST /v1/telemetry/events`): only sanitized events are sent, every 3s or 20 events. While the control plane is unreachable, events are kept in a size-capped local spool and uploaded later.
- `mcp` and `http` do both in the background. `exec` and `hook` never touch the network on the hot path. They use the cached policy and spool events, and at most every 30s they start a detached `cygularity sync`.
- The API key is sent only over HTTPS (plain HTTP is allowed for `localhost` only), and redirects are never followed.

## Extension points

- **Rules as data:** every rule, including the baseline, is a JSON `RuleSpec`. Rule packs and workspace rules in the signed bundle replace a baseline rule with the same `id` (or disable it with `"enabled": false`), or add new rules.
- **`policy::Detector`:** pluggable detectors, such as a classifier sidecar.
- **`sink::EventSink`:** pluggable destinations for sanitized events.

## Baseline rules (built in, work offline)

`cygularity rules` prints the rules that are active right now (`--json` includes each rule's match).

| Rule | Effect |
|---|---|
| `sql.drop`, `sql.truncate`, `sql.delete_without_where`, `sql.update_without_where` | block |
| `sql.grant_all` | alert |
| `shell.rm_rf_root`, `shell.pipe_to_shell`, `shell.git_force_push`, `shell.disk_destroy` | block |
| `shell.chmod_world_writable` | alert |
| `secret.env_file`, `secret.private_key`, `secret.aws_access_key`, `secret.github_token`, `secret.stripe_live_key`, `secret.cygularity_key` | block |
| `http.public_ip` (a public IP address instead of a hostname), `http.paste_or_tunnel` (paste, file-drop, request-bin and tunnel services) | alert |

## Your own rules

Add checks without an account, in the same format as workspace rules:

```json
{
  "rules": [
    {
      "id": "acme.no_payments_delete",
      "description": "Deletes from the payments table",
      "effect": "block",
      "match": { "type": "regex", "pattern": "(?i)\\bdelete\\s+from\\s+payments\\b" }
    },
    {
      "id": "acme.only_our_apis",
      "description": "Connects outside our allowed hosts",
      "effect": "alert",
      "match": { "type": "host_not_in", "hosts": ["api.acme.com", "*.github.com"] }
    }
  ]
}
```

```bash
cygularity --rules acme-rules.json rules                     # check the file and see the result
cygularity --rules acme-rules.json --mode enforce exec -- ./deploy.sh
export CYGULARITY_RULES=$PWD/acme-rules.json                 # or set it once
```

- **Fields:** `id` (1 to 128 letters, digits, `.`, `_`, `:` or `-`), `description`, `effect` (`block` or `alert`), optional `"enabled": false`, and `match`.
- **Match types:**
  - `regex`: `pattern` anywhere in the target (SQL, command line, tool arguments; for plain HTTP also the headers).
  - `statement_unless`: some `;`-separated statement matches `pattern` but not `unless`.
  - `host`: HTTP only; the destination is one of `hosts`.
  - `host_not_in`: HTTP only; the destination is none of `hosts` (an allowlist).
  - Host patterns: `example.com`, `*.example.com` (subdomains), `*` (any host) or `<public-ip>`. Regexes use Rust [`regex`](https://docs.rs/regex) syntax.
- **Local rules can only add.** A rule whose `id` is already used by a built-in or workspace rule is skipped, so a local file can never replace or switch off what the built-in rules or the dashboard enforce. Use a prefix of your own, like `acme.`.
- **`block` blocks only in enforce mode**, like every rule.
- **A file that cannot be read or parsed is reported on stderr, and the command still runs** on the other rules (fail-safe). `cygularity --rules FILE rules` exits 1 when anything in the file was skipped, so you can check it in CI.
- **What gets sent to a workspace:** local rule ids appear as `matched_rule` in events sent to it. The patterns themselves never leave the machine.
- **Limits:** at most 500 rules and 1 MiB per file.

## Development

Releases are tag-driven; see [RELEASING.md](RELEASING.md).

```bash
cargo test                 # unit + end-to-end tests (includes malformed JSON-RPC fuzzing)
cargo clippy --all-targets
cargo build --release
```

License: MIT
