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

# Fetch the latest workspace policy and upload spooled telemetry once
cygularity sync

# Show effective mode, policy version, plan and cache state
cygularity status
```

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
| `--actor` | `CYGULARITY_ACTOR` | Identity recorded on events (default `$USER`) |
| `--audit-log` | `CYGULARITY_AUDIT_LOG` | Append sanitized events to a hash-chained JSONL audit log (see below) |
| `--workspace-salt` | `CYGULARITY_WORKSPACE_SALT` | Override the salt for target hashes (normally comes from the workspace policy) |
| | `CYGULARITY_POLICY_PUBKEY` | Extra trusted policy-signing keys, `key_id:base64[,...]` (dev / self-hosted) |
| | `CYGULARITY_CACHE_DIR` | Cache location (default `~/.cache/cygularity`) |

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

## Cloud sync and telemetry

With an API key the proxy makes two kinds of outbound HTTPS call. It never listens on a port.

- **Policy sync** (`GET /v1/policies/sync`, every 30s): the response is a bundle signed with Ed25519. The proxy applies it only if the signature verifies against a trusted key and the version is not older than the one it already has. Verified bundles are cached, so the proxy keeps enforcing them offline. If anything fails (network, auth, signature, parsing), the current rules stay in place.
- **Telemetry** (`POST /v1/telemetry/events`): only sanitized events are sent, every 3s or 20 events. While the control plane is unreachable, events are kept in a size-capped local spool and uploaded later.
- `mcp` does both in the background. `exec` and `hook` never touch the network on the hot path. They use the cached policy and spool events, and at most every 30s they start a detached `cygularity sync`.
- The API key is sent only over HTTPS (plain HTTP is allowed for `localhost` only), and redirects are never followed.

## Extension points

- **Rules as data:** every rule, including the baseline, is a JSON `RuleSpec`. Rule packs and workspace rules in the signed bundle replace a baseline rule with the same `id` (or disable it with `"enabled": false`), or add new rules.
- **`policy::Detector`:** pluggable detectors, such as a classifier sidecar.
- **`sink::EventSink`:** pluggable destinations for sanitized events.

## Baseline rules (built in, work offline)

| Rule | Effect |
|---|---|
| `sql.drop`, `sql.truncate`, `sql.delete_without_where`, `sql.update_without_where` | block |
| `sql.grant_all` | alert |
| `shell.rm_rf_root`, `shell.pipe_to_shell`, `shell.git_force_push`, `shell.disk_destroy` | block |
| `shell.chmod_world_writable` | alert |
| `secret.env_file`, `secret.private_key`, `secret.aws_access_key`, `secret.github_token`, `secret.stripe_live_key`, `secret.cygularity_key` | block |

## Development

Releases are tag-driven; see [RELEASING.md](RELEASING.md).

```bash
cargo test                 # unit + end-to-end tests (includes malformed JSON-RPC fuzzing)
cargo clippy --all-targets
cargo build --release
```

License: MIT
