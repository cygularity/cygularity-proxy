# cygularity-proxy

The open-source data plane of **Cygularity**, the AI Action Firewall. It runs on your laptop or in your VPC and checks what AI agents try to do (MCP tool calls, shell commands, agent hooks) against security policy in well under a millisecond.

**Privacy:** raw prompts, query results, secrets and code never leave your machine. The only thing ever recorded or (in a later release) sent to the cloud is a sanitized event: a structural summary such as `DELETE users` or `curl | bash`, plus a workspace-salted SHA-256 hash of the full target.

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
| `--audit-log` | `CYGULARITY_AUDIT_LOG` | Append sanitized events as JSON lines |
| `--workspace-salt` | `CYGULARITY_WORKSPACE_SALT` | Salt for target hashes |

## Baseline rules

| Rule | Effect |
|---|---|
| `sql.drop`, `sql.truncate`, `sql.delete_without_where`, `sql.update_without_where` | block |
| `sql.grant_all` | alert |
| `shell.rm_rf_root`, `shell.pipe_to_shell`, `shell.git_force_push`, `shell.disk_destroy` | block |
| `shell.chmod_world_writable` | alert |
| `secret.env_file`, `secret.private_key`, `secret.aws_access_key`, `secret.github_token`, `secret.stripe_live_key`, `secret.cygularity_key` | block |

## Development

```bash
cargo test                 # unit + end-to-end tests (includes malformed JSON-RPC fuzzing)
cargo clippy --all-targets
cargo build --release
```

License: MIT
