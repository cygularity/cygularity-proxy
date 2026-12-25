# @cygularity/proxy

The open-source data plane of **Cygularity**, the AI Action Firewall. It checks MCP tool calls, shell commands and agent hooks against security policy in under a millisecond, on your machine. Raw prompts, query results and secrets never leave it.

```bash
npm install -g @cygularity/proxy     # recommended for hooks: no npx startup cost per call
cygularity setup                     # add the hook to Claude Code, Codex or Cursor
cygularity --help

# or run without installing
npx -y @cygularity/proxy mcp -- <your MCP server command>
```

This package is a small launcher. The native binary comes from a platform package (`@cygularity/proxy-<os>-<cpu>`) that npm installs automatically. There are no install scripts. Supported platforms: macOS (arm64, x64), Linux (x64, arm64; static binary), Windows (x64).

Which agents are supported, and how: https://github.com/cygularity/cygularity-proxy#set-up-your-agent

Documentation, source and other install methods (Homebrew, Docker, GitHub Releases) are at https://github.com/cygularity/cygularity-proxy. License: MIT.
