#!/usr/bin/env node
// Launcher for the native cygularity binary shipped in a per-platform
// optional dependency (@cygularity/proxy-<os>-<cpu>). No install scripts.
"use strict";

const { spawn } = require("node:child_process");
const path = require("node:path");

const PLATFORMS = {
  "darwin-arm64": "@cygularity/proxy-darwin-arm64",
  "darwin-x64": "@cygularity/proxy-darwin-x64",
  "linux-x64": "@cygularity/proxy-linux-x64",
  "linux-arm64": "@cygularity/proxy-linux-arm64",
  "win32-x64": "@cygularity/proxy-win32-x64",
};

function fail(msg) {
  process.stderr.write(`cygularity: ${msg}\n`);
  process.exit(1);
}

function resolveBinary() {
  // Escape hatch for custom builds / unsupported platforms.
  if (process.env.CYGULARITY_BINARY) return process.env.CYGULARITY_BINARY;
  const key = `${process.platform}-${process.arch}`;
  const pkg = PLATFORMS[key];
  if (!pkg) {
    fail(
      `unsupported platform ${key}. Supported: ${Object.keys(PLATFORMS).join(", ")}. ` +
        "Build from source (cargo install --git https://github.com/cygularity/cygularity-proxy) " +
        "and set CYGULARITY_BINARY.",
    );
  }
  const exe = process.platform === "win32" ? "cygularity.exe" : "cygularity";
  try {
    return require.resolve(path.posix.join(pkg, "bin", exe));
  } catch {
    fail(
      `the platform package ${pkg} is not installed. It is an optional dependency; ` +
        "reinstall without --no-optional / --omit=optional.",
    );
  }
}

const child = spawn(resolveBinary(), process.argv.slice(2), { stdio: "inherit", windowsHide: true });

// Forward termination signals so MCP clients can stop the proxy cleanly.
for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"]) {
  process.on(sig, () => {
    if (!child.killed) child.kill(sig);
  });
}

child.on("error", (err) => fail(`failed to start the native binary: ${err.message}`));
child.on("exit", (code, signal) => {
  if (signal) {
    // Re-raise so our exit status reflects the signal.
    process.removeAllListeners(signal);
    process.kill(process.pid, signal);
    return;
  }
  process.exit(code ?? 1);
});
