#!/usr/bin/env node
// Render the Homebrew formula from SHA256SUMS of a GitHub release.
//
//   node scripts/homebrew-formula.mjs --version 0.1.0 --checksums dist/SHA256SUMS [--base-url URL] > cygularity.rb
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const arg = (name) => {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 ? process.argv[i + 1] : undefined;
};
const version = arg("version");
const checksums = arg("checksums");
if (!version || !checksums) throw new Error("usage: --version x.y.z --checksums SHA256SUMS [--base-url URL]");
const base = arg("base-url") ?? `https://github.com/cygularity/cygularity-proxy/releases/download/v${version}`;

// "<sha256>  <file>" lines, as written by sha256sum / shasum -a 256.
const sums = new Map(
  readFileSync(checksums, "utf8")
    .split("\n")
    .filter(Boolean)
    .map((l) => {
      const [sha, file] = l.trim().split(/\s+\*?/);
      return [file, sha];
    }),
);

let out = readFileSync(join(root, "packaging/homebrew/cygularity.rb.tmpl"), "utf8").replaceAll("{{VERSION}}", version);
out = out.replace(/\{\{(URL|SHA):([a-z0-9_-]+)\}\}/g, (_, kind, target) => {
  const file = `cygularity-${version}-${target}.tar.gz`;
  if (kind === "URL") return `${base}/${file}`;
  const sha = sums.get(file);
  if (!sha || !/^[0-9a-f]{64}$/.test(sha)) throw new Error(`no sha256 for ${file} in ${checksums}`);
  return sha;
});
process.stdout.write(out);
