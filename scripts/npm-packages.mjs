#!/usr/bin/env node
// Assemble publishable npm packages from release binaries.
//
//   node scripts/npm-packages.mjs --version 0.1.0 --binaries <dir> --out <dir>
//
// <binaries>/<rust-target>/<exe> must exist for every entry in npm/platforms.json
// (pass --allow-missing to skip absent targets, e.g. for a local smoke test).
import { chmodSync, copyFileSync, cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const args = Object.fromEntries(
  process.argv.slice(2).reduce((acc, a, i, all) => (a.startsWith("--") ? [...acc, [a.slice(2), all[i + 1]?.startsWith("--") || all[i + 1] === undefined ? true : all[i + 1]]] : acc), []),
);
const version = args.version;
if (!version || !/^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?$/.test(version)) throw new Error("--version x.y.z required");
const binaries = resolve(args.binaries ?? "dist/bin");
const out = resolve(args.out ?? "dist/npm");
const allowMissing = Boolean(args["allow-missing"]);

const platforms = JSON.parse(readFileSync(join(root, "npm/platforms.json"), "utf8"));
const common = {
  version,
  license: "MIT",
  homepage: "https://github.com/cygularity/cygularity-proxy",
  repository: { type: "git", url: "git+https://github.com/cygularity/cygularity-proxy.git" },
};

rmSync(out, { recursive: true, force: true });
const built = [];
for (const p of platforms) {
  const src = join(binaries, p.target, p.exe);
  if (!existsSync(src)) {
    if (allowMissing) continue;
    throw new Error(`missing binary for ${p.target}: ${src}`);
  }
  const dir = join(out, p.pkg.replace("@cygularity/", ""));
  mkdirSync(join(dir, "bin"), { recursive: true });
  copyFileSync(src, join(dir, "bin", p.exe));
  chmodSync(join(dir, "bin", p.exe), 0o755);
  copyFileSync(join(root, "LICENSE"), join(dir, "LICENSE"));
  writeFileSync(
    join(dir, "package.json"),
    JSON.stringify(
      {
        name: p.pkg,
        description: `Cygularity proxy native binary for ${p.os}-${p.cpu}. Install @cygularity/proxy instead.`,
        ...common,
        os: [p.os],
        cpu: [p.cpu],
        files: ["bin/", "LICENSE"],
        preferUnplugged: true,
      },
      null,
      2,
    ) + "\n",
  );
  writeFileSync(join(dir, "README.md"), `# ${p.pkg}\n\nNative binary for \`@cygularity/proxy\` on ${p.os}-${p.cpu}. Install \`@cygularity/proxy\` instead.\n`);
  built.push(p.pkg);
}

const main = join(out, "proxy");
cpSync(join(root, "npm/proxy"), main, { recursive: true });
copyFileSync(join(root, "LICENSE"), join(main, "LICENSE"));
writeFileSync(
  join(main, "package.json"),
  JSON.stringify(
    {
      name: "@cygularity/proxy",
      description: "Cygularity AI Action Firewall: local proxy for MCP tool calls and CLI agent actions",
      ...common,
      keywords: ["mcp", "ai", "agents", "security", "firewall", "dlp", "claude", "llm"],
      bin: { cygularity: "bin/cygularity.js" },
      files: ["bin/", "LICENSE", "README.md"],
      engines: { node: ">=18" },
      // Exact versions: the launcher and binary are released together.
      optionalDependencies: Object.fromEntries(platforms.map((p) => [p.pkg, version])),
    },
    null,
    2,
  ) + "\n",
);
console.log(`npm packages for ${version} in ${out}:\n  @cygularity/proxy\n  ${built.join("\n  ")}`);
