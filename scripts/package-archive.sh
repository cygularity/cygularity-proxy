#!/usr/bin/env bash
# Package one built target into a release archive plus a raw binary copy.
#   scripts/package-archive.sh <version> <rust-target> <binary-path> <out-dir>
# Produces:
#   <out>/archives/cygularity-<version>-<target>.tar.gz   (.zip for Windows)
#   <out>/bin/<target>/cygularity[.exe]                    (for npm / Docker)
set -euo pipefail
version="$1" target="$2" binary="$3" out="$4"
root="$(cd "$(dirname "$0")/.." && pwd)"
exe="cygularity"; [[ "$target" == *windows* ]] && exe="cygularity.exe"

stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
cp "$binary" "$stage/$exe"
chmod 755 "$stage/$exe"
cp "$root/LICENSE" "$root/README.md" "$stage/"

mkdir -p "$out/archives" "$out/bin/$target"
cp "$stage/$exe" "$out/bin/$target/$exe"
name="cygularity-$version-$target"
if [[ "$target" == *windows* ]]; then
  (cd "$stage" && 7z a -tzip -bso0 "$out/archives/$name.zip" "$exe" LICENSE README.md)
else
  # Reproducible-ish: fixed owner, sorted entries.
  tar -C "$stage" --owner=0 --group=0 -czf "$out/archives/$name.tar.gz" "$exe" LICENSE README.md 2>/dev/null \
    || tar -C "$stage" -czf "$out/archives/$name.tar.gz" "$exe" LICENSE README.md
fi
echo "packaged $name"
