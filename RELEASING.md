# Releasing

Every channel (GitHub Releases, npm, Docker Hub, Homebrew) ships the **same binaries**, built once by `.github/workflows/release.yml`.

## Cut a release

```bash
# 1. Bump `version` in Cargo.toml (semver; `-rc.1` style suffixes become pre-releases)
cargo test && git commit -am "release v0.2.0"
# 2. Tag and push. The tag must equal v<Cargo.toml version>, or the workflow stops.
git tag v0.2.0 && git push origin main v0.2.0
```

The workflow then:

1. **verify**: checks the tag matches `Cargo.toml` and runs the tests.
2. **build**: builds 5 targets. `aarch64`/`x86_64-apple-darwin` and `x86_64-pc-windows-msvc` build natively. `x86_64`/`aarch64-unknown-linux-musl` are static builds via `cargo zigbuild`. Native targets get a smoke test.
3. **github-release**: uploads the archives and `SHA256SUMS`.
4. **npm**: publishes `@cygularity/proxy-<os>-<cpu>` first, then the `@cygularity/proxy` launcher, all with provenance. Versions that are already published are skipped, so re-runs are safe.
5. **docker**: pushes `cygularity/proxy:<version>`, `:<major.minor>` and `:latest` for linux/amd64 and linux/arm64, with SBOM and provenance.
6. **homebrew**: renders `Formula/cygularity.rb` into `cygularity/homebrew-tap`. Pre-releases skip this step, and npm publishes them under the `next` tag.

## One-time setup

| What | Where |
|---|---|
| npm org `cygularity`, plus an automation token with publish rights | secret `NPM_TOKEN` |
| Docker Hub repo `cygularity/proxy`, plus an access token | secrets `DOCKERHUB_USERNAME`, `DOCKERHUB_TOKEN` |
| GitHub repo `cygularity/homebrew-tap` with a `Formula/` dir | fine-grained token with contents:write on that repo in secret `HOMEBREW_TAP_TOKEN` |
| Production policy-signing public key | `bundle::BUILTIN_KEYS` in `src/bundle.rs` (must be set before the first public release) |

## Local dry run

```bash
cargo build --release
scripts/package-archive.sh 0.1.0 aarch64-apple-darwin target/release/cygularity "$PWD/dist"
node scripts/npm-packages.mjs --version 0.1.0 --binaries dist/bin --out dist/npm --allow-missing
(cd dist/archives && shasum -a 256 * > SHA256SUMS)
docker build -t cygularity/proxy:local .            # from-source image
```

`node scripts/homebrew-formula.mjs` needs checksums for all four macOS/Linux archives, so it only works against a full release.
