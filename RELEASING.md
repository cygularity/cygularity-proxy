# Releasing

Every channel (GitHub Releases, npm, Docker Hub, Homebrew) ships the **same binaries**, built once by `.github/workflows/release.yml`.

## Cut a release

```bash
# 1. Bump `version` in Cargo.toml (semver; `-rc.1` style suffixes become pre-releases),
#    merge that to main through a pull request, and wait for CI to pass.
# 2. Tag the merged commit on main and push the tag. The tag must equal
#    v<Cargo.toml version>, or the workflow stops.
git switch main && git pull
git tag -a v0.2.0 -m v0.2.0 && git push origin v0.2.0
gh run watch "$(gh run list --workflow release.yml --limit 1 --json databaseId -q '.[0].databaseId')"
```

Only repository admins can create `v*` tags, and nobody can move or delete them (rulesets). `main` takes changes only through pull requests with green CI.

**Try a release candidate first** when the workflow or packaging changed: `0.3.0-rc.1` publishes to GitHub
(as a pre-release), npm under the `next` tag and Docker as `:0.3.0-rc.1` only, and skips Homebrew. Test with
`npx @cygularity/proxy@next --version` and `docker run --rm cygularity/proxy:0.3.0-rc.1 --version`.
npm version numbers can never be reused, so a broken rc is fixed with the next rc.

The workflow then:

1. **verify**: checks the tag matches `Cargo.toml` and runs the tests.
2. **build**: builds 5 targets on 4 runners. One macOS runner builds both `aarch64-apple-darwin` and `x86_64-apple-darwin` (macOS runners can queue for a long time, so the release needs only one) and checks each binary's architecture with `lipo`. `x86_64-pc-windows-msvc` builds natively. `x86_64`/`aarch64-unknown-linux-musl` are static builds via `cargo zigbuild`. Targets the runner can execute get a smoke test (`--version`, a hook deny, `rules`).
3. **github-release**: uploads the archives and `SHA256SUMS`.
4. **npm**: publishes `@cygularity/proxy-<os>-<cpu>` first, then the `@cygularity/proxy` launcher, all with provenance. Versions that are already published are skipped, so re-runs are safe.
5. **docker**: pushes `cygularity/proxy:<version>`, `:<major.minor>` and `:latest` for linux/amd64 and linux/arm64, with SBOM and provenance.
6. **homebrew**: renders `Formula/cygularity.rb` into `cygularity/homebrew-tap`. Pre-releases skip this step, and npm publishes them under the `next` tag.

**Channels and tags:** npm gives a brand-new package a `latest` tag even when it is published with `--tag next`,
so the very first rc also became `latest` until the first stable release. Docker `:latest` and `:<major.minor>`
move only on stable releases.

## If a release fails

Nothing is published until all builds pass, so a failed **verify** or **build** job leaves no trace:

| Symptom | Fix |
|---|---|
| A build job is cancelled with "The job was not acquired by Runner" | GitHub ran out of runners (usually macOS). **Re-run failed jobs** on the same run. |
| `verify` says the tag does not match `Cargo.toml` | Tags can't be moved or deleted (ruleset), so use the next version: set it in `Cargo.toml`, merge, and tag that commit. |
| `npm` fails with 401/403 | `NPM_TOKEN` expired or lacks the `@cygularity` scope: make a new token, update the secret, re-run failed jobs. Already published packages are skipped. |
| `npm` succeeded but `npx` returns 404 for a few minutes | Normal right after a new package is first published (npm processing and CDN caches). Wait and retry. |
| `docker` fails at login | `DOCKERHUB_TOKEN` expired or revoked: new Read & Write token, update the secret, re-run failed jobs. |
| `homebrew` fails at checkout or push | `HOMEBREW_TAP_TOKEN` expired or not approved by the org: renew it (contents: read and write on `cygularity/homebrew-tap` only), re-run failed jobs. |

**Re-run failed jobs** repeats only the failed jobs and the ones that depend on them; jobs that succeeded are not run again. The repeated steps are safe to run twice: npm skips versions already published, Docker overwrites the same tags, and Homebrew does nothing if the formula is unchanged. If the **github-release** job itself failed after creating the release, delete that (incomplete) release on GitHub before re-running; the tag stays.

## One-time setup

All secrets are **repository** secrets on `cygularity/cygularity-proxy` (Settings → Secrets and variables → Actions → Secrets), never variables and never organization secrets.

| What | Where |
|---|---|
| npm org `cygularity`, plus a granular token with read and write on the `@cygularity` scope | secret `NPM_TOKEN` |
| Docker Hub namespace `cygularity` (a free personal account; Docker Hub organizations are paid) with a public repo `proxy`, plus a Read & Write access token | secrets `DOCKERHUB_USERNAME` (the account, `cygularity`), `DOCKERHUB_TOKEN` |
| Public GitHub repo `cygularity/homebrew-tap` with at least one commit (the workflow creates `Formula/`) | fine-grained token, resource owner `cygularity`, only that repo, contents: read and write, in secret `HOMEBREW_TAP_TOKEN` |
| Production policy-signing public keys | `bundle::BUILTIN_KEYS` in `src/bundle.rs`: `k1` active, `k2` offline standby |

Tokens expire: note each expiry date and renew before it, or the next release fails at that step.

## Signing key rotation

`BUILTIN_KEYS` takes several `(key_id, public key)` pairs, and each bundle names its signer in
`key_id`. Ship the active key and a standby key together. The control plane can then switch to
the standby key without breaking proxies already installed. Remove the old key only once no
supported release depends on it. Private keys never go in this repo.

## Pinned GitHub Actions

Every action in `.github/workflows/` is pinned to a full commit SHA, with its version as a
trailing comment. To update one, resolve the new tag's commit (use the `^{}` line for
annotated tags) and replace both:

```bash
git ls-remote --tags https://github.com/actions/checkout.git | grep 'v7.0.1'
```

`dtolnay/rust-toolchain` is pinned to its `stable` branch commit and passed
`toolchain: stable` explicitly. Stable Rust satisfies the crate's `rust-version` (1.89).

## Local dry run

```bash
cargo build --release
scripts/package-archive.sh 0.2.0 aarch64-apple-darwin target/release/cygularity "$PWD/dist"
node scripts/npm-packages.mjs --version 0.2.0 --binaries dist/bin --out dist/npm --allow-missing
(cd dist/archives && shasum -a 256 * > SHA256SUMS)
docker build -t cygularity/proxy:local .            # from-source image
```

`node scripts/homebrew-formula.mjs` needs checksums for all four macOS/Linux archives. To check it, download a release's `SHA256SUMS` (`gh release download <tag> -p SHA256SUMS`) and render with that version, then `ruby -c` the result.
