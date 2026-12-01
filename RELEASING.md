# Releasing mcp-hookd

Releases are built and packaged by [`.github/workflows/release.yml`](.github/workflows/release.yml) using [`scripts/ci/package-release.py`](scripts/ci/package-release.py).

## 1. Prepare Version and Lockfile on `main`

1. Update `[package].version` in `Cargo.toml` to the target semantic version `X.Y.Z`.
2. Refresh `Cargo.lock` (`cargo update -w`), commit both on `main`, push `main`, and ensure CI passes.

## 2. Tag and Publish

```bash
git tag -a vX.Y.Z -m "mcp-hookd X.Y.Z"
git push origin vX.Y.Z
```

On `refs/tags/v*` pushes, `.github/workflows/release.yml`:

1. Verifies the tag matches `Cargo.toml` (`v{package.version}`) and points to an ancestor of `origin/main`.
2. Builds all seven platform archives in parallel:
   - `linux-amd64` (`ubuntu-24.04`) and `linux-arm64` (`ubuntu-24.04-arm`): static musl builds inside `rust:1.92.0-alpine3.23`.
   - `macos-amd64` and `macos-arm64`: built on `macos-15` (ARM64 runner, cross-compiling `x86_64-apple-darwin`).
   - `windows-amd64` (`windows-latest`) and `windows-arm64` (`windows-11-arm`): native MSVC builds with `+crt-static`.
   - `freebsd-amd64` (`ubuntu-24.04`): cross-compiled `x86_64-unknown-freebsd`.
3. Verifies all seven archives exist, generates `SHA256SUMS`, verifies the live tag commit SHA, and publishes the GitHub Release directly.

Triggering `release.yml` manually via `workflow_dispatch` runs the build, smoke-test, and checksum verification without publishing a GitHub Release. Never move a published tag; fix a published release in a new version.
