# atto-studio-distribution

Packaging and release engineering for [Atto Studio](https://github.com/atto-studio), a native Rust IDE and model-independent AI coding harness.

## Status

> Status: local hardened scaffold of signed release manifests, rollback-safe installs and the `atto-dist` CLI. Nothing is published; Linux CI passed on GitHub Actions; Windows and other non-host platforms are NOT_EXECUTED.

## Implementation status

- Strict release manifest validation with Ed25519 signatures, SHA-256 artifact digests, size bounds and full OS/arch matrix coverage checks (`macos`, `linux`, `windows`; `arm64`, `x86_64`).
- Artifact bytes verified against declared size and digest before staging; only regular non-symlink files inside the bundle directory are accepted.
- Atomic staged install with backup, deterministic receipt/state records, rollback on failure, recovery of interrupted states and uninstall.
- Rollback protection rejects older sequences/versions and content changes under an immutable version/sequence.
- CLI: `atto-dist verify-manifest|install|status|verify|recover|uninstall`; signing keys are supplied externally.

## Build and test

Use a current stable Rust toolchain (verified with rustc/cargo 1.98.0):

```sh
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
```

## Verification record

- Date: 2026-12-20
- Platform: macOS 26.6.2 arm64 (Apple Silicon)
- Toolchain: rustc 1.98.0 (88d9e12ae 2026-08-18), cargo 1.98.0 (797e8a9bc 2026-08-05)
- Implementation revision: `e0593b8b54f80c6c548fbb67b262ac1943136451` (this README status update is the following documentation-only commit)
- Source audit: no `LICENSE` file added (licensing pending); `#![forbid(unsafe_code)]`; crate lints deny `clippy::all` and `missing_docs`; shell-interpolation greps clean; `src` has no `unwrap`/`expect` (test code uses `expect` only in tests).
- Evidence labels: `VERIFIED` = command executed locally with the stated outcome; `FAILED` = executed and failed (none at final verification); `NOT_EXECUTED` = not run or not available.

| Check | Outcome |
| --- | --- |
| Formatting: `cargo fmt --all -- --check` | VERIFIED (pass) |
| Lints: `cargo clippy --all-targets --all-features -- -D warnings` | VERIFIED (pass) |
| Tests: `cargo test --all-targets --all-features` | VERIFIED (6 passed, 0 failed) |
| GitHub Actions CI on `ubuntu-latest` | VERIFIED (run 50699875918 passed for revision `4717a542106fa0fb0b251c668e06b63006fd5323`) |
| Windows builds/tests | NOT_EXECUTED (no Windows runner configured) |

## Known limitations and non-claims

- Filesystem install/rollback flows ran on macOS arm64 locally and on Linux `ubuntu-latest` via CI; Windows installation flows are NOT_EXECUTED.
- No real release artifacts, code signing/notarization, installers or update server are published or tested.


## Scope and ownership

Consumes built desktop artifacts; does not own application code.

## Planned capabilities

- macOS, Linux and Windows packaging
- ARM64 and x86-64 qualification
- Signing, checksums, SBOM and rollback-safe updates

## Security and correctness requirements

Require signed release manifests, checksums, provenance and rollback protection; keep signing keys outside source control.

## Qualification criteria

Reject tampered artifacts and interrupted updates; qualify installation and removal per platform. Record exact revisions, commands, platform and actual outcomes. Unexecuted checks remain NOT_EXECUTED.

## First implementation milestone

Package a test artifact and verify checksum and installation receipt.

## Ecosystem

- [Desktop IDE](https://github.com/atto-studio/atto-studio.rs): first-class source, agent chat and terminal tabs.
- [Harness](https://github.com/atto-studio/atto-harness.rs) and [agent runtime](https://github.com/atto-studio/atto-agent.rs): reusable headless execution.
- [Protocol](https://github.com/atto-studio/atto-studio-protocol.rs): versioned internal contracts.
- [Atto language and tooling](https://github.com/atto-lang): canonical syntax, compiler, indexing and developer services.

## Engineering principles

Local-first, model-independent, explicit permissions, bounded resources, recoverable state and reproducible evidence. Keep desktop components in one Rust workspace. Target macOS, Linux and Windows where applicable; platform support must be demonstrated by tests.

## Development roadmap

1. Establish repository documentation (this pass).
2. Define interfaces, architecture, fixtures and minimal buildable scaffolding.
3. Implement and qualify the first milestone with executable positive and negative tests.

## Contributing

Use focused pull requests with tests and documented limitations. Do not claim support without execution evidence. Licensing and contribution policies will be established separately. Public visibility is not a license grant. Report suspected vulnerabilities privately to maintainers; a dedicated disclosure channel is pending. Never commit credentials or private source.
