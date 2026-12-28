# Additive notes — distribution

Branch: `additive-tests-docs-2026-12-20` (from `main`).

## What was added

- `tests/additive_contracts.rs` — 6 new public-API-only tests (6 → 12 total
  passing under `cargo test --all-targets --all-features`):
  - `version_parsing_boundaries_and_ordering` — `u32::MAX` components accepted,
    overflow / leading zeros / whitespace / signs rejected, ordering and
    `Display` round-trip.
  - `artifact_path_and_sbom_boundaries` — path at exactly `MAX_PATH_LEN` ok,
    one byte over rejected; SBOM name/version/package-count limits at and
    beyond the caps.
  - `manifest_artifact_count_and_digest_boundaries` — 64 artifacts ok, 65
    rejected; size at `MAX_ARTIFACT_BYTES` ok; uppercase digest rejected;
    full matrix missing only one SBOM rejected.
  - `key_and_seed_hex_boundaries` — verifying-key / seed hex case, length and
    trimming; oversized signed-manifest JSON rejected before parsing.
  - `empty_and_archive_installs_and_empty_root_behaviour` — empty-root
    status/verify/uninstall/recover behaviour, zero-byte binary install,
    size-mismatch detection, `Archive` payload install.
  - `missing_sbom_only_and_idempotent_reinstall` — install fails when only
    the SBOM is missing; reinstalling identical content updates only the
    receipt timestamp.

No existing file was modified; only the new test file was added. No
dependencies were added and no Python was used.

## `.atto` fixture

Skipped: this crate has no `.atto` fixtures (it distributes signed release
bundles, not Atto source), so there is no existing syntax to extend. The
eval crate carries the additive `.atto` fixture instead.

## Remaining gaps

- **Windows: NOT_EXECUTED.** The Windows targets in `Target::matrix()` are
  validated structurally only; no Windows host was available to execute an
  install/verify/rollback there.
- **Licensing pending.** SBOM license fields are carried through and
  preserved, but no license-compliance policy (allow/deny lists, SPDX
  validation) is enforced yet.
- **`publish = false`.** The crate is not published to crates.io; distribution
  is via signed bundles only.

## Future work

1. Run the install/verify/rollback suite on a Windows host (and record the
   result) to close the NOT_EXECUTED gap for `windows-x86_64` /
   `windows-arm64`.
2. Add a license-policy check for SBOM packages (allow/deny lists, unknown
   license handling) once licensing requirements are settled.
3. Add a real archive-format payload test (e.g. tar/zip extraction) once a
   concrete archive format is chosen, instead of treating `Archive` as an
   opaque file.
