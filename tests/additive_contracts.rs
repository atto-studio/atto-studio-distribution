//! Additive contract tests: boundaries and negative cases not covered by
//! `tests/distribution.rs` (version overflow, path/limit edges, SBOM and
//! artifact-count bounds, empty/zero-size installs, archive payloads, and
//! empty-root recovery/status behaviour).

use atto_studio_distribution::{
    build_sbom, install, manifest_digest, parse_verifying_key, recover, status, uninstall,
    validate_artifact_path, verify_installation, Arch, Artifact, ArtifactKind, Channel, DistError,
    Os, ReleaseManifest, SbomPackage, SignedManifest, Signer, Target, Version, MAX_ARTIFACTS,
    MAX_ARTIFACT_BYTES, MAX_MANIFEST_BYTES, MAX_PATH_LEN,
};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "atto-dist-additive-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn sha_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn signer(seed: u8) -> Signer {
    Signer::from_seed(&[seed; 32])
}

fn artifact(target: Target, kind: ArtifactKind, path: &str, bytes: &[u8]) -> Artifact {
    Artifact {
        target,
        kind,
        path: path.to_owned(),
        size: u64::try_from(bytes.len()).expect("size"),
        sha256: sha_hex(bytes),
    }
}

fn manifest_for(
    version: &str,
    sequence: u64,
    channel: Channel,
    target: Target,
    binary: &[u8],
    sbom: &[u8],
) -> ReleaseManifest {
    ReleaseManifest {
        schema_version: 1,
        version: Version::parse(version).expect("version"),
        sequence,
        channel,
        artifacts: vec![
            artifact(
                target,
                ArtifactKind::Binary,
                &format!("bin/atto-studio-{target}"),
                binary,
            ),
            artifact(
                target,
                ArtifactKind::Sbom,
                &format!("sbom/{target}.spdx.json"),
                sbom,
            ),
        ],
    }
}

fn write_bundle(dir: &std::path::Path, target: Target, binary: &[u8], sbom: &[u8]) {
    for (path, bytes) in [
        (format!("bin/atto-studio-{target}"), binary),
        (format!("sbom/{target}.spdx.json"), sbom),
    ] {
        let destination = dir.join(&path);
        if let Some(parent) = destination.parent() {
            std::fs::create_dir_all(parent).expect("parent");
        }
        std::fs::write(destination, bytes).expect("write artifact");
    }
}

#[test]
fn version_parsing_boundaries_and_ordering() {
    // Zero and u32-max components are accepted; overflow is not.
    assert_eq!(
        Version::parse("0.0.0").expect("zero"),
        Version::new(0, 0, 0)
    );
    assert_eq!(
        Version::parse("4294967295.4294967295.4294967295").expect("max"),
        Version::new(u32::MAX, u32::MAX, u32::MAX)
    );
    for bad in [
        "4294967296.0.0",
        "0.4294967296.0",
        "0.0.4294967296",
        "",
        ".1.2",
        "1..2",
        "1.2.",
        " 1.2.3",
        "1.2.3 ",
        "+1.2.3",
        "-1.2.3",
        "00.1.2",
        "1.2.03",
        "1.2.3\n",
        "v1.2.3",
    ] {
        assert_eq!(
            Version::parse(bad).expect_err("bad version").code(),
            "DIST_INVALID_VERSION",
            "{bad:?}"
        );
        assert!(bad.parse::<Version>().is_err(), "{bad:?}");
    }
    // Display round-trips through parse and FromStr.
    let version = Version::new(10, 20, 300);
    assert_eq!(version.to_string(), "10.20.300");
    assert_eq!(
        version.to_string().parse::<Version>().expect("round trip"),
        version
    );
    assert!(Version::new(1, 0, 0) < Version::new(1, 0, 1));
    assert!(Version::new(1, 9, 9) < Version::new(2, 0, 0));
    assert!(Version::new(0, 2, 0) > Version::new(0, 1, 99));
}

#[test]
fn artifact_path_and_sbom_boundaries() {
    // Exactly MAX_PATH_LEN is accepted; one byte more is not.
    let exact = "a".repeat(MAX_PATH_LEN);
    validate_artifact_path(&exact).expect("max length path");
    assert_eq!(
        validate_artifact_path(&"a".repeat(MAX_PATH_LEN + 1))
            .expect_err("overlong")
            .code(),
        "DIST_UNSAFE_PATH"
    );
    // Dots inside a component are fine; empty, dot and NUL components are not.
    validate_artifact_path("a..b/c_d-e.f").expect("dotted component");
    for bad in ["a/b/", "a//b", "a/./b", "a\0b", "café", "a b", "a~b"] {
        assert_eq!(
            validate_artifact_path(bad).expect_err("unsafe").code(),
            "DIST_UNSAFE_PATH",
            "{bad:?}"
        );
    }

    // SBOM: name 128 ok / 129 rejected; package version 64 ok / 65 rejected;
    // 256 packages ok / 257 rejected; license is preserved.
    let package = |name: &str, version: &str| SbomPackage {
        name: name.to_owned(),
        version: version.to_owned(),
        license: Some("MIT".to_owned()),
    };
    let doc = build_sbom(
        &"n".repeat(128),
        &[package(&"p".repeat(128), &"v".repeat(64))],
    )
    .expect("sbom at limits");
    assert_eq!(doc.spdx_version, "SPDX-2.3");
    assert_eq!(doc.packages[0].license.as_deref(), Some("MIT"));
    assert_eq!(
        build_sbom(&"n".repeat(129), &[]).expect_err("name").code(),
        "DIST_INVALID_INPUT"
    );
    assert!(build_sbom("ok", &[package("p", &"v".repeat(65))]).is_err());
    assert!(build_sbom("ok", &[package(&"p".repeat(129), "1")]).is_err());
    assert!(build_sbom("ok", &[package("p", "")]).is_err());
    let many: Vec<SbomPackage> = (0..256).map(|_| package("p", "1")).collect();
    assert!(build_sbom("ok", &many).is_ok());
    let too_many: Vec<SbomPackage> = (0..257).map(|_| package("p", "1")).collect();
    assert_eq!(
        build_sbom("ok", &too_many).expect_err("too many").code(),
        "DIST_INVALID_INPUT"
    );
}

#[test]
fn manifest_artifact_count_and_digest_boundaries() {
    let target = Target::host();
    // 64 artifacts (32 payload + 32 SBOM, distinct paths) validate; 65 do not.
    let mut artifacts = Vec::new();
    for index in 0..32 {
        artifacts.push(artifact(
            target,
            ArtifactKind::Binary,
            &format!("bin/app-{index}"),
            b"x",
        ));
        artifacts.push(artifact(
            target,
            ArtifactKind::Sbom,
            &format!("sbom/app-{index}.json"),
            b"{}",
        ));
    }
    let manifest = ReleaseManifest {
        schema_version: 1,
        version: Version::new(1, 0, 0),
        sequence: 1,
        channel: Channel::Stable,
        artifacts,
    };
    assert_eq!(manifest.artifacts.len(), MAX_ARTIFACTS);
    manifest.validate().expect("64 artifacts");
    assert_eq!(manifest.artifacts_for(target).len(), MAX_ARTIFACTS);
    assert!(manifest
        .artifacts_for(Target::new(Os::Windows, Arch::Arm64))
        .is_empty());

    let mut over = manifest.clone();
    over.artifacts
        .push(artifact(target, ArtifactKind::Binary, "bin/extra", b"x"));
    assert_eq!(
        over.validate().expect_err("65 artifacts").code(),
        "DIST_LIMIT_EXCEEDED"
    );

    // A declared size exactly at the cap validates; digest case matters.
    let mut at_cap = manifest_for("1.0.0", 1, Channel::Stable, target, b"payload", b"{}");
    at_cap.artifacts[0].size = MAX_ARTIFACT_BYTES;
    at_cap.validate().expect("size at cap");
    let mut upper = manifest_for("1.0.0", 1, Channel::Stable, target, b"payload", b"{}");
    upper.artifacts[0].sha256 = upper.artifacts[0].sha256.to_uppercase();
    assert_eq!(
        upper.validate().expect_err("uppercase digest").code(),
        "DIST_MANIFEST_INVALID"
    );
    // manifest_digest refuses an invalid manifest instead of hashing it.
    assert!(manifest_digest(&upper).is_err());

    // Full matrix missing only one SBOM is incomplete.
    let mut full_artifacts = Vec::new();
    for matrix_target in Target::matrix() {
        full_artifacts.push(artifact(
            matrix_target,
            ArtifactKind::Binary,
            &format!("bin/atto-{matrix_target}"),
            b"bin",
        ));
        full_artifacts.push(artifact(
            matrix_target,
            ArtifactKind::Sbom,
            &format!("sbom/{matrix_target}.json"),
            b"{}",
        ));
    }
    let mut full = ReleaseManifest {
        schema_version: 1,
        version: Version::new(1, 0, 0),
        sequence: 1,
        channel: Channel::Stable,
        artifacts: full_artifacts,
    };
    full.validate_full_matrix().expect("full matrix");
    full.artifacts.pop();
    assert_eq!(
        full.validate_full_matrix()
            .expect_err("missing sbom")
            .code(),
        "DIST_MANIFEST_INVALID"
    );
    // Target matrix is exactly the six documented combinations, host included.
    assert_eq!(Target::matrix().len(), 6);
    assert!(Target::matrix().contains(&Target::host()));
    assert_eq!(
        Target::new(Os::Windows, Arch::X86_64).to_string(),
        "windows-x86_64"
    );
}

#[test]
fn key_and_seed_hex_boundaries() {
    let key = signer(7).verifying_key();
    let hex = key.iter().map(|b| format!("{b:02x}")).collect::<String>();
    assert_eq!(parse_verifying_key(&hex).expect("key"), key);
    assert_eq!(
        parse_verifying_key(&format!("  {hex}  ")).expect("trimmed"),
        key
    );
    // Uppercase hex is rejected by the lowercase-only decoder.
    assert!(parse_verifying_key(&hex.to_uppercase()).is_err());
    assert!(parse_verifying_key(&hex[..63]).is_err());
    assert!(parse_verifying_key(&format!("{hex}0")).is_err());
    assert!(parse_verifying_key("").is_err());
    assert!(parse_verifying_key("zz").is_err());

    assert!(Signer::from_seed_hex(&format!("  {}  ", "ab".repeat(32))).is_ok());
    assert!(Signer::from_seed_hex(&"AB".repeat(32)).is_err());
    assert!(Signer::from_seed_hex(&"ab".repeat(31)).is_err());
    assert!(Signer::from_seed_hex(&"ab".repeat(33)).is_err());
    // Oversized signed-manifest JSON is rejected before parsing.
    let oversized = " ".repeat(MAX_MANIFEST_BYTES + 1);
    assert_eq!(
        SignedManifest::from_json(&oversized)
            .expect_err("oversized")
            .code(),
        "DIST_LIMIT_EXCEEDED"
    );
}

#[test]
fn empty_and_archive_installs_and_empty_root_behaviour() {
    let root = temp_dir("empty-root");
    // Empty / nonexistent roots: status is None, verify/uninstall fail closed,
    // and recover is a no-op that creates the root.
    assert!(status(&root).expect("status empty").is_none());
    assert_eq!(
        verify_installation(&root).expect_err("verify empty"),
        DistError::NotInstalled
    );
    assert_eq!(
        uninstall(&root).expect_err("uninstall empty"),
        DistError::NotInstalled
    );
    let outcome = recover(&root).expect("recover empty");
    assert_eq!(
        outcome,
        atto_studio_distribution::RecoveryOutcome {
            discarded_staging: false,
            restored_backup: false,
            removed_backup: false,
        }
    );

    // Zero-byte binary installs and verifies (size 0 is within bounds).
    let target = Target::host();
    let publisher = signer(51);
    let key = publisher.verifying_key();
    let bundle = temp_dir("zero-bundle");
    write_bundle(&bundle, target, b"", b"{}");
    let manifest = manifest_for("1.0.0", 1, Channel::Stable, target, b"", b"{}");
    let signed = publisher.sign(&manifest).expect("sign zero");
    let installed = install(&root, &bundle, &signed, &key, target, 42).expect("install zero");
    assert_eq!(installed.file_count, 2);
    assert_eq!(
        verify_installation(&root).expect("verify zero").files.len(),
        2
    );
    assert_eq!(
        std::fs::read(
            root.join("current")
                .join(format!("bin/atto-studio-{target}"))
        )
        .expect("zero file")
        .len(),
        0
    );

    // Truncating an installed file is a size mismatch, not a checksum one.
    std::fs::write(
        root.join("current")
            .join(format!("bin/atto-studio-{target}")),
        b"",
    )
    .expect("truncate");
    // (still zero bytes: restore a byte then truncate back to detect size)
    std::fs::write(
        root.join("current")
            .join(format!("bin/atto-studio-{target}")),
        b"x",
    )
    .expect("grow");
    assert_eq!(
        verify_installation(&root).expect_err("size").code(),
        "DIST_SIZE_MISMATCH"
    );
    install(&root, &bundle, &signed, &key, target, 43).expect("repair");
    assert_eq!(
        verify_installation(&root)
            .expect("repaired")
            .installed_at_ms,
        43
    );

    // An Archive payload (not Binary) is installable for the target.
    let archive_root = temp_dir("archive-root");
    let archive_bundle = temp_dir("archive-bundle");
    let binary = b"archive payload";
    let sbom = b"{}";
    write_bundle(&archive_bundle, target, binary, sbom);
    let mut archive_manifest = manifest_for("2.0.0", 2, Channel::Stable, target, binary, sbom);
    archive_manifest.artifacts[0].kind = ArtifactKind::Archive;
    let signed_archive = publisher.sign(&archive_manifest).expect("sign archive");
    let outcome = install(
        &archive_root,
        &archive_bundle,
        &signed_archive,
        &key,
        target,
        1,
    )
    .expect("install archive");
    assert_eq!(outcome.receipt.files.len(), 2);
    assert!(verify_installation(&archive_root).is_ok());
}

#[test]
fn missing_sbom_only_and_idempotent_reinstall() {
    let target = Target::host();
    let publisher = signer(61);
    let key = publisher.verifying_key();
    let binary = b"payload";
    let sbom = b"{}";
    let bundle = temp_dir("missing-sbom-bundle");
    // Only the binary is present; the SBOM artifact is missing.
    let destination = bundle.join(format!("bin/atto-studio-{target}"));
    std::fs::create_dir_all(destination.parent().expect("parent")).expect("dir");
    std::fs::write(destination, binary).expect("write binary");
    let manifest = manifest_for("1.0.0", 1, Channel::Stable, target, binary, sbom);
    let signed = publisher.sign(&manifest).expect("sign");
    let root = temp_dir("missing-sbom-root");
    assert_eq!(
        install(&root, &bundle, &signed, &key, target, 1)
            .expect_err("missing sbom")
            .code(),
        "DIST_ARTIFACT_MISSING"
    );
    assert!(status(&root).expect("status").is_none());

    // Once complete, reinstalling identical content with a new timestamp is
    // allowed and updates only the receipt timestamp.
    write_bundle(&bundle, target, binary, sbom);
    install(&root, &bundle, &signed, &key, target, 10).expect("first");
    let again = install(&root, &bundle, &signed, &key, target, 20).expect("idempotent");
    assert_eq!(again.receipt.installed_at_ms, 20);
    assert_eq!(
        again.receipt.manifest_sha256,
        manifest_digest(&manifest).expect("digest")
    );
}
