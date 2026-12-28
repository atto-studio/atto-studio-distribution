//! Integration tests for signing, integrity, rollback protection, atomic
//! installation, receipts and recovery.

use atto_studio_distribution::{
    build_sbom, install, manifest_digest, parse_verifying_key, recover, status, uninstall,
    validate_artifact_path, verify_installation, verify_manifest, Arch, Artifact, ArtifactKind,
    Channel, DistError, Os, ReleaseManifest, SbomPackage, SignedManifest, Signer, Target,
    MAX_ARTIFACT_BYTES,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "atto-dist-{tag}-{}-{}",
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

fn host() -> Target {
    Target::host()
}

fn binary_path(target: Target) -> String {
    format!("bin/atto-studio-{target}")
}

fn sbom_path(target: Target) -> String {
    format!("sbom/{target}.spdx.json")
}

struct Bundle {
    dir: PathBuf,
    contents: BTreeMap<String, Vec<u8>>,
}

impl Bundle {
    fn new(tag: &str, target: Target, binary: &[u8], sbom: &[u8]) -> Self {
        let dir = temp_dir(tag);
        let mut contents = BTreeMap::new();
        contents.insert(binary_path(target), binary.to_vec());
        contents.insert(sbom_path(target), sbom.to_vec());
        Self { dir, contents }
    }

    fn write(&self, files: &BTreeMap<String, Vec<u8>>) {
        for (path, bytes) in files {
            let destination = self.dir.join(path);
            if let Some(parent) = destination.parent() {
                std::fs::create_dir_all(parent).expect("parent");
            }
            std::fs::write(destination, bytes).expect("write artifact");
        }
    }

    fn write_default(&self) {
        self.write(&self.contents);
    }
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
        version: atto_studio_distribution::Version::parse(version).expect("version"),
        sequence,
        channel,
        artifacts: vec![
            artifact(target, ArtifactKind::Binary, &binary_path(target), binary),
            artifact(target, ArtifactKind::Sbom, &sbom_path(target), sbom),
        ],
    }
}

fn full_matrix_manifest(binary: &[u8]) -> ReleaseManifest {
    let mut artifacts = Vec::new();
    for target in Target::matrix() {
        let bin = format!("bin/atto-{target}");
        let sbom = format!("sbom/{target}.json");
        let bin_bytes = [binary, target.to_string().as_bytes()].concat();
        let sbom_bytes = format!("{{\"target\":\"{target}\"}}").into_bytes();
        artifacts.push(artifact(target, ArtifactKind::Binary, &bin, &bin_bytes));
        artifacts.push(artifact(target, ArtifactKind::Sbom, &sbom, &sbom_bytes));
    }
    ReleaseManifest {
        schema_version: 1,
        version: atto_studio_distribution::Version::new(1, 0, 0),
        sequence: 1,
        channel: Channel::Stable,
        artifacts,
    }
}

#[test]
fn signed_manifest_round_trip_and_tamper_rejection() {
    let target = host();
    let sbom = build_sbom(
        "atto-studio",
        &[SbomPackage {
            name: "atto-studio".to_owned(),
            version: "1.0.0".to_owned(),
            license: None,
        }],
    )
    .expect("sbom");
    let sbom_bytes = serde_json::to_vec(&sbom).expect("sbom json");
    let binary = b"fake release binary payload v1";
    let manifest = manifest_for("1.0.0", 1, Channel::Stable, target, binary, &sbom_bytes);
    manifest.validate().expect("valid");
    let digest = manifest_digest(&manifest).expect("digest");
    assert_eq!(digest.len(), 64);
    assert_eq!(digest, manifest_digest(&manifest.clone()).expect("digest"));

    let publisher = signer(1);
    let signed = publisher.sign(&manifest).expect("sign");
    assert_eq!(signed.key_id, publisher.key_id());
    assert_eq!(signed.signature.len(), 128);
    let verifying = publisher.verifying_key();
    assert_eq!(
        verify_manifest(&signed, &verifying).expect("verify"),
        digest
    );
    signed
        .verify(&parse_verifying_key(&hex_encode(&verifying)).expect("parse"))
        .expect("verify key");

    // JSON round trip preserves verification.
    let json = signed.to_json().expect("json");
    let parsed = SignedManifest::from_json(&json).expect("parse");
    assert_eq!(parsed, signed);
    parsed.verify(&verifying).expect("verify parsed");

    // Debug of signer does not reveal seed material.
    let debug = format!("{publisher:?}");
    assert!(debug.contains("key_id"));
    assert!(!debug.contains(&hex_encode(&[1u8; 32])));

    // Wrong key is rejected.
    let other = signer(2);
    assert_eq!(
        signed
            .verify(&other.verifying_key())
            .expect_err("wrong key"),
        DistError::KeyMismatch
    );
    // Tampered manifest body fails signature verification.
    let mut tampered = signed.clone();
    tampered.manifest.sequence = 2;
    assert_eq!(
        tampered.verify(&verifying).expect_err("tampered manifest"),
        DistError::SignatureInvalid
    );
    // Tampered signature bytes fail verification.
    let mut bad_sig = signed.clone();
    bad_sig.signature.replace_range(0..2, "00");
    assert!(bad_sig.verify(&verifying).is_err());
    let mut short_sig = signed.clone();
    short_sig.signature.truncate(32);
    assert_eq!(
        short_sig.verify(&verifying).expect_err("short sig"),
        DistError::SignatureInvalid
    );
    let mut bad_hex = signed.clone();
    bad_hex.signature = "zz".repeat(32);
    assert_eq!(
        bad_hex.verify(&verifying).expect_err("bad hex"),
        DistError::SignatureInvalid
    );
    // Tampered key id fails closed.
    let mut bad_key_id = signed.clone();
    bad_key_id.key_id = "0".repeat(64);
    assert_eq!(
        bad_key_id.verify(&verifying).expect_err("key id"),
        DistError::KeyMismatch
    );
    // Unknown fields and malformed JSON are rejected.
    assert!(SignedManifest::from_json("{not json").is_err());
    let with_extra = json.replacen("\"key_id\"", "\"unknown\":true,\"key_id\"", 1);
    assert_eq!(
        SignedManifest::from_json(&with_extra)
            .expect_err("unknown field")
            .code(),
        "DIST_MANIFEST_INVALID"
    );
    // Signer seed handling rejects malformed or all-zero seeds.
    assert!(Signer::from_seed_hex("").is_err());
    assert!(Signer::from_seed_hex("zz").is_err());
    assert!(Signer::from_seed_hex(&"0".repeat(64)).is_err());
    assert!(Signer::from_seed_hex(&"1".repeat(63)).is_err());
    assert!(Signer::from_seed_hex(&"11".repeat(32)).is_ok());
}

#[test]
fn manifest_validation_enforces_matrix_paths_and_bounds() {
    let target = host();
    let binary = b"payload";
    let sbom = b"{}";
    let manifest = manifest_for("1.0.0", 1, Channel::Stable, target, binary, sbom);
    manifest.validate().expect("single target valid");
    assert_eq!(
        manifest
            .validate_full_matrix()
            .expect_err("incomplete")
            .code(),
        "DIST_MANIFEST_INVALID"
    );
    let full = full_matrix_manifest(b"payload");
    full.validate_full_matrix().expect("full matrix");
    assert_eq!(full.artifacts_for(target).len(), 2);
    assert!(
        full.artifacts_for(Target::new(Os::Linux, Arch::Arm64))
            .len()
            == 2
    );

    // Version parsing is strict.
    assert_eq!(
        atto_studio_distribution::Version::parse("1.2")
            .expect_err("short")
            .code(),
        "DIST_INVALID_VERSION"
    );
    assert!(atto_studio_distribution::Version::parse("1.02.3").is_err());
    assert!(atto_studio_distribution::Version::parse("1.2.3-beta").is_err());

    // Unsafe paths.
    for path in [
        "",
        "/etc/passwd",
        "../escape",
        "a/../../b",
        "a\\b",
        "C:evil",
        "a//b",
        "./a",
    ] {
        assert_eq!(
            validate_artifact_path(path)
                .expect_err("unsafe path")
                .code(),
            "DIST_UNSAFE_PATH",
            "{path}"
        );
    }
    validate_artifact_path("bin/atto-studio_macos_1.0").expect("safe path");

    // Invalid manifests fail validation before signing.
    let mut cases: Vec<(ReleaseManifest, &str)> = Vec::new();
    let mut bad = manifest.clone();
    bad.schema_version = 2;
    cases.push((bad, "DIST_MANIFEST_INVALID"));
    let mut bad = manifest.clone();
    bad.sequence = 0;
    cases.push((bad, "DIST_MANIFEST_INVALID"));
    let mut bad = manifest.clone();
    bad.artifacts.clear();
    cases.push((bad, "DIST_MANIFEST_INVALID"));
    let mut bad = manifest.clone();
    bad.artifacts[0].sha256 = "zz".repeat(32);
    cases.push((bad, "DIST_MANIFEST_INVALID"));
    let mut bad = manifest.clone();
    bad.artifacts[1].path = "../escape".to_owned();
    cases.push((bad, "DIST_UNSAFE_PATH"));
    let mut bad = manifest.clone();
    bad.artifacts.push(bad.artifacts[0].clone());
    cases.push((bad, "DIST_MANIFEST_INVALID"));
    let mut bad = manifest.clone();
    bad.artifacts[0].size = MAX_ARTIFACT_BYTES + 1;
    cases.push((bad, "DIST_LIMIT_EXCEEDED"));
    let mut bad = manifest.clone();
    bad.artifacts.pop();
    cases.push((bad, "DIST_MANIFEST_INVALID"));
    let mut bad = manifest.clone();
    bad.artifacts[0].kind = ArtifactKind::Sbom;
    cases.push((bad, "DIST_MANIFEST_INVALID"));
    for (bad, expected) in cases {
        assert_eq!(bad.validate().expect_err("invalid").code(), expected);
        assert!(signer(3).sign(&bad).is_err());
    }
    // SBOM builder validation.
    assert_eq!(
        build_sbom("", &[]).expect_err("empty name").code(),
        "DIST_INVALID_INPUT"
    );
    assert!(build_sbom(
        "atto",
        &[SbomPackage {
            name: String::new(),
            version: "1".to_owned(),
            license: None,
        }]
    )
    .is_err());
}

#[test]
fn install_verify_tamper_rollback_upgrade_and_uninstall() {
    let root = temp_dir("install-root");
    let target = host();
    let binary = b"atto-studio binary v1";
    let sbom = b"{\"spdx_version\":\"SPDX-2.3\"}";
    let bundle = Bundle::new("bundle-v1", target, binary, sbom);
    bundle.write_default();
    let publisher = signer(11);
    let key = publisher.verifying_key();
    let manifest = manifest_for("1.0.0", 2, Channel::Stable, target, binary, sbom);
    let signed = publisher.sign(&manifest).expect("sign");

    // Wrong key changes nothing.
    assert_eq!(
        install(
            &root,
            &bundle.dir,
            &signed,
            &signer(12).verifying_key(),
            target,
            1_000
        )
        .expect_err("wrong key"),
        DistError::KeyMismatch
    );
    assert!(status(&root).expect("status").is_none());

    // Successful install.
    let outcome = install(&root, &bundle.dir, &signed, &key, target, 1_000).expect("install");
    assert_eq!(outcome.file_count, 2);
    let receipt = outcome.receipt.clone();
    assert_eq!(receipt.version.to_string(), "1.0.0");
    assert_eq!(receipt.sequence, 2);
    assert_eq!(receipt.installed_at_ms, 1_000);
    assert_eq!(receipt.target, target);
    assert_eq!(receipt.files.len(), 2);
    assert_eq!(
        std::fs::read(root.join("current").join(binary_path(target))).expect("installed binary"),
        binary
    );
    assert_eq!(status(&root).expect("status").expect("installed"), receipt);
    assert_eq!(verify_installation(&root).expect("verify"), receipt);
    assert!(!root.join("staging").exists());
    assert!(!root.join("backup").exists());
    assert!(root.join("receipts").join("1.0.0.json").exists());

    // Tampering with an installed file is detected.
    let mut tampered = binary.to_vec();
    tampered[0] ^= 0xff;
    std::fs::write(root.join("current").join(binary_path(target)), tampered)
        .expect("tamper installed");
    assert_eq!(
        verify_installation(&root).expect_err("tampered").code(),
        "DIST_CHECKSUM_MISMATCH"
    );
    // Reinstalling the same release repairs the tree.
    install(&root, &bundle.dir, &signed, &key, target, 1_500).expect("reinstall");
    assert_eq!(
        verify_installation(&root)
            .expect("verify repaired")
            .installed_at_ms,
        1_500
    );

    // Tampered bundle artifact is rejected and the existing install remains.
    std::fs::write(
        bundle.dir.join(binary_path(target)),
        b"evil binary payload!!",
    )
    .expect("tamper bundle");
    assert_eq!(
        install(&root, &bundle.dir, &signed, &key, target, 2_000)
            .expect_err("tampered bundle")
            .code(),
        "DIST_CHECKSUM_MISMATCH"
    );
    assert!(verify_installation(&root).is_ok());
    assert_eq!(
        std::fs::read(root.join("current").join(binary_path(target))).expect("intact"),
        binary
    );
    bundle.write_default();

    // Truncated bundle artifact is a size mismatch.
    std::fs::write(bundle.dir.join(binary_path(target)), b"short").expect("short bundle");
    assert_eq!(
        install(&root, &bundle.dir, &signed, &key, target, 2_000)
            .expect_err("size mismatch")
            .code(),
        "DIST_SIZE_MISMATCH"
    );
    assert!(verify_installation(&root).is_ok());
    bundle.write_default();

    // Rollback protection: older version or sequence is blocked.
    let older_version = manifest_for("0.9.0", 2, Channel::Stable, target, binary, sbom);
    let signed_older = publisher.sign(&older_version).expect("sign");
    assert_eq!(
        install(&root, &bundle.dir, &signed_older, &key, target, 2_000)
            .expect_err("rollback version")
            .code(),
        "DIST_ROLLBACK_BLOCKED"
    );
    assert_eq!(
        install(&root, &bundle.dir, &signed_older, &key, target, 2_000).expect_err("rollback"),
        DistError::RollbackBlocked {
            installed: atto_studio_distribution::Version::new(1, 0, 0),
            offered: atto_studio_distribution::Version::new(0, 9, 0),
        }
    );
    let lower_sequence = manifest_for("1.0.1", 1, Channel::Stable, target, binary, sbom);
    let signed_lower_sequence = publisher.sign(&lower_sequence).expect("sign");
    assert_eq!(
        install(
            &root,
            &bundle.dir,
            &signed_lower_sequence,
            &key,
            target,
            2_000
        )
        .expect_err("rollback sequence")
        .code(),
        "DIST_ROLLBACK_BLOCKED"
    );
    // Same sequence with a different version is ambiguous and blocked.
    let ambiguous = manifest_for("1.0.1", 2, Channel::Stable, target, binary, sbom);
    let signed_ambiguous = publisher.sign(&ambiguous).expect("sign");
    assert_eq!(
        install(&root, &bundle.dir, &signed_ambiguous, &key, target, 2_000)
            .expect_err("ambiguous")
            .code(),
        "DIST_ROLLBACK_BLOCKED"
    );
    // Same version/sequence with different manifest content is a conflict.
    let conflicting = manifest_for("1.0.0", 2, Channel::Beta, target, binary, sbom);
    let signed_conflicting = publisher.sign(&conflicting).expect("sign");
    assert_eq!(
        install(&root, &bundle.dir, &signed_conflicting, &key, target, 2_000)
            .expect_err("manifest conflict")
            .code(),
        "DIST_MANIFEST_CONFLICT"
    );
    assert_eq!(
        verify_installation(&root)
            .expect("still old")
            .installed_at_ms,
        1_500
    );

    // Upgrade to a newer version/sequence atomically replaces the tree.
    let binary_v2 = b"atto-studio binary v2 with new features";
    let sbom_v2 = b"{\"spdx_version\":\"SPDX-2.3\",\"v\":2}";
    let bundle_v2 = Bundle::new("bundle-v2", target, binary_v2, sbom_v2);
    bundle_v2.write_default();
    let manifest_v2 = manifest_for("1.1.0", 3, Channel::Stable, target, binary_v2, sbom_v2);
    let signed_v2 = publisher.sign(&manifest_v2).expect("sign v2");
    let upgraded =
        install(&root, &bundle_v2.dir, &signed_v2, &key, target, 3_000).expect("upgrade");
    assert_eq!(upgraded.receipt.version.to_string(), "1.1.0");
    assert_eq!(
        std::fs::read(root.join("current").join(binary_path(target))).expect("v2"),
        binary_v2
    );
    assert_eq!(
        verify_installation(&root).expect("verify v2"),
        upgraded.receipt
    );
    assert_eq!(
        status(&root).expect("status").expect("v2 status"),
        upgraded.receipt
    );

    // Uninstall removes the tree and state.
    let removed = uninstall(&root).expect("uninstall");
    assert_eq!(removed.version.to_string(), "1.1.0");
    assert!(!root.join("current").exists());
    assert!(!root.join("state.json").exists());
    assert!(status(&root).expect("status").is_none());
    assert_eq!(
        verify_installation(&root).expect_err("not installed"),
        DistError::NotInstalled
    );
    assert_eq!(
        uninstall(&root).expect_err("second uninstall"),
        DistError::NotInstalled
    );
}

#[test]
fn missing_and_unsafe_bundle_artifacts_are_rejected() {
    let target = host();
    let binary = b"payload data";
    let sbom = b"sbom data";
    let publisher = signer(21);
    let key = publisher.verifying_key();
    let manifest = manifest_for("1.0.0", 1, Channel::Stable, target, binary, sbom);
    let signed = publisher.sign(&manifest).expect("sign");
    let root = temp_dir("bad-root");

    // Missing artifact.
    let empty_bundle = temp_dir("empty-bundle");
    assert_eq!(
        install(&root, &empty_bundle, &signed, &key, target, 1)
            .expect_err("missing")
            .code(),
        "DIST_ARTIFACT_MISSING"
    );
    assert!(status(&root).expect("status").is_none());

    // Unsafe path in the manifest never reaches the filesystem.
    let bundle = Bundle::new("unsafe-bundle", target, binary, sbom);
    bundle.write_default();
    let mut evil = manifest.clone();
    evil.artifacts[0].path = "../escaped.bin".to_owned();
    assert!(publisher.sign(&evil).is_err());
    assert_eq!(
        evil.validate().expect_err("path").code(),
        "DIST_UNSAFE_PATH"
    );

    // A symlinked artifact inside the bundle is rejected.
    #[cfg(unix)]
    {
        let outside = temp_dir("outside");
        let outside_file = outside.join("payload.bin");
        std::fs::write(&outside_file, binary).expect("outside file");
        let bundle_dir = temp_dir("symlink-bundle");
        let bin = bundle_dir.join(binary_path(target));
        std::fs::create_dir_all(bin.parent().expect("parent")).expect("bin dir");
        std::os::unix::fs::symlink(&outside_file, &bin).expect("symlink");
        let sbom_file = bundle_dir.join(sbom_path(target));
        std::fs::create_dir_all(sbom_file.parent().expect("parent")).expect("sbom dir");
        std::fs::write(sbom_file, sbom).expect("sbom");
        assert_eq!(
            install(&root, &bundle_dir, &signed, &key, target, 1)
                .expect_err("symlink")
                .code(),
            "DIST_UNSAFE_PATH"
        );
        assert!(status(&root).expect("status").is_none());
    }

    // Missing target in manifest fails before touching the bundle. Pick a
    // target that differs from the host (on Windows the host *is* Windows).
    let other_target = if target.os == Os::Windows {
        Target::new(Os::Linux, Arch::X86_64)
    } else {
        Target::new(Os::Windows, Arch::X86_64)
    };
    assert_eq!(
        install(&root, &bundle.dir, &signed, &key, other_target, 1)
            .expect_err("no target payload")
            .code(),
        "DIST_MANIFEST_INVALID"
    );
}

#[test]
fn interrupted_updates_recover_without_losing_installation() {
    let root = temp_dir("recover-root");
    let target = host();
    let binary = b"stable binary v1";
    let sbom = b"stable sbom v1";
    let bundle = Bundle::new("recover-bundle", target, binary, sbom);
    bundle.write_default();
    let publisher = signer(31);
    let key = publisher.verifying_key();
    let manifest = manifest_for("1.0.0", 1, Channel::Stable, target, binary, sbom);
    let signed = publisher.sign(&manifest).expect("sign");
    install(&root, &bundle.dir, &signed, &key, target, 100).expect("install");

    // Interrupted staging: partial staging directory is discarded.
    std::fs::create_dir_all(root.join("staging/bin")).expect("staging");
    std::fs::write(root.join("staging/bin/partial"), b"partial").expect("partial");
    let recovery = recover(&root).expect("recover staging");
    assert!(recovery.discarded_staging);
    assert!(!recovery.restored_backup);
    assert!(!root.join("staging").exists());
    assert!(verify_installation(&root).is_ok());

    // Crash between moving current to backup and activating staging: backup is
    // restored.
    std::fs::rename(root.join("current"), root.join("backup")).expect("simulate crash");
    assert!(!root.join("current").exists());
    let recovery = recover(&root).expect("recover backup");
    assert!(recovery.restored_backup);
    assert!(!root.join("backup").exists());
    assert!(verify_installation(&root).is_ok());

    // Crash after activating new current but before deleting backup: redundant
    // backup is removed and current stays.
    std::fs::create_dir_all(root.join("backup")).expect("backup dir");
    std::fs::write(root.join("backup/old"), b"old").expect("old backup");
    let recovery = recover(&root).expect("recover redundant");
    assert!(recovery.removed_backup);
    assert!(!root.join("backup").exists());
    assert!(verify_installation(&root).is_ok());

    // Stale temporary files are cleaned.
    std::fs::write(root.join(".state.json.tmp"), b"partial state").expect("state tmp");
    let recovery = recover(&root).expect("recover tmp");
    assert!(!recovery.discarded_staging);
    assert!(!root.join(".state.json.tmp").exists());

    // A fresh upgrade still works after recovery.
    let binary_v2 = b"stable binary v2";
    let bundle_v2 = Bundle::new("recover-bundle-v2", target, binary_v2, sbom);
    bundle_v2.write_default();
    let manifest_v2 = manifest_for("1.1.0", 2, Channel::Stable, target, binary_v2, sbom);
    let signed_v2 = publisher.sign(&manifest_v2).expect("sign v2");
    let outcome = install(&root, &bundle_v2.dir, &signed_v2, &key, target, 200).expect("upgrade");
    assert_eq!(outcome.file_count, 2);
    assert_eq!(
        verify_installation(&root).expect("verify v2"),
        outcome.receipt
    );
    assert_eq!(
        std::fs::read(root.join("current").join(binary_path(target))).expect("v2 binary"),
        binary_v2
    );
}

#[test]
fn cli_verifies_and_reports_status() {
    let root = temp_dir("cli-root");
    let target = host();
    let binary = b"cli binary";
    let sbom = b"cli sbom";
    let bundle = Bundle::new("cli-bundle", target, binary, sbom);
    bundle.write_default();
    let publisher = signer(41);
    let key_hex = hex_encode(&publisher.verifying_key());
    let manifest = manifest_for("1.0.0", 1, Channel::Stable, target, binary, sbom);
    let signed = publisher.sign(&manifest).expect("sign");
    let manifest_file = bundle.dir.join("manifest.json");
    std::fs::write(&manifest_file, signed.to_json().expect("json")).expect("write manifest");

    let bin = env!("CARGO_BIN_EXE_atto-dist");
    let verify = std::process::Command::new(bin)
        .args([
            "verify-manifest",
            manifest_file.to_str().expect("path"),
            &key_hex,
        ])
        .output()
        .expect("run cli");
    assert!(verify.status.success(), "{:?}", verify);
    let digest = String::from_utf8_lossy(&verify.stdout);
    assert_eq!(digest.trim(), manifest_digest(&manifest).expect("digest"));

    let install_output = std::process::Command::new(bin)
        .args([
            "install",
            bundle.dir.to_str().expect("bundle"),
            root.to_str().expect("root"),
            manifest_file.to_str().expect("manifest"),
            &key_hex,
            &target.to_string(),
            "1234",
        ])
        .output()
        .expect("run install");
    assert!(install_output.status.success(), "{:?}", install_output);
    let receipt_json = String::from_utf8_lossy(&install_output.stdout);
    assert!(receipt_json.contains("\"sequence\":1"));

    let verify_install = std::process::Command::new(bin)
        .args(["verify", root.to_str().expect("root")])
        .output()
        .expect("run verify");
    assert!(verify_install.status.success());
    assert!(String::from_utf8_lossy(&verify_install.stdout).contains("verified 2 files"));

    let status_output = std::process::Command::new(bin)
        .args(["status", root.to_str().expect("root")])
        .output()
        .expect("run status");
    assert!(status_output.status.success());
    assert!(String::from_utf8_lossy(&status_output.stdout).contains("\"version\":\"1.0.0\""));

    let bad = std::process::Command::new(bin)
        .args([
            "verify-manifest",
            manifest_file.to_str().expect("path"),
            &"0".repeat(64),
        ])
        .output()
        .expect("run bad");
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("DIST_KEY_MISMATCH"));

    let uninstall_output = std::process::Command::new(bin)
        .args(["uninstall", root.to_str().expect("root")])
        .output()
        .expect("run uninstall");
    assert!(uninstall_output.status.success());
    assert!(String::from_utf8_lossy(&uninstall_output.stdout).contains("uninstalled 1.0.0"));
    let status_after = std::process::Command::new(bin)
        .args(["status", root.to_str().expect("root")])
        .output()
        .expect("run status after");
    assert!(status_after.status.success());
    assert_eq!(String::from_utf8_lossy(&status_after.stdout).trim(), "none");

    // Missing arguments fail cleanly without panicking.
    let missing = std::process::Command::new(bin)
        .arg("install")
        .output()
        .expect("run missing");
    assert!(!missing.status.success());
    let unknown = std::process::Command::new(bin)
        .arg("nope")
        .output()
        .expect("run unknown");
    assert!(!unknown.status.success());
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

// Keep Path import used on all platforms for helper signatures.
#[allow(dead_code)]
fn _unused(_: &Path) {}
