//! Packaging, signed release manifests and rollback-safe local updates for
//! [Atto Studio](https://github.com/atto-studio).
//!
//! * Release manifests are validated strictly (schema, strict semver, target
//!   matrix entries, safe relative artifact paths, SHA-256 digests, size
//!   bounds) and signed with Ed25519. Signing keys are supplied by the caller
//!   and are never embedded in or read from source control.
//! * Artifact bytes are verified against both the declared size and SHA-256
//!   digest before anything is staged, and only regular non-symlink files
//!   inside the bundle directory are accepted.
//! * Installation stages files under `root/staging`, swaps atomically with a
//!   backup, writes a deterministic installation receipt and state record, and
//!   rolls back on failure. [`recover`] repairs interrupted staging/swap states.
//! * Rollback protection refuses installing an older sequence or version and
//!   refuses replacing an immutable release with different content under the
//!   same version/sequence.
//!
//! The package model covers `macos`, `linux` and `windows` on `arm64` and
//! `x86_64`, and [`ReleaseManifest::validate_full_matrix`] checks coverage.
//! Actual execution on non-host platforms is not performed by tests and is
//! reported as NOT_EXECUTED in the repository README.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use ed25519_dalek::{Signature, Signer as _, SigningKey, Verifier as _, VerifyingKey};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Manifest schema version understood by this build.
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;
/// State/receipt schema version.
pub const STATE_SCHEMA_VERSION: u32 = 1;
/// Maximum artifacts in one manifest.
pub const MAX_ARTIFACTS: usize = 64;
/// Maximum declared size of one artifact (64 MiB).
pub const MAX_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum manifest JSON size.
pub const MAX_MANIFEST_BYTES: usize = 256 * 1024;
/// Maximum bundle path length.
pub const MAX_PATH_LEN: usize = 128;

/// Structured distribution errors; messages never contain artifact bytes or
/// key material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DistError {
    /// Invalid caller input.
    InvalidInput {
        /// Field name.
        field: &'static str,
    },
    /// Malformed version string.
    InvalidVersion,
    /// Manifest failed validation.
    ManifestInvalid {
        /// Stable reason label.
        reason: &'static str,
    },
    /// The signing key id does not match the trusted key.
    KeyMismatch,
    /// The manifest or artifact signature did not verify.
    SignatureInvalid,
    /// An artifact declared by the manifest is missing from the bundle.
    ArtifactMissing,
    /// Artifact path was unsafe (absolute, traversal, non-portable).
    UnsafePath,
    /// Artifact byte length differed from the manifest.
    SizeMismatch,
    /// Artifact SHA-256 digest differed from the manifest.
    ChecksumMismatch,
    /// Installing would roll back to an older release.
    RollbackBlocked {
        /// Currently installed version.
        installed: Version,
        /// Offered version.
        offered: Version,
    },
    /// Same version/sequence but different manifest content.
    ManifestConflict,
    /// A bounded resource limit was exceeded.
    LimitExceeded {
        /// Limit value.
        limit: usize,
    },
    /// There is no installation to act on.
    NotInstalled,
    /// On-disk state or receipt was invalid.
    ReceiptInvalid {
        /// Stable reason label.
        reason: &'static str,
    },
    /// Existing install directory state is unsafe or malformed.
    InvalidState {
        /// Stable reason label.
        reason: &'static str,
    },
    /// Filesystem failure.
    Io {
        /// Stable operation label.
        operation: &'static str,
    },
}

impl DistError {
    /// Stable machine-readable code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidInput { .. } => "DIST_INVALID_INPUT",
            Self::InvalidVersion => "DIST_INVALID_VERSION",
            Self::ManifestInvalid { .. } => "DIST_MANIFEST_INVALID",
            Self::KeyMismatch => "DIST_KEY_MISMATCH",
            Self::SignatureInvalid => "DIST_SIGNATURE_INVALID",
            Self::ArtifactMissing => "DIST_ARTIFACT_MISSING",
            Self::UnsafePath => "DIST_UNSAFE_PATH",
            Self::SizeMismatch => "DIST_SIZE_MISMATCH",
            Self::ChecksumMismatch => "DIST_CHECKSUM_MISMATCH",
            Self::RollbackBlocked { .. } => "DIST_ROLLBACK_BLOCKED",
            Self::ManifestConflict => "DIST_MANIFEST_CONFLICT",
            Self::LimitExceeded { .. } => "DIST_LIMIT_EXCEEDED",
            Self::NotInstalled => "DIST_NOT_INSTALLED",
            Self::ReceiptInvalid { .. } => "DIST_RECEIPT_INVALID",
            Self::InvalidState { .. } => "DIST_INVALID_STATE",
            Self::Io { .. } => "DIST_IO",
        }
    }
}

impl fmt::Display for DistError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidInput { field } => write!(f, "{}: invalid field {field}", self.code()),
            Self::ManifestInvalid { reason } => write!(f, "{}: {reason}", self.code()),
            Self::RollbackBlocked { installed, offered } => write!(
                f,
                "{}: installed {installed}, offered {offered}",
                self.code()
            ),
            Self::LimitExceeded { limit } => write!(f, "{}: limit {limit}", self.code()),
            Self::InvalidState { reason } | Self::ReceiptInvalid { reason } => {
                write!(f, "{}: {reason}", self.code())
            }
            Self::InvalidVersion => f.write_str("DIST_INVALID_VERSION: malformed version"),
            Self::KeyMismatch => f.write_str("DIST_KEY_MISMATCH: signing key mismatch"),
            Self::SignatureInvalid => {
                f.write_str("DIST_SIGNATURE_INVALID: signature did not verify")
            }
            Self::ArtifactMissing => {
                f.write_str("DIST_ARTIFACT_MISSING: artifact missing from bundle")
            }
            Self::UnsafePath => f.write_str("DIST_UNSAFE_PATH: disallowed artifact path"),
            Self::SizeMismatch => f.write_str("DIST_SIZE_MISMATCH: artifact size mismatch"),
            Self::ChecksumMismatch => f.write_str("DIST_CHECKSUM_MISMATCH: checksum mismatch"),
            Self::ManifestConflict => {
                f.write_str("DIST_MANIFEST_CONFLICT: release content changed")
            }
            Self::NotInstalled => f.write_str("DIST_NOT_INSTALLED: nothing installed"),
            Self::Io { .. } => f.write_str("DIST_IO: filesystem failure"),
        }
    }
}

impl std::error::Error for DistError {}

/// Strict semantic version `major.minor.patch`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    /// Major.
    pub major: u32,
    /// Minor.
    pub minor: u32,
    /// Patch.
    pub patch: u32,
}

impl Version {
    /// Construct a version.
    #[must_use]
    pub const fn new(major: u32, minor: u32, patch: u32) -> Self {
        Self {
            major,
            minor,
            patch,
        }
    }

    /// Parse a strict `major.minor.patch`.
    ///
    /// # Errors
    ///
    /// Returns [`DistError::InvalidVersion`] on malformed input.
    pub fn parse(input: &str) -> Result<Self, DistError> {
        let mut parts = input.split('.');
        let major = parse_part(parts.next())?;
        let minor = parse_part(parts.next())?;
        let patch = parse_part(parts.next())?;
        if parts.next().is_some() {
            return Err(DistError::InvalidVersion);
        }
        Ok(Self {
            major,
            minor,
            patch,
        })
    }
}

fn parse_part(part: Option<&str>) -> Result<u32, DistError> {
    let part = part.ok_or(DistError::InvalidVersion)?;
    if part.is_empty()
        || (part.len() > 1 && part.starts_with('0'))
        || !part.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(DistError::InvalidVersion);
    }
    part.parse::<u32>().map_err(|_| DistError::InvalidVersion)
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

impl FromStr for Version {
    type Err = DistError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for Version {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Version {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(D::Error::custom)
    }
}

/// Supported operating systems.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Os {
    /// macOS.
    Macos,
    /// Linux.
    Linux,
    /// Windows.
    Windows,
}

/// Supported CPU architectures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Arch {
    /// 64-bit ARM.
    Arm64,
    /// 64-bit x86.
    X86_64,
}

impl fmt::Display for Os {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Macos => "macos",
            Self::Linux => "linux",
            Self::Windows => "windows",
        })
    }
}

impl fmt::Display for Arch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Arm64 => "arm64",
            Self::X86_64 => "x86_64",
        })
    }
}

/// Release target (OS and architecture).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    /// Operating system.
    pub os: Os,
    /// CPU architecture.
    pub arch: Arch,
}

impl Target {
    /// Construct a target.
    #[must_use]
    pub const fn new(os: Os, arch: Arch) -> Self {
        Self { os, arch }
    }

    /// Host platform compiled into this build.
    #[must_use]
    pub const fn host() -> Self {
        #[cfg(target_os = "macos")]
        let os = Os::Macos;
        #[cfg(target_os = "linux")]
        let os = Os::Linux;
        #[cfg(target_os = "windows")]
        let os = Os::Windows;
        #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
        let os = Os::Linux;
        #[cfg(target_arch = "aarch64")]
        let arch = Arch::Arm64;
        #[cfg(not(target_arch = "aarch64"))]
        let arch = Arch::X86_64;
        Self { os, arch }
    }

    /// The six supported targets.
    #[must_use]
    pub const fn matrix() -> [Self; 6] {
        [
            Self::new(Os::Macos, Arch::Arm64),
            Self::new(Os::Macos, Arch::X86_64),
            Self::new(Os::Linux, Arch::Arm64),
            Self::new(Os::Linux, Arch::X86_64),
            Self::new(Os::Windows, Arch::Arm64),
            Self::new(Os::Windows, Arch::X86_64),
        ]
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.os, self.arch)
    }
}

/// Release channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    /// Stable release.
    Stable,
    /// Pre-release channel.
    Beta,
}

/// What an artifact contains.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    /// Executable or app payload.
    Binary,
    /// Compressed archive.
    Archive,
    /// Software bill of materials.
    Sbom,
}

/// One artifact entry in a release manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    /// Target platform.
    pub target: Target,
    /// Artifact role.
    pub kind: ArtifactKind,
    /// Relative path inside the bundle and install tree.
    pub path: String,
    /// Exact byte size.
    pub size: u64,
    /// Lowercase hex SHA-256 digest.
    pub sha256: String,
}

/// Signed release manifest body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseManifest {
    /// Schema version (must be 1).
    pub schema_version: u32,
    /// Release version.
    pub version: Version,
    /// Monotonic release sequence used for rollback protection.
    pub sequence: u64,
    /// Release channel.
    pub channel: Channel,
    /// Artifacts covered by the signature.
    pub artifacts: Vec<Artifact>,
}

/// Ed25519-signed release manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedManifest {
    /// Derived id of the signing key.
    pub key_id: String,
    /// Manifest body.
    pub manifest: ReleaseManifest,
    /// Hex-encoded Ed25519 signature over the canonical manifest digest.
    pub signature: String,
}

/// Software bill of materials summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SbomDocument {
    /// SPDX version label.
    pub spdx_version: String,
    /// Document name.
    pub name: String,
    /// Included packages.
    pub packages: Vec<SbomPackage>,
}

/// One package entry in an SBOM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SbomPackage {
    /// Package name.
    pub name: String,
    /// Package version.
    pub version: String,
    /// License identifier, when known.
    pub license: Option<String>,
}

/// Build a minimal SPDX-shaped SBOM document.
///
/// # Errors
///
/// Returns [`DistError::InvalidInput`] for empty/overlong names or versions.
pub fn build_sbom(name: &str, packages: &[SbomPackage]) -> Result<SbomDocument, DistError> {
    if name.is_empty() || name.len() > 128 || packages.len() > 256 {
        return Err(DistError::InvalidInput { field: "sbom" });
    }
    for package in packages {
        if package.name.is_empty()
            || package.name.len() > 128
            || package.version.is_empty()
            || package.version.len() > 64
        {
            return Err(DistError::InvalidInput {
                field: "sbom_package",
            });
        }
    }
    Ok(SbomDocument {
        spdx_version: "SPDX-2.3".to_owned(),
        name: name.to_owned(),
        packages: packages.to_vec(),
    })
}

/// Validate a relative portable artifact path.
///
/// # Errors
///
/// Returns [`DistError::UnsafePath`] for absolute, traversing, non-ASCII or
/// over-long paths.
pub fn validate_artifact_path(path: &str) -> Result<(), DistError> {
    if path.is_empty() || path.len() > MAX_PATH_LEN || !path.is_ascii() {
        return Err(DistError::UnsafePath);
    }
    if path.starts_with('/') || path.contains('\\') || path.contains(':') || path.contains('\0') {
        return Err(DistError::UnsafePath);
    }
    for part in path.split('/') {
        if part.is_empty()
            || part == "."
            || part == ".."
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(DistError::UnsafePath);
        }
    }
    Ok(())
}

impl ReleaseManifest {
    /// Validate schema, version, bounds, paths, digests and SBOM/binary
    /// coverage.
    ///
    /// # Errors
    ///
    /// Returns [`DistError::ManifestInvalid`] with a stable reason.
    pub fn validate(&self) -> Result<(), DistError> {
        if self.schema_version != MANIFEST_SCHEMA_VERSION {
            return Err(DistError::ManifestInvalid {
                reason: "unsupported schema version",
            });
        }
        if self.sequence == 0 {
            return Err(DistError::ManifestInvalid {
                reason: "sequence must be positive",
            });
        }
        if self.artifacts.is_empty() {
            return Err(DistError::ManifestInvalid {
                reason: "manifest has no artifacts",
            });
        }
        if self.artifacts.len() > MAX_ARTIFACTS {
            return Err(DistError::LimitExceeded {
                limit: MAX_ARTIFACTS,
            });
        }
        let mut seen = BTreeSet::new();
        let mut has_sbom = false;
        let mut targets_with_payload = BTreeSet::new();
        for artifact in &self.artifacts {
            validate_artifact_path(&artifact.path)?;
            if artifact.size > MAX_ARTIFACT_BYTES {
                return Err(DistError::LimitExceeded {
                    limit: usize::try_from(MAX_ARTIFACT_BYTES).unwrap_or(usize::MAX),
                });
            }
            if !is_lower_hex_64(&artifact.sha256) {
                return Err(DistError::ManifestInvalid {
                    reason: "invalid artifact digest",
                });
            }
            if !seen.insert((artifact.target, artifact.path.as_str())) {
                return Err(DistError::ManifestInvalid {
                    reason: "duplicate artifact path for target",
                });
            }
            match artifact.kind {
                ArtifactKind::Sbom => has_sbom = true,
                ArtifactKind::Binary | ArtifactKind::Archive => {
                    targets_with_payload.insert(artifact.target);
                }
            }
        }
        if !has_sbom {
            return Err(DistError::ManifestInvalid {
                reason: "manifest requires an SBOM artifact",
            });
        }
        for artifact in &self.artifacts {
            if !targets_with_payload.contains(&artifact.target) {
                return Err(DistError::ManifestInvalid {
                    reason: "target has no installable payload",
                });
            }
        }
        Ok(())
    }

    /// Validate that the manifest covers all six supported OS/architecture
    /// targets with both a payload and an SBOM.
    ///
    /// # Errors
    ///
    /// Returns manifest validation errors or [`DistError::ManifestInvalid`]
    /// when the matrix is incomplete.
    pub fn validate_full_matrix(&self) -> Result<(), DistError> {
        self.validate()?;
        for target in Target::matrix() {
            let payload = self.artifacts.iter().any(|artifact| {
                artifact.target == target
                    && matches!(artifact.kind, ArtifactKind::Binary | ArtifactKind::Archive)
            });
            let sbom = self
                .artifacts
                .iter()
                .any(|artifact| artifact.target == target && artifact.kind == ArtifactKind::Sbom);
            if !payload || !sbom {
                return Err(DistError::ManifestInvalid {
                    reason: "release matrix is incomplete",
                });
            }
        }
        Ok(())
    }

    /// Artifacts selected for one target.
    #[must_use]
    pub fn artifacts_for(&self, target: Target) -> Vec<&Artifact> {
        self.artifacts
            .iter()
            .filter(|artifact| artifact.target == target)
            .collect()
    }
}

fn is_lower_hex_64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_hex(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn hex_decode_32(input: &str) -> Result<[u8; 32], DistError> {
    let bytes = hex_decode(input)?;
    let array: [u8; 32] = bytes
        .try_into()
        .map_err(|_| DistError::InvalidInput { field: "hex32" })?;
    Ok(array)
}

fn hex_decode(input: &str) -> Result<Vec<u8>, DistError> {
    if input.len() > 1024 || input.len() % 2 != 0 || !is_hex(input) {
        return Err(DistError::InvalidInput { field: "hex" });
    }
    let mut out = Vec::with_capacity(input.len() / 2);
    for pair in input.as_bytes().chunks(2) {
        let hi = hex_nibble(pair[0]).ok_or(DistError::InvalidInput { field: "hex" })?;
        let lo = hex_nibble(pair[1]).ok_or(DistError::InvalidInput { field: "hex" })?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => out.push_str(&number.to_string()),
        Value::String(text) => match serde_json::to_string(text) {
            Ok(encoded) => out.push_str(&encoded),
            Err(_) => out.push_str("\"\""),
        },
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for (index, key) in keys.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                if let Ok(encoded) = serde_json::to_string(key) {
                    out.push_str(&encoded);
                }
                out.push(':');
                if let Some(item) = map.get(key) {
                    write_canonical(item, out);
                }
            }
            out.push('}');
        }
    }
}

fn manifest_bytes(manifest: &ReleaseManifest) -> Result<Vec<u8>, DistError> {
    manifest.validate()?;
    let value = serde_json::to_value(manifest).map_err(|_| DistError::ManifestInvalid {
        reason: "manifest is not serializable",
    })?;
    Ok(canonical_json(&value).into_bytes())
}

/// SHA-256 of the canonical manifest body, lowercase hex.
///
/// # Errors
///
/// Returns manifest validation or serialization errors.
pub fn manifest_digest(manifest: &ReleaseManifest) -> Result<String, DistError> {
    Ok(hex_encode(&Sha256::digest(manifest_bytes(manifest)?)))
}

fn signing_message(manifest_sha256_hex: &str) -> Vec<u8> {
    format!("atto-dist-manifest-v1\n{manifest_sha256_hex}").into_bytes()
}

/// Derive the public key id from an Ed25519 verifying key.
#[must_use]
pub fn key_id_from_verifying_key(key: &[u8; 32]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"atto-dist-key-v1:");
    hasher.update(key);
    hex_encode(&hasher.finalize())
}

/// Release manifest signer. The seed is supplied by the caller and never
/// logged or serialized by this type.
pub struct Signer {
    key: SigningKey,
}

impl fmt::Debug for Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Signer")
            .field("key_id", &self.key_id())
            .finish_non_exhaustive()
    }
}

impl Signer {
    /// Create a signer from a 32-byte seed.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            key: SigningKey::from_bytes(seed),
        }
    }

    /// Load a signer from a hex seed string supplied externally (for example
    /// an environment variable or secret file, never source control).
    ///
    /// # Errors
    ///
    /// Returns [`DistError::InvalidInput`] for malformed seeds.
    pub fn from_seed_hex(seed_hex: &str) -> Result<Self, DistError> {
        let seed = hex_decode_32(seed_hex.trim())?;
        if seed.iter().all(|&byte| byte == 0) {
            return Err(DistError::InvalidInput {
                field: "signing_seed",
            });
        }
        Ok(Self::from_seed(&seed))
    }

    /// Public verifying key.
    #[must_use]
    pub fn verifying_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// Derived public key id.
    #[must_use]
    pub fn key_id(&self) -> String {
        key_id_from_verifying_key(&self.verifying_key())
    }

    /// Validate and sign a manifest.
    ///
    /// # Errors
    ///
    /// Returns manifest validation errors.
    pub fn sign(&self, manifest: &ReleaseManifest) -> Result<SignedManifest, DistError> {
        let digest = manifest_digest(manifest)?;
        let signature = self.key.sign(&signing_message(&digest)).to_bytes();
        Ok(SignedManifest {
            key_id: self.key_id(),
            manifest: manifest.clone(),
            signature: hex_encode(&signature),
        })
    }
}

impl SignedManifest {
    /// Verify the key id, manifest validity and Ed25519 signature against a
    /// trusted verifying key.
    ///
    /// # Errors
    ///
    /// Returns key mismatch, signature or manifest validation errors.
    pub fn verify(&self, trusted_key: &[u8; 32]) -> Result<(), DistError> {
        self.manifest.validate()?;
        let expected_key_id = key_id_from_verifying_key(trusted_key);
        if !constant_time_eq(self.key_id.as_bytes(), expected_key_id.as_bytes()) {
            return Err(DistError::KeyMismatch);
        }
        let signature_bytes =
            hex_decode(&self.signature).map_err(|_| DistError::SignatureInvalid)?;
        let signature_array: [u8; 64] = signature_bytes
            .try_into()
            .map_err(|_| DistError::SignatureInvalid)?;
        let signature = Signature::from_bytes(&signature_array);
        let key = VerifyingKey::from_bytes(trusted_key).map_err(|_| DistError::SignatureInvalid)?;
        let digest = manifest_digest(&self.manifest)?;
        key.verify(&signing_message(&digest), &signature)
            .map_err(|_| DistError::SignatureInvalid)
    }

    /// Parse JSON with a size bound.
    ///
    /// # Errors
    ///
    /// Returns bounded JSON or manifest validation errors.
    pub fn from_json(text: &str) -> Result<Self, DistError> {
        if text.len() > MAX_MANIFEST_BYTES {
            return Err(DistError::LimitExceeded {
                limit: MAX_MANIFEST_BYTES,
            });
        }
        let signed: Self = serde_json::from_str(text).map_err(|_| DistError::ManifestInvalid {
            reason: "malformed signed manifest JSON",
        })?;
        signed.manifest.validate()?;
        Ok(signed)
    }

    /// Serialize pretty JSON.
    ///
    /// # Errors
    ///
    /// Returns [`DistError::ManifestInvalid`] if serialization fails.
    pub fn to_json(&self) -> Result<String, DistError> {
        serde_json::to_string_pretty(self).map_err(|_| DistError::ManifestInvalid {
            reason: "manifest serialization failed",
        })
    }
}

/// One installed file recorded in a receipt and state record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstalledFile {
    /// Relative path in the install tree.
    pub path: String,
    /// SHA-256 hex digest.
    pub sha256: String,
    /// Byte size.
    pub size: u64,
}

/// Deterministic installation receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallationReceipt {
    /// Receipt schema version.
    pub schema_version: u32,
    /// Installed release version.
    pub version: Version,
    /// Release sequence.
    pub sequence: u64,
    /// Signed manifest digest.
    pub manifest_sha256: String,
    /// Caller-supplied installation timestamp in milliseconds.
    pub installed_at_ms: u64,
    /// Target installed.
    pub target: Target,
    /// Installed files with digests.
    pub files: Vec<InstalledFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateFile {
    schema_version: u32,
    installed: Option<InstallationReceipt>,
}

/// Outcome of repairing interrupted staging or swap state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryOutcome {
    /// Whether an incomplete staging directory was discarded.
    pub discarded_staging: bool,
    /// Whether a backup from an interrupted swap was restored to current.
    pub restored_backup: bool,
    /// Whether a redundant backup was removed after a completed swap.
    pub removed_backup: bool,
}

fn path_lexists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn remove_path(path: &Path) -> Result<(), DistError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => {
            return Err(DistError::Io {
                operation: "inspect path",
            })
        }
    };
    if metadata.file_type().is_symlink() || metadata.is_file() {
        fs::remove_file(path).map_err(|_| DistError::Io {
            operation: "remove file",
        })
    } else if metadata.is_dir() {
        fs::remove_dir_all(path).map_err(|_| DistError::Io {
            operation: "remove directory",
        })
    } else {
        Err(DistError::InvalidState {
            reason: "unsupported filesystem entry",
        })
    }
}

fn ensure_real_dir(path: &Path) -> Result<(), DistError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(DistError::InvalidState {
                    reason: "expected a real directory",
                });
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => fs::create_dir_all(path)
            .map_err(|_| DistError::Io {
                operation: "create directory",
            }),
        Err(_) => Err(DistError::Io {
            operation: "inspect directory",
        }),
    }
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), DistError> {
    let parent = path.parent().ok_or(DistError::Io {
        operation: "resolve parent",
    })?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(DistError::Io {
            operation: "resolve file name",
        })?;
    let tmp = parent.join(format!(".{file_name}.tmp"));
    let _ = fs::remove_file(&tmp);
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|_| DistError::Io {
                operation: "create temporary file",
            })?;
        file.write_all(bytes).map_err(|_| DistError::Io {
            operation: "write temporary file",
        })?;
        file.sync_all().map_err(|_| DistError::Io {
            operation: "sync temporary file",
        })?;
    }
    fs::rename(&tmp, path).map_err(|_| {
        let _ = fs::remove_file(&tmp);
        DistError::Io {
            operation: "replace file atomically",
        }
    })
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>, DistError> {
    let metadata = fs::symlink_metadata(path).map_err(|_| DistError::Io {
        operation: "inspect file",
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(DistError::InvalidState {
            reason: "expected a regular file",
        });
    }
    let declared = usize::try_from(metadata.len()).unwrap_or(usize::MAX);
    if declared > limit {
        return Err(DistError::LimitExceeded { limit });
    }
    let file = File::open(path).map_err(|_| DistError::Io {
        operation: "open file",
    })?;
    let mut buffer = Vec::new();
    file.take(u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1))
        .read_to_end(&mut buffer)
        .map_err(|_| DistError::Io {
            operation: "read file",
        })?;
    if buffer.len() > limit {
        return Err(DistError::LimitExceeded { limit });
    }
    Ok(buffer)
}

/// Recover interrupted staging/swap state under `root`.
///
/// * An incomplete `staging` directory is discarded.
/// * If `current` is missing and `backup` exists, the backup is restored.
/// * If both `current` and `backup` exist, the redundant backup is removed.
/// * Leftover temporary state/receipt files are removed.
///
/// # Errors
///
/// Returns state or I/O errors for unsafe symlinked directories.
pub fn recover(root: &Path) -> Result<RecoveryOutcome, DistError> {
    ensure_real_dir(root)?;
    let staging = root.join("staging");
    let backup = root.join("backup");
    let current = root.join("current");
    let discarded_staging = path_lexists(&staging);
    if discarded_staging {
        remove_path(&staging)?;
    }
    let receipt_tmp = root.join("receipts");
    if path_lexists(&receipt_tmp) {
        let metadata = fs::symlink_metadata(&receipt_tmp).map_err(|_| DistError::Io {
            operation: "inspect receipts",
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(DistError::InvalidState {
                reason: "receipts path is not a directory",
            });
        }
        let entries = fs::read_dir(&receipt_tmp).map_err(|_| DistError::Io {
            operation: "list receipts",
        })?;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.starts_with('.') && name.ends_with(".tmp") {
                remove_path(&entry.path())?;
            }
        }
    }
    let state_tmp = root.join(".state.json.tmp");
    if path_lexists(&state_tmp) {
        remove_path(&state_tmp)?;
    }
    let mut outcome = RecoveryOutcome {
        discarded_staging,
        restored_backup: false,
        removed_backup: false,
    };
    if path_lexists(&backup) {
        let backup_meta = fs::symlink_metadata(&backup).map_err(|_| DistError::Io {
            operation: "inspect backup",
        })?;
        if backup_meta.file_type().is_symlink() || !backup_meta.is_dir() {
            return Err(DistError::InvalidState {
                reason: "backup path is disallowed",
            });
        }
        if !path_lexists(&current) {
            fs::rename(&backup, &current).map_err(|_| DistError::Io {
                operation: "restore backup",
            })?;
            outcome.restored_backup = true;
        } else {
            let current_meta = fs::symlink_metadata(&current).map_err(|_| DistError::Io {
                operation: "inspect current",
            })?;
            if current_meta.file_type().is_symlink() || !current_meta.is_dir() {
                return Err(DistError::InvalidState {
                    reason: "current path is disallowed",
                });
            }
            remove_path(&backup)?;
            outcome.removed_backup = true;
        }
    }
    Ok(outcome)
}

fn read_state(root: &Path) -> Result<Option<InstallationReceipt>, DistError> {
    let path = root.join("state.json");
    if !path_lexists(&path) {
        return Ok(None);
    }
    let bytes = read_bounded(&path, 1024 * 1024)?;
    let state: StateFile =
        serde_json::from_slice(&bytes).map_err(|_| DistError::ReceiptInvalid {
            reason: "state is not valid JSON",
        })?;
    if state.schema_version != STATE_SCHEMA_VERSION {
        return Err(DistError::ReceiptInvalid {
            reason: "unsupported state schema",
        });
    }
    match state.installed {
        Some(receipt) => {
            validate_receipt(&receipt)?;
            Ok(Some(receipt))
        }
        None => Ok(None),
    }
}

fn receipt_path(root: &Path, version: Version) -> PathBuf {
    root.join("receipts").join(format!("{version}.json"))
}

fn validate_receipt(receipt: &InstallationReceipt) -> Result<(), DistError> {
    if receipt.schema_version != STATE_SCHEMA_VERSION {
        return Err(DistError::ReceiptInvalid {
            reason: "unsupported receipt schema",
        });
    }
    if receipt.sequence == 0 || !is_lower_hex_64(&receipt.manifest_sha256) {
        return Err(DistError::ReceiptInvalid {
            reason: "invalid receipt metadata",
        });
    }
    if receipt.files.is_empty() || receipt.files.len() > MAX_ARTIFACTS {
        return Err(DistError::ReceiptInvalid {
            reason: "invalid receipt file list",
        });
    }
    let mut seen = BTreeSet::new();
    for file in &receipt.files {
        validate_artifact_path(&file.path).map_err(|_| DistError::ReceiptInvalid {
            reason: "disallowed receipt path",
        })?;
        if file.size > MAX_ARTIFACT_BYTES || !is_lower_hex_64(&file.sha256) {
            return Err(DistError::ReceiptInvalid {
                reason: "invalid receipt file entry",
            });
        }
        if !seen.insert(file.path.as_str()) {
            return Err(DistError::ReceiptInvalid {
                reason: "duplicate receipt path",
            });
        }
    }
    Ok(())
}

/// Read the current installation receipt, if any.
///
/// # Errors
///
/// Returns errors for corrupt state or receipts.
pub fn status(root: &Path) -> Result<Option<InstallationReceipt>, DistError> {
    read_state(root)
}

fn read_artifact_from_bundle(
    bundle: &Path,
    relative: &str,
    declared_size: u64,
    declared_sha: &str,
) -> Result<Vec<u8>, DistError> {
    validate_artifact_path(relative)?;
    let canonical_bundle = fs::canonicalize(bundle).map_err(|_| DistError::ArtifactMissing)?;
    let mut current = bundle.to_path_buf();
    for component in relative.split('/') {
        current.push(component);
        let metadata = fs::symlink_metadata(&current).map_err(|_| DistError::ArtifactMissing)?;
        if metadata.file_type().is_symlink() {
            return Err(DistError::UnsafePath);
        }
    }
    let canonical_file = fs::canonicalize(&current).map_err(|_| DistError::ArtifactMissing)?;
    if !canonical_file.starts_with(&canonical_bundle) {
        return Err(DistError::UnsafePath);
    }
    let limit = usize::try_from(MAX_ARTIFACT_BYTES).unwrap_or(usize::MAX);
    let bytes = read_bounded(&current, limit)?;
    let actual_size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if actual_size != declared_size {
        return Err(DistError::SizeMismatch);
    }
    let digest = hex_encode(&Sha256::digest(&bytes));
    if !constant_time_eq(digest.as_bytes(), declared_sha.as_bytes()) {
        return Err(DistError::ChecksumMismatch);
    }
    Ok(bytes)
}

/// Verify a signed manifest against a trusted verifying key and return its
/// canonical digest.
///
/// # Errors
///
/// Returns signature, key mismatch or manifest validation errors.
pub fn verify_manifest(
    signed: &SignedManifest,
    trusted_key: &[u8; 32],
) -> Result<String, DistError> {
    signed.verify(trusted_key)?;
    manifest_digest(&signed.manifest)
}

/// Outcome of a successful install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallOutcome {
    /// Installation receipt.
    pub receipt: InstallationReceipt,
    /// Number of files installed.
    pub file_count: usize,
}

/// Verify a signed manifest and artifacts, then atomically install them under
/// `root`.
///
/// `installed_at_ms` is supplied by the caller for deterministic receipts.
///
/// # Errors
///
/// Returns signature, rollback, integrity, state or I/O errors. On failure the
/// previously installed release remains in place.
pub fn install(
    root: &Path,
    bundle: &Path,
    signed: &SignedManifest,
    trusted_key: &[u8; 32],
    target: Target,
    installed_at_ms: u64,
) -> Result<InstallOutcome, DistError> {
    let manifest_sha256 = verify_manifest(signed, trusted_key)?;
    let manifest = &signed.manifest;
    let selected: Vec<&Artifact> = manifest
        .artifacts_for(target)
        .into_iter()
        .filter(|artifact| {
            matches!(
                artifact.kind,
                ArtifactKind::Binary | ArtifactKind::Archive | ArtifactKind::Sbom
            )
        })
        .collect();
    if !selected
        .iter()
        .any(|artifact| matches!(artifact.kind, ArtifactKind::Binary | ArtifactKind::Archive))
    {
        return Err(DistError::ManifestInvalid {
            reason: "target has no installable payload",
        });
    }
    if !selected
        .iter()
        .any(|artifact| artifact.kind == ArtifactKind::Sbom)
    {
        return Err(DistError::ManifestInvalid {
            reason: "target has no SBOM",
        });
    }

    recover(root)?;
    let current = root.join("current");
    let backup = root.join("backup");
    let staging = root.join("staging");
    if path_lexists(&current) {
        let metadata = fs::symlink_metadata(&current).map_err(|_| DistError::Io {
            operation: "inspect current",
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(DistError::InvalidState {
                reason: "current path is disallowed",
            });
        }
    }

    // Rollback protection against the existing installation.
    let previous = read_state(root)?;
    if let Some(installed) = &previous {
        if manifest.sequence < installed.sequence || manifest.version < installed.version {
            return Err(DistError::RollbackBlocked {
                installed: installed.version,
                offered: manifest.version,
            });
        }
        if manifest.sequence == installed.sequence && manifest.version != installed.version {
            return Err(DistError::RollbackBlocked {
                installed: installed.version,
                offered: manifest.version,
            });
        }
        if manifest.sequence == installed.sequence
            && manifest.version == installed.version
            && !constant_time_eq(
                manifest_sha256.as_bytes(),
                installed.manifest_sha256.as_bytes(),
            )
        {
            return Err(DistError::ManifestConflict);
        }
    }

    // Verify all selected artifacts before creating staging files.
    let mut payloads: Vec<(&Artifact, Vec<u8>)> = Vec::with_capacity(selected.len());
    for artifact in &selected {
        let bytes =
            read_artifact_from_bundle(bundle, &artifact.path, artifact.size, &artifact.sha256)?;
        payloads.push((artifact, bytes));
    }

    // Stage into a freshly created directory.
    if path_lexists(&staging) {
        remove_path(&staging)?;
    }
    fs::create_dir_all(&staging).map_err(|_| DistError::Io {
        operation: "create staging directory",
    })?;

    let stage_result: Result<Vec<InstalledFile>, DistError> = (|| {
        let mut files = Vec::new();
        for (artifact, bytes) in &payloads {
            let destination = staging.join(&artifact.path);
            if let Some(parent) = destination.parent() {
                fs::create_dir_all(parent).map_err(|_| DistError::Io {
                    operation: "create staging parent",
                })?;
            }
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&destination)
                .map_err(|_| DistError::Io {
                    operation: "create staged file",
                })?;
            file.write_all(bytes).map_err(|_| DistError::Io {
                operation: "write staged file",
            })?;
            file.sync_all().map_err(|_| DistError::Io {
                operation: "sync staged file",
            })?;
            files.push(InstalledFile {
                path: artifact.path.clone(),
                sha256: artifact.sha256.clone(),
                size: artifact.size,
            });
        }
        files.sort_by(|left, right| left.path.cmp(&right.path));
        Ok(files)
    })();
    let files = match stage_result {
        Ok(files) => files,
        Err(error) => {
            let _ = remove_path(&staging);
            return Err(error);
        }
    };

    // Atomic swap with rollback on failure.
    let had_current = path_lexists(&current);
    if had_current {
        fs::rename(&current, &backup).map_err(|_| DistError::Io {
            operation: "move current to backup",
        })?;
    }
    if fs::rename(&staging, &current).is_err() {
        if had_current {
            let _ = fs::rename(&backup, &current);
        }
        let _ = remove_path(&staging);
        return Err(DistError::Io {
            operation: "activate staged release",
        });
    }

    let receipt = InstallationReceipt {
        schema_version: STATE_SCHEMA_VERSION,
        version: manifest.version,
        sequence: manifest.sequence,
        manifest_sha256,
        installed_at_ms,
        target,
        files,
    };
    validate_receipt(&receipt)?;

    let finish: Result<(), DistError> = (|| {
        let receipts_dir = root.join("receipts");
        ensure_real_dir(&receipts_dir)?;
        let receipt_json =
            serde_json::to_vec_pretty(&receipt).map_err(|_| DistError::ReceiptInvalid {
                reason: "receipt serialization failed",
            })?;
        write_atomic(&receipt_path(root, receipt.version), &receipt_json)?;
        let state = StateFile {
            schema_version: STATE_SCHEMA_VERSION,
            installed: Some(receipt.clone()),
        };
        let state_json =
            serde_json::to_vec_pretty(&state).map_err(|_| DistError::ReceiptInvalid {
                reason: "state serialization failed",
            })?;
        write_atomic(&root.join("state.json"), &state_json)?;
        Ok(())
    })();
    if let Err(error) = finish {
        let _ = remove_path(&current);
        if had_current {
            let _ = fs::rename(&backup, &current);
        }
        let _ = fs::remove_file(receipt_path(root, receipt.version));
        return Err(error);
    }
    if had_current {
        let _ = remove_path(&backup);
    }
    Ok(InstallOutcome {
        file_count: receipt.files.len(),
        receipt,
    })
}

/// Verify that the installed tree matches the recorded receipt and hashes.
///
/// # Errors
///
/// Returns [`DistError::NotInstalled`], receipt errors or integrity errors.
pub fn verify_installation(root: &Path) -> Result<InstallationReceipt, DistError> {
    let receipt = read_state(root)?.ok_or(DistError::NotInstalled)?;
    validate_receipt(&receipt)?;
    let stored = read_bounded(&receipt_path(root, receipt.version), 1024 * 1024)?;
    let stored_receipt: InstallationReceipt =
        serde_json::from_slice(&stored).map_err(|_| DistError::ReceiptInvalid {
            reason: "stored receipt is not valid JSON",
        })?;
    if stored_receipt != receipt {
        return Err(DistError::ReceiptInvalid {
            reason: "stored receipt does not match state",
        });
    }
    let current = root.join("current");
    for file in &receipt.files {
        validate_artifact_path(&file.path)?;
        let path = current.join(&file.path);
        let bytes = read_bounded(
            &path,
            usize::try_from(MAX_ARTIFACT_BYTES).unwrap_or(usize::MAX),
        )?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) != file.size {
            return Err(DistError::SizeMismatch);
        }
        let digest = hex_encode(&Sha256::digest(&bytes));
        if !constant_time_eq(digest.as_bytes(), file.sha256.as_bytes()) {
            return Err(DistError::ChecksumMismatch);
        }
    }
    Ok(receipt)
}

/// Remove the installed release and state record.
///
/// # Errors
///
/// Returns [`DistError::NotInstalled`] when nothing is installed, or I/O and
/// state errors.
pub fn uninstall(root: &Path) -> Result<InstallationReceipt, DistError> {
    recover(root)?;
    let receipt = read_state(root)?.ok_or(DistError::NotInstalled)?;
    let current = root.join("current");
    if path_lexists(&current) {
        remove_path(&current)?;
    }
    let state = root.join("state.json");
    if path_lexists(&state) {
        remove_path(&state)?;
    }
    let backup = root.join("backup");
    if path_lexists(&backup) {
        remove_path(&backup)?;
    }
    let staging = root.join("staging");
    if path_lexists(&staging) {
        remove_path(&staging)?;
    }
    Ok(receipt)
}

/// Parse a hex-encoded 32-byte verifying key (for CLI/tooling use).
///
/// # Errors
///
/// Returns [`DistError::InvalidInput`] for malformed keys.
pub fn parse_verifying_key(hex: &str) -> Result<[u8; 32], DistError> {
    hex_decode_32(hex.trim())
}
