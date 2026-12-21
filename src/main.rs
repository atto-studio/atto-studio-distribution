//! `atto-dist` command line front end for the distribution crate.
//!
//! Signing keys are supplied externally and never read from this repository.

use std::path::PathBuf;
use std::process::ExitCode;

use atto_studio_distribution::{
    install, parse_verifying_key, recover, status, uninstall, verify_installation, Arch, Os,
    SignedManifest, Target,
};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(message) => {
            println!("{message}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::from(1)
        }
    }
}

fn run(args: &[String]) -> Result<String, String> {
    let command = args.first().map(String::as_str).unwrap_or("");
    match command {
        "verify-manifest" => {
            let manifest_path = args
                .get(1)
                .ok_or("usage: verify-manifest <file> <key-hex>")?;
            let key_hex = args
                .get(2)
                .ok_or("usage: verify-manifest <file> <key-hex>")?;
            let key = parse_verifying_key(key_hex).map_err(|e| e.to_string())?;
            let text = std::fs::read_to_string(manifest_path)
                .map_err(|_| "cannot read manifest".to_owned())?;
            let signed = SignedManifest::from_json(&text).map_err(|e| e.to_string())?;
            signed.verify(&key).map_err(|e| e.to_string())?;
            atto_studio_distribution::manifest_digest(&signed.manifest).map_err(|e| e.to_string())
        }
        "install" => {
            let bundle = args
                .get(1)
                .ok_or("usage: install <bundle> <root> <manifest> <key-hex> [os-arch] [at-ms]")?;
            let root = args
                .get(2)
                .ok_or("usage: install <bundle> <root> <manifest> <key-hex>")?;
            let manifest_path = args
                .get(3)
                .ok_or("usage: install <bundle> <root> <manifest> <key-hex>")?;
            let key_hex = args
                .get(4)
                .ok_or("usage: install <bundle> <root> <manifest> <key-hex>")?;
            let key = parse_verifying_key(key_hex).map_err(|e| e.to_string())?;
            let text = std::fs::read_to_string(manifest_path)
                .map_err(|_| "cannot read manifest".to_owned())?;
            let signed = SignedManifest::from_json(&text).map_err(|e| e.to_string())?;
            let target = match args.get(5) {
                Some(value) => parse_target(value)?,
                None => Target::host(),
            };
            let at = match args.get(6) {
                Some(value) => value
                    .parse::<u64>()
                    .map_err(|_| "invalid timestamp".to_owned())?,
                None => 0,
            };
            let outcome = install(
                &PathBuf::from(root),
                &PathBuf::from(bundle),
                &signed,
                &key,
                target,
                at,
            )
            .map_err(|e| e.to_string())?;
            serde_json::to_string(&outcome.receipt).map_err(|_| "serialization failed".to_owned())
        }
        "status" => {
            let root = args.get(1).ok_or("usage: status <root>")?;
            match status(&PathBuf::from(root)).map_err(|e| e.to_string())? {
                Some(receipt) => {
                    serde_json::to_string(&receipt).map_err(|_| "serialization failed".to_owned())
                }
                None => Ok("none".to_owned()),
            }
        }
        "verify" => {
            let root = args.get(1).ok_or("usage: verify <root>")?;
            let receipt = verify_installation(&PathBuf::from(root)).map_err(|e| e.to_string())?;
            Ok(format!(
                "verified {} files at revision {}",
                receipt.files.len(),
                receipt.sequence
            ))
        }
        "recover" => {
            let root = args.get(1).ok_or("usage: recover <root>")?;
            let outcome = recover(&PathBuf::from(root)).map_err(|e| e.to_string())?;
            Ok(format!(
                "discarded_staging={} restored_backup={} removed_backup={}",
                outcome.discarded_staging, outcome.restored_backup, outcome.removed_backup
            ))
        }
        "uninstall" => {
            let root = args.get(1).ok_or("usage: uninstall <root>")?;
            let receipt = uninstall(&PathBuf::from(root)).map_err(|e| e.to_string())?;
            Ok(format!("uninstalled {}", receipt.version))
        }
        _ => Err(
            "usage: atto-dist <verify-manifest|install|status|verify|recover|uninstall>".to_owned(),
        ),
    }
}

fn parse_target(value: &str) -> Result<Target, String> {
    let (os, arch) = value.split_once('-').ok_or("target must be os-arch")?;
    let os = match os {
        "macos" => Os::Macos,
        "linux" => Os::Linux,
        "windows" => Os::Windows,
        _ => return Err("unsupported os".to_owned()),
    };
    let arch = match arch {
        "arm64" => Arch::Arm64,
        "x86_64" => Arch::X86_64,
        _ => return Err("unsupported arch".to_owned()),
    };
    Ok(Target::new(os, arch))
}
