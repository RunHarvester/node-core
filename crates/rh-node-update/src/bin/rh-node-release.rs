//! Release signing tool (the release steps are in the packaging docs of node-desktop).
//!
//!   rh-node-release keygen <private-key-file>
//!   rh-node-release sign <manifest.json> [--key-file <path>]      (otherwise env RH_NODE_RELEASE_KEY)
//!   rh-node-release verify <manifest.json> [--sig <path>] [--public-key <base64>]
//!
//! The private key is only ever written by `keygen` to the chosen file; no command prints it.

use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

use rh_node_update::{
    download::SIGNATURE_SUFFIX,
    embedded_release_key,
    manifest::parse_public_key,
    release::{keygen, parse_private_key, sign_manifest, verify},
};

const KEY_VARIABLE: &str = "RH_NODE_RELEASE_KEY";
const USAGE: &str = "usage:
  rh-node-release keygen <private-key-file>
  rh-node-release sign <manifest.json> [--key-file <path>]   (otherwise env RH_NODE_RELEASE_KEY)
  rh-node-release verify <manifest.json> [--sig <path>] [--public-key <base64>]";

type CliResult = Result<(), String>;

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();

    match execute(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn execute(args: &[OsString]) -> CliResult {
    let command = args.first().and_then(|a| a.to_str()).ok_or(USAGE)?;
    let path = args.get(1).map(PathBuf::from).ok_or(USAGE)?;
    let option = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .map(PathBuf::from)
    };

    match command {
        "keygen" => {
            let public = keygen(&path).map_err(|e| format!("{}: {e}", path.display()))?;

            println!(
                "Private key written to {} (keep it offline, never in a repository or CI, then delete this file).",
                path.display()
            );
            println!("Public key for RELEASE_PUBLIC_KEY in crates/rh-node-update/src/manifest.rs:\n{public}");
            Ok(())
        }
        "sign" => sign(&path, option("--key-file")),
        "verify" => {
            let signature_path = option("--sig").unwrap_or_else(|| signature_path(&path));
            let key = match option("--public-key") {
                Some(text) => parse_public_key(&text.to_string_lossy()).map_err(|e| e.to_string())?,
                None => embedded_release_key(),
            };
            let manifest = verify(&read(&path)?, &String::from_utf8_lossy(&read(&signature_path)?), &key)
                .map_err(|e| e.to_string())?;

            println!(
                "OK: signature valid; latest {}, min_supported {}, rollout {} %",
                manifest.latest, manifest.min_supported, manifest.rollout_percent
            );
            Ok(())
        }
        _ => Err(USAGE.to_owned()),
    }
}

fn sign(manifest_path: &Path, key_file: Option<PathBuf>) -> CliResult {
    let key_text = match key_file {
        Some(file) => String::from_utf8(read(&file)?).map_err(|_| "the key file is not text".to_owned())?,
        None => std::env::var(KEY_VARIABLE).map_err(|_| format!("pass --key-file or set {KEY_VARIABLE}"))?,
    };
    // Errors never echo the key text.
    let key = parse_private_key(&key_text).map_err(|_| "the private key is not a base64 ed25519 seed".to_owned())?;
    let signature = sign_manifest(&read(manifest_path)?, &key).map_err(|e| e.to_string())?;
    let output = signature_path(manifest_path);

    fs::write(&output, format!("{signature}\n")).map_err(|e| format!("{}: {e}", output.display()))?;
    println!("Wrote {}", output.display());
    Ok(())
}

fn signature_path(manifest_path: &Path) -> PathBuf {
    let mut name = manifest_path.as_os_str().to_owned();

    name.push(SIGNATURE_SUFFIX);
    PathBuf::from(name)
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("{}: {e}", path.display()))
}
