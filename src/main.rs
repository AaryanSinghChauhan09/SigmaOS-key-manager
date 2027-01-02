#![forbid(unsafe_code)]

use sigmaos_key_manager::{KeyAlgorithm, KeyManager, KeyMaterialRef, KeyRecord, KeyType};
use std::path::PathBuf;
use std::process;

fn state_path() -> PathBuf {
    dirs::state_dir()
        .map(|p| p.join("sigmaos/key-manager.json"))
        .unwrap_or_else(|| PathBuf::from("/var/lib/sigmaos/key-manager.json"))
}

fn parse_key_type(s: &str) -> Option<KeyType> {
    match s {
        "symmetric" => Some(KeyType::Symmetric),
        "asymmetric" => Some(KeyType::Asymmetric),
        "signature" => Some(KeyType::Signature),
        "kek" => Some(KeyType::Kek),
        "dek" => Some(KeyType::Dek),
        _ => None,
    }
}

fn parse_algorithm(s: &str) -> Option<KeyAlgorithm> {
    match s {
        "aes256" => Some(KeyAlgorithm::Aes256),
        "aes128" => Some(KeyAlgorithm::Aes128),
        "chacha20" => Some(KeyAlgorithm::ChaCha20Poly1305),
        "rsa2048" => Some(KeyAlgorithm::Rsa2048),
        "rsa4096" => Some(KeyAlgorithm::Rsa4096),
        "ed25519" => Some(KeyAlgorithm::Ed25519),
        "ecdsa" => Some(KeyAlgorithm::EcdsaP256),
        _ => None,
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: {} <command> [args]", args[0]);
        eprintln!("Commands:");
        eprintln!("  keys                    List all keys");
        eprintln!("  usable                  List usable keys");
        eprintln!("  add <id> <name> <type> <algo> <bits> <material-path>");
        eprintln!("  remove <id>             Remove key record");
        eprintln!("  get <id>                Show key details");
        eprintln!("  revoke <id>             Revoke key");
        eprintln!("  rotate <id>             Mark key rotated");
        eprintln!("  expire <id> <days>      Set expiry (days from now)");
        eprintln!("  pending-rotation <days> List keys needing rotation");
        eprintln!("  stats                   Show statistics");
        eprintln!("  path                    Show state path");
        process::exit(1);
    }

    let mut mgr = KeyManager::new(state_path())?;

    match args[1].as_str() {
        "keys" => {
            for k in mgr.list_keys() {
                println!(
                    "{} [{}] {:?} {}bit state={:?} usable={}",
                    k.id,
                    k.name,
                    k.algorithm,
                    k.size_bits,
                    k.state,
                    k.is_usable()
                );
            }
        }
        "usable" => {
            for k in mgr.usable_keys() {
                println!("{} {} {}bit", k.id, k.name, k.size_bits);
            }
        }
        "add" => {
            if args.len() < 8 {
                eprintln!(
                    "Usage: {} add <id> <name> <type> <algo> <bits> <material-path>",
                    args[0]
                );
                process::exit(1);
            }
            let key_type = parse_key_type(&args[4]).unwrap_or(KeyType::Symmetric);
            let algorithm = parse_algorithm(&args[5]).unwrap_or(KeyAlgorithm::Aes256);
            let bits: u32 = args[6].parse()?;
            let record = KeyRecord::new(
                args[2].clone(),
                args[3].clone(),
                key_type,
                algorithm,
                bits,
                KeyMaterialRef::FilePath(args[7].clone()),
            )?;
            mgr.add_key(record)?;
            mgr.save()?;
            println!("Key added");
        }
        "remove" => {
            if args.len() < 3 {
                eprintln!("Usage: {} remove <id>", args[0]);
                process::exit(1);
            }
            if mgr.remove_key(&args[2]) {
                mgr.save()?;
                println!("Key removed");
            } else {
                eprintln!("Key not found");
                process::exit(1);
            }
        }
        "get" => {
            if args.len() < 3 {
                eprintln!("Usage: {} get <id>", args[0]);
                process::exit(1);
            }
            match mgr.get_key(&args[2]) {
                Some(k) => println!("{}", serde_json::to_string_pretty(k)?),
                None => {
                    eprintln!("Key not found");
                    process::exit(1);
                }
            }
        }
        "revoke" => {
            if args.len() < 3 {
                eprintln!("Usage: {} revoke <id>", args[0]);
                process::exit(1);
            }
            mgr.revoke_key(&args[2])?;
            mgr.save()?;
            println!("Key revoked");
        }
        "rotate" => {
            if args.len() < 3 {
                eprintln!("Usage: {} rotate <id>", args[0]);
                process::exit(1);
            }
            mgr.rotate_key(&args[2])?;
            mgr.save()?;
            println!("Key rotated");
        }
        "expire" => {
            if args.len() < 4 {
                eprintln!("Usage: {} expire <id> <days>", args[0]);
                process::exit(1);
            }
            if let Some(k) = mgr.get_key_mut(&args[2]) {
                let days: i64 = args[3].parse()?;
                k.set_expiry(days);
                mgr.save()?;
                println!("Expiry set");
            } else {
                eprintln!("Key not found");
                process::exit(1);
            }
        }
        "pending-rotation" => {
            let days: i64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(365);
            for k in mgr.keys_pending_rotation(days) {
                println!(
                    "{} {} created={} rotated={:?}",
                    k.id,
                    k.name,
                    k.created_at,
                    k.rotated_at.map(|t| t.to_string())
                );
            }
        }
        "stats" => {
            println!("Key Manager Statistics:");
            println!("  Total keys: {}", mgr.keys.len());
            println!("  Usable: {}", mgr.usable_keys().len());
            let counts = mgr.state_counts();
            for (state, count) in counts {
                println!("  {}: {}", state, count);
            }
        }
        "path" => println!("{}", state_path().display()),
        _ => {
            eprintln!("Unknown command: {}", args[1]);
            process::exit(1);
        }
    }
    Ok(())
}
