//! SigmaOS key-manager — encryption key lifecycle management.
//!
//! Manages key metadata and lifecycle (generate/rotate/revoke) without
//! ever storing key material inline — keys live in files, HSMs, or a
//! secret manager and are referenced by path or URI.

#![forbid(unsafe_code)]

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use thiserror::Error;

/// Errors that can occur in key operations.
#[derive(Debug, Error)]
pub enum KeyError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("Key not found: {0}")]
    KeyNotFound(String),
    #[error("Invalid key: {0}")]
    InvalidKey(String),
    #[error("Key already revoked: {0}")]
    AlreadyRevoked(String),
    #[error("Key expired: {0}")]
    Expired(String),
}

/// Type of cryptographic key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum KeyType {
    /// Symmetric encryption key (AES, ChaCha20, ...).
    Symmetric,
    /// Asymmetric key pair (RSA, Ed25519, ECDSA, ...).
    Asymmetric,
    /// Digital signature key.
    Signature,
    /// Key-encryption key (wraps other keys).
    Kek,
    /// Data-encryption key (wrapped by a KEK).
    Dek,
}

/// Algorithm used by a key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum KeyAlgorithm {
    Aes256,
    Aes128,
    ChaCha20Poly1305,
    Rsa2048,
    Rsa4096,
    Ed25519,
    EcdsaP256,
    Custom(String),
}

/// Key lifecycle state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum KeyState {
    /// Key is active and usable.
    Active,
    /// Key is pending rotation.
    PendingRotation,
    /// Key has been revoked and must not be used.
    Revoked,
    /// Key has expired.
    Expired,
}

/// Where the actual key material lives.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum KeyMaterialRef {
    /// Path to a key file.
    FilePath(String),
    /// Reference into a hardware security module.
    Hsm { module: String, handle: String },
    /// Reference into a secret manager.
    SecretManager { provider: String, id: String },
}

/// Key metadata record. Never contains key material.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyRecord {
    /// Unique key ID.
    pub id: String,
    /// Human-readable name/alias.
    pub name: String,
    /// Key type.
    pub key_type: KeyType,
    /// Algorithm.
    pub algorithm: KeyAlgorithm,
    /// Key size in bits.
    pub size_bits: u32,
    /// Lifecycle state.
    pub state: KeyState,
    /// Reference to key material (path/HSM/secret manager).
    pub material_ref: KeyMaterialRef,
    /// When the key was created.
    pub created_at: DateTime<Utc>,
    /// When the key expires (None = never).
    pub expires_at: Option<DateTime<Utc>>,
    /// When the key was last rotated.
    pub rotated_at: Option<DateTime<Utc>>,
    /// When the key was revoked.
    pub revoked_at: Option<DateTime<Utc>>,
    /// Intended usage description.
    pub usage: Option<String>,
}

impl KeyRecord {
    /// Creates a new key record.
    pub fn new(
        id: String,
        name: String,
        key_type: KeyType,
        algorithm: KeyAlgorithm,
        size_bits: u32,
        material_ref: KeyMaterialRef,
    ) -> Result<Self, KeyError> {
        if id.is_empty() || name.is_empty() {
            return Err(KeyError::InvalidKey("id and name required".into()));
        }
        Ok(Self {
            id,
            name,
            key_type,
            algorithm,
            size_bits,
            state: KeyState::Active,
            material_ref,
            created_at: Utc::now(),
            expires_at: None,
            rotated_at: None,
            revoked_at: None,
            usage: None,
        })
    }

    /// Returns true if the key is expired relative to now.
    pub fn is_expired(&self) -> bool {
        self.expires_at.is_some_and(|e| Utc::now() >= e)
    }

    /// Returns true if the key is usable (active and not expired).
    pub fn is_usable(&self) -> bool {
        self.state == KeyState::Active && !self.is_expired()
    }

    /// Marks the key as rotated.
    pub fn mark_rotated(&mut self) {
        self.rotated_at = Some(Utc::now());
        self.state = KeyState::Active;
    }

    /// Revokes the key.
    pub fn revoke(&mut self) -> Result<(), KeyError> {
        if self.state == KeyState::Revoked {
            return Err(KeyError::AlreadyRevoked(self.id.clone()));
        }
        self.state = KeyState::Revoked;
        self.revoked_at = Some(Utc::now());
        Ok(())
    }

    /// Sets an expiration time.
    pub fn set_expiry(&mut self, days: i64) {
        self.expires_at = Some(Utc::now() + Duration::days(days));
    }
}

/// Key manager state.
pub struct KeyManager {
    /// Keys keyed by ID.
    pub keys: HashMap<String, KeyRecord>,
    /// State file path.
    pub state_path: PathBuf,
}

impl KeyManager {
    /// Creates a new manager, loading state if present.
    pub fn new(state_path: PathBuf) -> Result<Self, KeyError> {
        let mut keys = HashMap::new();
        if state_path.exists() {
            let content = fs::read_to_string(&state_path)?;
            let records: Vec<KeyRecord> = serde_json::from_str(&content)?;
            for k in records {
                keys.insert(k.id.clone(), k);
            }
        }
        Ok(Self { keys, state_path })
    }

    /// Persists state to disk.
    pub fn save(&self) -> Result<(), KeyError> {
        if let Some(parent) = self.state_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let records: Vec<&KeyRecord> = self.keys.values().collect();
        fs::write(&self.state_path, serde_json::to_string_pretty(&records)?)?;
        Ok(())
    }

    /// Adds a key record.
    pub fn add_key(&mut self, record: KeyRecord) -> Result<(), KeyError> {
        self.keys.insert(record.id.clone(), record);
        Ok(())
    }

    /// Removes a key record (does not delete key material).
    pub fn remove_key(&mut self, id: &str) -> bool {
        self.keys.remove(id).is_some()
    }

    /// Gets a key by ID.
    pub fn get_key(&self, id: &str) -> Option<&KeyRecord> {
        self.keys.get(id)
    }

    /// Gets a mutable key by ID.
    pub fn get_key_mut(&mut self, id: &str) -> Option<&mut KeyRecord> {
        self.keys.get_mut(id)
    }

    /// Lists all keys.
    pub fn list_keys(&self) -> Vec<&KeyRecord> {
        self.keys.values().collect()
    }

    /// Lists usable (active, non-expired) keys.
    pub fn usable_keys(&self) -> Vec<&KeyRecord> {
        self.keys.values().filter(|k| k.is_usable()).collect()
    }

    /// Lists keys pending rotation (active but past rotation interval or marked).
    pub fn keys_pending_rotation(&self, max_age_days: i64) -> Vec<&KeyRecord> {
        let cutoff = Utc::now() - Duration::days(max_age_days);
        self.keys
            .values()
            .filter(|k| k.state == KeyState::Active)
            .filter(|k| k.created_at < cutoff || k.rotated_at.is_some_and(|r| r < cutoff))
            .collect()
    }

    /// Revokes a key.
    pub fn revoke_key(&mut self, id: &str) -> Result<(), KeyError> {
        let key = self
            .keys
            .get_mut(id)
            .ok_or_else(|| KeyError::KeyNotFound(id.to_string()))?;
        key.revoke()
    }

    /// Marks a key as rotated.
    pub fn rotate_key(&mut self, id: &str) -> Result<(), KeyError> {
        let key = self
            .keys
            .get_mut(id)
            .ok_or_else(|| KeyError::KeyNotFound(id.to_string()))?;
        if key.state == KeyState::Revoked {
            return Err(KeyError::AlreadyRevoked(id.to_string()));
        }
        key.mark_rotated();
        Ok(())
    }

    /// Finds keys by name alias.
    pub fn find_by_name(&self, name: &str) -> Vec<&KeyRecord> {
        self.keys.values().filter(|k| k.name == name).collect()
    }

    /// Returns count of keys by state.
    pub fn state_counts(&self) -> HashMap<String, usize> {
        let mut counts = HashMap::new();
        for k in self.keys.values() {
            *counts.entry(format!("{:?}", k.state)).or_insert(0) += 1;
        }
        counts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn key(id: &str) -> KeyRecord {
        KeyRecord::new(
            id.to_string(),
            format!("key-{}", id),
            KeyType::Symmetric,
            KeyAlgorithm::Aes256,
            256,
            KeyMaterialRef::FilePath(format!("/keys/{}.key", id)),
        )
        .unwrap()
    }

    #[test]
    fn test_key_creation() {
        let k = key("k1");
        assert_eq!(k.id, "k1");
        assert_eq!(k.state, KeyState::Active);
        assert!(k.is_usable());
        assert_eq!(k.size_bits, 256);
    }

    #[test]
    fn test_key_validation() {
        assert!(KeyRecord::new(
            "".to_string(),
            "name".to_string(),
            KeyType::Symmetric,
            KeyAlgorithm::Aes256,
            256,
            KeyMaterialRef::FilePath("/k".to_string()),
        )
        .is_err());
        assert!(KeyRecord::new(
            "id".to_string(),
            "".to_string(),
            KeyType::Symmetric,
            KeyAlgorithm::Aes256,
            256,
            KeyMaterialRef::FilePath("/k".to_string()),
        )
        .is_err());
    }

    #[test]
    fn test_key_expiry() {
        let mut k = key("k1");
        k.set_expiry(-1); // already expired
        assert!(k.is_expired());
        assert!(!k.is_usable());
    }

    #[test]
    fn test_revoke_key() {
        let mut k = key("k1");
        k.revoke().unwrap();
        assert_eq!(k.state, KeyState::Revoked);
        assert!(!k.is_usable());
        assert!(k.revoke().is_err()); // double revoke
    }

    #[test]
    fn test_rotate_key() {
        let mut k = key("k1");
        k.mark_rotated();
        assert!(k.rotated_at.is_some());
        assert_eq!(k.state, KeyState::Active);
    }

    #[test]
    fn test_manager_add_list() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("keys.json");
        let mut mgr = KeyManager::new(path).unwrap();
        mgr.add_key(key("k1")).unwrap();
        mgr.add_key(key("k2")).unwrap();
        assert_eq!(mgr.list_keys().len(), 2);
        assert_eq!(mgr.usable_keys().len(), 2);
    }

    #[test]
    fn test_revoke_via_manager() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("keys.json");
        let mut mgr = KeyManager::new(path).unwrap();
        mgr.add_key(key("k1")).unwrap();
        mgr.revoke_key("k1").unwrap();
        assert_eq!(mgr.usable_keys().len(), 0);
        assert!(matches!(
            mgr.revoke_key("k1"),
            Err(KeyError::AlreadyRevoked(_))
        ));
    }

    #[test]
    fn test_pending_rotation() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("keys.json");
        let mut mgr = KeyManager::new(path).unwrap();
        let mut old = key("old");
        old.created_at = Utc::now() - Duration::days(400);
        mgr.add_key(old).unwrap();
        mgr.add_key(key("new")).unwrap();

        let pending = mgr.keys_pending_rotation(365);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, "old");
    }

    #[test]
    fn test_find_by_name() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("keys.json");
        let mut mgr = KeyManager::new(path).unwrap();
        mgr.add_key(key("k1")).unwrap();
        mgr.add_key(key("k2")).unwrap();
        // rename k2 to same alias
        mgr.get_key_mut("k2").unwrap().name = "key-k1".to_string();

        let found = mgr.find_by_name("key-k1");
        assert_eq!(found.len(), 2);
    }

    #[test]
    fn test_state_counts() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("keys.json");
        let mut mgr = KeyManager::new(path).unwrap();
        mgr.add_key(key("k1")).unwrap();
        mgr.add_key(key("k2")).unwrap();
        mgr.revoke_key("k2").unwrap();

        let counts = mgr.state_counts();
        assert_eq!(counts.get("Active"), Some(&1));
        assert_eq!(counts.get("Revoked"), Some(&1));
    }

    #[test]
    fn test_persistence() {
        let temp_dir = tempdir().unwrap();
        let path = temp_dir.path().join("keys.json");
        let mut mgr = KeyManager::new(path.clone()).unwrap();
        mgr.add_key(key("k1")).unwrap();
        mgr.save().unwrap();

        let loaded = KeyManager::new(path).unwrap();
        assert_eq!(loaded.keys.len(), 1);
        assert!(loaded.get_key("k1").is_some());
    }

    #[test]
    fn test_material_ref_types() {
        let k1 = KeyRecord::new(
            "hsm".to_string(),
            "hsm-key".to_string(),
            KeyType::Asymmetric,
            KeyAlgorithm::Rsa4096,
            4096,
            KeyMaterialRef::Hsm {
                module: "pkcs11".to_string(),
                handle: "0x01".to_string(),
            },
        )
        .unwrap();
        assert!(matches!(k1.material_ref, KeyMaterialRef::Hsm { .. }));

        let k2 = KeyRecord::new(
            "sm".to_string(),
            "sm-key".to_string(),
            KeyType::Dek,
            KeyAlgorithm::ChaCha20Poly1305,
            256,
            KeyMaterialRef::SecretManager {
                provider: "vault".to_string(),
                id: "secret/1".to_string(),
            },
        )
        .unwrap();
        assert!(matches!(
            k2.material_ref,
            KeyMaterialRef::SecretManager { .. }
        ));
    }
}
