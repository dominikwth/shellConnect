//! Verschluesselter Passwortspeicher.
//! Schluessel: Argon2id aus dem Master-Passwort. Verschluesselung: ChaCha20-Poly1305
//! (erkennt auch Manipulationen). Die Passwoerter haengen an der festen ID (uid) eines
//! Eintrags, nicht an seinem Namen oder seiner Position.
//!
//! Dateiformat: "SSHM1" | Salt (16 Byte) | Nonce (12 Byte) | verschluesselte Daten

use argon2::Argon2;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

const MAGIC: &[u8; 5] = b"SSHM1";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;

#[derive(Serialize, Deserialize, Default)]
struct Plain {
    passwords: BTreeMap<String, String>,
}

/// Nur zum Schreiben: verweist auf die Passwoerter, ohne sie zu kopieren.
#[derive(Serialize)]
struct PlainRef<'a> {
    passwords: &'a BTreeMap<String, String>,
}

pub struct Vault {
    key: [u8; 32],
    salt: [u8; SALT_LEN],
    data: BTreeMap<String, String>,
}

fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).map_err(|e| format!("{}: {e}", crate::i18n::tr("Zufallszahlen nicht verfuegbar")))?;
    Ok(b)
}

fn derive_key(master: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(master.as_bytes(), salt, &mut key)
        .map_err(|e| format!("{}: {e}", crate::i18n::tr("Schluesselableitung fehlgeschlagen")))?;
    Ok(key)
}

impl Vault {
    /// Neuer, leerer Tresor mit frischem Salz.
    pub fn create(master: &str) -> Result<Vault, String> {
        if master.is_empty() {
            return Err(crate::i18n::tr("Das Master-Passwort darf nicht leer sein.").to_string());
        }
        let salt = random_bytes::<SALT_LEN>()?;
        let mut key = derive_key(master, &salt)?;
        let vault = Vault { key, salt, data: BTreeMap::new() };
        key.zeroize();
        Ok(vault)
    }

    /// Oeffnet einen vorhandenen Tresor. Ein falsches Passwort faellt hier auf.
    pub fn open(master: &str, bytes: &[u8]) -> Result<Vault, String> {
        if bytes.len() < MAGIC.len() + SALT_LEN + NONCE_LEN + TAG_LEN || &bytes[..MAGIC.len()] != MAGIC {
            return Err(crate::i18n::tr("Das ist keine gueltige Tresor-Datei.").to_string());
        }
        let (salt_bytes, rest) = bytes[MAGIC.len()..].split_at(SALT_LEN);
        let (nonce_bytes, ciphertext) = rest.split_at(NONCE_LEN);
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(salt_bytes);

        let mut key = derive_key(master, &salt)?;
        let cipher = ChaCha20Poly1305::new_from_slice(&key).map_err(|e| e.to_string())?;
        let plain = Zeroizing::new(
            cipher
                .decrypt(Nonce::from_slice(nonce_bytes), Payload { msg: ciphertext, aad: MAGIC })
                .map_err(|_| crate::i18n::tr("Falsches Master-Passwort oder beschaedigte Datei.").to_string())?,
        );
        let text = std::str::from_utf8(&plain).map_err(|_| crate::i18n::tr("Tresor-Inhalt ist unlesbar.").to_string())?;
        let parsed: Plain = toml::from_str(text).map_err(|e| format!("{}: {e}", crate::i18n::tr("Tresor-Inhalt ist unlesbar")))?;
        let vault = Vault { key, salt, data: parsed.passwords };
        key.zeroize();
        Ok(vault)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, String> {
        let text = Zeroizing::new(toml::to_string(&PlainRef { passwords: &self.data }).map_err(|e| e.to_string())?);
        let nonce_bytes = random_bytes::<NONCE_LEN>()?; // bei jedem Speichern neu
        let cipher = ChaCha20Poly1305::new_from_slice(&self.key).map_err(|e| e.to_string())?;
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), Payload { msg: text.as_bytes(), aad: MAGIC })
            .map_err(|_| crate::i18n::tr("Verschluesselung fehlgeschlagen.").to_string())?;
        let mut out = Vec::with_capacity(MAGIC.len() + SALT_LEN + NONCE_LEN + ciphertext.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Schreibt die Datei erst in eine Hilfsdatei und ersetzt dann die alte,
    /// damit bei einem Abbruch nichts halb geschrieben zurueckbleibt.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let bytes = self.to_bytes()?;
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, path).map_err(|e| e.to_string())
    }

    pub fn get(&self, uid: &str) -> Option<&String> {
        self.data.get(uid)
    }

    /// Liefert true, wenn sich etwas geaendert hat.
    pub fn set(&mut self, uid: &str, password: &str) -> bool {
        if self.data.get(uid).map(|p| p == password).unwrap_or(false) {
            return false;
        }
        if let Some(mut old) = self.data.insert(uid.to_string(), password.to_string()) {
            old.zeroize();
        }
        true
    }

    /// Liefert true, wenn etwas entfernt wurde.
    pub fn remove(&mut self, uid: &str) -> bool {
        match self.data.remove(uid) {
            Some(mut old) => {
                old.zeroize();
                true
            }
            None => false,
        }
    }

    /// Entfernt Eintraege geloeschter Geraete. Liefert true, wenn sich etwas geaendert hat.
    pub fn retain_only(&mut self, keep: &HashSet<String>) -> bool {
        let before = self.data.len();
        self.data.retain(|uid, v| {
            let keep_it = keep.contains(uid);
            if !keep_it {
                v.zeroize();
            }
            keep_it
        });
        self.data.len() != before
    }
}

impl Drop for Vault {
    /// Schluessel und alle Passwoerter beim Beenden bzw. Sperren ueberschreiben.
    fn drop(&mut self) {
        self.key.zeroize();
        for v in self.data.values_mut() {
            v.zeroize();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_with_correct_master() {
        let mut v = Vault::create("geheimes-master").unwrap();
        assert!(v.set("abc", "pw-123"));
        let bytes = v.to_bytes().unwrap();
        let opened = Vault::open("geheimes-master", &bytes).unwrap();
        assert_eq!(opened.get("abc").map(|s| s.as_str()), Some("pw-123"));
    }

    #[test]
    fn wrong_master_is_rejected() {
        let mut v = Vault::create("richtig-richtig").unwrap();
        v.set("abc", "pw");
        let bytes = v.to_bytes().unwrap();
        assert!(Vault::open("falsch-falsch", &bytes).is_err());
    }

    #[test]
    fn file_does_not_contain_plaintext_and_detects_tampering() {
        let mut v = Vault::create("master-passwort").unwrap();
        v.set("abc", "SehrGeheimesPasswort");
        let mut bytes = v.to_bytes().unwrap();
        let needle = b"SehrGeheimesPasswort";
        assert!(!bytes.windows(needle.len()).any(|w| w == needle));
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01; // ein Bit veraendern
        assert!(Vault::open("master-passwort", &bytes).is_err());
    }

    #[test]
    fn every_save_uses_a_new_nonce() {
        let v = Vault::create("master-passwort").unwrap();
        let a = v.to_bytes().unwrap();
        let b = v.to_bytes().unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn set_remove_and_retain() {
        let mut v = Vault::create("master-passwort").unwrap();
        assert!(v.set("a", "1"));
        assert!(!v.set("a", "1")); // unveraendert
        assert!(v.set("b", "2"));
        let keep: HashSet<String> = ["a".to_string()].into_iter().collect();
        assert!(v.retain_only(&keep));
        assert!(v.get("b").is_none());
        assert!(v.remove("a"));
        assert!(!v.remove("a"));
    }

    #[test]
    fn rejects_garbage_and_empty_master() {
        assert!(Vault::open("x", b"kein tresor").is_err());
        assert!(Vault::create("").is_err());
    }
}
