//! Auswahllisten fuer Key Exchange, Host-Key, Cipher und MAC.
//! Die Liste kommt vom installierten OpenSSH (`ssh -Q ...`), damit nur Verfahren
//! angeboten werden, die dieser Rechner wirklich kann. Gibt es kein `ssh`, gilt eine feste Liste.

use std::process::Command;

#[derive(Debug, Clone, Default)]
pub struct Algorithms {
    pub kex: Vec<String>,
    pub host_keys: Vec<String>,
    pub ciphers: Vec<String>,
    pub macs: Vec<String>,
}

/// Hinweis, wenn ein Verfahren nicht mehr als sicher gilt.
pub fn weakness(name: &str) -> Option<&'static str> {
    let n = name.to_ascii_lowercase();
    if n == "ssh-dss"
        || n.contains("group1-sha1")
        || n.contains("arcfour")
        || n.contains("rc4")
        || n.contains("md5")
        || n.contains("blowfish")
        || n.contains("cast128")
        || n.starts_with("3des")
    {
        return Some("unsicher");
    }
    if n == "ssh-rsa" || n.contains("sha1") {
        return Some("veraltet (SHA-1)");
    }
    if n.contains("cbc") {
        return Some("veraltet (CBC)");
    }
    if n.starts_with("umac-64") {
        return Some("veraltet");
    }
    None
}

fn query(option: &str) -> Vec<String> {
    match Command::new("ssh").args(["-Q", option]).output() {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .lines()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .collect(),
        _ => Vec::new(),
    }
}

/// Zertifikats- und Sicherheitsschluessel-Varianten sind fuer Geraete-Host-Keys uninteressant.
fn clean_host_keys(v: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for n in v {
        if n.contains("-cert-") || n.starts_with("sk-") || out.contains(&n) {
            continue;
        }
        out.push(n);
    }
    out
}

/// Moderne Verfahren zuerst, Veraltetes am Ende; die Reihenfolge davor bleibt erhalten.
fn modern_first(mut v: Vec<String>) -> Vec<String> {
    v.sort_by_key(|n| weakness(n).is_some());
    v
}

fn to_vec(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

pub fn fallback() -> Algorithms {
    Algorithms {
        kex: to_vec(&[
            "curve25519-sha256",
            "curve25519-sha256@libssh.org",
            "ecdh-sha2-nistp256",
            "ecdh-sha2-nistp384",
            "ecdh-sha2-nistp521",
            "diffie-hellman-group-exchange-sha256",
            "diffie-hellman-group16-sha512",
            "diffie-hellman-group18-sha512",
            "diffie-hellman-group14-sha256",
            "diffie-hellman-group14-sha1",
            "diffie-hellman-group-exchange-sha1",
            "diffie-hellman-group1-sha1",
        ]),
        host_keys: to_vec(&[
            "ssh-ed25519",
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp521",
            "rsa-sha2-512",
            "rsa-sha2-256",
            "ssh-rsa",
            "ssh-dss",
        ]),
        ciphers: to_vec(&[
            "chacha20-poly1305@openssh.com",
            "aes256-gcm@openssh.com",
            "aes128-gcm@openssh.com",
            "aes256-ctr",
            "aes192-ctr",
            "aes128-ctr",
            "aes256-cbc",
            "aes192-cbc",
            "aes128-cbc",
            "3des-cbc",
        ]),
        macs: to_vec(&[
            "hmac-sha2-512-etm@openssh.com",
            "hmac-sha2-256-etm@openssh.com",
            "umac-128-etm@openssh.com",
            "hmac-sha2-512",
            "hmac-sha2-256",
            "umac-128@openssh.com",
            "hmac-sha1",
        ]),
    }
}

/// Fragt das installierte OpenSSH, was es kann. Fehlt etwas, springt die feste Liste ein.
pub fn detect() -> Algorithms {
    let fb = fallback();
    let kex = query("kex");
    let ciphers = query("cipher");
    let macs = query("mac");
    let mut host_keys = Vec::new();
    for opt in ["HostKeyAlgorithms", "key-sig", "sig"] {
        let v = clean_host_keys(query(opt));
        if !v.is_empty() {
            host_keys = v;
            break;
        }
    }
    let pick = |found: Vec<String>, fallback: Vec<String>| modern_first(if found.is_empty() { fallback } else { found });
    Algorithms {
        kex: pick(kex, fb.kex),
        host_keys: pick(host_keys, fb.host_keys),
        ciphers: pick(ciphers, fb.ciphers),
        macs: pick(macs, fb.macs),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weak_algorithms_are_flagged() {
        assert_eq!(weakness("diffie-hellman-group1-sha1"), Some("unsicher"));
        assert_eq!(weakness("ssh-dss"), Some("unsicher"));
        assert_eq!(weakness("3des-cbc"), Some("unsicher"));
        assert_eq!(weakness("diffie-hellman-group14-sha1"), Some("veraltet (SHA-1)"));
        assert_eq!(weakness("ssh-rsa"), Some("veraltet (SHA-1)"));
        assert_eq!(weakness("hmac-sha1"), Some("veraltet (SHA-1)"));
        assert_eq!(weakness("aes128-cbc"), Some("veraltet (CBC)"));
    }

    #[test]
    fn modern_algorithms_are_not_flagged() {
        for n in ["curve25519-sha256", "aes256-ctr", "rsa-sha2-512", "hmac-sha2-256", "ssh-ed25519"] {
            assert_eq!(weakness(n), None, "{n}");
        }
    }

    #[test]
    fn host_key_list_is_cleaned() {
        let v = vec![
            "ssh-ed25519".to_string(),
            "ssh-ed25519-cert-v01@openssh.com".to_string(),
            "sk-ssh-ed25519@openssh.com".to_string(),
            "ssh-ed25519".to_string(),
            "ssh-rsa".to_string(),
        ];
        assert_eq!(clean_host_keys(v), vec!["ssh-ed25519".to_string(), "ssh-rsa".to_string()]);
    }

    #[test]
    fn modern_first_keeps_order_inside_groups() {
        let v = to_vec(&["ssh-rsa", "ssh-ed25519", "ssh-dss", "rsa-sha2-512"]);
        assert_eq!(modern_first(v), to_vec(&["ssh-ed25519", "rsa-sha2-512", "ssh-rsa", "ssh-dss"]));
    }
}
