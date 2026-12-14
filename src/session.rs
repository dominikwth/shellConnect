//! Startet das System-OpenSSH in einem Pseudo-Terminal (PTY).
//! Die Einstellungen aus der Vererbung werden zu ssh-Optionen,
//! und ein Auto-Login beantwortet "User Name:" / "Password:".

use crate::Resolved;
use portable_pty::{native_pty_system, Child, CommandBuilder, MasterPty, PtySize};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Nur in den ersten Sekunden wird automatisch angemeldet.
const LOGIN_WINDOW: Duration = Duration::from_secs(30);

/// Die "-o"-Optionen aus den aufgeloesten Einstellungen (gemeinsam fuer ssh und scp).
/// Gesetzte Listen ersetzen die Standardwerte von OpenSSH.
pub fn ssh_options(r: &Resolved) -> Vec<String> {
    let mut a: Vec<String> = Vec::new();
    let opts = [
        ("KexAlgorithms", &r.kex),
        ("HostKeyAlgorithms", &r.host_keys),
        ("Ciphers", &r.ciphers),
        ("MACs", &r.macs),
    ];
    for (name, list) in opts {
        if let Some(i) = list {
            a.push("-o".into());
            a.push(format!("{name}={}", i.value.join(",")));
        }
    }
    a
}

/// Baut die ssh-Argumente aus den aufgeloesten Einstellungen.
pub fn build_args(host: &str, port: u16, r: &Resolved) -> Vec<String> {
    let mut a: Vec<String> = vec!["-p".into(), port.to_string()];
    if let Some(u) = &r.username {
        a.push("-l".into());
        a.push(u.value.clone());
    }
    a.extend(ssh_options(r));
    a.push("--".into()); // ab hier keine Optionen mehr
    a.push(host.to_string());
    a
}

/// Erkennt Login-Aufforderungen in der Ausgabe. Jede wird hoechstens einmal
/// beantwortet, damit ein falsches Passwort nicht in einer Schleife endet.
pub struct AutoLogin {
    username: Option<String>,
    password: Option<zeroize::Zeroizing<String>>,
    sent_user: bool,
    sent_pass: bool,
    started: Instant,
    tail: String,
}

impl AutoLogin {
    pub fn new(username: Option<String>, password: Option<String>) -> Self {
        Self { username, password: password.map(zeroize::Zeroizing::new), sent_user: false, sent_pass: false, started: Instant::now(), tail: String::new() }
    }

    /// Nimmt neue Ausgabe entgegen und liefert ggf. den Text, der gesendet werden soll.
    pub fn feed(&mut self, out: &str) -> Option<String> {
        if self.started.elapsed() > LOGIN_WINDOW {
            return None;
        }
        self.tail.push_str(out);
        if self.tail.len() > 400 {
            self.tail = self.tail.chars().rev().take(200).collect::<Vec<_>>().into_iter().rev().collect();
        }
        let t = self.tail.trim_end().to_lowercase();
        if !self.sent_user && (t.ends_with("user name:") || t.ends_with("username:") || t.ends_with("login:")) {
            if let Some(u) = &self.username {
                self.sent_user = true;
                self.tail.clear();
                return Some(format!("{u}\r"));
            }
        }
        if !self.sent_pass && t.ends_with("password:") {
            // Das Passwort wird hier herausgenommen: nach dem Senden liegt es nicht mehr im Speicher.
            if let Some(p) = self.password.take() {
                self.sent_pass = true;
                self.tail.clear();
                return Some(format!("{}\r", p.as_str()));
            }
        }
        None
    }
}

pub struct Session {
    writer: Arc<Mutex<Box<dyn Write + Send>>>,
    master: Box<dyn MasterPty + Send>,
    child: Box<dyn Child + Send + Sync>,
}

impl Session {
    /// Startet `ssh` im PTY. `on_output` bekommt die rohe Ausgabe (spaeter: das Terminal-Widget),
    /// `on_close` wird aufgerufen, wenn die Sitzung endet.
    pub fn spawn(
        args: &[String],
        username: Option<String>,
        password: Option<String>,
        on_output: impl FnMut(&[u8]) + Send + 'static,
        on_close: impl FnOnce() + Send + 'static,
    ) -> Result<Session, String> {
        Self::spawn_program("ssh", args, username, password, on_output, on_close)
    }

    /// Wie `spawn`, aber fuer ein beliebiges Programm (z. B. "scp").
    pub fn spawn_program(
        program: &str,
        args: &[String],
        username: Option<String>,
        password: Option<String>,
        mut on_output: impl FnMut(&[u8]) + Send + 'static,
        on_close: impl FnOnce() + Send + 'static,
    ) -> Result<Session, String> {
        let pair = native_pty_system()
            .openpty(PtySize { rows: 24, cols: 80, pixel_width: 0, pixel_height: 0 })
            .map_err(|e| e.to_string())?;
        let mut cmd = CommandBuilder::new(program);
        cmd.args(args);
        let child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| format!("{}: {e}", crate::i18n::tr("ssh konnte nicht gestartet werden")))?;
        drop(pair.slave);

        let mut reader = pair.master.try_clone_reader().map_err(|e| e.to_string())?;
        let writer: Arc<Mutex<Box<dyn Write + Send>>> =
            Arc::new(Mutex::new(pair.master.take_writer().map_err(|e| e.to_string())?));
        let writer_for_thread = Arc::clone(&writer);

        thread::spawn(move || {
            let mut login = AutoLogin::new(username, password);
            let mut buf = [0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        on_output(&buf[..n]);
                        if let Some(reply) = login.feed(&String::from_utf8_lossy(&buf[..n])) {
                            let reply = zeroize::Zeroizing::new(reply); // wird nach dem Senden ueberschrieben
                            if let Ok(mut guard) = writer_for_thread.lock() {
                                let _ = guard.write_all(reply.as_bytes());
                                let _ = guard.flush();
                            }
                        }
                    }
                }
            }
            on_close();
        });

        Ok(Session { writer, master: pair.master, child })
    }

    pub fn write(&self, data: &[u8]) -> Result<(), String> {
        let mut w = self.writer.lock().map_err(|_| "Schreibsperre defekt".to_string())?;
        w.write_all(data).map_err(|e| e.to_string())?;
        w.flush().map_err(|e| e.to_string())
    }

    /// Wartet auf das Ende des Programms (nur aufrufen, wenn es beendet ist) und
    /// meldet, ob es erfolgreich war.
    pub fn wait_success(&mut self) -> Result<bool, String> {
        self.child.wait().map(|s| s.success()).map_err(|e| e.to_string())
    }

    pub fn resize(&self, rows: u16, cols: u16) -> Result<(), String> {
        self.master
            .resize(PtySize { rows, cols, pixel_width: 0, pixel_height: 0 })
            .map_err(|e| e.to_string())
    }
}

/// Beim Schliessen eines Tabs wird auch der ssh-Prozess beendet.
impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Kind, Settings, Tree};

    #[test]
    fn args_from_settings() {
        let mut t = Tree::new();
        let f = t.add(None, "F", Kind::Folder, Settings {
            username: Some("dominik".into()),
            kex: Some(vec!["diffie-hellman-group14-sha1".into()]),
            host_keys: Some(vec!["ssh-rsa".into()]),
            ..Default::default()
        });
        let c = t.add(Some(f), "sg", Kind::Client { host: "192.168.1.5".into(), port: 22 }, Settings::default());
        let a = build_args("192.168.1.5", 22, &t.resolve(c));
        assert!(a.iter().any(|x| x == "KexAlgorithms=diffie-hellman-group14-sha1"));
        assert!(a.iter().any(|x| x == "HostKeyAlgorithms=ssh-rsa"));
        assert!(!a.iter().any(|x| x.starts_with("Ciphers=")));
        assert_eq!(a.last().unwrap(), "192.168.1.5");
        assert_eq!(a[a.len() - 2], "--");
    }

    #[test]
    fn autologin_answers_each_prompt_once() {
        let mut al = AutoLogin::new(Some("dominik".into()), Some("pw".into()));
        assert_eq!(al.feed("\r\nUser Name:"), Some("dominik\r".to_string()));
        assert_eq!(al.feed("Password:"), Some("pw\r".to_string()));
        assert_eq!(al.feed("Password:"), None); // kein zweiter Versuch
    }

    #[test]
    fn autologin_ignores_normal_output() {
        let mut al = AutoLogin::new(Some("dominik".into()), Some("pw".into()));
        assert_eq!(al.feed("switch#show version"), None);
    }
}
