//! Dateitransfer per System-`scp` im Pseudo-Terminal, mit Einstellungen aus der Vererbung,
//! Auto-Login und Fortschrittsanzeige.
//! `legacy_protocol` ergaenzt `-O`: Seit OpenSSH 9.0 nutzt scp intern SFTP, viele
//! Netzwerkgeraete sprechen aber nur das klassische SCP-Protokoll.

use crate::session::{ssh_options, Session};
use crate::Resolved;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Direction {
    Upload,
    Download,
}

/// Baut die scp-Argumente. `remote` darf einen Geraetepfad wie `flash:/image.bin` enthalten.
pub fn build_args(
    dir: Direction,
    host: &str,
    port: u16,
    r: &Resolved,
    local: &str,
    remote: &str,
    legacy_protocol: bool,
) -> Vec<String> {
    let mut a: Vec<String> = Vec::new();
    if legacy_protocol {
        a.push("-O".into());
    }
    a.push("-P".into());
    a.push(port.to_string());
    a.extend(ssh_options(r));
    a.push("--".into()); // ab hier keine Optionen mehr
    let target = match &r.username {
        Some(u) => format!("{}@{}:{}", u.value, host, remote),
        None => format!("{host}:{remote}"),
    };
    match dir {
        Direction::Upload => {
            a.push(local.to_string());
            a.push(target);
        }
        Direction::Download => {
            a.push(target);
            a.push(local.to_string());
        }
    }
    a
}

#[derive(Debug, Clone, PartialEq)]
pub struct Progress {
    pub file: String,
    pub percent: u8,
    pub transferred: String,
    pub speed: String,
    pub eta: String,
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            if chars.peek() == Some(&'[') {
                chars.next();
                while let Some(&n) = chars.peek() {
                    chars.next();
                    if n.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Liest eine Fortschrittszeile von scp, z. B. `image.bin   45%  5120KB   1.2MB/s   00:03 ETA`.
pub fn parse_progress(line: &str) -> Option<Progress> {
    let clean = strip_ansi(line);
    let tokens: Vec<&str> = clean.split_whitespace().collect();
    let idx = tokens.iter().position(|t| {
        t.len() >= 2 && t.ends_with('%') && t[..t.len() - 1].chars().all(|c| c.is_ascii_digit())
    })?;
    if idx == 0 {
        return None; // ohne Dateinamen kein Fortschritt
    }
    let percent: u16 = tokens[idx][..tokens[idx].len() - 1].parse().ok()?;
    let get = |i: usize| tokens.get(i).map(|s| s.to_string()).unwrap_or_default();
    Some(Progress {
        file: tokens[..idx].join(" "),
        percent: percent.min(100) as u8,
        transferred: get(idx + 1),
        speed: get(idx + 2),
        eta: get(idx + 3),
    })
}

#[derive(Debug, Clone, Default)]
pub struct TransferState {
    pub progress: Option<Progress>,
    /// Die letzten Meldungen von scp (Fehler, Hinweise).
    pub messages: Vec<String>,
    pub finished: bool,
}

fn handle_line(state: &Arc<Mutex<TransferState>>, line: &str) {
    if line.is_empty() {
        return;
    }
    let Ok(mut s) = state.lock() else { return };
    if let Some(p) = parse_progress(line) {
        s.progress = Some(p);
    } else {
        s.messages.push(line.to_string());
        if s.messages.len() > 20 {
            s.messages.remove(0);
        }
    }
}

pub struct Transfer {
    session: Session,
    state: Arc<Mutex<TransferState>>,
}

impl Transfer {
    /// Startet scp. `on_update` wird bei jeder neuen Ausgabe aufgerufen (z. B. zum Neuzeichnen).
    pub fn start(
        args: &[String],
        username: Option<String>,
        password: Option<String>,
        on_update: impl Fn() + Send + Sync + 'static,
    ) -> Result<Transfer, String> {
        let state = Arc::new(Mutex::new(TransferState::default()));
        let state_out = Arc::clone(&state);
        let state_close = Arc::clone(&state);
        let update = Arc::new(on_update);
        let (update_out, update_close) = (Arc::clone(&update), update);
        let mut buffer = String::new();

        let session = Session::spawn_program(
            "scp",
            args,
            username,
            password,
            move |data| {
                buffer.push_str(&String::from_utf8_lossy(data));
                // scp aktualisiert den Fortschritt mit \r, Meldungen enden mit \n.
                while let Some(pos) = buffer.find(|c: char| c == '\r' || c == '\n') {
                    let line: String = buffer.drain(..=pos).collect();
                    handle_line(&state_out, line.trim());
                }
                if buffer.contains("(yes/no") {
                    handle_line(
                        &state_out,
                        crate::i18n::tr("Host-Key unbekannt: bitte zuerst eine SSH-Sitzung zu diesem Gerät öffnen und den Schlüssel bestätigen."),
                    );
                    buffer.clear();
                }
                if buffer.len() > 4096 {
                    buffer.clear();
                }
                update_out();
            },
            move || {
                if let Ok(mut s) = state_close.lock() {
                    s.finished = true;
                }
                update_close();
            },
        )?;
        Ok(Transfer { session, state })
    }

    pub fn state(&self) -> TransferState {
        self.state.lock().map(|s| s.clone()).unwrap_or_default()
    }

    /// Nach dem Ende: war der Transfer erfolgreich?
    pub fn succeeded(&mut self) -> Result<bool, String> {
        self.session.wait_success()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Kind, Settings, Tree};

    fn resolved() -> Resolved {
        let mut t = Tree::new();
        let f = t.add(None, "F", Kind::Folder, Settings {
            username: Some("dominik".into()),
            kex: Some(vec!["diffie-hellman-group14-sha1".into()]),
            ..Default::default()
        });
        let c = t.add(Some(f), "sw", Kind::Client { host: "10.0.0.1".into(), port: 22 }, Settings::default());
        t.resolve(c)
    }

    #[test]
    fn upload_args() {
        let a = build_args(Direction::Upload, "10.0.0.1", 22, &resolved(), "image.bin", "flash:/image.bin", true);
        assert_eq!(a[0], "-O");
        assert!(a.iter().any(|x| x == "KexAlgorithms=diffie-hellman-group14-sha1"));
        let n = a.len();
        assert_eq!(a[n - 3], "--");
        assert_eq!(a[n - 2], "image.bin");
        assert_eq!(a[n - 1], "dominik@10.0.0.1:flash:/image.bin");
    }

    #[test]
    fn download_args_without_legacy_flag() {
        let a = build_args(Direction::Download, "10.0.0.1", 2222, &resolved(), "/tmp/cfg.txt", "startup-config", false);
        assert_ne!(a[0], "-O");
        assert!(a.windows(2).any(|w| w[0] == "-P" && w[1] == "2222"));
        let n = a.len();
        assert_eq!(a[n - 2], "dominik@10.0.0.1:startup-config");
        assert_eq!(a[n - 1], "/tmp/cfg.txt");
    }

    #[test]
    fn parses_progress_line() {
        let p = parse_progress("image.bin      45%  5120KB   1.2MB/s   00:03 ETA").unwrap();
        assert_eq!(p.file, "image.bin");
        assert_eq!(p.percent, 45);
        assert_eq!(p.transferred, "5120KB");
        assert_eq!(p.speed, "1.2MB/s");
        assert_eq!(p.eta, "00:03");
    }

    #[test]
    fn ignores_normal_messages() {
        assert!(parse_progress("scp: dest open: Permission denied").is_none());
        assert!(parse_progress("100% erledigt").is_none());
    }
}
