//! Oberflaechensprache. Die Texte im Programm sind deutsch; `tr` liefert bei Englisch den
//! passenden englischen Text aus der Tabelle. Fehlt ein Eintrag, bleibt der deutsche Text stehen.

use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Lang {
    #[default]
    De,
    En,
}

static CURRENT: AtomicU8 = AtomicU8::new(0);

pub fn set_lang(l: Lang) {
    CURRENT.store(if l == Lang::En { 1 } else { 0 }, Ordering::Relaxed);
}

pub fn lang() -> Lang {
    if CURRENT.load(Ordering::Relaxed) == 1 { Lang::En } else { Lang::De }
}

/// Deutscher Text -> Text in der eingestellten Sprache.
pub fn tr(de: &'static str) -> &'static str {
    if lang() == Lang::De {
        return de;
    }
    EN.iter().find(|(d, _)| *d == de).map(|(_, e)| *e).unwrap_or(de)
}

const EN: &[(&str, &str)] = &[
    // Menue
    ("Datei", "File"),
    ("Bearbeiten", "Edit"),
    ("Ansicht", "View"),
    ("Extras", "Tools"),
    ("Hilfe", "Help"),
    ("Neuer Ordner", "New folder"),
    ("Neuer Client", "New client"),
    ("Neuer Unterordner", "New subfolder"),
    ("Importieren … (mRemote, CSV: folgt)", "Import … (mRemote, CSV: coming soon)"),
    ("Exportieren … (folgt)", "Export … (coming soon)"),
    ("Beenden", "Exit"),
    ("Löschen …", "Delete …"),
    ("Highlighting-Regeln …", "Highlighting rules …"),
    ("Ordnerbaum", "Folder tree"),
    ("Eigenschaften", "Properties"),
    ("Hintergrund …", "Background …"),
    ("Verbinden", "Connect"),
    ("Dateitransfer …", "File transfer …"),
    ("Über shellConnect", "About shellConnect"),
    ("Entwicklungsstand 0.1", "Development version 0.1"),
    ("SSH und SCP laufen über das System-OpenSSH, Passwörter liegen verschlüsselt im Tresor.", "SSH and SCP run through the system OpenSSH; passwords are stored encrypted in the vault."),
    // Seitenleisten
    ("+ Ordner", "+ Folder"),
    ("(ohne Namen)", "(unnamed)"),
    ("Meine Geräte", "My devices"),
    ("Neues Gerät", "New device"),
    ("Eintrag in der Liste auswählen.", "Select an entry in the list."),
    ("IP oder Name", "IP or name"),
    ("Zugangsdaten (leer = erben)", "Credentials (empty = inherit)"),
    ("Benutzer", "User"),
    ("Passwort", "Password"),
    ("Ohne Tresor: wird nicht dauerhaft gespeichert.", "No vault: not saved permanently."),
    ("Verschlüsselung (Auswahl, leer = erben)", "Encryption (selection, empty = inherit)"),
    ("Wirksam", "Effective"),
    ("Nichts gesetzt, es gelten die OpenSSH-Standardwerte.", "Nothing set, OpenSSH defaults apply."),
    ("hier gesetzt", "set here"),
    ("Wirklich löschen (inklusive aller Unterelemente)?", "Really delete (including all sub-items)?"),
    ("Ja, löschen", "Yes, delete"),
    ("Abbrechen", "Cancel"),
    ("Schließen", "Close"),
    ("Doppelklick auf ein Gerät öffnet eine Sitzung.", "Double-click a device to open a session."),
    ("nicht gesetzt", "not set"),
    ("OpenSSH-Standard", "OpenSSH default"),
    ("Kein Client", "Not a client"),
    // Tresor
    ("Passwort-Tresor", "Password vault"),
    ("Lege ein Master-Passwort fest. Damit werden alle gespeicherten Geräte-Passwörter verschlüsselt.", "Set a master password. It encrypts all saved device passwords."),
    ("Es lässt sich nicht wiederherstellen: Wer es vergisst, verliert die gespeicherten Passwörter.", "It cannot be recovered: if you forget it, you lose the saved passwords."),
    ("Master-Passwort eingeben, um die gespeicherten Passwörter zu entsperren.", "Enter the master password to unlock the saved passwords."),
    ("Master-Passwort", "Master password"),
    ("Wiederholen", "Repeat"),
    ("Tresor anlegen", "Create vault"),
    ("Entsperren", "Unlock"),
    ("Mindestens 8 Zeichen.", "At least 8 characters."),
    ("Die beiden Eingaben stimmen nicht überein.", "The two entries do not match."),
    ("Ohne Tresor starten", "Start without vault"),
    ("Ohne Tresor: Passwörter werden nicht gespeichert.", "No vault: passwords are not saved."),
    ("Passwort für", "Password for"),
    // Dateitransfer
    ("Dateitransfer", "File transfer"),
    ("Zum Gerät hochladen", "Upload to device"),
    ("Vom Gerät herunterladen", "Download from device"),
    ("z. B. /home/ich/image.bin", "e.g. /home/me/image.bin"),
    ("z. B. flash:/image.bin", "e.g. flash:/image.bin"),
    ("z. B. /home/ich/backup.cfg", "e.g. /home/me/backup.cfg"),
    ("z. B. startup-config", "e.g. startup-config"),
    ("Lokaler Pfad", "Local path"),
    ("Pfad auf dem Gerät", "Path on the device"),
    ("Klassisches SCP-Protokoll (-O), bei Cisco-Geräten meist nötig", "Classic SCP protocol (-O), usually required for Cisco devices"),
    ("Verbinde …", "Connecting …"),
    ("Übertragung abgeschlossen.", "Transfer complete."),
    ("Übertragung fehlgeschlagen. Meldungen siehe oben.", "Transfer failed. See messages above."),
    ("Übertragen", "Transfer"),
    ("Neuer Transfer", "New transfer"),
    ("Lokaler Pfad und Pfad auf dem Gerät werden benötigt.", "Local path and device path are required."),
    ("Die lokale Datei gibt es nicht.", "The local file does not exist."),
    ("Host-Key unbekannt: bitte zuerst eine SSH-Sitzung zu diesem Gerät öffnen und den Schlüssel bestätigen.", "Host key unknown: please open an SSH session to this device first and confirm the key."),
    // Regel-Editor
    ("+ Neue Regel", "+ New rule"),
    ("Neue Regel", "New rule"),
    ("Die Regeln gelten für diesen Eintrag und alles darunter. Weiter oben = höhere Priorität bei Überschneidungen. Gleicher Name wie eine geerbte Regel = überschreibt sie.", "These rules apply to this entry and everything below it. Higher up = higher priority when matches overlap. Same name as an inherited rule = overrides it."),
    ("Cisco-Standardregeln einfügen", "Insert default Cisco rules"),
    ("Noch keine eigenen Regeln an diesem Eintrag.", "No rules of its own on this entry yet."),
    ("Farbe", "Color"),
    ("Hintergrund", "Background"),
    ("Fett", "Bold"),
    ("Auf", "Up"),
    ("Ab", "Down"),
    ("Geerbt von oben", "Inherited from above"),
    ("(hier überschrieben)", "(overridden here)"),
    ("Überschreiben", "Override"),
    ("Abschalten", "Disable"),
    ("Vorschau (Beispieltext lässt sich ändern)", "Preview (sample text can be edited)"),
    ("Regeln bearbeiten …", "Edit rules …"),
    ("eigene", "own"),
    // Hintergrund
    ("Einfarbig", "Solid color"),
    ("Verlauf", "Gradient"),
    ("Farbe 1", "Color 1"),
    ("Farbe 2", "Color 2"),
    ("Richtung", "Direction"),
    ("0° = links nach rechts, 90° = oben nach unten, 45° = schräg", "0° = left to right, 90° = top to bottom, 45° = diagonal"),
    ("Vorlagen", "Presets"),
    ("Rosé", "Rosé"),
    ("Hellgrau", "Light gray"),
    ("Pfirsich–Flieder", "Peach–Lilac"),
    ("Mint–Himmel", "Mint–Sky"),
    ("Violett–Blau", "Violet–Blue"),
    ("Die Schrift ist schwarz. Helle bis mittlere Farben lesen sich am besten.", "The text is black. Light to medium colors are easiest to read."),
    // Statuszeile und Bausteine
    ("Neue Konfiguration", "New configuration"),
    ("Geladen", "Loaded"),
    ("Konfiguration fehlerhaft", "Configuration invalid"),
    ("Sicherung als .bak angelegt", "backup saved as .bak"),
    ("Gespeichert", "Saved"),
    ("Speichern fehlgeschlagen", "Saving failed"),
    ("Tresor speichern fehlgeschlagen", "Saving vault failed"),
    ("Aussehen speichern fehlgeschlagen", "Saving appearance failed"),
    ("geerbt", "inherited"),
    ("von", "from"),
    ("geerbt von", "inherited from"),
    ("beendet", "ended"),
    // Hinweise zu Algorithmen
    ("unsicher", "insecure"),
    ("veraltet", "outdated"),
    ("veraltet (SHA-1)", "outdated (SHA-1)"),
    ("veraltet (CBC)", "outdated (CBC)"),
    // Meldungen aus dem Kern
    ("ssh konnte nicht gestartet werden", "Could not start ssh"),
    ("Das Master-Passwort darf nicht leer sein.", "The master password must not be empty."),
    ("Das ist keine gueltige Tresor-Datei.", "This is not a valid vault file."),
    ("Falsches Master-Passwort oder beschaedigte Datei.", "Wrong master password or damaged file."),
    ("Tresor-Inhalt ist unlesbar.", "Vault content is unreadable."),
    ("Tresor-Inhalt ist unlesbar", "Vault content is unreadable"),
    ("Verschluesselung fehlgeschlagen.", "Encryption failed."),
    ("Zufallszahlen nicht verfuegbar", "Random numbers not available"),
    ("Schluesselableitung fehlgeschlagen", "Key derivation failed"),
];

#[cfg(test)]
mod tests {
    use super::*;

    /// Alle Texte, die in einem Quelltext in `tr("...")` stehen.
    fn translated_literals(src: &str) -> Vec<String> {
        let bytes = src.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while let Some(pos) = src[i..].find("tr(\"") {
            let at = i + pos;
            let start = at + 4;
            let Some(end_rel) = src[start..].find('"') else { break };
            let prev_ok = at == 0 || !(bytes[at - 1].is_ascii_alphanumeric() || bytes[at - 1] == b'_');
            if prev_ok {
                out.push(src[start..start + end_rel].to_string());
            }
            i = start + end_rel + 1;
        }
        out
    }

    #[test]
    fn table_has_no_duplicates_or_empty_texts() {
        for (n, (de, en)) in EN.iter().enumerate() {
            assert!(!en.is_empty(), "leere Uebersetzung: {de}");
            assert!(EN.iter().skip(n + 1).all(|(d, _)| d != de), "doppelt: {de}");
        }
    }

    #[test]
    fn every_text_marked_for_translation_is_in_the_table() {
        let sources = [
            ("main.rs", include_str!("main.rs")),
            ("scp.rs", include_str!("scp.rs")),
            ("vault.rs", include_str!("vault.rs")),
            ("session.rs", include_str!("session.rs")),
        ];
        let mut missing = Vec::new();
        for (file, src) in sources {
            for lit in translated_literals(src) {
                if !EN.iter().any(|(d, _)| *d == lit) {
                    missing.push(format!("{file}: {lit}"));
                }
            }
        }
        assert!(missing.is_empty(), "ohne englischen Text: {missing:?}");
    }

    #[test]
    fn switching_language_changes_texts_and_falls_back() {
        set_lang(Lang::En);
        assert_eq!(tr("Beenden"), "Exit");
        assert_eq!(tr("gibt es nicht in der Tabelle"), "gibt es nicht in der Tabelle");
        set_lang(Lang::De);
        assert_eq!(tr("Beenden"), "Beenden");
    }
}
