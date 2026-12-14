//! Eigene Highlighting-Regeln: Regex + Farbe. Die Regeln werden zeilenweise auf die
//! sichtbare Terminalausgabe angewendet, der Datenstrom selbst bleibt unveraendert.
//! Bei Ueberschneidungen gewinnt die Regel, die in der Liste weiter oben steht.

use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};

pub type Rgb = (u8, u8, u8);

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    pub name: String,
    pub pattern: String,
    /// Farbe als "#rrggbb"
    pub fg: Option<String>,
    pub bg: Option<String>,
    #[serde(default)]
    pub bold: bool,
    #[serde(default = "yes")]
    pub enabled: bool,
}

/// Legt `over` ueber `base`: Regeln mit gleichem Namen ersetzen die darunter, neue kommen ans Ende.
pub fn merge_rules(mut base: Vec<Rule>, over: &[Rule]) -> Vec<Rule> {
    for r in over {
        match base.iter_mut().find(|x| x.name == r.name) {
            Some(existing) => *existing = r.clone(),
            None => base.push(r.clone()),
        }
    }
    base
}

/// Ein eingefaerbter Bereich einer Zeile (Byte-Positionen).
#[derive(Debug, Clone, PartialEq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub fg: Option<Rgb>,
    pub bg: Option<Rgb>,
    pub bold: bool,
}

pub fn parse_color(s: &str) -> Option<Rgb> {
    let h = s.strip_prefix('#')?;
    if h.len() != 6 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let v = u32::from_str_radix(h, 16).ok()?;
    Some(((v >> 16) as u8, (v >> 8) as u8, v as u8))
}

struct Compiled {
    regex: Regex,
    fg: Option<Rgb>,
    bg: Option<Rgb>,
    bold: bool,
}

pub struct Highlighter {
    rules: Vec<Compiled>,
}

impl Highlighter {
    /// Uebersetzt die Regeln. Ungueltige Regex-Muster werden uebersprungen und
    /// samt Fehlermeldung zurueckgegeben (fuer die Anzeige im Regel-Editor).
    pub fn compile(rules: &[Rule]) -> (Highlighter, Vec<(String, String)>) {
        let mut ok = Vec::new();
        let mut errors = Vec::new();
        for r in rules.iter().filter(|r| r.enabled) {
            match RegexBuilder::new(&r.pattern).size_limit(1 << 20).build() {
                Ok(regex) => ok.push(Compiled {
                    regex,
                    fg: r.fg.as_deref().and_then(parse_color),
                    bg: r.bg.as_deref().and_then(parse_color),
                    bold: r.bold,
                }),
                Err(e) => errors.push((r.name.clone(), e.to_string())),
            }
        }
        (Highlighter { rules: ok }, errors)
    }

    /// Liefert die eingefaerbten Bereiche einer Zeile, sortiert nach Position.
    pub fn spans(&self, line: &str) -> Vec<Span> {
        let mut claimed = vec![false; line.len()];
        let mut spans = Vec::new();
        for c in &self.rules {
            let mk = |start: usize, end: usize| Span { start, end, fg: c.fg, bg: c.bg, bold: c.bold };
            for m in c.regex.find_iter(line) {
                if m.start() == m.end() {
                    continue;
                }
                // Nur die noch freien Teile des Treffers einfaerben.
                let mut seg_start: Option<usize> = None;
                for i in m.start()..m.end() {
                    if !claimed[i] {
                        if seg_start.is_none() {
                            seg_start = Some(i);
                        }
                    } else if let Some(s) = seg_start.take() {
                        spans.push(mk(s, i));
                    }
                }
                if let Some(s) = seg_start {
                    spans.push(mk(s, m.end()));
                }
                for flag in &mut claimed[m.start()..m.end()] {
                    *flag = true;
                }
            }
        }
        spans.sort_by_key(|s| s.start);
        spans
    }
}

/// Startprofil fuer Cisco-Ausgaben.
pub fn default_rules() -> Vec<Rule> {
    let mk = |name: &str, pattern: &str, fg: &str, bg: Option<&str>| Rule {
        name: name.into(),
        pattern: pattern.into(),
        fg: Some(fg.into()),
        bg: bg.map(|b| b.into()),
        bold: false,
        enabled: true,
    };
    vec![
        mk("Fehler", r"^%.*$", "#ffb0b8", Some("#5a2430")),
        mk("down", r"(?i)\b(administratively down|err-disabled|down)\b", "#ff6b7a", None),
        mk("up", r"(?i)\bup\b", "#5ee6a8", None),
        mk("IPv4", r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "#7dd3fc", None),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(name: &str, pattern: &str, fg: &str) -> Rule {
        Rule { name: name.into(), pattern: pattern.into(), fg: Some(fg.into()), bg: None, bold: false, enabled: true }
    }

    #[test]
    fn finds_ip_and_status() {
        let (h, errors) = Highlighter::compile(&default_rules());
        assert!(errors.is_empty());
        let line = "Gi1/0/1 10.10.1.1 up up";
        let texts: Vec<&str> = h.spans(line).iter().map(|s| &line[s.start..s.end]).collect();
        assert_eq!(texts, vec!["10.10.1.1", "up", "up"]);
    }

    #[test]
    fn error_line_gets_background() {
        let (h, _) = Highlighter::compile(&default_rules());
        let spans = h.spans("% Invalid input detected at '^' marker.");
        assert!(spans[0].bg.is_some());
    }

    #[test]
    fn first_rule_wins_on_overlap() {
        let (h, _) = Highlighter::compile(&[rule("a", "abc", "#ff0000"), rule("b", "bcd", "#00ff00")]);
        let s = h.spans("abcd");
        assert_eq!(s.len(), 2);
        assert_eq!((s[0].start, s[0].end, s[0].fg), (0, 3, Some((255, 0, 0))));
        assert_eq!((s[1].start, s[1].end, s[1].fg), (3, 4, Some((0, 255, 0))));
    }

    #[test]
    fn invalid_regex_is_reported_not_fatal() {
        let (h, errors) = Highlighter::compile(&[rule("kaputt", "(", "#ffffff")]);
        assert_eq!(errors.len(), 1);
        assert!(h.spans("x").is_empty());
    }

    #[test]
    fn merge_replaces_by_name_and_appends_new() {
        let base = vec![rule("a", "x", "#ff0000"), rule("b", "y", "#00ff00")];
        let merged = merge_rules(base, &[rule("a", "x", "#0000ff"), rule("c", "z", "#ffffff")]);
        assert_eq!(merged.len(), 3);
        assert_eq!(merged[0].fg.as_deref(), Some("#0000ff")); // an gleicher Stelle ersetzt
        assert_eq!(merged[2].name, "c");
    }

    #[test]
    fn color_parsing() {
        assert_eq!(parse_color("#5ee6a8"), Some((94, 230, 168)));
        assert_eq!(parse_color("#12"), None);
        assert_eq!(parse_color("5ee6a8"), None);
    }
}
