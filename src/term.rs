//! Terminal-Modell ohne GUI: verarbeitet die Ausgabe von ssh (Escape-Sequenzen, Cursor,
//! Farben) in einen Bildschirmpuffer und legt die Highlighting-Regeln darueber.
//! Die GUI muss spaeter nur noch die fertig eingefaerbten Zellen zeichnen.

use crate::highlight::{Highlighter, Rgb};

/// Standardfarben des Terminals.
#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub fg: Rgb,
    pub bg: Rgb,
}

impl Default for Theme {
    fn default() -> Self {
        Theme { fg: (215, 222, 250), bg: (6, 10, 30) }
    }
}

/// Eine fertig eingefaerbte Zelle.
#[derive(Debug, Clone, PartialEq)]
pub struct StyledCell {
    pub text: String,
    pub fg: Rgb,
    pub bg: Rgb,
    pub bold: bool,
    pub underline: bool,
}

const ANSI16: [Rgb; 16] = [
    (40, 44, 66), (255, 107, 122), (94, 230, 168), (255, 204, 102),
    (122, 162, 247), (187, 154, 247), (125, 211, 252), (200, 208, 240),
    (86, 92, 128), (255, 138, 150), (130, 240, 190), (255, 220, 140),
    (150, 185, 255), (210, 180, 255), (160, 225, 255), (240, 244, 255),
];

/// xterm-256-Farbpalette.
pub fn idx_to_rgb(i: u8) -> Rgb {
    match i {
        0..=15 => ANSI16[i as usize],
        16..=231 => {
            let n = i - 16;
            let level = |v: u8| if v == 0 { 0 } else { 55 + 40 * v };
            (level(n / 36), level((n / 6) % 6), level(n % 6))
        }
        232..=255 => {
            let g = 8 + 10 * (i - 232);
            (g, g, g)
        }
    }
}

pub struct Term {
    parser: vt100::Parser,
    theme: Theme,
    generation: u64,
}

impl Term {
    pub fn new(rows: u16, cols: u16) -> Self {
        Term { parser: vt100::Parser::new(rows, cols, 2000), theme: Theme::default(), generation: 0 }
    }

    /// Rohe Ausgabe von ssh entgegennehmen.
    pub fn feed(&mut self, bytes: &[u8]) {
        self.parser.process(bytes);
        self.generation = self.generation.wrapping_add(1);
    }

    pub fn resize(&mut self, rows: u16, cols: u16) {
        self.parser.set_size(rows, cols);
        self.generation = self.generation.wrapping_add(1);
    }

    /// (Zeilen, Spalten)
    pub fn size(&self) -> (u16, u16) {
        self.parser.screen().size()
    }

    /// (Zeile, Spalte) des Cursors
    /// Zaehler, der bei jeder Aenderung des Bildschirms steigt (fuer Zwischenspeicher).
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn cursor(&self) -> (u16, u16) {
        self.parser.screen().cursor_position()
    }

    fn color(&self, c: vt100::Color, default: Rgb) -> Rgb {
        match c {
            vt100::Color::Default => default,
            vt100::Color::Idx(i) => idx_to_rgb(i),
            vt100::Color::Rgb(r, g, b) => (r, g, b),
        }
    }

    /// Der sichtbare Bildschirm als Zeilen von Zellen, mit angewendeten Highlighting-Regeln.
    pub fn rows(&self, hl: &Highlighter) -> Vec<Vec<StyledCell>> {
        let screen = self.parser.screen();
        let (rows, cols) = screen.size();
        let mut out = Vec::with_capacity(rows as usize);

        for r in 0..rows {
            let mut line = String::new();
            let mut col_start: Vec<usize> = Vec::with_capacity(cols as usize);
            let mut cells: Vec<StyledCell> = Vec::with_capacity(cols as usize);

            for c in 0..cols {
                col_start.push(line.len());
                match screen.cell(r, c) {
                    Some(cell) => {
                        let s = cell.contents();
                        let text = if cell.is_wide_continuation() {
                            String::new()
                        } else if s.is_empty() {
                            " ".to_string()
                        } else {
                            s.to_string()
                        };
                        line.push_str(&text);
                        let mut fg = self.color(cell.fgcolor(), self.theme.fg);
                        let mut bg = self.color(cell.bgcolor(), self.theme.bg);
                        if cell.inverse() {
                            std::mem::swap(&mut fg, &mut bg);
                        }
                        cells.push(StyledCell { text, fg, bg, bold: cell.bold(), underline: cell.underline() });
                    }
                    None => {
                        line.push(' ');
                        cells.push(StyledCell {
                            text: " ".into(),
                            fg: self.theme.fg,
                            bg: self.theme.bg,
                            bold: false,
                            underline: false,
                        });
                    }
                }
            }

            // Ohne Leerzeichen am Ende, damit z. B. "^%.*$" nicht die ganze Zeile fuellt.
            let trimmed = line.trim_end();
            for span in hl.spans(trimmed) {
                for (c, cell) in cells.iter_mut().enumerate() {
                    let b = col_start[c];
                    if b >= span.start && b < span.end {
                        if let Some(fg) = span.fg {
                            cell.fg = fg;
                        }
                        if let Some(bg) = span.bg {
                            cell.bg = bg;
                        }
                        cell.bold |= span.bold;
                    }
                }
            }
            out.push(cells);
        }
        out
    }
}

/// Text zwischen zwei Zellen (Zeile, Spalte), beide inklusive. Die Reihenfolge der Punkte ist egal.
/// Leerzeichen am Zeilenende und leere Zeilen am Schluss werden weggelassen.
pub fn selection_text(rows: &[Vec<StyledCell>], a: (u16, u16), b: (u16, u16)) -> String {
    let (s, e) = if a <= b { (a, b) } else { (b, a) };
    let mut lines: Vec<String> = Vec::new();
    for r in s.0..=e.0 {
        let Some(row) = rows.get(r as usize) else { break };
        let from = if r == s.0 { s.1 as usize } else { 0 };
        let to = if r == e.0 { (e.1 as usize + 1).min(row.len()) } else { row.len() };
        let mut line = String::new();
        for cell in row.iter().take(to).skip(from) {
            line.push_str(&cell.text);
        }
        lines.push(line.trim_end().to_string());
    }
    while lines.last().map_or(false, |l| l.is_empty()) {
        lines.pop();
    }
    lines.join("\n")
}

/// Eingefuegten Text fuer das Terminal aufbereiten: Zeilenumbruch = Enter (\r).
pub fn paste_bytes(text: &str) -> Vec<u8> {
    text.replace("\r\n", "\r").replace('\n', "\r").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::highlight::default_rules;

    fn row_text(row: &[StyledCell]) -> String {
        row.iter().map(|c| c.text.as_str()).collect()
    }

    #[test]
    fn text_and_highlighting() {
        let mut t = Term::new(5, 40);
        t.feed(b"Gi1/0/1 10.10.1.1 up up\r\n");
        let (h, _) = Highlighter::compile(&default_rules());
        let rows = t.rows(&h);
        assert!(row_text(&rows[0]).starts_with("Gi1/0/1 10.10.1.1 up up"));
        assert_eq!(rows[0][0].fg, Theme::default().fg); // nicht eingefaerbt
        assert_eq!(rows[0][8].fg, (125, 211, 252)); // IP
        assert_eq!(rows[0][18].fg, (94, 230, 168)); // "up"
    }

    #[test]
    fn ansi_colors_are_applied() {
        let mut t = Term::new(3, 20);
        t.feed(b"\x1b[31mrot\x1b[0m ok");
        let (h, _) = Highlighter::compile(&[]);
        let rows = t.rows(&h);
        assert_eq!(rows[0][0].fg, ANSI16[1]);
        assert_eq!(rows[0][4].fg, Theme::default().fg);
    }

    #[test]
    fn error_line_background_stops_at_text_end() {
        let mut t = Term::new(3, 40);
        t.feed(b"% Invalid input");
        let (h, _) = Highlighter::compile(&default_rules());
        let rows = t.rows(&h);
        assert_ne!(rows[0][0].bg, Theme::default().bg);
        assert_eq!(rows[0][30].bg, Theme::default().bg); // Rest der Zeile bleibt normal
    }

    #[test]
    fn resize_changes_size() {
        let mut t = Term::new(24, 80);
        t.resize(30, 100);
        assert_eq!(t.size(), (30, 100));
    }

    fn screen() -> Vec<Vec<StyledCell>> {
        let mut t = Term::new(4, 12);
        t.feed(b"hello world\r\nsecond line\r\nthird");
        let (h, _) = Highlighter::compile(&[]);
        t.rows(&h)
    }

    #[test]
    fn selection_across_rows_and_reversed() {
        let rows = screen();
        assert_eq!(selection_text(&rows, (0, 6), (1, 5)), "world\nsecond");
        assert_eq!(selection_text(&rows, (1, 5), (0, 6)), "world\nsecond"); // umgekehrt
        assert_eq!(selection_text(&rows, (0, 0), (0, 4)), "hello");
    }

    #[test]
    fn selection_drops_trailing_blank_lines() {
        let rows = screen();
        // bis in die leeren Zeilen unten markiert
        assert_eq!(selection_text(&rows, (2, 0), (3, 11)), "third");
    }

    #[test]
    fn paste_uses_carriage_returns() {
        assert_eq!(paste_bytes("a\nb\r\nc"), b"a\rb\rc".to_vec());
    }

    #[test]
    fn palette_ends() {
        assert_eq!(idx_to_rgb(16), (0, 0, 0));
        assert_eq!(idx_to_rgb(231), (255, 255, 255));
        assert_eq!(idx_to_rgb(232), (8, 8, 8));
    }
}
