//! Terminal-Ansicht fuer egui: zeigt eine ssh-Sitzung (Bildschirmpuffer + Highlighting)
//! und reicht Tastatureingaben weiter, solange die Ansicht den Fokus hat.
//! Maus: Text markieren (wird sofort kopiert), Rechtsklick fuegt ein. Strg+Umschalt+C kopiert,
//! Strg+Umschalt+V fuegt ein. Strg+C bricht wie gewohnt ab (^C).

use eframe::egui;
use ssh_manager::highlight::{Highlighter, Rule};
use ssh_manager::session::Session;
use ssh_manager::term::{paste_bytes, selection_text, StyledCell, Term, Theme};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

pub fn rgb(c: (u8, u8, u8)) -> egui::Color32 {
    egui::Color32::from_rgb(c.0, c.1, c.2)
}

/// Tastendruck -> Bytes fuer das Terminal.
fn key_bytes(ev: &egui::Event) -> Option<Vec<u8>> {
    use egui::{Event, Key};
    match ev {
        Event::Text(s) => Some(s.as_bytes().to_vec()),
        Event::Cut => Some(vec![0x18]), // Strg+X
        Event::Key { key, pressed: true, modifiers, .. } => {
            let seq: &[u8] = match key {
                Key::Enter => b"\r",
                Key::Backspace => b"\x7f",
                Key::Tab => b"\t",
                Key::Escape => b"\x1b",
                Key::ArrowUp => b"\x1b[A",
                Key::ArrowDown => b"\x1b[B",
                Key::ArrowRight => b"\x1b[C",
                Key::ArrowLeft => b"\x1b[D",
                Key::Home => b"\x1b[H",
                Key::End => b"\x1b[F",
                Key::Delete => b"\x1b[3~",
                Key::PageUp => b"\x1b[5~",
                Key::PageDown => b"\x1b[6~",
                // Strg+C/V/X kommen als Copy/Paste/Cut-Ereignis und werden dort behandelt.
                Key::C | Key::V | Key::X if modifiers.ctrl => return None,
                _ => {
                    // Strg+Buchstabe -> Steuerzeichen (Strg+A = 0x01 ...)
                    if modifiers.ctrl {
                        let name = key.name();
                        let c = name.chars().next()?;
                        if name.len() == 1 && c.is_ascii_uppercase() {
                            return Some(vec![c as u8 - b'A' + 1]);
                        }
                    }
                    return None;
                }
            };
            Some(seq.to_vec())
        }
        _ => None,
    }
}

/// Markierten Text in die Zwischenablage legen. Liefert true, wenn etwas kopiert wurde.
fn copy_selection(ctx: &egui::Context, sel: Option<((u16, u16), (u16, u16))>, rows: &[Vec<StyledCell>]) -> bool {
    if let Some((a, b)) = sel {
        let text = selection_text(rows, a, b);
        if !text.is_empty() {
            ctx.copy_text(text);
            return true;
        }
    }
    false
}

pub struct TermView {
    pub title: String,
    /// ID des Eintrags, zu dem die Sitzung gehoert (fuer das Nachladen der Regeln).
    pub uid: String,
    term: Arc<Mutex<Term>>,
    session: Session,
    highlighter: Highlighter,
    closed: Arc<AtomicBool>,
    last_size: (u16, u16),
    want_focus: bool,
    /// Markierung (Zeile, Spalte) von Anfang bis Ende, in der Reihenfolge des Ziehens.
    sel: Option<((u16, u16), (u16, u16))>,
    /// Zwischenspeicher: fertig eingefaerbte Zeilen, werden nur bei neuer Ausgabe oder
    /// geaenderten Regeln neu berechnet (nicht bei jedem Neuzeichnen).
    cache: Vec<Vec<StyledCell>>,
    cache_cursor: (u16, u16),
    cache_key: Option<(u64, u64)>,
    rules_gen: u64,
}

impl TermView {
    pub fn open(
        ctx: &egui::Context,
        title: String,
        uid: String,
        args: &[String],
        username: Option<String>,
        password: String,
        rules: &[Rule],
    ) -> Result<TermView, String> {
        let (highlighter, errors) = Highlighter::compile(rules);
        for (name, err) in errors {
            eprintln!("Regel '{name}' ungueltig: {err}");
        }
        let term = Arc::new(Mutex::new(Term::new(24, 80)));
        let closed = Arc::new(AtomicBool::new(false));
        let (term_for_thread, ctx_a) = (Arc::clone(&term), ctx.clone());
        let (closed_for_thread, ctx_b) = (Arc::clone(&closed), ctx.clone());

        let session = Session::spawn(
            args,
            username,
            Some(password),
            move |data| {
                if let Ok(mut t) = term_for_thread.lock() {
                    t.feed(data);
                }
                ctx_a.request_repaint();
            },
            move || {
                closed_for_thread.store(true, Ordering::SeqCst);
                ctx_b.request_repaint();
            },
        )?;

        Ok(TermView { title, uid, term, session, highlighter, closed, last_size: (24, 80), want_focus: true, sel: None, cache: Vec::new(), cache_cursor: (0, 0), cache_key: None, rules_gen: 0 })
    }

    /// Neue Highlighting-Regeln fuer eine laufende Sitzung uebernehmen.
    pub fn set_rules(&mut self, rules: &[Rule]) {
        let (highlighter, _errors) = Highlighter::compile(rules);
        self.highlighter = highlighter;
        self.rules_gen += 1; // Zwischenspeicher ungueltig
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    pub fn show(&mut self, ui: &mut egui::Ui) {
        let font = egui::FontId::monospace(15.0);
        let (cw, ch) = ui.ctx().fonts(|f| (f.glyph_width(&font, 'M'), f.row_height(&font)));
        // Zellgroesse und Startpunkt auf ganze Bildschirmpixel runden, sonst sitzen die
        // Buchstaben auf Bruchteilen von Pixeln und das Schriftbild wird unscharf und ungleichmaessig.
        let ppp = ui.ctx().pixels_per_point();
        let snap = |v: f32| (v * ppp).round().max(1.0) / ppp;
        let (cw, ch) = (snap(cw), snap(ch));
        let theme = Theme::default();
        let closed = self.is_closed();
        let ctx = ui.ctx().clone();

        let (rect, response) = ui.allocate_exact_size(ui.available_size(), egui::Sense::click_and_drag());
        let origin = egui::pos2(snap(rect.min.x + 10.0), snap(rect.min.y + 8.0));

        // Terminalgroesse an den verfuegbaren Platz anpassen.
        let cols = (((rect.width() - 20.0) / cw).floor() as u16).max(2);
        let rows = (((rect.height() - 16.0) / ch).floor() as u16).max(2);
        if (rows, cols) != self.last_size {
            self.last_size = (rows, cols);
            self.sel = None;
            if let Ok(mut t) = self.term.lock() {
                t.resize(rows, cols);
            }
            let _ = self.session.resize(rows, cols);
        }

        // Zeilen nur neu berechnen, wenn sich Bildschirm, Groesse oder Regeln geaendert haben.
        if let Ok(t) = self.term.lock() {
            let key = (t.generation(), self.rules_gen);
            if self.cache_key != Some(key) {
                self.cache = t.rows(&self.highlighter);
                self.cache_cursor = t.cursor();
                self.cache_key = Some(key);
            }
        }

        // ---- Maus: markieren, kopieren, einfuegen ----
        let cell_at = |p: egui::Pos2| -> (u16, u16) {
            let c = ((p.x - origin.x) / cw).floor().clamp(0.0, (cols - 1) as f32) as u16;
            let r = ((p.y - origin.y) / ch).floor().clamp(0.0, (rows - 1) as f32) as u16;
            (r, c)
        };
        if response.hovered() {
            ctx.set_cursor_icon(egui::CursorIcon::Text);
        }
        if response.drag_started_by(egui::PointerButton::Primary) {
            if let Some(p) = response.interact_pointer_pos() {
                let c = cell_at(p);
                self.sel = Some((c, c));
            }
            response.request_focus();
            self.want_focus = false;
        } else if response.dragged_by(egui::PointerButton::Primary) {
            if let (Some(p), Some((a, _))) = (response.interact_pointer_pos(), self.sel) {
                self.sel = Some((a, cell_at(p)));
            }
        }
        if response.drag_stopped() {
            match self.sel {
                Some((a, b)) if a != b => {
                    // Markierter Text liegt sofort in der Zwischenablage.
                    copy_selection(&ctx, self.sel, &self.cache);
                }
                _ => self.sel = None,
            }
        }
        if response.clicked() {
            self.sel = None;
            response.request_focus();
            self.want_focus = false;
        }
        if response.secondary_clicked() {
            response.request_focus();
            self.want_focus = false;
            if !closed {
                let text = arboard::Clipboard::new().ok().and_then(|mut c| c.get_text().ok());
                if let Some(text) = text.filter(|t| !t.is_empty()) {
                    self.sel = None;
                    let _ = self.session.write(&paste_bytes(&text));
                }
            }
        }
        if self.want_focus {
            response.request_focus();
            self.want_focus = false;
        }

        // ---- Tastatur: nur wenn das Terminal den Fokus hat ----
        if response.has_focus() {
            // Tab und Pfeiltasten gehen an das Terminal und nicht an die Fenstersteuerung.
            ui.memory_mut(|m| {
                m.set_focus_lock_filter(
                    response.id,
                    egui::EventFilter { tab: true, horizontal_arrows: true, vertical_arrows: true, escape: true },
                )
            });
            if !closed {
                let (events, shift) = ui.input(|i| (i.events.clone(), i.modifiers.shift));
                for ev in &events {
                    // egui meldet Strg+C / Strg+V (auch mit Umschalt) als Copy / Paste.
                    // Strg+Umschalt+C/V = Kopieren/Einfuegen, Strg+C/V pur geht ans Terminal (^C, ^V).
                    match ev {
                        egui::Event::Copy => {
                            if shift {
                                if copy_selection(&ctx, self.sel, &self.cache) {
                                    self.sel = None;
                                }
                            } else {
                                let _ = self.session.write(&[0x03]);
                            }
                            continue;
                        }
                        egui::Event::Paste(text) => {
                            if shift {
                                if !text.is_empty() {
                                    self.sel = None;
                                    let _ = self.session.write(&paste_bytes(text));
                                }
                            } else {
                                let _ = self.session.write(&[0x16]);
                            }
                            continue;
                        }
                        _ => {}
                    }
                    if let Some(bytes) = key_bytes(ev) {
                        self.sel = None;
                        let _ = self.session.write(&bytes);
                    }
                }
            }
        }

        // ---- Zeichnen: Hintergrund, Markierung, Zellen, Cursor ----
        let painter = ui.painter_at(rect);
        painter.rect(
            rect,
            14.0,
            egui::Color32::from_rgba_unmultiplied(6, 10, 30, 205),
            egui::Stroke::new(1.0_f32, egui::Color32::from_white_alpha(40)),
        );
        let range = self.sel.map(|(a, b)| if a <= b { (a, b) } else { (b, a) });
        {
            let (cursor_row, cursor_col) = self.cache_cursor;
            for (r, row) in self.cache.iter().enumerate() {
                for (c, cell) in row.iter().enumerate() {
                    let pos = origin + egui::vec2(c as f32 * cw, r as f32 * ch);
                    let cell_rect = egui::Rect::from_min_size(pos, egui::vec2(cw, ch));
                    if cell.bg != theme.bg {
                        painter.rect_filled(cell_rect, 0.0, rgb(cell.bg));
                    }
                    let here = (r as u16, c as u16);
                    if range.map_or(false, |(s, e)| here >= s && here <= e) {
                        painter.rect_filled(cell_rect, 0.0, egui::Color32::from_rgba_unmultiplied(70, 130, 255, 120));
                    }
                    if !cell.text.trim().is_empty() {
                        painter.text(pos, egui::Align2::LEFT_TOP, &cell.text, font.clone(), rgb(cell.fg));
                    }
                }
            }
            if !closed {
                let pos = origin + egui::vec2(cursor_col as f32 * cw, cursor_row as f32 * ch);
                painter.rect_filled(
                    egui::Rect::from_min_size(pos, egui::vec2(cw, ch)),
                    0.0,
                    egui::Color32::from_rgba_unmultiplied(255, 255, 255, 90),
                );
            }
        }
    }
}
