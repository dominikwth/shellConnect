//! shellConnect: Ordnerbaum links, Sitzungen als Tabs, Eigenschaften rechts.
// Unter Windows im Release-Build kein zusaetzliches Konsolenfenster oeffnen.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod style;
mod terminal_view;

use eframe::egui;
use ssh_manager::highlight::{default_rules, merge_rules, parse_color, Highlighter, Rule};
use ssh_manager::algorithms::{self, Algorithms};
use ssh_manager::appearance::{Appearance, Background};
use ssh_manager::i18n::{self, tr, Lang};
use ssh_manager::scp::{self, Direction, Transfer};
use ssh_manager::session;
use ssh_manager::term::Theme;
use ssh_manager::vault::Vault;
use ssh_manager::Resolved;
use ssh_manager::{Inherited, Kind, NodeId, Settings, Tree};
use std::path::PathBuf;
use zeroize::{Zeroize, Zeroizing};
use terminal_view::{rgb, TermView};

const WARN: egui::Color32 = egui::Color32::from_rgb(180, 25, 45);
const GOOD: egui::Color32 = egui::Color32::from_rgb(8, 115, 70);
const CAUTION: egui::Color32 = egui::Color32::from_rgb(160, 85, 0);

enum Action {
    Select(NodeId),
    Connect(NodeId),
    Transfer(NodeId),
    EditRules(NodeId),
    AddFolder(Option<NodeId>),
    AddClient(Option<NodeId>),
    AskDelete(NodeId),
    Delete(NodeId),
}

/// Textpuffer fuer das Eigenschaften-Panel.
#[derive(Default)]
struct Edit {
    node: Option<NodeId>,
    name: String,
    host: String,
    port: String,
    username: String,
    password: String,
    kex: String,
    host_keys: String,
    ciphers: String,
    macs: String,
}

/// Hinweistexte "geerbt von ..." fuer leere Felder.
struct Hints {
    username: String,
    password: String,
    kex: String,
    host_keys: String,
    ciphers: String,
    macs: String,
}

struct PwDialog {
    node: NodeId,
    name: String,
    password: String,
    error: Option<String>,
    focus: bool,
}

/// Zustand des Entsperr-Fensters fuer den Passwort-Tresor.
struct UnlockUi {
    creating: bool,
    master: String,
    master2: String,
    error: Option<String>,
    focus: bool,
}

// Eingabepuffer fuer Passwoerter werden beim Verwerfen ueberschrieben.
impl Drop for Edit {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl Drop for PwDialog {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

impl Drop for UnlockUi {
    fn drop(&mut self) {
        self.master.zeroize();
        self.master2.zeroize();
    }
}

impl Drop for TransferDialog {
    fn drop(&mut self) {
        self.password.zeroize();
    }
}

fn parse_opt(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() { None } else { Some(t.to_string()) }
}

fn parse_list(s: &str) -> Option<Vec<String>> {
    let v: Vec<String> = s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect();
    if v.is_empty() { None } else { Some(v) }
}

fn join_list(o: &Option<Vec<String>>) -> String {
    o.as_ref().map(|v| v.join(", ")).unwrap_or_default()
}

fn field(ui: &mut egui::Ui, label: &str, text: &mut String, hint: &str) -> bool {
    ui.label(label);
    ui.add(egui::TextEdit::singleline(text).hint_text(hint).desired_width(f32::INFINITY)).changed()
}

struct TransferDialog {
    name: String,
    host: String,
    port: u16,
    resolved: Resolved,
    direction: Direction,
    local: String,
    remote: String,
    legacy: bool,
    password: String,
    error: Option<String>,
    transfer: Option<Transfer>,
    result: Option<bool>,
}

fn start_transfer(d: &mut TransferDialog, ctx: &egui::Context) {
    d.error = None;
    if d.local.trim().is_empty() || d.remote.trim().is_empty() {
        d.error = Some(tr("Lokaler Pfad und Pfad auf dem Gerät werden benötigt.").to_string());
        return;
    }
    if d.direction == Direction::Upload && !std::path::Path::new(d.local.trim()).is_file() {
        d.error = Some(tr("Die lokale Datei gibt es nicht.").to_string());
        return;
    }
    let args = scp::build_args(d.direction, &d.host, d.port, &d.resolved, d.local.trim(), d.remote.trim(), d.legacy);
    let username = d.resolved.username.as_ref().map(|u| u.value.clone());
    let repaint = ctx.clone();
    match Transfer::start(&args, username, Some(d.password.clone()), move || repaint.request_repaint()) {
        Ok(t) => {
            d.transfer = Some(t);
            d.result = None;
        }
        Err(e) => d.error = Some(e),
    }
}

/// Aufklappbare Auswahlliste fuer ein Algorithmen-Feld. Die Reihenfolge der Klicks
/// ist die Reihenfolge der Bevorzugung. Leer = erben.
fn algo_picker(ui: &mut egui::Ui, label: &str, text: &mut String, available: &[String], hint: &str) -> bool {
    let mut chosen = parse_list(text).unwrap_or_default();
    let before = chosen.clone();
    ui.collapsing(label, |ui| {
        for name in available {
            let mut on = chosen.contains(name);
            let title = match algorithms::weakness(name) {
                Some(w) => egui::RichText::new(format!("{name}  ({})", tr(w))).color(CAUTION),
                None => egui::RichText::new(name.as_str()),
            };
            if ui.checkbox(&mut on, title).changed() {
                if on {
                    chosen.push(name.clone());
                } else {
                    chosen.retain(|c| c != name);
                }
            }
        }
    });
    if chosen.is_empty() {
        ui.weak(hint);
    } else {
        ui.horizontal_wrapped(|ui| {
            for name in chosen.clone() {
                if ui.small_button(format!("{name} ×")).clicked() {
                    chosen.retain(|c| *c != name);
                }
            }
        });
    }
    if chosen != before {
        *text = chosen.join(", ");
        true
    } else {
        false
    }
}

struct RulesDialog {
    node: NodeId,
    name: String,
    /// Eigene Regeln dieses Eintrags (werden bearbeitet).
    rules: Vec<Rule>,
    /// Was von oben geerbt wird (nur Ansicht).
    inherited: Vec<Rule>,
    sample: String,
}

const SAMPLE: &str = "sw-core-01#show ip interface brief
Interface              IP-Address      OK? Method Status                Protocol
GigabitEthernet1/0/1   10.10.1.1       YES manual up                    up
GigabitEthernet1/0/24  unassigned      YES unset  administratively down down
% Invalid input detected at '^' marker.";

fn color_button(ui: &mut egui::Ui, value: &mut Option<String>) -> bool {
    let current = value.as_deref().and_then(parse_color).unwrap_or((255, 255, 255));
    let mut c = [current.0, current.1, current.2];
    if ui.color_edit_button_srgb(&mut c).changed() {
        *value = Some(format!("#{:02x}{:02x}{:02x}", c[0], c[1], c[2]));
        true
    } else {
        false
    }
}

/// Beispieltext mit den Regeln eingefaerbt.
fn preview_job(text: &str, h: &Highlighter, font: egui::FontId) -> egui::text::LayoutJob {
    let theme = Theme::default();
    let plain = egui::TextFormat { font_id: font, color: rgb(theme.fg), ..Default::default() };
    let mut job = egui::text::LayoutJob::default();
    for (n, line) in text.lines().enumerate() {
        if n > 0 {
            job.append("\n", 0.0, plain.clone());
        }
        let mut pos = 0;
        for sp in h.spans(line) {
            if sp.start > pos {
                job.append(&line[pos..sp.start], 0.0, plain.clone());
            }
            let mut f = plain.clone();
            if let Some(c) = sp.fg {
                f.color = rgb(c);
            }
            if let Some(c) = sp.bg {
                f.background = rgb(c);
            }
            job.append(&line[sp.start..sp.end], 0.0, f);
            pos = sp.end;
        }
        if pos < line.len() {
            job.append(&line[pos..], 0.0, plain.clone());
        }
    }
    job
}

/// Regel-Editor. Liefert (etwas geaendert, Fenster schliessen).
fn show_rules(ctx: &egui::Context, d: &mut RulesDialog) -> (bool, bool) {
    let mut changed = false;
    let mut close = false;
    egui::Window::new(format!("Highlighting – {}", d.name))
        .collapsible(false)
        .default_size([720.0, 620.0])
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.label(tr("Die Regeln gelten für diesen Eintrag und alles darunter. Weiter oben = höhere Priorität bei Überschneidungen. Gleicher Name wie eine geerbte Regel = überschreibt sie."));
            ui.horizontal(|ui| {
                if ui.button(tr("+ Neue Regel")).clicked() {
                    let mut k = 1;
                    let name = loop {
                        let n = if k == 1 { tr("Neue Regel").to_string() } else { format!("{} {k}", tr("Neue Regel")) };
                        if !d.rules.iter().any(|r| r.name == n) {
                            break n;
                        }
                        k += 1;
                    };
                    d.rules.push(Rule { name, pattern: String::new(), fg: Some("#ffd479".to_string()), bg: None, bold: false, enabled: true });
                    changed = true;
                }
                if ui.button(tr("Cisco-Standardregeln einfügen")).clicked() {
                    for r in default_rules() {
                        if !d.rules.iter().any(|x| x.name == r.name) {
                            d.rules.push(r);
                            changed = true;
                        }
                    }
                }
            });
            ui.separator();

            egui::ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
                let n = d.rules.len();
                let mut remove: Option<usize> = None;
                let mut swap: Option<(usize, usize)> = None;
                if n == 0 {
                    ui.weak(tr("Noch keine eigenen Regeln an diesem Eintrag."));
                }
                for i in 0..n {
                    ui.push_id(i, |ui| {
                        let r = &mut d.rules[i];
                        ui.group(|ui| {
                            ui.horizontal(|ui| {
                                changed |= ui.checkbox(&mut r.enabled, "").changed();
                                changed |= ui.add(egui::TextEdit::singleline(&mut r.name).desired_width(150.0).hint_text("Name")).changed();
                                ui.label(tr("Farbe"));
                                changed |= color_button(ui, &mut r.fg);
                                let mut has_bg = r.bg.is_some();
                                if ui.checkbox(&mut has_bg, tr("Hintergrund")).changed() {
                                    r.bg = if has_bg { Some("#5a2430".to_string()) } else { None };
                                    changed = true;
                                }
                                if r.bg.is_some() {
                                    changed |= color_button(ui, &mut r.bg);
                                }
                                changed |= ui.checkbox(&mut r.bold, tr("Fett")).changed();
                                if ui.small_button(tr("Auf")).clicked() && i > 0 {
                                    swap = Some((i, i - 1));
                                }
                                if ui.small_button(tr("Ab")).clicked() && i + 1 < n {
                                    swap = Some((i, i + 1));
                                }
                                if ui.small_button("×").clicked() {
                                    remove = Some(i);
                                }
                            });
                            ui.horizontal(|ui| {
                                ui.label("Regex");
                                changed |= ui
                                    .add(egui::TextEdit::singleline(&mut r.pattern).desired_width(f32::INFINITY).hint_text("\\bup\\b"))
                                    .changed();
                            });
                            let mut probe = r.clone();
                            probe.enabled = true;
                            if let Some((_, err)) = Highlighter::compile(&[probe]).1.into_iter().next() {
                                ui.colored_label(WARN, err);
                            }
                        });
                    });
                }
                if let Some((a, b)) = swap {
                    d.rules.swap(a, b);
                    changed = true;
                }
                if let Some(i) = remove {
                    d.rules.remove(i);
                    changed = true;
                }

                if !d.inherited.is_empty() {
                    ui.separator();
                    ui.strong(tr("Geerbt von oben"));
                    let own_names: Vec<String> = d.rules.iter().map(|r| r.name.clone()).collect();
                    for r in d.inherited.clone() {
                        ui.horizontal(|ui| {
                            let color = r.fg.as_deref().and_then(parse_color).unwrap_or((255, 255, 255));
                            let (rect, _) = ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
                            ui.painter().rect_filled(rect, 3.0, rgb(color));
                            ui.label(format!("{}  ·  {}", r.name, r.pattern));
                            if own_names.contains(&r.name) {
                                ui.weak(tr("(hier überschrieben)"));
                            } else {
                                if ui.small_button(tr("Überschreiben")).clicked() {
                                    d.rules.push(r.clone());
                                    changed = true;
                                }
                                if ui.small_button(tr("Abschalten")).clicked() {
                                    let mut off = r.clone();
                                    off.enabled = false;
                                    d.rules.push(off);
                                    changed = true;
                                }
                            }
                        });
                    }
                }
            });

            ui.separator();
            ui.strong(tr("Vorschau (Beispieltext lässt sich ändern)"));
            ui.add(egui::TextEdit::multiline(&mut d.sample).font(egui::TextStyle::Monospace).desired_rows(4).desired_width(f32::INFINITY));
            let effective: Vec<Rule> = merge_rules(d.inherited.clone(), &d.rules).into_iter().filter(|r| r.enabled).collect();
            let (highlighter, _) = Highlighter::compile(&effective);
            let job = preview_job(&d.sample, &highlighter, egui::FontId::monospace(14.0));
            egui::Frame::none().fill(rgb(Theme::default().bg)).rounding(6.0).inner_margin(egui::Margin::same(8.0)).show(ui, |ui| {
                ui.label(job);
            });
            ui.add_space(4.0);
            if ui.button(tr("Schließen")).clicked() {
                close = true;
            }
        });
    (changed, close)
}

fn hex_button(ui: &mut egui::Ui, value: &mut String) -> bool {
    let cur = parse_color(value).unwrap_or((255, 255, 255));
    let mut c = [cur.0, cur.1, cur.2];
    if ui.color_edit_button_srgb(&mut c).changed() {
        *value = format!("#{:02x}{:02x}{:02x}", c[0], c[1], c[2]);
        true
    } else {
        false
    }
}

/// Inhalt des Hintergrund-Fensters. Liefert true, wenn sich etwas geaendert hat.
fn background_ui(ui: &mut egui::Ui, bg: &mut Background) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        changed |= ui.radio_value(&mut bg.gradient, false, tr("Einfarbig")).changed();
        changed |= ui.radio_value(&mut bg.gradient, true, tr("Verlauf")).changed();
    });
    ui.horizontal(|ui| {
        ui.label(if bg.gradient { tr("Farbe 1") } else { tr("Farbe") });
        changed |= hex_button(ui, &mut bg.color1);
        ui.label(bg.color1.clone());
        if bg.gradient {
            ui.add_space(12.0);
            ui.label(tr("Farbe 2"));
            changed |= hex_button(ui, &mut bg.color2);
            ui.label(bg.color2.clone());
        }
    });
    if bg.gradient {
        changed |= ui.add(egui::Slider::new(&mut bg.angle, 0.0..=360.0).text(tr("Richtung")).suffix("°")).changed();
        ui.small(tr("0° = links nach rechts, 90° = oben nach unten, 45° = schräg"));
    }
    ui.separator();
    ui.strong(tr("Vorlagen"));
    const PRESETS: [(&str, bool, &str, &str, f32); 5] = [
        ("Rosé", false, "#eee0e5", "#eee0e5", 0.0),
        ("Hellgrau", false, "#e9eaee", "#e9eaee", 0.0),
        ("Pfirsich–Flieder", true, "#f6d5c4", "#dccaf0", 60.0),
        ("Mint–Himmel", true, "#cdeedd", "#cfe0f7", 90.0),
        ("Violett–Blau", true, "#7c5cff", "#19b5fe", 45.0),
    ];
    ui.horizontal_wrapped(|ui| {
        for (name, gradient, c1, c2, angle) in PRESETS {
            if ui.button(tr(name)).clicked() {
                bg.gradient = gradient;
                bg.color1 = c1.to_string();
                bg.color2 = c2.to_string();
                bg.angle = angle;
                changed = true;
            }
        }
    });
    ui.small(tr("Die Schrift ist schwarz. Helle bis mittlere Farben lesen sich am besten."));
    changed
}

fn seed() -> Tree {
    let mut t = Tree::new();
    t.add(None, tr("Meine Geräte"), Kind::Folder, Settings { rules: default_rules(), ..Default::default() });
    t
}

fn draw_node(ui: &mut egui::Ui, tree: &Tree, id: NodeId, selected: Option<NodeId>, actions: &mut Vec<Action>) {
    let node = tree.node(id);
    let label = if node.name.is_empty() { tr("(ohne Namen)").to_string() } else { node.name.clone() };
    ui.push_id(id, |ui| match &node.kind {
        Kind::Folder => {
            let title = if selected == Some(id) { egui::RichText::new(label).strong() } else { egui::RichText::new(label) };
            let resp = egui::CollapsingHeader::new(title)
                .default_open(true)
                .show(ui, |ui| {
                    for child in tree.children(Some(id)) {
                        draw_node(ui, tree, child, selected, actions);
                    }
                });
            if resp.header_response.clicked() {
                actions.push(Action::Select(id));
            }
            resp.header_response.context_menu(|ui| {
                if ui.button(tr("Neuer Client")).clicked() {
                    actions.push(Action::AddClient(Some(id)));
                    ui.close_menu();
                }
                if ui.button(tr("Neuer Unterordner")).clicked() {
                    actions.push(Action::AddFolder(Some(id)));
                    ui.close_menu();
                }
                if ui.button(tr("Löschen …")).clicked() {
                    actions.push(Action::AskDelete(id));
                    ui.close_menu();
                }
            });
        }
        Kind::Client { .. } => {
            let r = ui.selectable_label(selected == Some(id), format!("•  {label}"));
            if r.clicked() {
                actions.push(Action::Select(id));
            }
            if r.double_clicked() {
                actions.push(Action::Connect(id));
            }
            r.context_menu(|ui| {
                if ui.button(tr("Verbinden")).clicked() {
                    actions.push(Action::Connect(id));
                    ui.close_menu();
                }
                if ui.button(tr("Dateitransfer …")).clicked() {
                    actions.push(Action::Transfer(id));
                    ui.close_menu();
                }
                if ui.button(tr("Löschen …")).clicked() {
                    actions.push(Action::AskDelete(id));
                    ui.close_menu();
                }
            });
        }
    });
}

struct App {
    ctx: egui::Context,
    tree: Tree,
    config_path: PathBuf,
    status: String,
    selected: Option<NodeId>,
    edit: Edit,
    delete_pending: Option<NodeId>,
    views: Vec<TermView>,
    active: usize,
    pw_dialog: Option<PwDialog>,
    algos: Algorithms,
    transfer_dialog: Option<TransferDialog>,
    vault: Option<Vault>,
    vault_path: PathBuf,
    unlock: Option<UnlockUi>,
    rules_dialog: Option<RulesDialog>,
    show_tree: bool,
    show_props: bool,
    about_open: bool,
    appearance: Appearance,
    appearance_path: PathBuf,
    bg_dialog: bool,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> App {
        style::apply(&cc.egui_ctx);
        // Notfall-Schalter fuer die Skalierung, z. B. SHELLCONNECT_SCALE=2 cargo run
        if let Some(scale) = std::env::var("SHELLCONNECT_SCALE").ok().and_then(|v| v.parse::<f32>().ok()) {
            cc.egui_ctx.set_pixels_per_point(scale.clamp(0.5, 4.0));
        }

        let config_path = dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("ssh-manager")
            .join("connections.toml");
        if let Some(dir) = config_path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        // Sprache zuerst laden, damit schon die ersten Meldungen stimmen.
        let appearance_path = config_path.with_file_name("appearance.toml");
        let appearance = Appearance::load(&appearance_path);
        i18n::set_lang(appearance.language);
        let (tree, status) = if config_path.exists() {
            match Tree::load(&config_path) {
                Ok(t) => (t, format!("{}: {}", tr("Geladen"), config_path.display())),
                Err(e) => {
                    let _ = std::fs::copy(&config_path, config_path.with_extension("toml.bak"));
                    (seed(), format!("{} ({e}), {}", tr("Konfiguration fehlerhaft"), tr("Sicherung als .bak angelegt")))
                }
            }
        } else {
            (seed(), tr("Neue Konfiguration").to_string())
        };

        let vault_path = config_path.with_file_name("vault.bin");
        let creating = !vault_path.exists();
        let mut app = App {
            ctx: cc.egui_ctx.clone(),
            tree,
            config_path,
            status,
            selected: None,
            edit: Edit::default(),
            delete_pending: None,
            views: Vec::new(),
            active: 0,
            pw_dialog: None,
            algos: algorithms::detect(),
            transfer_dialog: None,
            vault: None,
            vault_path,
            rules_dialog: None,
            show_tree: true,
            show_props: true,
            about_open: false,
            appearance,
            appearance_path,
            bg_dialog: false,
            unlock: Some(UnlockUi { creating, master: String::new(), master2: String::new(), error: None, focus: true }),
        };
        app.save(); // schreibt auch neu vergebene IDs aelterer Dateien
        app
    }

    fn save(&mut self) {
        self.status = match self.tree.save(&self.config_path) {
            Ok(()) => format!("{}: {}", tr("Gespeichert"), self.config_path.display()),
            Err(e) => format!("{}: {e}", tr("Speichern fehlgeschlagen")),
        };
    }

    fn select(&mut self, id: Option<NodeId>) {
        self.selected = id;
        self.delete_pending = None;
        match id {
            Some(i) => self.load_edit(i),
            None => self.edit = Edit::default(),
        }
    }

    fn load_edit(&mut self, id: NodeId) {
        let n = self.tree.node(id);
        let (host, port) = match &n.kind {
            Kind::Client { host, port } => (host.clone(), port.to_string()),
            Kind::Folder => (String::new(), String::new()),
        };
        self.edit = Edit {
            node: Some(id),
            name: n.name.clone(),
            host,
            port,
            username: n.settings.username.clone().unwrap_or_default(),
            password: n.settings.password.as_ref().map(|p| String::clone(p)).unwrap_or_default(),
            kex: join_list(&n.settings.kex),
            host_keys: join_list(&n.settings.host_keys),
            ciphers: join_list(&n.settings.ciphers),
            macs: join_list(&n.settings.macs),
        };
    }

    /// Puffer -> Baum. Leere Felder bedeuten "nicht gesetzt", also erben.
    fn apply_edit(&mut self) {
        let Some(id) = self.edit.node else { return };
        let e = &self.edit;
        let node = self.tree.node_mut(id);
        node.name = e.name.clone();
        if let Kind::Client { host, port } = &mut node.kind {
            *host = e.host.trim().to_string();
            if let Ok(p) = e.port.trim().parse::<u16>() {
                *port = p;
            }
        }
        node.settings.username = parse_opt(&e.username);
        node.settings.password = if e.password.is_empty() { None } else { Some(Zeroizing::new(e.password.clone())) };
        node.settings.kex = parse_list(&e.kex);
        node.settings.host_keys = parse_list(&e.host_keys);
        node.settings.ciphers = parse_list(&e.ciphers);
        node.settings.macs = parse_list(&e.macs);
        self.sync_vault(id);
    }

    /// Passwort eines Eintrags in den Tresor uebernehmen (oder daraus entfernen).
    fn sync_vault(&mut self, id: NodeId) {
        let Some(vault) = self.vault.as_mut() else { return };
        let node = self.tree.node(id);
        let changed = match &node.settings.password {
            Some(p) => vault.set(&node.uid, p),
            None => vault.remove(&node.uid),
        };
        if changed {
            self.save_vault();
        }
    }

    fn save_vault(&mut self) {
        if let Some(v) = &self.vault {
            if let Err(e) = v.save(&self.vault_path) {
                self.status = format!("{}: {e}", tr("Tresor speichern fehlgeschlagen"));
            }
        }
    }

    /// Entfernt Passwoerter geloeschter Eintraege aus dem Tresor.
    fn prune_vault(&mut self) {
        let keep = self.tree.uids();
        if let Some(v) = self.vault.as_mut() {
            if v.retain_only(&keep) {
                self.save_vault();
            }
        }
    }

    /// Nach dem Entsperren: gespeicherte Passwoerter in den Baum laden.
    fn fill_passwords(&mut self) {
        let Some(vault) = self.vault.as_ref() else { return };
        for i in 0..self.tree.len() {
            if let Some(p) = vault.get(&self.tree.node(i).uid) {
                let p = p.clone();
                self.tree.node_mut(i).settings.password = Some(Zeroizing::new(p));
            }
        }
    }

    fn show_unlock(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default().show(ctx, |_ui| {});
        let mut done: Option<Result<Vault, String>> = None;
        let mut skip = false;
        let path = self.vault_path.clone();
        if let Some(u) = self.unlock.as_mut() {
            egui::Window::new(tr("Passwort-Tresor"))
                .collapsible(false)
                .resizable(false)
                .default_width(400.0)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    if u.creating {
                        ui.label(tr("Lege ein Master-Passwort fest. Damit werden alle gespeicherten Geräte-Passwörter verschlüsselt."));
                        ui.label(tr("Es lässt sich nicht wiederherstellen: Wer es vergisst, verliert die gespeicherten Passwörter."));
                    } else {
                        ui.label(tr("Master-Passwort eingeben, um die gespeicherten Passwörter zu entsperren."));
                    }
                    let first = ui.add(
                        egui::TextEdit::singleline(&mut u.master)
                            .password(true)
                            .hint_text(tr("Master-Passwort"))
                            .desired_width(f32::INFINITY),
                    );
                    if u.focus {
                        first.request_focus();
                        u.focus = false;
                    }
                    let mut enter = first.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if u.creating {
                        let second = ui.add(
                            egui::TextEdit::singleline(&mut u.master2)
                                .password(true)
                                .hint_text(tr("Wiederholen"))
                                .desired_width(f32::INFINITY),
                        );
                        enter |= second.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    }
                    if let Some(e) = &u.error {
                        ui.colored_label(WARN, e);
                    }
                    ui.horizontal(|ui| {
                        let label = if u.creating { tr("Tresor anlegen") } else { tr("Entsperren") };
                        if ui.button(label).clicked() || enter {
                            done = Some(if u.creating {
                                if u.master.len() < 8 {
                                    Err(tr("Mindestens 8 Zeichen.").to_string())
                                } else if u.master != u.master2 {
                                    Err(tr("Die beiden Eingaben stimmen nicht überein.").to_string())
                                } else {
                                    Vault::create(&u.master)
                                }
                            } else {
                                std::fs::read(&path)
                                    .map_err(|e| e.to_string())
                                    .and_then(|bytes| Vault::open(&u.master, &bytes))
                            });
                        }
                        if ui.button(tr("Ohne Tresor starten")).clicked() {
                            skip = true;
                        }
                    });
                    ui.small(format!("{}: {}", tr("Datei"), path.display()));
                });
        }
        if skip {
            self.unlock = None;
            self.status = tr("Ohne Tresor: Passwörter werden nicht gespeichert.").to_string();
        }
        match done {
            Some(Ok(v)) => {
                let creating = self.unlock.as_ref().map(|u| u.creating).unwrap_or(false);
                self.vault = Some(v);
                self.unlock = None;
                self.fill_passwords();
                if creating {
                    self.save_vault();
                }
            }
            Some(Err(e)) => {
                if let Some(u) = self.unlock.as_mut() {
                    u.error = Some(e);
                }
            }
            None => {}
        }
    }

    fn target_parent(&self) -> Option<NodeId> {
        let id = self.selected?;
        match &self.tree.node(id).kind {
            Kind::Folder => Some(id),
            Kind::Client { .. } => self.tree.node(id).parent,
        }
    }

    /// Was wuerde dieser Knoten von oben erben?
    fn hints(&self, id: NodeId) -> Hints {
        let r = self.tree.node(id).parent.map(|p| self.tree.resolve(p)).unwrap_or_default();
        let name = |s: NodeId| self.tree.node(s).name.clone();
        let one = |v: &Option<Inherited<String>>| match v {
            Some(i) => format!("{}: {} ({} {})", tr("geerbt"), i.value, tr("von"), name(i.source)),
            None => tr("nicht gesetzt").to_string(),
        };
        let list = |v: &Option<Inherited<Vec<String>>>| match v {
            Some(i) => format!("{}: {} ({} {})", tr("geerbt"), i.value.join(", "), tr("von"), name(i.source)),
            None => tr("OpenSSH-Standard").to_string(),
        };
        Hints {
            username: one(&r.username),
            password: match &r.password {
                Some(i) => format!("{} {}", tr("geerbt von"), name(i.source)),
                None => tr("nicht gesetzt").to_string(),
            },
            kex: list(&r.kex),
            host_keys: list(&r.host_keys),
            ciphers: list(&r.ciphers),
            macs: list(&r.macs),
        }
    }

    /// Wirksame Werte dieses Knotens: (Text, Name der Quelle, am Eintrag selbst gesetzt?).
    fn effective(&self, id: NodeId) -> Vec<(String, String, bool)> {
        let r = self.tree.resolve(id);
        let src = |s: NodeId| self.tree.node(s).name.clone();
        let mut v = Vec::new();
        if let Some(u) = &r.username {
            v.push((format!("{}: {}", tr("Benutzer"), u.value), src(u.source), u.source == id));
        }
        if let Some(p) = &r.password {
            v.push((format!("{}: ********", tr("Passwort")), src(p.source), p.source == id));
        }
        for (label, l) in [("KEX", &r.kex), ("Host-Key", &r.host_keys), ("Cipher", &r.ciphers), ("MAC", &r.macs)] {
            if let Some(i) = l {
                v.push((format!("{label}: {}", i.value.join(", ")), src(i.source), i.source == id));
            }
        }
        v
    }

    fn connect(&mut self, id: NodeId) {
        if let Kind::Client { .. } = self.tree.node(id).kind {
            let name = self.tree.node(id).name.clone();
            let mut error = None;
            if let Some(p) = self.tree.resolve(id).password {
                match self.open_session(id, String::clone(&p.value)) {
                    Ok(()) => return,
                    Err(e) => error = Some(e),
                }
            }
            self.pw_dialog = Some(PwDialog { node: id, name, password: String::new(), error, focus: true });
        }
    }

    fn open_rules(&mut self, id: NodeId) {
        let node = self.tree.node(id);
        let inherited = node.parent.map(|p| self.tree.resolve_rules(p)).unwrap_or_default();
        self.rules_dialog = Some(RulesDialog {
            node: id,
            name: node.name.clone(),
            rules: node.settings.rules.clone(),
            inherited,
            sample: SAMPLE.to_string(),
        });
    }

    /// Geaenderte Regeln in laufende Sitzungen uebernehmen.
    fn refresh_views(&mut self) {
        for v in &mut self.views {
            if let Some(i) = self.tree.find_uid(&v.uid) {
                let rules = self.tree.resolve_rules(i);
                v.set_rules(&rules);
            }
        }
    }

    fn open_transfer(&mut self, id: NodeId) {
        let node = self.tree.node(id);
        if let Kind::Client { host, port } = &node.kind {
            self.transfer_dialog = Some(TransferDialog {
                name: node.name.clone(),
                host: host.clone(),
                port: *port,
                resolved: self.tree.resolve(id),
                direction: Direction::Upload,
                local: String::new(),
                remote: String::new(),
                legacy: true,
                password: self.tree.resolve(id).password.map(|p| String::clone(&p.value)).unwrap_or_default(),
                error: None,
                transfer: None,
                result: None,
            });
        }
    }

    fn open_session(&mut self, id: NodeId, password: String) -> Result<(), String> {
        let node = self.tree.node(id);
        let Kind::Client { host, port } = &node.kind else { return Err(tr("Kein Client").into()) };
        let resolved = self.tree.resolve(id);
        let rules = self.tree.resolve_rules(id);
        let args = session::build_args(host, *port, &resolved);
        let username = resolved.username.as_ref().map(|u| u.value.clone());
        let title = node.name.clone();
        let uid = node.uid.clone();
        let view = TermView::open(&self.ctx, title, uid, &args, username, password, &rules)?;
        self.views.push(view);
        self.active = self.views.len() - 1;
        Ok(())
    }

    fn apply_actions(&mut self, actions: Vec<Action>) {
        for a in actions {
            match a {
                Action::Select(id) => {
                    if self.selected != Some(id) {
                        self.select(Some(id));
                    }
                }
                Action::Connect(id) => self.connect(id),
                Action::Transfer(id) => self.open_transfer(id),
                Action::EditRules(id) => self.open_rules(id),
                Action::AddFolder(parent) => {
                    let id = self.tree.add(parent, tr("Neuer Ordner"), Kind::Folder, Settings::default());
                    self.select(Some(id));
                    self.save();
                }
                Action::AddClient(parent) => {
                    let kind = Kind::Client { host: "192.168.0.1".to_string(), port: 22 };
                    let id = self.tree.add(parent, tr("Neues Gerät"), kind, Settings::default());
                    self.select(Some(id));
                    self.save();
                }
                Action::AskDelete(id) => {
                    self.select(Some(id));
                    self.delete_pending = Some(id);
                }
                Action::Delete(id) => {
                    self.tree.remove(id);
                    self.prune_vault();
                    self.rules_dialog = None;
                    self.select(None);
                    self.save();
                }
            }
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        style::paint_background(ctx, &self.appearance.background);
        if self.unlock.is_some() {
            self.show_unlock(ctx);
            return;
        }
        let mut actions: Vec<Action> = Vec::new();
        let mut edit_changed = false;
        let hints = self.selected.map(|id| self.hints(id));
        let effective = self.selected.map(|id| self.effective(id)).unwrap_or_default();

        // ---- Menueleiste ----
        let sel = self.selected;
        let sel_client = sel.filter(|&i| matches!(self.tree.node(i).kind, Kind::Client { .. }));
        let target = self.target_parent();
        let mut show_tree = self.show_tree;
        let mut show_props = self.show_props;
        let mut about = false;
        let mut open_bg = false;
        let mut new_lang: Option<Lang> = None;
        egui::TopBottomPanel::top("menu").show_separator_line(false).frame(style::bar_frame()).show(ctx, |ui| {
            egui::menu::bar(ui, |ui| {
                ui.menu_button(tr("Datei"), |ui| {
                    if ui.button(tr("Neuer Ordner")).clicked() {
                        actions.push(Action::AddFolder(target));
                        ui.close_menu();
                    }
                    if ui.button(tr("Neuer Client")).clicked() {
                        actions.push(Action::AddClient(target));
                        ui.close_menu();
                    }
                    ui.separator();
                    ui.add_enabled(false, egui::Button::new(tr("Importieren … (mRemote, CSV: folgt)")));
                    ui.add_enabled(false, egui::Button::new(tr("Exportieren … (folgt)")));
                    ui.separator();
                    if ui.button(tr("Beenden")).clicked() {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
                ui.menu_button(tr("Bearbeiten"), |ui| {
                    if ui.add_enabled(sel.is_some(), egui::Button::new(tr("Löschen …"))).clicked() {
                        if let Some(id) = sel {
                            actions.push(Action::AskDelete(id));
                        }
                        ui.close_menu();
                    }
                    if ui.add_enabled(sel.is_some(), egui::Button::new(tr("Highlighting-Regeln …"))).clicked() {
                        if let Some(id) = sel {
                            actions.push(Action::EditRules(id));
                        }
                        ui.close_menu();
                    }
                });
                ui.menu_button(tr("Ansicht"), |ui| {
                    ui.checkbox(&mut show_tree, tr("Ordnerbaum"));
                    ui.checkbox(&mut show_props, tr("Eigenschaften"));
                    ui.separator();
                    if ui.button(tr("Hintergrund …")).clicked() {
                        open_bg = true;
                        ui.close_menu();
                    }
                    ui.menu_button("Sprache / Language", |ui| {
                        let cur = i18n::lang();
                        if ui.radio(cur == Lang::De, "Deutsch").clicked() {
                            new_lang = Some(Lang::De);
                            ui.close_menu();
                        }
                        if ui.radio(cur == Lang::En, "English").clicked() {
                            new_lang = Some(Lang::En);
                            ui.close_menu();
                        }
                    });
                });
                ui.menu_button(tr("Extras"), |ui| {
                    if ui.add_enabled(sel_client.is_some(), egui::Button::new(tr("Verbinden"))).clicked() {
                        if let Some(id) = sel_client {
                            actions.push(Action::Connect(id));
                        }
                        ui.close_menu();
                    }
                    if ui.add_enabled(sel_client.is_some(), egui::Button::new(tr("Dateitransfer …"))).clicked() {
                        if let Some(id) = sel_client {
                            actions.push(Action::Transfer(id));
                        }
                        ui.close_menu();
                    }
                });
                ui.menu_button(tr("Hilfe"), |ui| {
                    if ui.button(tr("Über shellConnect")).clicked() {
                        about = true;
                        ui.close_menu();
                    }
                });
            });
        });
        self.show_tree = show_tree;
        self.show_props = show_props;
        if about {
            self.about_open = true;
        }
        if open_bg {
            self.bg_dialog = true;
        }
        if let Some(l) = new_lang {
            if l != i18n::lang() {
                i18n::set_lang(l);
                self.appearance.language = l;
                if let Err(e) = self.appearance.save(&self.appearance_path) {
                    self.status = format!("{}: {e}", tr("Aussehen speichern fehlgeschlagen"));
                }
            }
        }

        egui::TopBottomPanel::bottom("status").show_separator_line(false).frame(style::bar_frame()).show(ctx, |ui| {
            ui.small(&self.status);
        });

        // ---- links: Ordnerbaum ----
        if self.show_tree {
        egui::SidePanel::left("tree")
            .show_separator_line(false)
            .default_width(250.0)
            .frame(style::card(14.0).outer_margin(egui::Margin { left: 10.0, right: 5.0, top: 6.0, bottom: 6.0 }))
            .show(ctx, |ui| {
            ui.add_space(4.0);
            ui.heading("shellConnect");
            ui.horizontal(|ui| {
                if ui.button(tr("+ Ordner")).clicked() {
                    actions.push(Action::AddFolder(self.target_parent()));
                }
                if ui.button("+ Client").clicked() {
                    actions.push(Action::AddClient(self.target_parent()));
                }
            });
            ui.separator();
            egui::ScrollArea::vertical().show(ui, |ui| {
                for root in self.tree.children(None) {
                    draw_node(ui, &self.tree, root, self.selected, &mut actions);
                }
            });
        });
        }

        // ---- rechts: Eigenschaften ----
        if self.show_props {
        egui::SidePanel::right("props")
            .show_separator_line(false)
            .default_width(310.0)
            .frame(style::card(14.0).outer_margin(egui::Margin { left: 5.0, right: 10.0, top: 6.0, bottom: 6.0 }))
            .show(ctx, |ui| {
            ui.add_space(4.0);
            ui.heading(tr("Eigenschaften"));
            let (Some(id), Some(h)) = (self.selected, hints.as_ref()) else {
                ui.label(tr("Eintrag in der Liste auswählen."));
                return;
            };
            let is_client = matches!(self.tree.node(id).kind, Kind::Client { .. });
            egui::ScrollArea::vertical().show(ui, |ui| {
                edit_changed |= field(ui, "Name", &mut self.edit.name, "");
                if is_client {
                    edit_changed |= field(ui, "Host", &mut self.edit.host, tr("IP oder Name"));
                    edit_changed |= field(ui, "Port", &mut self.edit.port, "22");
                    ui.horizontal(|ui| {
                        if ui.button(tr("Verbinden")).clicked() {
                            actions.push(Action::Connect(id));
                        }
                        if ui.button(tr("Dateitransfer …")).clicked() {
                            actions.push(Action::Transfer(id));
                        }
                    });
                }
                ui.separator();
                ui.strong(tr("Zugangsdaten (leer = erben)"));
                edit_changed |= field(ui, tr("Benutzer"), &mut self.edit.username, &h.username);
                ui.label(tr("Passwort"));
                let pw = ui.add(
                    egui::TextEdit::singleline(&mut self.edit.password)
                        .password(true)
                        .hint_text(&h.password)
                        .desired_width(f32::INFINITY),
                );
                edit_changed |= pw.changed();
                if self.vault.is_none() {
                    ui.weak(tr("Ohne Tresor: wird nicht dauerhaft gespeichert."));
                }
                ui.separator();
                ui.strong(tr("Verschlüsselung (Auswahl, leer = erben)"));
                edit_changed |= algo_picker(ui, "Key Exchange", &mut self.edit.kex, &self.algos.kex, &h.kex);
                edit_changed |= algo_picker(ui, "Host-Key", &mut self.edit.host_keys, &self.algos.host_keys, &h.host_keys);
                edit_changed |= algo_picker(ui, "Cipher", &mut self.edit.ciphers, &self.algos.ciphers, &h.ciphers);
                edit_changed |= algo_picker(ui, "MAC", &mut self.edit.macs, &self.algos.macs, &h.macs);
                ui.separator();
                ui.strong("Highlighting");
                let own_rules = self.tree.node(id).settings.rules.len();
                if ui.button(format!("{} ({own_rules} {})", tr("Regeln bearbeiten …"), tr("eigene"))).clicked() {
                    actions.push(Action::EditRules(id));
                }
                ui.separator();
                ui.strong(tr("Wirksam"));
                if effective.is_empty() {
                    ui.weak(tr("Nichts gesetzt, es gelten die OpenSSH-Standardwerte."));
                }
                for (text, source, own) in &effective {
                    ui.horizontal_wrapped(|ui| {
                        ui.small(text);
                        if *own {
                            style::chip(ui, tr("hier gesetzt"), CAUTION);
                        } else {
                            style::chip(ui, &format!("{}: {source}", tr("geerbt")), GOOD);
                        }
                    });
                }
                ui.separator();
                if self.delete_pending == Some(id) {
                    ui.colored_label(WARN, tr("Wirklich löschen (inklusive aller Unterelemente)?"));
                    ui.horizontal(|ui| {
                        if ui.button(tr("Ja, löschen")).clicked() {
                            actions.push(Action::Delete(id));
                        }
                        if ui.button(tr("Abbrechen")).clicked() {
                            self.delete_pending = None;
                        }
                    });
                } else if ui.button(tr("Löschen …")).clicked() {
                    self.delete_pending = Some(id);
                }
            });
        });
        }

        // ---- oben: Tabs ----
        let mut close_tab: Option<usize> = None;
        if !self.views.is_empty() {
            let tabs_frame = egui::Frame::none().inner_margin(egui::Margin { left: 5.0, right: 5.0, top: 8.0, bottom: 0.0 });
            egui::TopBottomPanel::top("tabs").show_separator_line(false).frame(tabs_frame).show(ctx, |ui| {
                ui.horizontal(|ui| {
                    for (i, v) in self.views.iter().enumerate() {
                        let label = if v.is_closed() { format!("{} ({})", v.title, tr("beendet")) } else { v.title.clone() };
                        if style::tab(ui, &label, i == self.active).clicked() {
                            self.active = i;
                        }
                        if ui.small_button("×").clicked() {
                            close_tab = Some(i);
                        }
                        ui.add_space(8.0);
                    }
                });
            });
        }

        // ---- Mitte: Terminal ----
        let frame = egui::Frame::none().inner_margin(egui::Margin { left: 5.0, right: 5.0, top: 6.0, bottom: 6.0 });
        egui::CentralPanel::default().frame(frame).show(ctx, |ui| match self.views.get_mut(self.active) {
            Some(v) => v.show(ui),
            None => {
                ui.centered_and_justified(|ui| {
                    ui.weak(tr("Doppelklick auf ein Gerät öffnet eine Sitzung."));
                });
            }
        });

        // ---- Passwort-Dialog ----
        let mut connect_now: Option<(NodeId, String)> = None;
        let mut cancel = ctx.input(|i| i.key_pressed(egui::Key::Escape)) && self.pw_dialog.is_some();
        if let Some(d) = self.pw_dialog.as_mut() {
            egui::Window::new(tr("Verbinden"))
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(format!("{} „{}“", tr("Passwort für"), d.name));
                    let r = ui.add(egui::TextEdit::singleline(&mut d.password).password(true));
                    if d.focus {
                        r.request_focus();
                        d.focus = false;
                    }
                    if let Some(e) = &d.error {
                        ui.colored_label(WARN, e);
                    }
                    let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    ui.horizontal(|ui| {
                        if ui.button(tr("Verbinden")).clicked() || enter {
                            connect_now = Some((d.node, d.password.clone()));
                        }
                        if ui.button(tr("Abbrechen")).clicked() {
                            cancel = true;
                        }
                    });
                });
        }
        if cancel {
            self.pw_dialog = None;
        }
        if let Some((id, pw)) = connect_now {
            match self.open_session(id, pw) {
                Ok(()) => self.pw_dialog = None,
                Err(e) => {
                    if let Some(d) = self.pw_dialog.as_mut() {
                        d.error = Some(e);
                    }
                }
            }
        }

        // ---- Transfer-Dialog ----
        let mut close_transfer = false;
        let mut start = false;
        if let Some(d) = self.transfer_dialog.as_mut() {
            egui::Window::new(format!("{} – {}", tr("Dateitransfer"), d.name))
                .collapsible(false)
                .resizable(false)
                .default_width(440.0)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    let idle = d.transfer.is_none();
                    ui.add_enabled_ui(idle, |ui| {
                        ui.horizontal(|ui| {
                            ui.radio_value(&mut d.direction, Direction::Upload, tr("Zum Gerät hochladen"));
                            ui.radio_value(&mut d.direction, Direction::Download, tr("Vom Gerät herunterladen"));
                        });
                        let (local_hint, remote_hint) = match d.direction {
                            Direction::Upload => (tr("z. B. /home/ich/image.bin"), tr("z. B. flash:/image.bin")),
                            Direction::Download => (tr("z. B. /home/ich/backup.cfg"), tr("z. B. startup-config")),
                        };
                        field(ui, tr("Lokaler Pfad"), &mut d.local, local_hint);
                        field(ui, tr("Pfad auf dem Gerät"), &mut d.remote, remote_hint);
                        ui.label(tr("Passwort"));
                        ui.add(egui::TextEdit::singleline(&mut d.password).password(true).desired_width(f32::INFINITY));
                        ui.checkbox(&mut d.legacy, tr("Klassisches SCP-Protokoll (-O), bei Cisco-Geräten meist nötig"));
                    });
                    if let Some(e) = &d.error {
                        ui.colored_label(WARN, e);
                    }
                    if let Some(t) = d.transfer.as_mut() {
                        let st = t.state();
                        match &st.progress {
                            Some(p) => {
                                ui.label(&p.file);
                                ui.add(egui::ProgressBar::new(p.percent as f32 / 100.0).text(format!(
                                    "{} %   {}   {}   {}",
                                    p.percent, p.transferred, p.speed, p.eta
                                )));
                            }
                            None if d.result.is_none() => {
                                ui.label(tr("Verbinde …"));
                            }
                            None => {}
                        }
                        for m in st.messages.iter().rev().take(4).collect::<Vec<_>>().into_iter().rev() {
                            ui.small(m);
                        }
                        if st.finished && d.result.is_none() {
                            d.result = Some(t.succeeded().unwrap_or(false));
                        }
                    }
                    match d.result {
                        Some(true) => {
                            ui.colored_label(GOOD, tr("Übertragung abgeschlossen."));
                        }
                        Some(false) => {
                            ui.colored_label(WARN, tr("Übertragung fehlgeschlagen. Meldungen siehe oben."));
                        }
                        None => {}
                    }
                    ui.horizontal(|ui| {
                        if d.transfer.is_none() {
                            if ui.button(tr("Übertragen")).clicked() {
                                start = true;
                            }
                        } else if d.result.is_none() {
                            if ui.button(tr("Abbrechen")).clicked() {
                                d.transfer = None;
                            }
                        } else if ui.button(tr("Neuer Transfer")).clicked() {
                            d.transfer = None;
                            d.result = None;
                        }
                        if ui.button(tr("Schließen")).clicked() {
                            close_transfer = true;
                        }
                    });
                });
        }
        if start {
            if let Some(d) = self.transfer_dialog.as_mut() {
                start_transfer(d, ctx);
            }
        }
        if close_transfer {
            self.transfer_dialog = None;
        }

        // ---- Info-Fenster ----
        if self.about_open {
            egui::Window::new(tr("Über shellConnect"))
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .open(&mut self.about_open)
                .show(ctx, |ui| {
                    ui.heading("shellConnect");
                    ui.label(tr("Entwicklungsstand 0.1"));
                    ui.small(tr("SSH und SCP laufen über das System-OpenSSH, Passwörter liegen verschlüsselt im Tresor."));
                });
        }

        // ---- Hintergrund-Fenster ----
        if self.bg_dialog {
            let mut changed = false;
            let mut close = false;
            egui::Window::new(tr("Hintergrund"))
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    changed = background_ui(ui, &mut self.appearance.background);
                    ui.add_space(4.0);
                    if ui.button(tr("Schließen")).clicked() {
                        close = true;
                    }
                });
            if changed {
                if let Err(e) = self.appearance.save(&self.appearance_path) {
                    self.status = format!("{}: {e}", tr("Aussehen speichern fehlgeschlagen"));
                }
            }
            if close {
                self.bg_dialog = false;
            }
        }

        // ---- Regel-Editor ----
        let mut apply_rules: Option<(NodeId, Vec<Rule>)> = None;
        let mut close_rules = false;
        if let Some(d) = self.rules_dialog.as_mut() {
            let (changed, close) = show_rules(ctx, d);
            if changed {
                apply_rules = Some((d.node, d.rules.clone()));
            }
            close_rules = close;
        }
        if let Some((id, rules)) = apply_rules {
            self.tree.node_mut(id).settings.rules = rules;
            self.save();
            self.refresh_views();
        }
        if close_rules {
            self.rules_dialog = None;
        }

        // ---- Aenderungen anwenden ----
        if let Some(i) = close_tab {
            self.views.remove(i);
            if self.active >= self.views.len() {
                self.active = self.views.len().saturating_sub(1);
            }
        }
        if edit_changed {
            self.apply_edit();
            self.save();
        }
        self.apply_actions(actions);
    }
}

fn main() {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([1280.0, 800.0]),
        ..Default::default()
    };
    eframe::run_native("shellConnect", options, Box::new(|cc| Ok(Box::new(App::new(cc))))).unwrap();
}
