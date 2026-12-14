//! Kern des SSH-Managers: Baum aus Ordnern/Clients mit feldweiser Vererbung
//! und Speichern/Laden als TOML.
//! Regel: Der naechste gesetzte Wert Richtung Wurzel gewinnt,
//! also ueberschreibt der Client den Ordner, der Unterordner den Elternordner.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

pub mod algorithms;
pub mod appearance;
pub mod highlight;
pub mod i18n;
pub mod scp;
pub mod session;
pub mod term;
pub mod vault;

use highlight::Rule;

pub type NodeId = usize;
use zeroize::Zeroizing;

/// Einstellungen eines Knotens. `None` = nicht gesetzt, wird vererbt.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Settings {
    pub username: Option<String>,
    /// Wird bewusst NICHT in die Datei geschrieben (kein Klartext).
    /// Kommt spaeter in einen verschluesselten Speicher.
    #[serde(skip)]
    pub password: Option<Zeroizing<String>>,
    pub ciphers: Option<Vec<String>>,
    pub kex: Option<Vec<String>>,
    pub macs: Option<Vec<String>>,
    pub host_keys: Option<Vec<String>>,
    pub highlight_profile: Option<String>,
    /// Eigene Highlighting-Regeln. Muss das letzte Feld bleiben (TOML: Tabellen nach einfachen Werten).
    #[serde(default)]
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Kind {
    Folder,
    Client { host: String, port: u16 },
}

/// Feldreihenfolge ist wichtig fuer TOML: erst einfache Werte, dann Tabellen.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Node {
    pub name: String,
    pub parent: Option<NodeId>,
    /// Feste, zufaellige ID. Daran haengen die Passwoerter im Tresor.
    #[serde(default)]
    pub uid: String,
    pub kind: Kind,
    pub settings: Settings,
}

/// Aufgeloester Wert samt Herkunft (fuer die Anzeige "geerbt von ...").
#[derive(Debug, Clone, PartialEq)]
pub struct Inherited<T> {
    pub value: T,
    pub source: NodeId,
}

#[derive(Debug, Clone, Default)]
pub struct Resolved {
    pub username: Option<Inherited<String>>,
    pub password: Option<Inherited<Zeroizing<String>>>,
    pub ciphers: Option<Inherited<Vec<String>>>,
    pub kex: Option<Inherited<Vec<String>>>,
    pub macs: Option<Inherited<Vec<String>>>,
    pub host_keys: Option<Inherited<Vec<String>>>,
    pub highlight_profile: Option<Inherited<String>>,
}

fn new_uid() -> String {
    let mut b = [0u8; 12];
    getrandom::getrandom(&mut b).expect("Zufallszahlen nicht verfuegbar");
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Tree {
    nodes: Vec<Node>,
}

impl Tree {
    pub fn new() -> Self {
        Self::default()
    }

    /// Fuegt einen Knoten hinzu. Der Elternknoten muss bereits existieren
    /// und ein Ordner sein, dadurch sind Zyklen ausgeschlossen.
    pub fn add(&mut self, parent: Option<NodeId>, name: &str, kind: Kind, settings: Settings) -> NodeId {
        if let Some(p) = parent {
            assert!(p < self.nodes.len(), "Elternknoten existiert nicht");
            assert!(self.nodes[p].kind == Kind::Folder, "Elternknoten ist kein Ordner");
        }
        self.nodes.push(Node { name: name.to_string(), parent, uid: new_uid(), kind, settings });
        self.nodes.len() - 1
    }

    pub fn node(&self, id: NodeId) -> &Node {
        &self.nodes[id]
    }

    pub fn node_mut(&mut self, id: NodeId) -> &mut Node {
        &mut self.nodes[id]
    }

    /// Sucht einen Eintrag ueber seine feste ID.
    pub fn find_uid(&self, uid: &str) -> Option<NodeId> {
        self.nodes.iter().position(|n| n.uid == uid)
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Alle vorhandenen IDs (zum Aufraeumen des Passwortspeichers).
    pub fn uids(&self) -> HashSet<String> {
        self.nodes.iter().map(|n| n.uid.clone()).collect()
    }

    /// Vergibt IDs fuer Eintraege ohne ID (aeltere Dateien) und bei Doppelungen.
    fn ensure_uids(&mut self) {
        let mut seen: HashSet<String> = HashSet::new();
        for n in &mut self.nodes {
            if n.uid.is_empty() || seen.contains(&n.uid) {
                n.uid = new_uid();
            }
            seen.insert(n.uid.clone());
        }
    }

    /// Direkte Kinder eines Knotens (None = oberste Ebene), in Reihenfolge des Anlegens.
    pub fn children(&self, parent: Option<NodeId>) -> Vec<NodeId> {
        self.nodes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.parent == parent)
            .map(|(i, _)| i)
            .collect()
    }

    /// Entfernt einen Knoten samt allen Unterelementen. Achtung: Die IDs der
    /// uebrigen Knoten koennen sich dadurch aendern, gemerkte IDs danach verwerfen.
    pub fn remove(&mut self, id: NodeId) {
        let mut doomed = vec![false; self.nodes.len()];
        doomed[id] = true;
        // Eltern stehen immer vor ihren Kindern, ein Durchlauf reicht.
        for i in 0..self.nodes.len() {
            if let Some(p) = self.nodes[i].parent {
                if doomed[p] {
                    doomed[i] = true;
                }
            }
        }
        let mut new_index: Vec<Option<usize>> = vec![None; self.nodes.len()];
        let mut kept: Vec<Node> = Vec::new();
        for (i, node) in self.nodes.drain(..).enumerate() {
            if !doomed[i] {
                new_index[i] = Some(kept.len());
                kept.push(node);
            }
        }
        for n in &mut kept {
            n.parent = n.parent.and_then(|p| new_index[p]);
        }
        self.nodes = kept;
    }

    /// Sucht feldweise vom Knoten aufwaerts den ersten gesetzten Wert.
    fn pick<T: Clone>(&self, id: NodeId, get: impl Fn(&Settings) -> &Option<T>) -> Option<Inherited<T>> {
        let mut cur = Some(id);
        while let Some(i) = cur {
            let n = &self.nodes[i];
            if let Some(v) = get(&n.settings) {
                return Some(Inherited { value: v.clone(), source: i });
            }
            cur = n.parent;
        }
        None
    }

    pub fn resolve(&self, id: NodeId) -> Resolved {
        Resolved {
            username: self.pick(id, |s| &s.username),
            password: self.pick(id, |s| &s.password),
            ciphers: self.pick(id, |s| &s.ciphers),
            kex: self.pick(id, |s| &s.kex),
            macs: self.pick(id, |s| &s.macs),
            host_keys: self.pick(id, |s| &s.host_keys),
            highlight_profile: self.pick(id, |s| &s.highlight_profile),
        }
    }

    /// Regeln vom Wurzelordner bis zum Client zusammenfuehren: gleicher Name = die
    /// tiefere Ebene ersetzt die hoehere (auch zum Abschalten per enabled = false).
    pub fn resolve_rules(&self, id: NodeId) -> Vec<Rule> {
        let mut chain = Vec::new();
        let mut cur = Some(id);
        while let Some(i) = cur {
            chain.push(i);
            cur = self.nodes[i].parent;
        }
        let mut out: Vec<Rule> = Vec::new();
        for &i in chain.iter().rev() {
            out = highlight::merge_rules(out, &self.nodes[i].settings.rules);
        }
        out.retain(|r| r.enabled);
        out
    }

    // ---- Speichern und Laden ----

    pub fn to_toml(&self) -> Result<String, String> {
        toml::to_string_pretty(self).map_err(|e| e.to_string())
    }

    pub fn from_toml(text: &str) -> Result<Tree, String> {
        let mut tree: Tree = toml::from_str(text).map_err(|e| e.to_string())?;
        tree.validate()?;
        tree.ensure_uids();
        Ok(tree)
    }

    /// Prueft eine geladene Datei: Eltern muessen frueher stehen und Ordner sein.
    fn validate(&self) -> Result<(), String> {
        for (i, n) in self.nodes.iter().enumerate() {
            if let Some(p) = n.parent {
                if p >= i {
                    return Err(format!("Knoten '{}' hat einen ungueltigen Elternknoten ({p})", n.name));
                }
                if self.nodes[p].kind != Kind::Folder {
                    return Err(format!("Elternknoten von '{}' ist kein Ordner", n.name));
                }
            }
        }
        Ok(())
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        fs::write(path, self.to_toml()?).map_err(|e| e.to_string())
    }

    pub fn load(path: &Path) -> Result<Tree, String> {
        let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
        Self::from_toml(&text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client() -> Kind {
        Kind::Client { host: "10.0.0.1".into(), port: 22 }
    }

    #[test]
    fn client_overrides_folder() {
        let mut t = Tree::new();
        let f = t.add(None, "Campus", Kind::Folder, Settings {
            username: Some("admin".into()),
            ciphers: Some(vec!["aes256-ctr".into()]),
            ..Default::default()
        });
        let c = t.add(Some(f), "sw-core-01", client(), Settings {
            ciphers: Some(vec!["aes128-cbc".into()]),
            ..Default::default()
        });
        let r = t.resolve(c);
        assert_eq!(r.ciphers.unwrap().source, c); // Client gewinnt
        let u = r.username.unwrap();
        assert_eq!((u.value.as_str(), u.source), ("admin", f)); // geerbt
    }

    #[test]
    fn nearest_folder_wins() {
        let mut t = Tree::new();
        let a = t.add(None, "A", Kind::Folder, Settings { username: Some("root".into()), ..Default::default() });
        let b = t.add(Some(a), "B", Kind::Folder, Settings { username: Some("netadmin".into()), ..Default::default() });
        let c = t.add(Some(b), "sw", client(), Settings::default());
        assert_eq!(t.resolve(c).username.unwrap().value, "netadmin");
    }

    #[test]
    fn unset_stays_none() {
        let mut t = Tree::new();
        let c = t.add(None, "sw", client(), Settings::default());
        assert!(t.resolve(c).password.is_none());
    }

    #[test]
    fn roundtrip_toml() {
        let mut t = Tree::new();
        let f = t.add(None, "Campus", Kind::Folder, Settings {
            username: Some("admin".into()),
            password: Some(Zeroizing::new("geheim".to_string())),
            ciphers: Some(vec!["aes256-ctr".into()]),
            ..Default::default()
        });
        let c = t.add(Some(f), "sw-core-01", client(), Settings::default());
        let text = t.to_toml().unwrap();
        assert!(!text.contains("geheim")); // Passwort nie im Klartext
        let back = Tree::from_toml(&text).unwrap();
        assert_eq!(back.node(f).settings.username.as_deref(), Some("admin"));
        assert_eq!(back.node(f).settings.password, None);
        assert_eq!(back.node(c).kind, client());
        assert_eq!(back.node(c).parent, Some(f));
    }

    #[test]
    fn rejects_bad_parent() {
        let text = "[[nodes]]\nname = \"x\"\nparent = 5\nkind = \"Folder\"\n[nodes.settings]\n";
        assert!(Tree::from_toml(text).is_err());
    }

    #[test]
    fn remove_subtree_keeps_indices_consistent() {
        let mut t = Tree::new();
        let a = t.add(None, "A", Kind::Folder, Settings::default());
        let b = t.add(Some(a), "B", Kind::Folder, Settings::default());
        t.add(Some(b), "c", client(), Settings::default());
        let d = t.add(None, "D", Kind::Folder, Settings::default());
        t.add(Some(d), "e", client(), Settings::default());
        t.remove(a); // entfernt A, B und c
        let roots = t.children(None);
        assert_eq!(roots.len(), 1);
        assert_eq!(t.node(roots[0]).name, "D");
        let kids = t.children(Some(roots[0]));
        assert_eq!(kids.len(), 1);
        assert_eq!(t.node(kids[0]).name, "e");
    }

    #[test]
    fn uids_are_unique_and_survive_saving() {
        let mut t = Tree::new();
        let a = t.add(None, "A", Kind::Folder, Settings::default());
        let b = t.add(Some(a), "b", client(), Settings::default());
        assert_ne!(t.node(a).uid, t.node(b).uid);
        let back = Tree::from_toml(&t.to_toml().unwrap()).unwrap();
        assert_eq!(back.node(a).uid, t.node(a).uid);
        assert_eq!(back.node(b).uid, t.node(b).uid);
    }

    #[test]
    fn old_file_without_uids_gets_them() {
        let text = "[[nodes]]\nname = \"x\"\nkind = \"Folder\"\n[nodes.settings]\n";
        let t = Tree::from_toml(text).unwrap();
        assert!(!t.node(0).uid.is_empty());
    }

    #[test]
    fn rules_merge_by_name() {
        let rule = |name: &str, color: &str, enabled: bool| Rule {
            name: name.into(),
            pattern: "x".into(),
            fg: Some(color.into()),
            bg: None,
            bold: false,
            enabled,
        };
        let mut t = Tree::new();
        let f = t.add(None, "F", Kind::Folder, Settings {
            rules: vec![rule("up", "#00ff00", true), rule("ip", "#00ffff", true)],
            ..Default::default()
        });
        let c = t.add(Some(f), "sw", client(), Settings {
            rules: vec![rule("up", "#ffffff", true), rule("ip", "#00ffff", false)],
            ..Default::default()
        });
        let r = t.resolve_rules(c);
        assert_eq!(r.len(), 1); // "ip" ist am Client abgeschaltet
        assert_eq!(r[0].fg.as_deref(), Some("#ffffff")); // Client ueberschreibt den Ordner
    }
}
