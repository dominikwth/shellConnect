//! Einstellungen zum Aussehen, die der Benutzer selbst aendern kann (aktuell: Hintergrund).
//! Gespeichert wird getrennt von den Verbindungen in `appearance.toml`.

use crate::highlight::parse_color;
use crate::i18n::Lang;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

const DEFAULT_COLOR: (u8, u8, u8) = (0xee, 0xe0, 0xe5);

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Background {
    /// false = eine Farbe, true = Verlauf von `color1` nach `color2`
    pub gradient: bool,
    pub color1: String,
    pub color2: String,
    /// Richtung des Verlaufs in Grad: 0 = links nach rechts, 90 = oben nach unten
    pub angle: f32,
}

impl Default for Background {
    fn default() -> Self {
        Background { gradient: false, color1: "#eee0e5".into(), color2: "#d8c7f0".into(), angle: 60.0 }
    }
}

impl Background {
    pub fn rgb1(&self) -> (u8, u8, u8) {
        parse_color(&self.color1).unwrap_or(DEFAULT_COLOR)
    }

    pub fn rgb2(&self) -> (u8, u8, u8) {
        parse_color(&self.color2).unwrap_or_else(|| self.rgb1())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Appearance {
    /// Einfache Werte stehen vor Tabellen (TOML).
    pub language: Lang,
    pub background: Background,
}

impl Appearance {
    /// Fehlt die Datei oder ist sie unlesbar, gelten die Standardwerte.
    pub fn load(path: &Path) -> Appearance {
        fs::read_to_string(path)
            .ok()
            .and_then(|t| toml::from_str(&t).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let text = toml::to_string_pretty(self).map_err(|e| e.to_string())?;
        fs::write(path, text).map_err(|e| e.to_string())
    }
}

pub fn lerp_rgb(a: (u8, u8, u8), b: (u8, u8, u8), t: f32) -> (u8, u8, u8) {
    let t = t.clamp(0.0, 1.0);
    let f = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    (f(a.0, b.0), f(a.1, b.1), f(a.2, b.2))
}

/// Position (0..1) auf der Verlaufslinie fuer die vier Ecken eines Rechtecks:
/// links oben, rechts oben, rechts unten, links unten.
/// Ein linearer Verlauf ist zwischen den Ecken exakt, mehr Stuetzpunkte sind nicht noetig.
pub fn corner_t(angle_deg: f32, w: f32, h: f32) -> [f32; 4] {
    let a = angle_deg.to_radians();
    let (dx, dy) = (a.cos(), a.sin());
    let extent = w * dx.abs() + h * dy.abs();
    if extent <= f32::EPSILON {
        return [0.0; 4];
    }
    [(-w / 2.0, -h / 2.0), (w / 2.0, -h / 2.0), (w / 2.0, h / 2.0), (-w / 2.0, h / 2.0)]
        .map(|(x, y)| ((x * dx + y * dy) / extent + 0.5).clamp(0.0, 1.0))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn close(a: [f32; 4], b: [f32; 4]) -> bool {
        a.iter().zip(b.iter()).all(|(x, y)| (x - y).abs() < 1e-4)
    }

    #[test]
    fn gradient_directions() {
        assert!(close(corner_t(0.0, 200.0, 100.0), [0.0, 1.0, 1.0, 0.0])); // links -> rechts
        assert!(close(corner_t(90.0, 200.0, 100.0), [0.0, 0.0, 1.0, 1.0])); // oben -> unten
        assert!(close(corner_t(45.0, 100.0, 100.0), [0.0, 0.5, 1.0, 0.5])); // schraeg
    }

    #[test]
    fn color_mixing_and_fallbacks() {
        assert_eq!(lerp_rgb((0, 0, 0), (200, 100, 50), 0.5), (100, 50, 25));
        assert_eq!(lerp_rgb((10, 10, 10), (20, 20, 20), 5.0), (20, 20, 20)); // begrenzt
        let bad = Background { color1: "kaputt".into(), color2: "auch kaputt".into(), ..Default::default() };
        assert_eq!(bad.rgb1(), (238, 224, 229)); // Standardfarbe
        assert_eq!(bad.rgb2(), bad.rgb1());
    }

    #[test]
    fn save_and_load_roundtrip() {
        let dir = std::env::temp_dir().join(format!("shellconnect-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("appearance.toml");
        let a = Appearance {
            language: Lang::En,
            background: Background { gradient: true, color1: "#112233".into(), color2: "#aabbcc".into(), angle: 120.0 },
        };
        a.save(&path).unwrap();
        assert_eq!(Appearance::load(&path), a);
        assert_eq!(Appearance::load(&dir.join("gibt-es-nicht.toml")), Appearance::default());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
