//! Presentation-only translations. Never apply the dictionary to filenames, links or user input.
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    sync::{
        LazyLock,
        atomic::{AtomicU8, Ordering},
    },
};

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[repr(u8)]
pub enum Language {
    #[default]
    Ru,
    En,
    De,
    Pl,
    Uk,
}

pub const LANGUAGES: [Language; 5] = [
    Language::Ru,
    Language::En,
    Language::De,
    Language::Pl,
    Language::Uk,
];
static ACTIVE: AtomicU8 = AtomicU8::new(0);
static MESSAGES: LazyLock<HashMap<&'static str, [&'static str; 5]>> = LazyLock::new(|| {
    include_str!("../locales/messages.txt")
        .lines()
        .filter_map(|line| {
            let row: [&str; 5] = line.split('|').collect::<Vec<_>>().try_into().ok()?;
            Some((row[0], row))
        })
        .collect()
});

impl Language {
    pub fn activate(self) {
        ACTIVE.store(self as u8, Ordering::Relaxed);
    }
    pub fn code(self) -> &'static str {
        ["ru", "en", "de", "pl", "uk"][self as usize]
    }
    pub fn name(self) -> &'static str {
        ["Русский", "English", "Deutsch", "Polski", "Українська"][self as usize]
    }
    pub fn translate(self, key: &str) -> &str {
        MESSAGES.get(key).map_or(key, |row| row[self as usize])
    }
    pub fn files(self, n: usize) -> String {
        let slavic = match (n % 10, n % 100) {
            (1, x) if x != 11 => 0,
            (2..=4, x) if !(12..=14).contains(&x) => 1,
            _ => 2,
        };
        let word = match self {
            Self::Ru => ["файл", "файла", "файлов"][slavic],
            Self::Uk => ["файл", "файли", "файлів"][slavic],
            Self::Pl => {
                if n == 1 {
                    "plik"
                } else if slavic == 1 {
                    "pliki"
                } else {
                    "plików"
                }
            }
            Self::De => {
                if n == 1 {
                    "Datei"
                } else {
                    "Dateien"
                }
            }
            Self::En => {
                if n == 1 {
                    "file"
                } else {
                    "files"
                }
            }
        };
        format!("{n} {word}")
    }
}
pub fn active() -> Language {
    LANGUAGES[ACTIVE.load(Ordering::Relaxed) as usize]
}
pub fn t(key: &str) -> &str {
    active().translate(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn complete_catalog() {
        let lines = include_str!("../locales/messages.txt").lines();
        assert_eq!(
            lines.clone().count(),
            MESSAGES.len(),
            "duplicate key or wrong column count"
        );
        for (key, row) in MESSAGES.iter() {
            for value in row {
                assert!(!value.trim().is_empty(), "{key}");
                assert_eq!(
                    key.matches("{}").count(),
                    value.matches("{}").count(),
                    "{key}"
                );
            }
        }
        for source in [include_str!("app.rs"), include_str!("friends.rs")] {
            for rest in source.split("t(\"").skip(1) {
                let key = rest.split('"').next().unwrap();
                if key.chars().any(|c| ('а'..='я').contains(&c)) {
                    assert!(MESSAGES.contains_key(key), "{key}");
                }
            }
        }
    }
    #[test]
    fn languages_and_counts() {
        use Language::*;
        assert_eq!(Pl.files(21), "21 plików");
        assert_eq!(Pl.files(22), "22 pliki");
        assert_eq!(Uk.files(11), "11 файлів");
        assert_eq!(Uk.files(21), "21 файл");
        assert_eq!(En.files(1), "1 file");
        assert_eq!(De.files(2), "2 Dateien");
        for lang in LANGUAGES {
            let mut cfg: crate::config::Config = serde_json::from_str("{}").unwrap();
            assert_eq!(cfg.language, Ru);
            cfg.language = lang;
            let data = serde_json::to_string(&cfg).unwrap();
            assert_eq!(
                serde_json::from_str::<crate::config::Config>(&data)
                    .unwrap()
                    .language,
                lang
            );
        }
    }
}
