//! Настройки. Токен Ngrok хранится в защищённом хранилище системы, не в файле.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::{data_dir, firewall::Access, nat::NatOptions};

/// Что о человеке и его файлах узнают другие.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Privacy {
    /// Убирать из файлов автора, место, камеру и прочее.
    pub clean: bool,
    /// Работать только через Tor.
    pub hide_ip: bool,
    /// Вместо имён файлов отправлять номера.
    pub hide_names: bool,
    /// Отдавать страницу обычному браузеру: сквозного шифрования там нет.
    pub browser: bool,
    /// Объявлять раздачу в своей сети.
    pub visible: bool,
}

impl Default for Privacy {
    fn default() -> Self {
        Self { clean: true, hide_ip: false, hide_names: false, browser: true, visible: true }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub language: crate::i18n::Language,
    pub nat: NatOptions,
    pub privacy: Privacy,
    pub downloads: PathBuf,
    pub pin: bool,
    /// Сначала получить все файлы, потом проверить, а не каждый по очереди.
    pub batch: bool,
    /// Когда пускать входящие через брандмауэр Windows.
    pub firewall: Access,
}

impl Default for Config {
    fn default() -> Self {
        let base = dirs::download_dir().or_else(dirs::home_dir).unwrap_or_default();
        Self {
            language: Default::default(),
            nat: NatOptions::default(),
            privacy: Privacy::default(),
            downloads: base.join("Bitrix"),
            pin: true,
            batch: false,
            firewall: Access::default(),
        }
    }
}

impl Config {
    pub fn load() -> Self {
        data_dir()
            .ok()
            .and_then(|d| std::fs::read(d.join("config.json")).ok())
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) {
        let write = || -> anyhow::Result<()> {
            Ok(std::fs::write(data_dir()?.join("config.json"), serde_json::to_vec_pretty(self)?)?)
        };
        if let Err(e) = write() {
            tracing::warn!("настройки не сохранились: {e:#}");
        }
    }
}

fn entry() -> Option<keyring::Entry> {
    keyring::Entry::new("Bitrix", "ngrok-authtoken").ok()
}

pub fn ngrok_token() -> String {
    entry().and_then(|e| e.get_password().ok()).unwrap_or_default()
}

pub fn set_ngrok_token(token: &str) {
    let Some(e) = entry() else { return };
    let r = if token.is_empty() { e.delete_credential() } else { e.set_password(token) };
    if let Err(err) = r {
        tracing::warn!("токен не сохранился: {err}");
    }
}