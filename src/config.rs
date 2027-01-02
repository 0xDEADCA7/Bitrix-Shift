//! Настройки. Токен Ngrok хранится в защищённом хранилище системы, не в файле.

use std::path::{Path, PathBuf};

use anyhow::Result;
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
    /// Файл настроек не прочитался, и действуют запасные.
    #[serde(skip)]
    pub broken: bool,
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
            broken: false,
        }
    }
}

impl Config {
    pub fn load() -> Self {
        data_dir().and_then(|d| Self::read(&d.join("config.json"))).unwrap_or_else(|e| {
            tracing::warn!("настройки не прочитались: {e:#}");
            Self::careful()
        })
    }

    pub fn save(&self) {
        if let Err(e) = data_dir().and_then(|d| self.write(&d.join("config.json"))) {
            tracing::warn!("настройки не сохранились: {e:#}");
        }
    }

    /// Мы не знаем, был ли скрыт IP-адрес, поэтому скрываем.
    fn careful() -> Self {
        let privacy = Privacy { hide_ip: true, ..Default::default() };
        Self { privacy, broken: true, ..Default::default() }
    }

    fn read(path: &Path) -> Result<Self> {
        match std::fs::read(path) {
            Ok(raw) => Ok(serde_json::from_slice(&raw)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    /// Пишет рядом и подменяет: при сбое питания останутся либо старые настройки, либо новые.
    fn write(&self, path: &Path) -> Result<()> {
        let side = path.with_extension(format!("{}.new", std::process::id()));
        let put = || -> Result<()> {
            let mut f = std::fs::File::create(&side)?;
            std::io::Write::write_all(&mut f, &serde_json::to_vec_pretty(self)?)?;
            f.sync_all()?;
            drop(f);
            Ok(std::fs::rename(&side, path)?)
        };
        put().inspect_err(|_| drop(std::fs::remove_file(&side)))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn broken_settings_never_reveal_the_address() -> Result<()> {
        let tmp = crate::Work::new("config")?;
        let path = tmp.dir.join("config.json");
        assert_eq!(Config::read(&path)?.privacy, Privacy::default(), "первый запуск");
        let mut c = Config::default();
        c.privacy.hide_ip = true;
        c.write(&path)?;
        c.write(&path)?;
        assert!(Config::read(&path)?.privacy.hide_ip);
        assert_eq!(std::fs::read_dir(&tmp.dir)?.count(), 2, "рядом остался временный файл");
        let raw = std::fs::read(&path)?;
        for cut in [0, 1, raw.len() / 2, raw.len() - 1] {
            std::fs::write(&path, &raw[..cut])?;
            assert!(Config::read(&path).is_err(), "обрезано до {cut}");
        }
        let c = Config::careful();
        assert!(c.privacy.hide_ip && c.broken);
        Ok(())
    }
}
