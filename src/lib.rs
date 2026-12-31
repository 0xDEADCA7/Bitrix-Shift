//! Bitrix: передача файлов напрямую между устройствами.

// Асинхронные вызовы Tor и QUIC вложены глубже, чем по умолчанию терпит компилятор.
#![recursion_limit = "256"]

pub mod clean;
pub mod client;
pub mod config;
pub mod contacts;
pub mod engine;
pub mod firewall;
pub mod i18n;
pub mod lan;
pub mod meet;
pub mod nat;
#[cfg(test)]
mod line_sim;
#[cfg(test)]
mod nat_sim;
pub mod p2p;
pub mod people;

mod relay;
pub mod sealed;
pub mod share;
pub mod tor;
pub mod torrent;
pub mod tunnel;
pub mod web;

#[cfg(test)]
#[allow(dead_code)]
#[path = "../tests/common/net.rs"]
mod net;

use std::path::PathBuf;

/// В дереве зависимостей два криптопровайдера, поэтому выбираем явно.
pub fn init() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Включает постквантовый обмен ключами X25519MLKEM768.
pub(crate) fn crypto() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// Уборка, которую нельзя бросить на полпути: порты на роутере, временные папки.
pub(crate) static CLEANING: std::sync::LazyLock<tokio_util::task::TaskTracker> = std::sync::LazyLock::new(Default::default);

/// Ждёт, пока уберётся отменённое: иначе ту же ссылку не открыть снова.
pub(crate) async fn settle() {
    CLEANING.close();
    CLEANING.wait().await;
}

pub fn data_dir() -> anyhow::Result<PathBuf> {
    // Своя папка нужна проверкам, чтобы не задеть открытое приложение.
    let dir = match std::env::var_os("BITRIX_DATA") {
        Some(d) => PathBuf::from(d),
        None => dirs::data_local_dir().ok_or_else(|| anyhow::anyhow!("Нет папки данных"))?.join("Bitrix"),
    };
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Временная папка, которую не тронет уборка, пока жив этот процесс.
pub(crate) struct Work {
    pub dir: PathBuf,
    lock: Option<std::fs::File>,
}

impl Work {
    pub fn new(kind: &str) -> anyhow::Result<Self> {
        let dir = data_dir()?.join(kind).join(share::random_id());
        std::fs::create_dir_all(&dir)?;
        let lock = std::fs::File::create(dir.join("lock"))?;
        lock.lock()?;
        Ok(Self { dir, lock: Some(lock) })
    }
}

impl Drop for Work {
    fn drop(&mut self) {
        self.lock = None;
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Убирает то, что осталось после сбоя или выключения питания.
pub fn purge() {
    let Ok(root) = data_dir() else { return };
    for e in std::fs::read_dir(root.join("torrent")).into_iter().flatten().flatten() {
        let lock = e.path().join("lock");
        let busy = match std::fs::File::open(&lock) {
            Ok(f) => f.try_lock().is_err(),
            // Папку только что создали и ещё не заперли.
            Err(_) => e.metadata().and_then(|m| m.created()).is_ok_and(|t| t.elapsed().is_ok_and(|t| t.as_secs() < 60)),
        };
        if !busy {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}

pub fn human(bytes: u64) -> String {
    let lang = i18n::active();
    let units = match lang {
        i18n::Language::Ru => ["Б", "КБ", "МБ", "ГБ", "ТБ"],
        i18n::Language::Uk => ["Б", "КБ", "МБ", "ГБ", "ТБ"],
        _ => ["B", "KB", "MB", "GB", "TB"],
    };
    let mut v = bytes as f64;
    let mut u = 0;
    while v >= 999.5 && u < units.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    let text = if u == 0 || v >= 99.95 { format!("{v:.0}") } else { format!("{v:.1}").replace(".0", "") };
    let number = if lang == i18n::Language::En { text } else { text.replace('.', ",") };
    format!("{} {}", number, units[u])
}

pub fn plural_files(n: usize) -> String {
    i18n::active().files(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words() {
        assert_eq!(human(0), "0 Б");
        assert_eq!(human(1536), "1,5 КБ");
        assert_eq!(human(1000), "1 КБ");
        assert_eq!(human(2_900_000_000), "2,7 ГБ");
        assert_eq!(plural_files(1), "1 файл");
        assert_eq!(plural_files(11), "11 файлов");
        assert_eq!(plural_files(23), "23 файла");
    }
}
