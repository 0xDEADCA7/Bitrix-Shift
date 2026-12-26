//! Контакты: общий секрет с каждым человеком и список, запертый паролем.
//!
//! Личности здесь нет: контакт — это случайный ключ, свой для каждой пары. Из него
//! обе стороны выводят всё остальное: onion-адреса, ключ шифрования и узор для сверки.
//! Имя хранится только в этом списке и по сети не уходит.

use std::{
    fs::File,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305,
    aead::{Aead, Payload},
};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::sealed::Key;

/// Сторона узора в плитках. Левая и правая половины одинаковы.
pub const SIDE: usize = 8;
pub const MAX_NAME: usize = 40;
pub const MIN_PASSWORD: usize = 8;

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Contact {
    /// Номер строки в этом списке. Собеседнику неизвестен.
    pub id: String,
    root: [u8; 32],
    /// Приглашали мы. Нужно, чтобы стороны не спутали, чей адрес чей.
    host: bool,
    #[serde(default)]
    pub name: String,
    /// Человек сверил узор.
    #[serde(default)]
    pub checked: bool,
    /// Можно соединяться напрямую.
    #[serde(default)]
    pub p2p: bool,
}

impl Drop for Contact {
    fn drop(&mut self) {
        self.root.zeroize();
    }
}

/// Секрет не должен попасть в журнал.
impl std::fmt::Debug for Contact {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "Contact({})", self.id)
    }
}

/// Кто в этом разговоре отправляет файлы.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Way {
    /// Мы.
    Out,
    /// Собеседник.
    In,
}

impl Contact {
    pub(crate) fn new(root: [u8; 32], host: bool) -> Self {
        Self { id: crate::share::random_id(), root, host, name: String::new(), checked: false, p2p: false }
    }

    fn derive(&self, label: &str) -> [u8; 32] {
        let mut out = [0; 32];
        hkdf::Hkdf::<Sha256>::new(Some(b"bitrix-contact-1"), &self.root).expand(label.as_bytes(), &mut out).unwrap();
        out
    }

    /// У каждого направления свои ключи: одновременные раздачи не мешают друг другу.
    fn lane(&self, way: Way, label: &str) -> [u8; 32] {
        let from_host = self.host == (way == Way::Out);
        self.derive(&format!("{label} {}", if from_host { "host" } else { "guest" }))
    }

    pub(crate) fn seed(&self, way: Way) -> [u8; 32] {
        self.lane(way, "onion")
    }

    /// Адрес известен только этим двоим: сеть Tor видит лишь его след, и тот меняется каждый день.
    pub(crate) fn address(&self, way: Way) -> Result<String> {
        crate::tor::address(&crate::tor::public(&self.seed(way)))
    }

    pub(crate) fn key(&self, way: Way) -> Key {
        self.lane(way, "key")[..16].try_into().unwrap()
    }

    /// Узор одинаков у обоих, если между ними никто не встал.
    pub fn tiles(&self) -> [[bool; SIDE]; SIDE] {
        let bits = self.derive("tiles");
        std::array::from_fn(|y| {
            std::array::from_fn(|x| {
                let n = y * SIDE / 2 + x.min(SIDE - 1 - x);
                bits[n / 8] >> (n % 8) & 1 == 1
            })
        })
    }

    /// То же для разговора по телефону.
    pub fn code(&self) -> String {
        let n = u64::from_le_bytes(self.derive("code")[..8].try_into().unwrap()) % 1_000_000;
        format!("{:03} {:03}", n / 1000, n % 1000)
    }

    pub fn title(&self) -> &str {
        if self.name.is_empty() { crate::i18n::t("Без имени") } else { &self.name }
    }

    pub fn rename(&mut self, name: &str) {
        self.name = name.chars().filter(|c| !c.is_control()).take(MAX_NAME).collect::<String>().trim().to_owned();
    }
}

// ---------------------------------------------------------------- хранилище

const MAGIC: &[u8; 4] = b"BXC1";
const HEAD: usize = 4 + 16 + 24;
/// По размеру файла не посчитать контакты.
const PAGE: usize = 16 * 1024;

/// Открытый список: ключ от файла и замок, чтобы вторая копия программы не затёрла изменения.
pub struct Vault {
    path: PathBuf,
    salt: [u8; 16],
    key: Zeroizing<[u8; 32]>,
    _lock: File,
}

fn stretch(password: &str, salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>> {
    let params = argon2::Params::new(512 * 1024, 3, 1, Some(32)).unwrap();
    let mut out = Zeroizing::new([0; 32]);
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, &mut *out)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    Ok(out)
}

fn hold(path: &Path) -> Result<File> {
    let lock = File::options().create(true).truncate(false).write(true).open(path.with_extension("lock"))?;
    if lock.try_lock().is_err() {
        bail!("Контакты уже открыты в другом окне Bitrix");
    }
    Ok(lock)
}

impl Vault {
    pub fn create(path: &Path, password: &str) -> Result<Self> {
        if password.chars().count() < MIN_PASSWORD {
            bail!("Нужно хотя бы {MIN_PASSWORD} символов");
        }
        let lock = hold(path)?;
        if path.exists() {
            bail!("Список контактов уже есть");
        }
        let salt = rand::random();
        let v = Self { path: path.to_owned(), salt, key: stretch(password, &salt)?, _lock: lock };
        v.save(&[])?;
        Ok(v)
    }

    /// `None` — пароль не подошёл.
    pub fn open(path: &Path, password: &str) -> Result<Option<(Self, Vec<Contact>)>> {
        let lock = hold(path)?;
        let raw = std::fs::read(path).context("Список контактов не читается")?;
        if raw.len() < HEAD || &raw[..4] != MAGIC {
            bail!("Файл контактов повреждён");
        }
        let salt: [u8; 16] = raw[4..20].try_into()?;
        let key = stretch(password, &salt)?;
        let nonce: [u8; 24] = raw[20..HEAD].try_into()?;
        let sealed = Payload { msg: &raw[HEAD..], aad: &raw[..20] };
        let Ok(plain) = XChaCha20Poly1305::new((&*key).into()).decrypt(&nonce.into(), sealed) else {
            return Ok(None);
        };
        let plain = Zeroizing::new(plain);
        let len = u32::from_le_bytes(plain.get(..4).context("Файл контактов повреждён")?.try_into()?) as usize;
        let list = serde_json::from_slice(plain.get(4..4 + len).context("Файл контактов повреждён")?)
            .context("Список создан более новой версией Bitrix")?;
        Ok(Some((Self { path: path.to_owned(), salt, key, _lock: lock }, list)))
    }

    /// Пишет рядом и подменяет: при сбое питания останется либо старый список, либо новый.
    pub fn save(&self, list: &[Contact]) -> Result<()> {
        let body = Zeroizing::new(serde_json::to_vec(list)?);
        let mut plain = Zeroizing::new(Vec::with_capacity((body.len() + 4).next_multiple_of(PAGE)));
        plain.extend((body.len() as u32).to_le_bytes());
        plain.extend(&*body);
        let full = plain.len().next_multiple_of(PAGE);
        plain.resize(full, 0);
        let nonce: [u8; 24] = rand::random();
        let mut out = [&MAGIC[..], &self.salt, &nonce].concat();
        let sealed = XChaCha20Poly1305::new((&*self.key).into())
            .encrypt(&nonce.into(), Payload { msg: &plain, aad: &out[..20] })
            .map_err(|_| anyhow::anyhow!("не удалось зашифровать"))?;
        out.extend(sealed);
        let side = self.path.with_extension("new");
        let mut f = File::create(&side)?;
        std::io::Write::write_all(&mut f, &out)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&side, &self.path)?;
        Ok(())
    }
}

/// Стирает список вместе с ключами. Открытый должен быть уже закрыт.
pub fn erase(path: &Path) -> Result<()> {
    let _lock = hold(path)?;
    let _ = std::fs::remove_file(path.with_extension("new"));
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e).context("Список не удалился"),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (Contact, Contact) {
        (Contact::new([5; 32], true), Contact::new([5; 32], false))
    }

    #[test]
    fn both_sides_agree() {
        let (a, b) = pair();
        assert_eq!((a.tiles(), a.code()), (b.tiles(), b.code()));
        assert_eq!(a.address(Way::Out).unwrap(), b.address(Way::In).unwrap());
        assert_eq!(a.address(Way::In).unwrap(), b.address(Way::Out).unwrap());
        assert_eq!(a.key(Way::Out), b.key(Way::In));
        assert_ne!(a.address(Way::Out).unwrap(), a.address(Way::In).unwrap());
        assert_ne!(a.key(Way::Out), a.key(Way::In));
        assert!(a.address(Way::Out).unwrap().ends_with(".onion"));
        assert_ne!(a.id, b.id, "номер строки не должен совпадать у собеседников");
        let other = Contact::new([6; 32], true);
        assert_ne!(other.tiles(), a.tiles());
        for row in a.tiles() {
            assert!((0..SIDE).all(|x| row[x] == row[SIDE - 1 - x]));
        }
        assert!(!format!("{a:?}").contains("5, 5"), "секрет попал в журнал");
    }

    #[test]
    fn names() {
        let (mut a, _) = pair();
        assert_eq!(a.title(), "Без имени");
        a.rename(&format!("  Маша\n{}", "я".repeat(80)));
        assert!(a.name.starts_with("Маша") && a.name.chars().count() <= MAX_NAME);
    }

    #[test]
    fn locked_by_password() {
        let dir = std::env::temp_dir().join(format!("bitrix-book-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("contacts.bin");
        assert!(Vault::create(&path, "коротко").is_err());
        let v = Vault::create(&path, "верный пароль").unwrap();
        let empty = std::fs::metadata(&path).unwrap().len();
        let (mut a, b) = pair();
        a.rename("Секретное имя");
        v.save(&[a.clone(), b]).unwrap();
        let raw = std::fs::read(&path).unwrap();
        assert_eq!(raw.len() as u64, empty, "по размеру видно, сколько контактов");
        for secret in ["Секретное имя".as_bytes(), a.id.as_bytes(), b"root"] {
            assert!(!raw.windows(secret.len()).any(|w| w == secret), "список лежит открытым текстом");
        }
        assert!(Vault::open(&path, "верный пароль").is_err(), "вторая копия открыла занятый список");
        drop(v);
        assert!(Vault::create(&path, "другой пароль").is_err(), "новый список затёр старый");
        assert!(Vault::open(&path, "неверный пароль").unwrap().is_none());
        let (v, list) = Vault::open(&path, "верный пароль").unwrap().unwrap();
        assert!(list.len() == 2 && list[0] == a);
        drop(v);
        // Порча любой части файла замечается.
        for at in [10, 30, 100, raw.len() - 1] {
            let mut bad = raw.clone();
            bad[at] ^= 1;
            std::fs::write(&path, bad).unwrap();
            assert!(!matches!(Vault::open(&path, "верный пароль"), Ok(Some(_))), "порча байта {at}");
        }
        erase(&path).unwrap();
        assert!(!path.exists());
        let _ = std::fs::remove_dir_all(dir);
    }
}
