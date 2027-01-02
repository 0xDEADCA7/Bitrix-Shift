//! BitTorrent. В рой может войти любой, кто узнал инфохеш, поэтому PIN-код
//! здесь не «дверь», а ключ: файлы упаковываются в зашифрованный контейнер.
//! Без PIN-кода получается обычный торрент для любого клиента.

use std::{
    collections::HashMap,
    fs::File,
    io::{BufReader, BufWriter, Read, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::Aead};
use librqbit::{
    AddTorrent, AddTorrentOptions, AddTorrentResponse, CreateTorrentOptions, DhtSessionConfig, ListenerMode,
    ListenerOptions, ManagedTorrentShared, Session, SessionOptions, TorrentMetadata, create_torrent,
    spawn_utils::BlockingSpawner,
    storage::{
        BoxStorageFactory, StorageFactory, StorageFactoryExt, TorrentStorage,
        filesystem::{FilesystemStorage, FilesystemStorageFactory},
    },
};
use subtle::ConstantTimeEq;
use tokio::{
    net::TcpListener,
    sync::{Mutex, watch},
    task::JoinSet,
};

use crate::{
    CLEANING, Work,
    client::{Note, Progress, publish, safe_path},
    data_dir,
    nat::{self, NatOptions, Ports, lan_ip},
    p2p,
    share::{Entry, Manifest, Remote, Share, random_id},
    web::percent,
};

const MAGIC: &[u8; 8] = b"BITRIX\x00\x01";
const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;
/// Со ссылкой на руках PIN-код можно перебирать у себя сколько угодно, поэтому он
/// вдвое длиннее: шесть цифр нашлись бы за дни, а на двенадцать уйдут тысячи лет.
pub const PIN: usize = 12;

// ---------------------------------------------------------------- ссылка

#[derive(Clone, Debug, PartialEq)]
pub struct Seal {
    salt: [u8; 16],
    /// Позволяет сразу сказать, что PIN неверный, не скачивая файл.
    check: [u8; 8],
    /// Сколько в PIN-коде цифр.
    pub digits: usize,
}

#[derive(Clone, Debug)]
pub struct Magnet {
    /// Ссылка без наших дополнений.
    plain: String,
    pub name: String,
    pub size: u64,
    peers: Vec<SocketAddr>,
    pub seal: Option<Seal>,
    /// Прямой путь к отправителю через NAT, как у P2P. Другие клиенты его пропускают.
    pub road: Option<p2p::Ticket>,
}

impl Magnet {
    pub fn parse(raw: &str) -> Result<Self> {
        let m = librqbit::Magnet::parse(raw).context("Неверная magnet-ссылка")?;
        let id = m.as_id20().context("Такие magnet-ссылки не поддерживаются")?;
        let mut out = Self {
            plain: format!("magnet:?xt=urn:btih:{}", id.as_string()),
            name: m.name.clone().unwrap_or_else(|| "Торрент".into()),
            size: 0,
            peers: vec![],
            seal: None,
            road: None,
        };
        for t in &m.trackers {
            out.plain += &format!("&tr={}", percent(t));
        }
        let mut digits = 6;
        for (k, v) in raw.split_once('?').map_or("", |x| x.1).split('&').filter_map(|p| p.split_once('=')) {
            match k {
                "xl" => out.size = v.parse().unwrap_or(0),
                "x.pe" => out.peers.extend(v.replace("%3A", ":").parse::<SocketAddr>()),
                "x.p2" => out.road = p2p::Ticket::decode(v).ok(),
                "x.bx" => bail!("Ссылка создана старой версией Bitrix"),
                "x.b2" => {
                    let b = hex::decode(v).ok().filter(|b| b.len() == 24).context("Ссылка повреждена")?;
                    out.seal = Some(Seal { salt: b[..16].try_into()?, check: b[16..].try_into()?, digits });
                }
                "x.pin" => digits = v.parse().ok().filter(|n| (1..=PIN).contains(n)).context("Ссылка повреждена")?,
                _ => {}
            }
        }
        out.peers.truncate(8);
        if let Some(s) = &mut out.seal {
            s.digits = digits;
        }
        Ok(out)
    }

    /// Проверяет PIN и возвращает ключ контейнера.
    pub async fn unlock(&self, pin: &str) -> Result<Option<[u8; 32]>> {
        let seal = self.seal.clone().context("Торрент не зашифрован")?;
        let key = key(pin, seal.salt).await?;
        Ok(bool::from(check(&key).ct_eq(&seal.check)).then_some(key))
    }
}

/// Шесть цифр легко перебрать, поэтому каждая попытка намеренно дорогая:
/// полгигабайта памяти, чтобы не помогли и видеокарты.
async fn key(pin: &str, salt: [u8; 16]) -> Result<[u8; 32]> {
    let pin = pin.to_owned();
    tokio::task::spawn_blocking(move || {
        let params = argon2::Params::new(512 * 1024, 3, 1, Some(32)).unwrap();
        let mut out = [0; 32];
        argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
            .hash_password_into(pin.as_bytes(), &salt, &mut out)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok(out)
    })
    .await?
}

fn check(key: &[u8; 32]) -> [u8; 8] {
    blake3::keyed_hash(key, b"pin-check").as_bytes()[..8].try_into().unwrap()
}

// ---------------------------------------------------------------- контейнер

fn nonce(n: u64, last: bool) -> [u8; 12] {
    let mut out = [0; 12];
    out[..8].copy_from_slice(&n.to_be_bytes());
    out[11] = last as u8;
    out
}

/// Номер блока и признак последнего входят в nonce: блоки нельзя
/// переставить, а хвост нельзя незаметно отрезать.
struct Sealer<W: Write> {
    out: W,
    aead: ChaCha20Poly1305,
    buf: Vec<u8>,
    n: u64,
}

impl<W: Write> Sealer<W> {
    fn new(mut out: W, key: &[u8; 32]) -> Result<Self> {
        out.write_all(MAGIC)?;
        Ok(Self { out, aead: ChaCha20Poly1305::new(&(*key).into()), buf: Vec::with_capacity(CHUNK), n: 0 })
    }
    fn flush(&mut self, last: bool) -> Result<()> {
        let sealed = self.aead.encrypt(&nonce(self.n, last).into(), &self.buf[..]).unwrap();
        self.out.write_all(&sealed)?;
        self.buf.clear();
        self.n += 1;
        Ok(())
    }
    fn write(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            if self.buf.len() == CHUNK {
                self.flush(false)?;
            }
            let n = data.len().min(CHUNK - self.buf.len());
            self.buf.extend(&data[..n]);
            data = &data[n..];
        }
        Ok(())
    }
    fn finish(mut self) -> Result<()> {
        self.flush(true)?;
        self.out.flush()?;
        Ok(())
    }
}

struct Opener<R: Read> {
    src: R,
    aead: ChaCha20Poly1305,
    left: u64,
    buf: Vec<u8>,
    pos: usize,
    n: u64,
}

impl<R: Read> Opener<R> {
    fn new(mut src: R, len: u64, key: &[u8; 32]) -> Result<Self> {
        let mut magic = [0; 8];
        src.read_exact(&mut magic)?;
        if &magic != MAGIC {
            bail!("Это не контейнер Bitrix");
        }
        Ok(Self { src, aead: ChaCha20Poly1305::new(&(*key).into()), left: len - 8, buf: vec![], pos: 0, n: 0 })
    }
    fn next(&mut self) -> Result<bool> {
        if self.left == 0 {
            return Ok(false);
        }
        let take = self.left.min((CHUNK + TAG) as u64);
        let mut raw = vec![0; take as usize];
        self.src.read_exact(&mut raw)?;
        self.left -= take;
        self.buf = self
            .aead
            .decrypt(&nonce(self.n, self.left == 0).into(), &raw[..])
            .map_err(|_| anyhow::anyhow!("Контейнер повреждён"))?;
        self.pos = 0;
        self.n += 1;
        Ok(true)
    }
    /// Отдаёт до `max` байт; пустой срез означает конец.
    fn read(&mut self, max: u64) -> Result<&[u8]> {
        while self.pos == self.buf.len() {
            if !self.next()? {
                return Ok(&[]);
            }
        }
        let n = ((self.buf.len() - self.pos) as u64).min(max) as usize;
        self.pos += n;
        Ok(&self.buf[self.pos - n..self.pos])
    }
    fn exact(&mut self, len: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        while out.len() < len {
            let part = self.read((len - out.len()) as u64)?;
            if part.is_empty() {
                bail!("Контейнер обрезан");
            }
            out.extend(part);
        }
        Ok(out)
    }
}

fn pack(files: &[Entry], manifest: &Manifest, key: &[u8; 32], to: &Path) -> Result<()> {
    let mut s = Sealer::new(BufWriter::with_capacity(1 << 20, File::create(to)?), key)?;
    let head = serde_json::to_vec(manifest)?;
    s.write(&(head.len() as u32).to_be_bytes())?;
    s.write(&head)?;
    let mut buf = vec![0; 1 << 20];
    for f in files {
        let mut src = f.open().with_context(|| format!("Не удалось открыть {}", f.name))?;
        let mut left = f.size;
        while left > 0 {
            let n = src.read(&mut buf[..left.min(1 << 20) as usize])?;
            if n == 0 {
                bail!("Файл {} изменился во время упаковки", f.name);
            }
            s.write(&buf[..n])?;
            left -= n as u64;
        }
    }
    s.finish()
}

fn unpack(from: &Path, key: &[u8; 32], tmp: &Path) -> Result<Vec<(PathBuf, PathBuf)>> {
    let f = File::open(from)?;
    let len = f.metadata()?.len();
    let mut o = Opener::new(BufReader::with_capacity(1 << 20, f), len, key)?;
    let n = u32::from_be_bytes(o.exact(4)?.try_into().unwrap()) as usize;
    if n > 32 << 20 {
        bail!("Контейнер повреждён");
    }
    let m: Manifest = serde_json::from_slice(&o.exact(n)?)?;
    let names = m.files.iter().map(|f| safe_path(&f.name)).collect::<Result<Vec<_>>>()?;
    let mut out = Vec::new();
    for (i, (f, name)) in m.files.iter().zip(names).enumerate() {
        let part = tmp.join(format!("{i}.part"));
        let mut w = BufWriter::new(File::create(&part)?);
        let mut left = f.size;
        while left > 0 {
            let chunk = o.read(left)?;
            if chunk.is_empty() {
                bail!("Контейнер обрезан");
            }
            w.write_all(chunk)?;
            left -= chunk.len() as u64;
        }
        w.into_inner().map_err(|e| e.into_error())?.sync_all()?;
        out.push((part, name));
    }
    Ok(out)
}

// ---------------------------------------------------------------- рой

/// Раздаём оригиналы, поэтому открываем их только на чтение: обычное хранилище
/// librqbit открывает файлы на запись и может изменить их.
#[derive(Clone)]
struct ReadOnlyFactory(PathBuf);

struct ReadOnly {
    root: PathBuf,
    files: Vec<Arc<File>>,
}

impl StorageFactory for ReadOnlyFactory {
    type Storage = ReadOnly;
    fn create(&self, _: &ManagedTorrentShared, _: &TorrentMetadata) -> Result<ReadOnly> {
        Ok(ReadOnly { root: self.0.clone(), files: vec![] })
    }
    fn clone_box(&self) -> BoxStorageFactory {
        self.clone().boxed()
    }
}

impl TorrentStorage for ReadOnly {
    fn init(&mut self, _: &ManagedTorrentShared, m: &TorrentMetadata) -> Result<()> {
        self.files = m
            .file_infos
            .iter()
            .map(|f| Ok(Arc::new(File::open(self.root.join(&f.relative_filename))?)))
            .collect::<Result<_>>()?;
        Ok(())
    }
    fn pread_exact(&self, id: usize, mut offset: u64, mut buf: &mut [u8]) -> Result<()> {
        let f = self.files.get(id).context("нет такого файла")?;
        while !buf.is_empty() {
            #[cfg(windows)]
            let n = std::os::windows::fs::FileExt::seek_read(&**f, buf, offset)?;
            #[cfg(unix)]
            let n = std::os::unix::fs::FileExt::read_at(&**f, buf, offset)?;
            if n == 0 {
                bail!("файл стал короче");
            }
            offset += n as u64;
            buf = &mut buf[n..];
        }
        Ok(())
    }
    fn pwrite_all(&self, _: usize, _: u64, _: &[u8]) -> Result<()> {
        bail!("раздача только для чтения")
    }
    fn remove_file(&self, _: usize, _: &Path) -> Result<()> {
        bail!("раздача только для чтения")
    }
    fn remove_directory_if_empty(&self, _: &Path) -> Result<()> {
        Ok(())
    }
    fn ensure_file_length(&self, _: usize, _: u64) -> Result<()> {
        Ok(())
    }
    fn take(&self) -> Result<Box<dyn TorrentStorage>> {
        Ok(Box::new(ReadOnly { root: self.root.clone(), files: self.files.clone() }))
    }
}

/// Имена из чужого торрента проверяем раньше, чем библиотека создаст по ним файлы:
/// `C:x.dll` для неё обычное имя, а для Windows — путь мимо папки загрузок.
#[derive(Clone, Default)]
struct Guarded(FilesystemStorageFactory);

impl StorageFactory for Guarded {
    type Storage = FilesystemStorage;
    fn create(&self, s: &ManagedTorrentShared, m: &TorrentMetadata) -> Result<FilesystemStorage> {
        for f in m.file_infos.iter() {
            local_name(&f.relative_filename).map_err(|e| BadName(format!("{e:#}")))?;
        }
        self.0.create(s, m)
    }
    fn clone_box(&self) -> BoxStorageFactory {
        self.clone().boxed()
    }
}

fn local_name(rel: &Path) -> Result<PathBuf> {
    safe_path(&rel.to_string_lossy().replace('\\', "/"))
}

/// Такой торрент не спасёт и другой путь к отправителю.
#[derive(Debug)]
struct BadName(String);
impl std::fmt::Display for BadName {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for BadName {}

static SESSION: Mutex<Option<Arc<Session>>> = Mutex::const_new(None);

async fn session() -> Result<Arc<Session>> {
    let mut slot = SESSION.lock().await;
    if let Some(s) = &*slot {
        return Ok(s.clone());
    }
    Ok(slot.insert(new_session(true).await?).clone())
}

/// Уходит из роя и DHT: там виден IP-адрес.
pub async fn leave() {
    if let Some(s) = SESSION.lock().await.take() {
        s.stop().await;
    }
}

async fn new_session(network: bool) -> Result<Arc<Session>> {
    let dir = data_dir()?.join("torrent");
    std::fs::create_dir_all(&dir)?;
    let opts = SessionOptions {
        dht: network.then(|| DhtSessionConfig { persistence: None, ..Default::default() }),
        listen: Some(ListenerOptions {
            mode: ListenerMode::TcpAndUtp,
            enable_upnp_port_forwarding: network,
            ..Default::default()
        }),
        // Соседям по сети о раздаче не кричим: адрес уже есть в ссылке.
        disable_local_service_discovery: true,
        // Как анонимный режим обычных клиентов: без названия и с новым номером.
        client_name_and_version: Some(String::new()),
        peer_id: Some(librqbit::dht::Id20::new(rand::random())),
        ..Default::default()
    };
    Session::new_with_opts(dir, opts).await.context("Не удалось запустить BitTorrent")
}

/// Владеет только нашей регистрацией. Запуск могут отменить до создания Host
/// или пока готовый Host ждёт другие ветки join!.
struct Registration {
    session: Arc<Session>,
    id: Option<usize>,
    temp: Option<Work>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        if let Some(id) = self.id.take()
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            let session = self.session.clone();
            let temp = self.temp.take();
            rt.spawn(CLEANING.track_future(async move {
                let _ = session.delete(id.into(), false).await;
                drop(temp);
            }));
        }
    }
}

pub struct Host {
    pub link: String,
    handle: Arc<librqbit::ManagedTorrent>,
    registration: Registration,
    road: Option<p2p::Host>,
    ports: Ports,
}

impl Host {
    pub async fn start(paths: &[PathBuf], share: &Share, opt: &NatOptions, status: impl Fn(&str)) -> Result<Self> {
        status("Подключаемся к BitTorrent");
        let session = session().await?;
        let port = session.announce_port().context("Не удалось занять порт")?;
        // Обычному торренту нужен открытый порт хотя бы у одного. Чтобы раздача
        // дошла и без него, ведём получателя тем же путём, что и в P2P.
        let (host, road, ports) = tokio::join!(
            Self::start_in(session, paths, share, status),
            p2p::Host::tunnel(port, opt),
            nat::open_tcp(port, opt),
        );
        let mut host = host?;
        host.ports = ports;
        match road {
            Ok(r) => host.lead(r),
            Err(e) => tracing::warn!("прямой путь для торрента не открылся: {e:#}"),
        }
        Ok(host)
    }

    fn lead(&mut self, road: p2p::Host) {
        self.link += &format!("&x.p2={}", road.ticket.encode());
        self.road = Some(road);
    }

    async fn start_in(session: Arc<Session>, paths: &[PathBuf], share: &Share, status: impl Fn(&str)) -> Result<Self> {
        let mut temp = Some(Work::new("torrent")?);
        let work = temp.as_ref().unwrap().dir.clone();
        let (path, name, seal) = if let Some(pin) = &share.pin {
            ensure!((1..=PIN).contains(&pin.chars().count()), "В PIN-коде для торрента может быть до {PIN} цифр");
            status("Шифруем файлы");
            let salt: [u8; 16] = rand::random();
            let key = key(pin, salt).await?;
            let to = work.join("files.bitrix");
            let (files, manifest, out) = (share.files.clone(), share.manifest(), to.clone());
            tokio::task::spawn_blocking(move || pack(&files, &manifest, &key, &out)).await??;
            (to, "files.bitrix".to_owned(), Some(Seal { salt, check: check(&key), digits: pin.chars().count() }))
        } else if let ([one], [f]) = (paths, share.files.as_slice())
            && *one == f.path
            && f.untouched()
        {
            // Лишь одиночный файл можно отдать напрямую. Передача папки в
            // create_torrent заново обошла бы её после проверки метаданных.
            f.open()?;
            temp = None;
            (one.clone(), f.name.clone(), None)
        } else {
            status("Готовим файлы");
            let dir = work.join("out");
            let files = share.files.clone();
            // Имя для magnet и корень дерева берём только из проверенного списка.
            let (name, d) = match files.as_slice() {
                [f] if !f.name.contains('/') => (f.name.clone(), dir.clone()),
                [first, ..] if paths.len() == 1
                    && files.iter().all(Entry::untouched)
                    && let Some((root, _)) = first.name.split_once('/') => (root.to_owned(), dir.clone()),
                _ => ("Files".to_owned(), dir.join("Files")),
            };
            tokio::task::spawn_blocking(move || -> Result<()> {
                for f in &files {
                    let to = d.join(safe_path(&f.name)?);
                    std::fs::create_dir_all(to.parent().unwrap())?;
                    let mut source = f.open()?;
                    if f.clean.is_none() {
                        match std::fs::hard_link(&f.path, &to) {
                            Ok(()) => continue,
                            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                                bail!("Файл с именем «{}» уже есть", f.name);
                            }
                            // На другом томе жёсткая ссылка невозможна.
                            Err(_) => {}
                        }
                    }
                    // Существующий путь может быть жёсткой ссылкой на оригинал.
                    let mut copy = File::create_new(&to)?;
                    if std::io::copy(&mut source, &mut copy)? != f.size {
                        bail!("Файл {} изменился во время упаковки", f.name);
                    }
                }
                Ok(())
            })
            .await??;
            (dir.join(&name), name, None)
        };
        status("Считаем хеши");
        let made = create_torrent(
            &path,
            CreateTorrentOptions { name: Some(&name), ..Default::default() },
            &BlockingSpawner::new(4),
        )
        .await?;
        let added = session
            .add_torrent(
                AddTorrent::from_bytes(made.as_bytes()?),
                Some(AddTorrentOptions {
                    overwrite: true,
                    output_folder: Some(made.output_folder.to_str().context("Недопустимый путь")?.to_owned()),
                    storage_factory: Some(ReadOnlyFactory(made.output_folder.clone()).boxed()),
                    ..Default::default()
                }),
            )
            .await?;
        let AddTorrentResponse::Added(id, handle) = added else {
            bail!("Этот торрент уже скачивается или раздаётся здесь");
        };
        let registration = Registration { session: session.clone(), id: Some(id), temp };
        handle.wait_until_initialized().await?;

        let size = handle.stats().total_bytes;
        let mut link = format!("magnet:?xt=urn:btih:{}&dn={}&xl={size}", made.info_hash().as_string(), percent(&name));
        // Подсказка для получателя в той же сети: не нужно ждать DHT.
        if let (Some(ip), Some(port)) = (lan_ip(), session.announce_port()) {
            link += &format!("&x.pe={ip}:{port}");
        }
        if let Some(s) = &seal {
            link += &format!("&x.b2={}&x.pin={}", hex::encode([&s.salt[..], &s.check].concat()), s.digits);
        }
        Ok(Self { link, handle, registration, road: None, ports: Ports::default() })
    }

    /// Передаёт раздаче, кому и сколько отдано.
    pub fn count(&self, share: &Share) {
        let total = self.handle.stats().total_bytes;
        let Some(live) = self.handle.live() else {
            return;
        };
        // Библиотека не отдаёт наружу сам тип фильтра, только его запись в JSON.
        let Ok(all) = serde_json::from_str(r#"{"state":"all"}"#) else {
            return;
        };
        // Один получатель часто приходит двумя путями сразу: напрямую и через пробитый NAT.
        let callers = self.road.as_ref().map(|r| r.callers.lock().unwrap().clone()).unwrap_or_default();
        let mut people = HashMap::<String, (u64, bool)>::new();
        for (id, p) in live.per_peer_stats_snapshot(all).peers {
            if p.counters.uploaded_bytes == 0 {
                continue;
            }
            let who = id.parse::<SocketAddr>().ok().and_then(|a| {
                let same = p2p::caller(a.ip().to_canonical(), 0);
                callers.get(&a).cloned().or_else(|| callers.values().any(|c| *c == same).then_some(same))
            });
            if who.is_some() {
                // До появления второго пути его могли считать отдельно.
                share.forget(&id);
            }
            let sum = people.entry(who.unwrap_or(id)).or_default();
            sum.0 += p.counters.uploaded_bytes;
            sum.1 |= p.state == "live";
        }
        for (who, (sent, live)) in people {
            share.observe(&who, sent, total, live);
        }
    }

    pub async fn close(mut self) {
        if self.registration.session.delete(self.handle.id().into(), false).await.is_ok() {
            self.registration.id = None;
        }
        if let Some(r) = self.road.take() {
            r.close().await;
        }
        self.ports.close().await;
    }
}

/// Прямой путь к отправителю. Для BitTorrent это сосед на этом же компьютере:
/// всё, что ему пишут, уходит через пробитый NAT.
pub struct Road {
    addr: SocketAddr,
    state: watch::Receiver<Way>,
    _task: JoinSet<()>,
}

#[derive(Clone, PartialEq)]
enum Way {
    Searching,
    Open,
    Closed(String),
}

impl Road {
    pub async fn new(m: &Magnet, opt: &NatOptions) -> Option<Self> {
        let (ticket, opt) = (m.road.clone()?, opt.clone());
        let door = TcpListener::bind("127.0.0.1:0").await.ok()?;
        let addr = door.local_addr().ok()?;
        let (tx, state) = watch::channel(Way::Searching);
        let mut task = JoinSet::new();
        task.spawn(async move {
            let dialer = loop {
                match p2p::Dialer::connect(ticket.clone(), opt.clone(), &|_| {}).await {
                    Ok(d) => break Arc::new(d),
                    Err(e) => {
                        tracing::info!("прямой путь для торрента: {e:#}");
                        tx.send_replace(Way::Closed(format!("{e:#}")));
                        tokio::time::sleep(Duration::from_secs(2)).await;
                    }
                }
            };
            tx.send_replace(Way::Open);
            let mut calls = JoinSet::new();
            loop {
                tokio::select! {
                    Ok((local, _)) = door.accept() => {
                        let d = dialer.clone();
                        calls.spawn(async move {
                            if let Ok(io) = d.open().await {
                                p2p::weld(io, local).await;
                            }
                        });
                    }
                    Some(_) = calls.join_next() => {}
                }
            }
        });
        Some(Self { addr, state, _task: task })
    }

    fn is_open(&self) -> bool {
        *self.state.borrow() == Way::Open
    }

    async fn opened(&self) {
        let mut s = self.state.clone();
        if s.wait_for(|w| *w == Way::Open).await.is_err() {
            std::future::pending().await
        }
    }

    /// Почему путь не нашёлся.
    fn why(&self) -> Option<String> {
        match &*self.state.borrow() {
            Way::Closed(e) => Some(e.clone()),
            _ => None,
        }
    }
}

/// Добавляет торрент. Как только открывается прямой путь, зовёт отправителя и по нему.
/// Возвращает ещё и то, был ли этот путь среди адресов.
async fn add(
    session: &Arc<Session>,
    m: &Magnet,
    road: Option<&Road>,
    opts: impl Fn() -> AddTorrentOptions,
) -> Result<(AddTorrentResponse, bool)> {
    let go = |peers: Vec<SocketAddr>| {
        session.add_torrent(
            AddTorrent::from_url(m.plain.clone()),
            Some(AddTorrentOptions { initial_peers: Some(peers), overwrite: true, ..opts() }),
        )
    };
    let find = async {
        if let Some(r) = road {
            if !r.is_open() {
                tokio::select! {
                    // Рой может быть недоступен совсем, тогда остаётся ждать прямого пути.
                    found = go(m.peers.clone()) => match found {
                        Ok(a) => return Ok((a, false)),
                        Err(e) if e.chain().any(|c| c.is::<BadName>()) => return Err(e),
                        Err(_) => r.opened().await,
                    },
                    _ = r.opened() => {}
                }
            }
            // Адрес из ссылки — тот же отправитель: второй путь к нему ни к чему.
            return Ok((go(vec![r.addr]).await?, true));
        }
        Ok((go(m.peers.clone()).await?, true))
    };
    match tokio::time::timeout(Duration::from_secs(120), find).await {
        Ok(r) => r,
        Err(_) => {
            bail!(road.and_then(Road::why).unwrap_or_else(|| "Отправитель остановил раздачу или не в сети".into()))
        }
    }
}

/// Узнаёт состав обычного торрента до скачивания.
pub async fn peek(m: &Magnet, road: Option<&Road>) -> Result<Manifest> {
    peek_in(session().await?, m, road).await
}

async fn peek_in(session: Arc<Session>, m: &Magnet, road: Option<&Road>) -> Result<Manifest> {
    let (r, _) = add(&session, m, road, || AddTorrentOptions { list_only: true, ..Default::default() }).await?;
    let AddTorrentResponse::ListOnly(r) = r else { bail!("Этот торрент уже скачивается") };
    let mut files = Vec::new();
    for f in r.info.iter_file_details() {
        local_name(&f.filename.to_pathbuf())?;
        files.push(Remote { name: f.filename.to_string().replace('\\', "/"), size: f.len });
    }
    Ok(Manifest { files })
}

pub async fn download(
    m: &Magnet,
    road: Option<&Road>,
    key: Option<[u8; 32]>,
    dest: &Path,
    progress: &Progress,
) -> Result<Vec<PathBuf>> {
    download_in(session().await?, m, road, key, dest, progress).await
}

/// Убирает торрент и временную папку, даже если скачивание отменили.
struct Cleanup(Arc<Session>, Option<usize>, PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let (s, id, dir) = (self.0.clone(), self.1, self.2.clone());
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(CLEANING.track_future(async move {
                if let Some(id) = id {
                    let _ = s.delete(id.into(), false).await;
                }
                // Последние блоки могут ещё дописываться.
                for _ in 0..20 {
                    let _ = tokio::fs::remove_dir_all(&dir).await;
                    if !dir.exists() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }));
        }
    }
}

async fn download_in(
    session: Arc<Session>,
    m: &Magnet,
    road: Option<&Road>,
    key: Option<[u8; 32]>,
    dest: &Path,
    progress: &Progress,
) -> Result<Vec<PathBuf>> {
    let tmp = dest.join(format!(".bitrix-{}", &random_id()[..8]));
    tokio::fs::create_dir_all(&tmp).await?;
    let mut guard = Cleanup(session.clone(), None, tmp.clone());
    let data = tmp.join("data");
    let folder = data.to_str().context("Недопустимый путь")?.to_owned();
    let opts = || AddTorrentOptions {
        output_folder: Some(folder.clone()),
        storage_factory: Some(Guarded::default().boxed()),
        ..Default::default()
    };
    progress.note(Note::Alone);
    let mut seen = Instant::now();
    let (id, handle, names) = 'again: loop {
        let (added, complete) = add(&session, m, road, opts).await?;
        let AddTorrentResponse::Added(id, handle) = added else {
            bail!("Этот торрент уже скачивается или раздаётся здесь");
        };
        guard.1 = Some(id);
        let names: Vec<(PathBuf, PathBuf)> = handle.with_metadata(|m| {
            m.file_infos
                .iter()
                .map(|f| {
                    let rel = &f.relative_filename;
                    Ok((data.join(rel), local_name(rel)?))
                })
                .collect::<Result<Vec<_>>>()
        })??;
        let waiter = handle.clone();
        let mut done = waiter.wait_until_completed();
        loop {
            let s = handle.stats();
            progress.total.store(s.total_bytes, Ordering::Relaxed);
            // Проверенные куски идут скачками по несколько мегабайт, поэтому считаем пришедшее.
            let came = s.live.as_ref().map_or(0, |l| l.snapshot.fetched_bytes);
            progress.done.store(s.progress_bytes.max(came.min(s.total_bytes)), Ordering::Relaxed);
            let alone = s.live.as_ref().is_none_or(|l| l.snapshot.peer_stats.live == 0);
            if !alone {
                seen = Instant::now();
            }
            // В торренте нет прощального сообщения: видно только, что раздающих не осталось.
            progress.note(if alone && seen.elapsed() > Duration::from_secs(2) { Note::Alone } else { Note::Fine });
            // Зашифрованный архив есть только у отправителя, ждать кого-то ещё незачем.
            if key.is_some() && seen.elapsed() > Duration::from_secs(75) {
                bail!(
                    road.and_then(Road::why)
                        .unwrap_or_else(|| "Отправитель остановил раздачу или вышел из сети".into())
                );
            }
            // Прямой путь открылся позже: новых соседей на ходу библиотека не берёт.
            if alone && !complete && road.is_some_and(Road::is_open) {
                session.delete(id.into(), false).await?;
                guard.1 = None;
                continue 'again;
            }
            tokio::select! {
                r = &mut done => {
                    r?;
                    drop(done);
                    break 'again (id, handle, names);
                }
                _ = tokio::time::sleep(Duration::from_millis(250)) => {}
            }
        }
    };
    session.delete(id.into(), false).await?;
    guard.1 = None;
    drop(handle);
    progress.note(Note::Checking);
    let ready = match key {
        None => names,
        Some(key) => {
            let [(sealed, _)] = &names[..] else { bail!("Это не контейнер Bitrix") };
            let (sealed, tmp) = (sealed.clone(), tmp.clone());
            tokio::task::spawn_blocking(move || unpack(&sealed, &key, &tmp)).await??
        }
    };
    let mut out = Vec::new();
    for (from, name) in ready {
        let to = dest.join(name);
        tokio::fs::create_dir_all(to.parent().unwrap()).await?;
        out.push(publish(&from, &to).await?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Проверяем подготовку без DHT, внешних адресов и проброса портов.
    async fn review_session(dir: PathBuf) -> Result<Arc<Session>> {
        let opts = SessionOptions {
            dht: None,
            listen: None,
            disable_local_service_discovery: true,
            ..Default::default()
        };
        Ok(Session::new_with_opts(dir, opts).await?)
    }

    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn review_torrent_preserves_both_originals() -> Result<()> {
        crate::init();
        let tmp = Work::new("review")?;
        let a = tmp.dir.join("one/Отчёт.txt");
        let b = tmp.dir.join("two/отчёт.txt");
        std::fs::create_dir_all(a.parent().unwrap())?;
        std::fs::create_dir_all(b.parent().unwrap())?;
        std::fs::write(&a, "first")?;
        std::fs::write(&b, "second")?;
        let paths = [a.clone(), b.clone()];
        let mut files = crate::share::collect(&paths)?;
        assert!(crate::share::scrub(&mut files).is_empty());
        let share = Share::new(files, None, false);
        let session = review_session(tmp.dir.clone()).await?;
        // Допустим как отказ при коллизии, так и переименование копии.
        if let Ok(host) = Host::start_in(session.clone(), &paths, &share, |_| {}).await {
            host.close().await;
        }
        session.stop().await;
        assert_eq!(std::fs::read_to_string(a)?, "first");
        assert_eq!(std::fs::read_to_string(b)?, "second");
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn review_numbered_files_hide_parent_directory() -> Result<()> {
        crate::init();
        let tmp = Work::new("review")?;
        let folder = tmp.dir.join("OriginalFolder");
        std::fs::create_dir(&folder)?;
        std::fs::write(folder.join("1.txt"), "example")?;
        let paths = [folder];
        let mut files = crate::share::collect(&paths)?;
        assert!(crate::share::scrub(&mut files).is_empty());
        crate::share::number(&mut files);
        assert_eq!(files[0].name, "1.txt");
        let share = Share::new(files, None, false);
        let session = review_session(tmp.dir.clone()).await?;
        let host = Host::start_in(session.clone(), &paths, &share, |_| {}).await?;
        let name = Magnet::parse(&host.link)?.name;
        host.close().await;
        session.stop().await;
        assert_ne!(name, "OriginalFolder");
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn review_torrent_only_uses_the_checked_file_list() -> Result<()> {
        crate::init();
        let tmp = Work::new("review")?;
        let folder = tmp.dir.join("Album");
        std::fs::create_dir(&folder)?;
        std::fs::write(folder.join("first.txt"), "example")?;
        let paths = [folder];
        let mut files = crate::share::collect(&paths)?;
        assert!(crate::share::scrub(&mut files).is_empty());
        let share = Share::new(files, None, false);
        let session = review_session(tmp.dir.clone()).await?;
        std::fs::write(paths[0].join("later.jpg"), include_bytes!("../tests/samples/a.jpg"))?;
        let host = Host::start_in(session.clone(), &paths, &share, |_| {}).await?;
        assert_eq!(host.handle.stats().total_bytes, share.total());
        assert_eq!(Magnet::parse(&host.link)?.name, "Album");
        host.close().await;
        session.stop().await;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn review_duplicate_start_keeps_first_torrent() -> Result<()> {
        crate::init();
        let tmp = Work::new("review")?;
        let paths = [tmp.dir.join("demo.txt")];
        std::fs::write(&paths[0], "example")?;
        let share = Share::new(crate::share::collect(&paths)?, None, false);
        let session = review_session(tmp.dir.clone()).await?;
        let host = Host::start_in(session.clone(), &paths, &share, |_| {}).await?;
        assert!(Host::start_in(session.clone(), &paths, &share, |_| {}).await.is_err());
        crate::settle().await;
        assert_eq!(session.with_torrents(|items| items.count()), 1);
        host.close().await;
        assert_eq!(session.with_torrents(|items| items.count()), 0);
        session.stop().await;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn review_cancel_while_waiting_for_other_routes() -> Result<()> {
        crate::init();
        let tmp = Work::new("review")?;
        let paths = [tmp.dir.join("demo.txt")];
        std::fs::write(&paths[0], "example")?;
        let share = Share::new(crate::share::collect(&paths)?, None, false);
        let session = review_session(tmp.dir.clone()).await?;
        let ready = tokio::sync::Notify::new();
        let startup = async {
            let register = async {
                let host = Host::start_in(session.clone(), &paths, &share, |_| {}).await.unwrap();
                ready.notify_one();
                host
            };
            // Имитируем ещё не закончившуюся проверку сети в Host::start.
            tokio::join!(register, std::future::pending::<()>())
        };
        tokio::select! {
            _ = ready.notified() => {}
            _ = startup => unreachable!(),
            _ = tokio::time::sleep(Duration::from_secs(30)) => panic!("startup timed out"),
        }
        crate::settle().await;
        let remaining = session.with_torrents(|items| items.count());
        session.stop().await;
        assert_eq!(remaining, 0, "торрент остался в сессии после отмены запуска");
        Ok(())
    }

    fn sealed(data: &[u8], key: &[u8; 32]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut s = Sealer::new(&mut out, key).unwrap();
        s.write(data).unwrap();
        s.finish().unwrap();
        out
    }

    fn open(raw: &[u8], key: &[u8; 32]) -> Result<Vec<u8>> {
        let mut o = Opener::new(raw, raw.len() as u64, key)?;
        let mut out = Vec::new();
        loop {
            let c = o.read(1000)?;
            if c.is_empty() {
                return Ok(out);
            }
            out.extend(c);
        }
    }

    #[test]
    fn container_detects_tampering() {
        let key = [3; 32];
        for len in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK] {
            let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let raw = sealed(&data, &key);
            assert_eq!(open(&raw, &key).unwrap(), data, "длина {len}");
            assert!(open(&raw, &[4; 32]).is_err());
        }
        let raw = sealed(&vec![1; 3 * CHUNK], &key);
        assert!(open(&raw[..8 + CHUNK + TAG], &key).is_err(), "отрезанный хвост");
        let mut swapped = raw.clone();
        swapped[8..8 + CHUNK + TAG].copy_from_slice(&raw[8 + CHUNK + TAG..8 + 2 * (CHUNK + TAG)]);
        assert!(open(&swapped, &key).is_err(), "переставленные блоки");
    }

    use crate::{net, settle};

    /// Имя, которое в Windows ведёт мимо папки загрузок, не оставляет на диске ничего.
    #[cfg(windows)]
    #[tokio::test(flavor = "multi_thread")]
    async fn hostile_torrent_creates_no_files() -> Result<()> {
        crate::init();
        let tmp = Work::new("hostile")?;
        let (src, out) = (tmp.dir.join("x.bin"), tmp.dir.join("out"));
        std::fs::write(&src, [1; 1000])?;
        let leaf = format!("bitrix-{}.dll", &random_id()[..8]);
        let name = format!("C:{leaf}");
        let opts = CreateTorrentOptions { name: Some(&name), ..Default::default() };
        let made = create_torrent(&src, opts, &BlockingSpawner::new(1)).await?;
        let session = review_session(tmp.dir.clone()).await?;
        let opts = AddTorrentOptions {
            output_folder: Some(out.to_str().unwrap().into()),
            storage_factory: Some(Guarded::default().boxed()),
            overwrite: true,
            ..Default::default()
        };
        let e = session.add_torrent(AddTorrent::from_bytes(made.as_bytes()?), Some(opts)).await.err().context("торрент принят")?;
        assert!(e.chain().any(|c| c.is::<BadName>()), "{e:#}");
        assert!(!std::env::current_dir()?.join(&leaf).exists() && !out.exists());
        assert_eq!(session.with_torrents(|items| items.count()), 0);
        session.stop().await;
        Ok(())
    }

    #[test]
    fn pin_length_comes_with_the_link() {
        let base = format!("magnet:?xt=urn:btih:{}", "a".repeat(40));
        let seal = format!("x.b2={}", "00".repeat(24));
        let digits = |tail: &str| Magnet::parse(&format!("{base}&{tail}")).map(|m| m.seal.map(|s| s.digits));
        assert_eq!(digits(&seal).unwrap(), Some(6), "ссылки прежних версий");
        assert_eq!(digits(&format!("{seal}&x.pin=12")).unwrap(), Some(12));
        assert_eq!(digits(&format!("x.pin=12&{seal}")).unwrap(), Some(12));
        for bad in ["0", "13", "x", ""] {
            assert!(digits(&format!("{seal}&x.pin={bad}")).is_err(), "{bad:?}");
        }
        assert_eq!(digits("dn=x").unwrap(), None);
    }

    /// Проценты у обеих сторон сходятся, а остановка раздачи и отмена видны сразу.
    #[tokio::test(flavor = "multi_thread")]
    async fn slow_torrent_stops() {
        crate::init();
        let dir = std::env::temp_dir().join(format!("bx-{}", random_id()));
        let (src, dst) = (dir.join("a.bin"), dir.join("dst"));
        std::fs::create_dir_all(&dst).unwrap();
        let big: Vec<u8> = (0..24_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8).collect();
        std::fs::write(&src, &big).unwrap();
        let share = Share::new(crate::share::collect(std::slice::from_ref(&src)).unwrap(), None, true);
        let host = Host::start_in(new_session(false).await.unwrap(), &[src], &share, |_| {}).await.unwrap();
        let mut m = Magnet::parse(&host.link).unwrap();
        m.peers = vec![([127, 0, 0, 1], net::Net::tcp(m.peers[0].to_string(), 5_000_000).port).into()];
        let client = new_session(false).await.unwrap();

        let run = |stop_at: u64| {
            let (client, m, dst) = (client.clone(), m.clone(), dst.clone());
            let progress = Arc::new(Progress::default());
            let p = progress.clone();
            let task = tokio::spawn(async move { download_in(client, &m, None, None, &dst, &p).await });
            async move {
                let t = Instant::now();
                while progress.done.load(Ordering::Relaxed) < stop_at {
                    assert!(t.elapsed() < Duration::from_secs(30), "торрент не качается");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                (progress, task)
            }
        };
        // Получатель отменил и открыл ту же ссылку снова.
        let (_, task) = run(3_000_000).await;
        task.abort();
        let _ = task.await;
        settle().await;
        assert_eq!(std::fs::read_dir(&dst).unwrap().count(), 0, "остались временные файлы");
        tokio::time::sleep(Duration::from_millis(300)).await;
        host.count(&share);
        println!("после отмены: {:?}", share.audience());

        let (p, task) = run(4_000_000).await;
        let mut worst = 0f64;
        while p.done.load(Ordering::Relaxed) < 16_000_000 {
            host.count(&share);
            let crate::share::Audience::Loading(f) = share.audience() else { panic!("{:?}", share.audience()) };
            println!(
                "отправитель {:.0}%, получатель {:.0}%, людей {}",
                f.done as f64 * 100.0 / f.total as f64,
                p.done.load(Ordering::Relaxed) as f64 / 240_000.0,
                f.people
            );
            worst = worst.max(f.done as f64 - p.done.load(Ordering::Relaxed) as f64);
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
        println!("торрент: отправитель впереди не больше чем на {:.1} МБ", worst / 1e6);
        assert!(worst < 4e6);
        host.close().await;
        let t = Instant::now();
        while p.noted() != Note::Alone {
            assert!(t.elapsed() < Duration::from_secs(10), "получатель не заметил, что раздачи нет");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        println!("получатель заметил через {} мс", t.elapsed().as_millis());
        let stuck = p.done.load(Ordering::Relaxed);
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(p.done.load(Ordering::Relaxed), stuck);
        assert!(!task.is_finished() && stuck < 24_000_000);
        task.abort();
        let _ = task.await;
        settle().await;
        assert_eq!(std::fs::read_dir(&dst).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(dir);
    }

    async fn roundtrip(pin: Option<&str>) {
        let dir = std::env::temp_dir().join(format!("bx-{}", random_id()));
        let (src, dst) = (dir.join("src"), dir.join("dst"));
        std::fs::create_dir_all(src.join("папка")).unwrap();
        std::fs::create_dir_all(&dst).unwrap();
        let big: Vec<u8> = (0..3_000_000u32).map(|i| (i * 7 % 251) as u8).collect();
        std::fs::write(src.join("большой.bin"), &big).unwrap();
        std::fs::write(src.join("папка/b.txt"), "привет").unwrap();
        let paths = [src.join("большой.bin"), src.join("папка")];
        let share = Share::new(crate::share::collect(&paths).unwrap(), pin.map(Into::into), true);

        let host = Host::start_in(new_session(false).await.unwrap(), &paths, &share, |_| {}).await.unwrap();
        let m = Magnet::parse(&host.link).unwrap();
        let key = match pin {
            Some(p) => {
                assert!(m.unlock("000000").await.unwrap().is_none());
                Some(m.unlock(p).await.unwrap().unwrap())
            }
            None => None,
        };
        let client = new_session(false).await.unwrap();
        if pin.is_none() {
            assert_eq!(peek_in(client.clone(), &m, None).await.unwrap().files.len(), 2);
        }
        download_in(client, &m, None, key, &dst, &Progress::default()).await.unwrap();
        assert_eq!(std::fs::read(dst.join("большой.bin")).unwrap(), big);
        assert_eq!(std::fs::read(dst.join("папка/b.txt")).unwrap(), "привет".as_bytes());
        host.close().await;
        assert_eq!(std::fs::read(src.join("большой.bin")).unwrap(), big);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Порт торрента снаружи закрыт, DHT молчит: дойти можно только прямым путём.
    async fn closed_port(pin: Option<&str>) {
        crate::init();
        let dir = std::env::temp_dir().join(format!("bx-{}", random_id()));
        let (src, dst) = (dir.join("a.bin"), dir.join("dst"));
        std::fs::create_dir_all(&dst).unwrap();
        let big: Vec<u8> = (0..40_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8).collect();
        std::fs::write(&src, &big).unwrap();
        let share = Share::new(crate::share::collect(std::slice::from_ref(&src)).unwrap(), pin.map(Into::into), true);
        let session = new_session(false).await.unwrap();
        let port = session.announce_port().unwrap();
        let mut host = Host::start_in(session, &[src], &share, |_| {}).await.unwrap();
        let opt = NatOptions::default();
        host.lead(p2p::Host::tunnel(port, &opt).await.unwrap());
        let mut m = Magnet::parse(&host.link).unwrap();
        m.peers.clear();
        assert_eq!(m.seal.is_some(), pin.is_some());

        let client = new_session(false).await.unwrap();
        let t = Instant::now();
        let road = Road::new(&m, &opt).await.unwrap();
        let key = match pin {
            Some(p) => m.unlock(p).await.unwrap(),
            None => {
                assert_eq!(peek_in(client.clone(), &m, Some(&road)).await.unwrap().files.len(), 1);
                None
            }
        };
        let progress = Progress::default();
        download_in(client, &m, Some(&road), key, &dst, &progress).await.unwrap();
        println!("дошло за {:.1} с", t.elapsed().as_secs_f64());
        assert_eq!(std::fs::read(dst.join("a.bin")).unwrap(), big);
        host.count(&share);
        println!("отправитель видит: {:?}", share.audience());
        drop(road);
        // Получатель ушёл, всё получив: это не «пропал».
        let t = Instant::now();
        while share.audience() != crate::share::Audience::Finished {
            assert!(t.elapsed() < Duration::from_secs(8), "{:?}", share.audience());
            tokio::time::sleep(Duration::from_millis(100)).await;
            host.count(&share);
        }
        host.close().await;
        settle().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Оба пути открыты: отправитель всё равно видит одного человека и верный процент.
    #[tokio::test(flavor = "multi_thread")]
    async fn two_roads_one_person() {
        crate::init();
        let dir = std::env::temp_dir().join(format!("bx-{}", random_id()));
        let (src, dst) = (dir.join("a.bin"), dir.join("dst"));
        std::fs::create_dir_all(&dst).unwrap();
        let big: Vec<u8> = (0..60_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8).collect();
        std::fs::write(&src, &big).unwrap();
        let share = Share::new(crate::share::collect(std::slice::from_ref(&src)).unwrap(), None, true);
        let session = new_session(false).await.unwrap();
        let port = session.announce_port().unwrap();
        let mut host = Host::start_in(session, &[src], &share, |_| {}).await.unwrap();
        let opt = NatOptions::default();
        host.lead(p2p::Host::tunnel(port, &opt).await.unwrap());
        let m = Magnet::parse(&host.link).unwrap();
        let road = Road::new(&m, &opt).await.unwrap();
        road.opened().await;
        let client = new_session(false).await.unwrap();
        client.ratelimits.set_download_bps(std::num::NonZeroU32::new(15_000_000));
        // Так соединялись прошлые версии: сразу по обоим адресам.
        let both = || AddTorrentOptions {
            output_folder: Some(dst.to_str().unwrap().to_owned()),
            overwrite: true,
            initial_peers: Some(vec![road.addr, m.peers[0]]),
            ..Default::default()
        };
        let added = client.add_torrent(AddTorrent::from_url(m.plain.clone()), Some(both())).await.unwrap();
        let handle = added.into_handle().unwrap();
        let (mut roads, mut worst) = (0, 0f64);
        while !handle.stats().finished {
            host.count(&share);
            if let crate::share::Audience::Loading(f) = share.audience() {
                assert_eq!((f.people, f.total), (1, 60_000_000));
                worst = worst.max((f.done as f64 - handle.stats().progress_bytes as f64).abs() / 6e5);
            }
            let all = serde_json::from_str(r#"{"state":"all"}"#).unwrap();
            let live = host.handle.live().unwrap().per_peer_stats_snapshot(all).peers;
            roads = roads.max(live.values().filter(|p| p.counters.uploaded_bytes > 0).count());
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        println!("путей {roads}, расхождение до {worst:.0}%");
        assert_eq!(roads, 2, "второй путь не заработал, проверять нечего");
        assert!(worst < 20.0);
        let _ = client.delete(handle.id().into(), false).await;
        let t = Instant::now();
        while share.audience() != crate::share::Audience::Finished {
            assert!(t.elapsed() < Duration::from_secs(8), "{:?}", share.audience());
            tokio::time::sleep(Duration::from_millis(100)).await;
            host.count(&share);
        }
        drop(road);
        host.close().await;
        settle().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn closed_port_plain() {
        tokio::time::timeout(Duration::from_secs(60), closed_port(None)).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn closed_port_with_pin() {
        tokio::time::timeout(Duration::from_secs(60), closed_port(Some("481902"))).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn plain_torrent() {
        crate::init();
        tokio::time::timeout(Duration::from_secs(60), roundtrip(None)).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn encrypted_torrent() {
        crate::init();
        tokio::time::timeout(Duration::from_secs(60), roundtrip(Some("481902"))).await.unwrap();
    }
}
