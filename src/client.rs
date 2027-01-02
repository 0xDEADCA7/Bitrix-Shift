//! Получение: разбор ссылки и HTTP-клиент поверх любого канала.

use std::{
    collections::{BTreeSet, VecDeque},
    path::{Component, Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, anyhow, bail};
use axum::body::{Body, Bytes};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::aead::Aead;
use http_body_util::BodyExt;
use hyper::{Request, Response, StatusCode, client::conn::http1::SendRequest, header};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
};
use tokio_util::task::TaskTracker;

use crate::{
    contacts::{Contact, Way},
    p2p,
    sealed::{self, Key},
    share::{Hello, Manifest, Paired, Report, Stage, pair_box, pin_message, random_id, spake},
    tor, torrent,
};

/// Сколько ждём ответа. P2P за это время может заново искать путь.
const PATIENCE: Duration = Duration::from_secs(75);

pub trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

#[derive(Clone, Debug)]
pub enum Link {
    /// Своя сеть. Поверх HTTP идёт сквозное шифрование ключом из ссылки.
    Http { host: String, port: u16, token: String, key: Key },
    /// Ngrok, тоже со сквозным шифрованием.
    Https { host: String, port: u16, token: String, key: Key },
    /// Сосед из объявления в сети: ключ узнаём по PIN-коду.
    Near { host: String, port: u16 },
    Onion { host: String, port: u16, token: String },
    P2p(p2p::Ticket),
    Magnet(torrent::Magnet),
}

impl Link {
    pub fn parse(raw: &str) -> Result<Self> {
        let raw = raw.trim();
        if raw.starts_with("magnet:") {
            return Ok(Self::Magnet(torrent::Magnet::parse(raw)?));
        }
        if let Some(t) = raw.strip_prefix("bitrix://p2p/") {
            return Ok(Self::P2p(p2p::Ticket::decode(t)?));
        }
        if let Some((host, port)) = raw.strip_prefix("bitrix://near/").and_then(|r| r.rsplit_once(':')) {
            return Ok(Self::Near { host: host.to_owned(), port: port.parse().context("Неверный порт в ссылке")? });
        }
        let (raw, tail) = raw.split_once('#').unwrap_or((raw, ""));
        let (tls, rest) = match raw.split_once("://") {
            Some(("https", r)) => (true, r),
            Some(("http", r)) => (false, r),
            _ => bail!("Это не похоже на ссылку Bitrix"),
        };
        let (authority, path) = rest.split_once('/').context("Ссылка обрезана")?;
        let token = path
            .strip_prefix("s/")
            .map(|t| t.trim_end_matches('/').to_owned())
            .filter(|t| is_token(t))
            .context("В ссылке нет ключа раздачи")?;
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_owned(), p.parse().context("Неверный порт в ссылке")?),
            None => (authority.to_owned(), if tls { 443 } else { 80 }),
        };
        if host.ends_with(".onion") {
            return Ok(Self::Onion { host, port, token });
        }
        // Без ключа пришлось бы скачивать открытым текстом: молча так не делаем.
        let key = URL_SAFE_NO_PAD
            .decode(tail)
            .ok()
            .and_then(|k| k.try_into().ok())
            .context("В ссылке нет ключа шифрования. Скопируйте её целиком")?;
        Ok(if tls { Self::Https { host, port, token, key } } else { Self::Http { host, port, token, key } })
    }

    /// Можно ли открыть ссылку, не показав свой IP-адрес.
    pub fn hides_ip(&self) -> bool {
        matches!(self, Self::Onion { .. } | Self::Https { .. })
    }
}

fn is_token(t: &str) -> bool {
    t.len() == 22 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

enum Dialer {
    Tcp { host: String, port: u16 },
    Tls { host: String, port: u16, tor: bool },
    Onion { host: String, port: u16 },
    /// Адрес контакта: постоянный, поэтому каждый раз на свежей линии.
    Contact { host: String, line: tor::Line },
    P2p(p2p::Dialer),
}

impl Dialer {
    async fn open(&self) -> Result<Box<dyn Io>> {
        Ok(match self {
            Self::Tcp { host, port } => Box::new(tcp(host, *port).await?),
            Self::Tls { host, port, tor } => tls(host, *port, *tor).await?,
            Self::Onion { host, port } => tor::connect(host, *port).await?,
            Self::Contact { host, line } => line.connect(host, 80).await?,
            Self::P2p(d) => Box::new(d.open().await?),
        })
    }

    fn host(&self) -> String {
        match self {
            Self::Tcp { host, port } => format!("{host}:{port}"),
            Self::Tls { host, .. } | Self::Onion { host, .. } | Self::Contact { host, .. } => host.clone(),
            Self::P2p(_) => "bitrix".into(),
        }
    }
}

pub(crate) async fn tls(host: &str, port: u16, tor: bool) -> Result<Box<dyn Io>> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = rustls::ClientConfig::builder_with_provider(crate::crypto())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = rustls::pki_types::ServerName::try_from(host.to_owned())?;
    let io: Box<dyn Io> =
        if tor { Box::new(tor::connect_site(host, port).await?) } else { Box::new(tcp(host, port).await?) };
    Ok(Box::new(tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(name, io).await?))
}

async fn tcp(host: &str, port: u16) -> Result<TcpStream> {
    let io = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((host, port)))
        .await
        .map_err(|_| anyhow!("Устройство не отвечает"))?
        .context("Не удалось подключиться")?;
    io.set_nodelay(true).ok();
    Ok(io)
}

#[derive(Debug)]
pub enum Unlock {
    Open,
    Denied(String),
}

/// Чем занята загрузка, если байты не идут.
#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u8)]
pub enum Note {
    Fine,
    Reconnecting,
    Checking,
    /// В торренте не осталось раздающих.
    Alone,
}

#[derive(Default)]
pub struct Progress {
    pub total: AtomicU64,
    pub done: AtomicU64,
    pub file: AtomicUsize,
    /// Файлы идут по несколько сразу, и вместо имени уместнее их число.
    pub batch: AtomicBool,
    /// Сколько файлов уже пришло целиком.
    pub ready: AtomicUsize,
    /// Сколько байт пришло по сети за всё время. В отличие от `done`, только растёт.
    arrived: AtomicU64,
    note: AtomicU8,
}

impl Progress {
    /// Число пришедших файлов, если они идут пачкой.
    pub fn counted(&self) -> Option<usize> {
        self.batch.load(Ordering::Relaxed).then(|| self.ready.load(Ordering::Relaxed))
    }
    pub fn note(&self, n: Note) {
        self.note.store(n as u8, Ordering::Relaxed);
    }
    pub fn noted(&self) -> Note {
        match self.note.load(Ordering::Relaxed) {
            1 => Note::Reconnecting,
            2 => Note::Checking,
            3 => Note::Alone,
            _ => Note::Fine,
        }
    }
}

pub struct Client {
    dialer: Arc<Dialer>,
    base: String,
    session: String,
    /// Ключ сквозного шифрования, если путь лежит через чужие руки.
    seal: Option<Key>,
    conn: Option<SendRequest<Body>>,
    /// Временные имена файлов и только те папки, которые создала эта загрузка.
    parts: Vec<PathBuf>,
    created_dirs: Arc<Mutex<Vec<PathBuf>>>,
    /// Запись мелких файлов: идёт в стороне и при отмене заканчивается не сразу.
    disk: TaskTracker,
    /// Каким путём удалось соединиться: показываем человеку.
    pub route: String,
}

impl Client {
    pub async fn connect(
        link: Link,
        nat: &p2p::NatOptions,
        hide_ip: bool,
        status: impl Fn(&str) + Send + Sync,
    ) -> Result<Self> {
        if hide_ip && !link.hides_ip() {
            bail!("Эта ссылка раскроет ваш IP. Чтобы открыть её, выключите «Скрывать IP» в настройках");
        }
        let mut seal = None;
        let (dialer, token, route) = match link {
            Link::Http { host, port, token, key } => {
                seal = Some(key);
                (Dialer::Tcp { host, port }, token, "Локальная сеть".to_owned())
            }
            Link::Https { host, port, token, key } => {
                seal = Some(key);
                let route = if hide_ip { "Через Ngrok и Tor" } else { "Через Ngrok" };
                (Dialer::Tls { host, port, tor: hide_ip }, token, route.to_owned())
            }
            Link::Near { .. } => bail!("Сначала нужен PIN-код"),
            Link::Onion { host, port, token } => {
                status("Подключаемся к Tor");
                (Dialer::Onion { host, port }, token, "Через Tor".to_owned())
            }
            Link::P2p(ticket) => {
                let token = ticket.token();
                let d = p2p::Dialer::connect(ticket, nat.clone(), &status).await?;
                let route = d.route().await;
                (Dialer::P2p(d), token, route)
            }
            Link::Magnet(_) => bail!("Торренты скачиваются отдельно"),
        };
        Ok(Self::over(dialer, format!("/s/{token}"), seal, route))
    }

    fn over(dialer: Dialer, base: String, seal: Option<Key>, route: String) -> Self {
        Self {
            dialer: Arc::new(dialer),
            base,
            session: random_id(),
            seal,
            conn: None,
            parts: vec![],
            created_dirs: Default::default(),
            disk: Default::default(),
            route,
        }
    }

    /// Стучится к контакту: есть ли у него что-то для нас.
    pub(crate) async fn knock(c: &Contact, line: tor::Line) -> Result<(Self, Hello)> {
        let dialer = Dialer::Contact { host: c.address(Way::In)?, line };
        let mut me = Self::over(dialer, String::new(), Some(c.key(Way::In)), "Через Tor".into());
        let r = me.send(Request::get("/c"), String::new()).await?;
        if r.status() != StatusCode::OK {
            bail!("Непонятный ответ собеседника");
        }
        let hello: Hello = serde_json::from_slice(&small(r.into_body()).await?).context("Непонятный ответ собеседника")?;
        if !is_token(&hello.token) {
            bail!("Непонятный ответ собеседника");
        }
        me.base = format!("/s/{}", hello.token);
        Ok((me, hello))
    }

    /// Открывает раздачу контакта. Напрямую — только если это разрешили обе стороны.
    pub(crate) async fn call(
        c: &Contact,
        nat: &p2p::NatOptions,
        hide_ip: bool,
        status: impl Fn(&str) + Send + Sync,
    ) -> Result<(Self, String)> {
        status("Подключаемся через Tor");
        let (me, hello) = Self::knock(c, tor::Line::new().await?).await?;
        let road = hello.road.filter(|_| c.p2p && !hide_ip).and_then(|r| Link::parse(&r).ok());
        if let Some(link @ Link::P2p(_)) = road {
            status("Ищем прямой путь");
            match tokio::time::timeout(Duration::from_secs(30), Self::connect(link, nat, false, |_: &str| {})).await {
                Ok(Ok(direct)) => return Ok((direct, hello.token)),
                Ok(Err(e)) => tracing::info!("прямой путь не открылся: {e:#}"),
                Err(_) => tracing::info!("прямой путь не открылся вовремя"),
            }
        }
        Ok((me, hello.token))
    }

    /// Ещё одно соединение того же получателя: для отчётов, пока первое занято файлом,
    /// или для других файлов.
    fn twin(&self) -> Self {
        Self {
            dialer: self.dialer.clone(),
            base: self.base.clone(),
            session: self.session.clone(),
            seal: self.seal,
            conn: None,
            parts: vec![],
            created_dirs: Default::default(),
            disk: self.disk.clone(),
            route: String::new(),
        }
    }

    /// Знакомится с соседом по PIN-коду. `Err` внутри — отказ для человека.
    pub async fn near(host: &str, port: u16, pin: &str) -> Result<Result<Self, String>> {
        let mut c = Self {
            dialer: Arc::new(Dialer::Tcp { host: host.to_owned(), port }),
            base: String::new(),
            session: random_id(),
            seal: None,
            conn: None,
            parts: vec![],
            created_dirs: Default::default(),
            disk: Default::default(),
            route: "Локальная сеть".into(),
        };
        let (state, ours) = spake(pin);
        let r = c.raw(Request::post("/k").body(Body::from(ours))?).await?;
        let status = r.status();
        let raw = small(r.into_body()).await?;
        if status == StatusCode::TOO_MANY_REQUESTS {
            let v: serde_json::Value = serde_json::from_slice(&raw)?;
            return Ok(Err(pin_message(0, v["wait"].as_u64().unwrap_or(30))));
        }
        if status != StatusCode::OK {
            bail!("Раздача закрыта");
        }
        let p: Paired = serde_json::from_slice(&raw).context("Непонятный ответ отправителя")?;
        let key = state.finish(&URL_SAFE_NO_PAD.decode(&p.ours)?).map_err(|_| anyhow!("Непонятный ответ отправителя"))?;
        let Ok(secret) = pair_box(&key).decrypt(&[0; 12].into(), &URL_SAFE_NO_PAD.decode(&p.sealed)?[..]) else {
            return Ok(Err(if p.left > 0 { pin_message(p.left, 0) } else { pin_message(0, 30) }));
        };
        if secret.len() < 32 {
            bail!("Непонятный ответ отправителя");
        }
        c.base = format!("/s/{}", URL_SAFE_NO_PAD.encode(&secret[..16]));
        c.seal = Some(secret[16..32].try_into()?);
        c.session = String::from_utf8(secret[32..].to_vec())?;
        Ok(Ok(c))
    }

    async fn send(&mut self, req: hyper::http::request::Builder, body: String) -> Result<Response<Body>> {
        let (parts, body) = req.header("x-session", &self.session).body(body)?.into_parts();
        let r = match self.seal {
            None => self.raw(Request::from_parts(parts, Body::from(body))).await?,
            Some(key) => {
                let (state, msg) = sealed::ask(&key, &parts, body)?;
                let r = self.raw(Request::post("/x").body(Body::from(msg))?).await?;
                match r.status() {
                    StatusCode::OK => sealed::answer(state, r.into_body()).await?,
                    // Так отвечают и чужой ключ, и Ngrok, когда туннеля уже нет.
                    StatusCode::NOT_FOUND => return Err(Fatal::new("Раздача закрыта или ссылка неверна")),
                    s => bail!("Отправитель ответил: {s}"),
                }
            }
        };
        if r.status() == StatusCode::SERVICE_UNAVAILABLE {
            return Err(stopped());
        }
        Ok(r)
    }

    /// Сообщает отправителю, как дела. `Some(true)` — раздачу остановили,
    /// `None` — у отправителя старая версия без отчётов.
    async fn report(&mut self, r: Report) -> Result<Option<bool>> {
        let req = Request::post(format!("{}/live", self.base));
        let r = self.send(req, serde_json::to_string(&r)?).await?;
        if r.status() != StatusCode::OK {
            return Ok(None);
        }
        let v: serde_json::Value = serde_json::from_slice(&small(r.into_body()).await?)?;
        Ok(Some(v["stopped"] == true))
    }

    /// Держит отправителя в курсе. Возвращается, только если тот остановил раздачу.
    async fn follow(&mut self, progress: Option<&Progress>) -> anyhow::Error {
        let pause = match (&*self.dialer, progress) {
            // У Ngrok счёт запросов ограничен.
            (Dialer::Tls { .. }, None) => return std::future::pending().await,
            (Dialer::Tls { .. }, _) => Duration::from_secs(2),
            (_, None) => Duration::from_secs(1),
            (Dialer::Onion { .. } | Dialer::Contact { .. }, _) => Duration::from_millis(400),
            _ => Duration::from_millis(100),
        };
        loop {
            let r = match progress {
                Some(p) => Report {
                    stage: Stage::Go,
                    done: p.done.load(Ordering::Relaxed),
                    file: p.file.load(Ordering::Relaxed),
                    ready: p.counted(),
                },
                None => Stage::Look.into(),
            };
            match tokio::time::timeout(Duration::from_secs(70), self.report(r)).await {
                Ok(Ok(Some(true))) => return stopped(),
                Ok(Ok(Some(false))) => {}
                Ok(Ok(None)) => return std::future::pending().await,
                Ok(Err(e)) if is_stopped(&e) => return e,
                _ => {
                    self.conn = None;
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
            tokio::time::sleep(pause).await;
        }
    }

    /// Пока человек смотрит список: вернётся, если раздачу остановят.
    pub async fn watch(&self) -> anyhow::Error {
        let mut side = self.twin();
        let e = side.follow(None).await;
        side.part_ways();
        e
    }

    /// Прощается с отправителем, чтобы у него не висел застывший процент.
    pub async fn leave(&self) {
        let _ = tokio::time::timeout(Duration::from_secs(3), self.twin().report(Stage::Left.into())).await;
    }

    /// Подтверждает, что остановку заметили. Человек этого не ждёт.
    fn part_ways(mut self) {
        tokio::spawn(async move {
            let _ = tokio::time::timeout(Duration::from_secs(5), self.report(Stage::Left.into())).await;
        });
    }

    /// Убирает недокачанное и опустевшие папки.
    pub async fn discard(&mut self) {
        // Последние мелкие файлы могли ещё не лечь на диск.
        self.disk.close();
        self.disk.wait().await;
        for part in std::mem::take(&mut self.parts) {
            for _ in 0..10 {
                match tokio::fs::remove_file(&part).await {
                    Err(e) if e.kind() != std::io::ErrorKind::NotFound => {}
                    _ => break,
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        // Вложенные папки идут раньше внешних.
        let dirs = std::mem::take(&mut *self.created_dirs.lock().unwrap());
        for dir in dirs.into_iter().rev() {
            let _ = tokio::fs::remove_dir(dir).await;
        }
    }

    /// Запрос как он есть, без шифрования поверх.
    async fn raw(&mut self, mut req: Request<Body>) -> Result<Response<Body>> {
        if let Some(c) = &mut self.conn
            && c.ready().await.is_err()
        {
            self.conn = None;
        }
        if self.conn.is_none() {
            let io = hyper_util::rt::TokioIo::new(self.dialer.open().await?);
            let (tx, conn) = hyper::client::conn::http1::handshake(io).await?;
            tokio::spawn(async move {
                if let Err(e) = conn.await {
                    tracing::debug!("клиентское соединение: {e}");
                }
            });
            self.conn = Some(tx);
        }
        req.headers_mut().insert(header::HOST, self.dialer.host().parse()?);
        if let Dialer::Tls { .. } = &*self.dialer {
            req.headers_mut().insert("ngrok-skip-browser-warning", header::HeaderValue::from_static("1"));
        }
        let r = self.conn.as_mut().unwrap().send_request(req).await;
        if r.is_err() {
            self.conn = None;
        }
        Ok(r?.map(Body::new))
    }

    async fn get(&mut self, path: &str) -> Result<Response<Body>> {
        let url = format!("{}/{path}", self.base);
        self.send(Request::get(url), String::new()).await
    }

    /// `None` означает, что нужен PIN-код.
    pub async fn manifest(&mut self) -> Result<Option<Manifest>> {
        let r = tokio::time::timeout(PATIENCE, self.get("manifest")).await.map_err(|_| anyhow!("Отправитель не отвечает"))??;
        match r.status() {
            StatusCode::OK => {
                let raw = http_body_util::Limited::new(r.into_body(), 32 << 20)
                    .collect()
                    .await
                    .map_err(|e| anyhow!("{e}"))?
                    .to_bytes();
                Ok(Some(serde_json::from_slice(&raw)?))
            }
            StatusCode::UNAUTHORIZED => {
                r.into_body().collect().await?;
                Ok(None)
            }
            StatusCode::NOT_FOUND => bail!("Раздача закрыта или ссылка неверна"),
            s => bail!("Отправитель ответил: {s}"),
        }
    }

    pub async fn unlock(&mut self, pin: &str) -> Result<Unlock> {
        let req = Request::post(format!("{}/pin", self.base)).header(header::ACCEPT, "application/json");
        let r = tokio::time::timeout(PATIENCE, self.send(req, format!("pin={pin}")))
            .await
            .map_err(|_| anyhow!("Отправитель не отвечает"))??;
        let status = r.status();
        let raw = small(r.into_body()).await?;
        let v: serde_json::Value = serde_json::from_slice(&raw).context("Непонятный ответ отправителя")?;
        if status == StatusCode::OK {
            self.session = v["session"].as_str().context("Нет сессии")?.to_owned();
            return Ok(Unlock::Open);
        }
        let left = v["left"].as_u64().unwrap_or(0) as u32;
        Ok(Unlock::Denied(pin_message(left, v["wait"].as_u64().unwrap_or(0))))
    }

    /// `batch` — сначала получить все файлы, потом проверить, а не каждый по очереди.
    pub async fn download(
        &mut self,
        m: &Manifest,
        dest: &Path,
        batch: bool,
        progress: &Progress,
    ) -> Result<Vec<PathBuf>> {
        let mut side = self.twin();
        let r = tokio::select! {
            r = self.pull(m, dest, batch, progress) => r,
            e = side.follow(Some(progress)) => Err(e),
        };
        match &r {
            Ok(_) => {
                // Без этого отчёта отправитель решит, что получатель пропал на последнем проценте.
                let _ = tokio::time::timeout(Duration::from_secs(8), async {
                    while side.report(Stage::Done.into()).await.is_err() {
                        side.conn = None;
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                })
                .await;
            }
            // По этой ссылке уже ничего не докачать.
            Err(e) if is_stopped(e) => {
                side.part_ways();
                self.discard().await;
            }
            Err(_) => self.leave().await,
        }
        r
    }

    async fn pull(&mut self, m: &Manifest, dest: &Path, batch: bool, progress: &Progress) -> Result<Vec<PathBuf>> {
        // Сначала проверяем все имена, чтобы не остановиться на полпути.
        let names = m.files.iter().map(|f| safe_path(&f.name)).collect::<Result<Vec<_>>>()?;
        progress.total.store(m.total(), Ordering::Relaxed);
        progress.done.store(0, Ordering::Relaxed);
        let pieces: Vec<_> = names
            .iter()
            .zip(&m.files)
            .enumerate()
            .map(|(i, (name, f))| {
                let target = dest.join(name);
                let part = part_path(&target, &self.base, i);
                Piece { i, size: f.size, part, target, counted: 0, hash: None, broken: 0 }
            })
            .collect();
        // Один проход до запуска работников, в том числе для пакетной записи.
        // discard дождётся завершения даже при отмене во время создания папок.
        let root = dest.to_owned();
        let created = self.created_dirs.clone();
        self.disk.spawn_blocking(move || prepare_dirs(&root, &names, &created)).await??;
        self.parts = pieces.iter().map(|p| p.part.clone()).collect();
        let out = if batch && pieces.len() > 1 {
            progress.batch.store(true, Ordering::Relaxed);
            self.in_bulk(pieces, progress).await?
        } else {
            self.one_by_one(pieces, progress).await?
        };
        self.parts.clear();
        self.created_dirs.lock().unwrap().clear();
        Ok(out)
    }

    /// Обычная доставка: файл пришёл, проверен, лёг на место, и только потом следующий.
    async fn one_by_one(&mut self, pieces: Vec<Piece>, progress: &Progress) -> Result<Vec<PathBuf>> {
        let mut out = Vec::new();
        for mut p in pieces {
            progress.file.store(p.i, Ordering::Relaxed);
            let mut nerve = Nerve::new(progress);
            loop {
                let r = async {
                    self.deliver(&mut p, progress).await?;
                    progress.note(Note::Checking);
                    self.want(p.i, p.size).await
                };
                match r.await {
                    Ok(want) if p.intact(&want) => break,
                    Ok(_) => p.spoil().await?,
                    Err(e) => {
                        self.conn = None;
                        nerve.rest(e, progress).await?;
                    }
                }
            }
            progress.note(Note::Fine);
            out.push(p.publish().await?);
        }
        Ok(out)
    }

    /// Сначала приходят все файлы, по несколько сразу, потом все сверяются. Пока
    /// не сошёлся хеш, файл лежит под временным именем.
    async fn in_bulk(&mut self, mut left: Vec<Piece>, progress: &Progress) -> Result<Vec<PathBuf>> {
        let width = match &*self.dialer {
            // У Ngrok счёт запросов ограничен.
            Dialer::Tls { .. } => 2,
            Dialer::Onion { .. } | Dialer::Contact { .. } => 4,
            _ => 8,
        };
        let mut crew: Vec<_> = (0..left.len().min(width)).map(|_| self.twin()).collect();
        let count = left.len();
        let mut good = Vec::with_capacity(count);
        let mut packs = true;
        let mut trouble = None;
        while trouble.is_none() && !left.is_empty() {
            let (large, small) = left.into_iter().partition(|p| p.size > LARGE);
            let yard = Yard {
                large: Mutex::new(large),
                small: Mutex::new(small),
                ready: Default::default(),
                packs: AtomicBool::new(packs),
            };
            let work = crew.iter_mut().enumerate().map(|(n, c)| c.haul(n == 0, &yard, progress));
            futures_util::future::try_join_all(work).await?;
            packs = yard.packs.into_inner();

            let got = yard.ready.into_inner().unwrap();
            let want = self.wants(&got, count, &mut crew, progress).await?;
            left = Vec::new();
            for mut p in got {
                match &want[p.i] {
                    Some(h) if p.intact(h) => good.push(p),
                    Some(_) => {
                        if let Err(e) = p.spoil().await {
                            trouble = Some(e);
                        }
                        left.push(p);
                    }
                    None => trouble = Some(Fatal::new(CHANGED)),
                }
            }
            progress.ready.store(good.len(), Ordering::Relaxed);
        }
        // Из-за одного негодного файла целые не пропадают.
        good.sort_by_key(|p| p.i);
        let mut out = Vec::with_capacity(good.len());
        for p in good {
            out.push(p.publish().await?);
        }
        trouble.map_or(Ok(out), Err)
    }

    /// Один из работников: берёт файлы из общей очереди, пока она не кончится.
    async fn haul(&mut self, lead: bool, yard: &Yard, progress: &Progress) -> Result<()> {
        let mut nerve = Nerve::new(progress);
        // После неудачной пачки один файл идёт сам по себе: так видно, в нём ли дело.
        let mut alone = false;
        while let Some(mut lot) = yard.take(lead) {
            while let Some(p) = lot.front_mut() {
                progress.file.store(p.i, Ordering::Relaxed);
                let r = if lot.len() > 1 && !alone && yard.packs.load(Ordering::Relaxed) {
                    let r = self.pack(&mut lot, yard, progress).await;
                    alone = r.is_err();
                    r
                } else {
                    let r = self.deliver(lot.front_mut().unwrap(), progress).await;
                    if r.is_ok() {
                        yard.put(lot.pop_front().unwrap(), progress);
                        alone = false;
                    }
                    r
                };
                if let Err(e) = r {
                    self.conn = None;
                    nerve.rest(e, progress).await?;
                }
            }
        }
        Ok(())
    }

    /// Много мелких файлов одним ответом: на каждый не уходит отдельный запрос.
    async fn pack(&mut self, lot: &mut VecDeque<Piece>, yard: &Yard, progress: &Progress) -> Result<()> {
        let list: Vec<_> = lot.iter().map(|p| p.i).collect();
        let req = Request::post(format!("{}/p", self.base));
        let r = tokio::time::timeout(PATIENCE, self.send(req, serde_json::to_string(&list)?))
            .await
            .map_err(|_| anyhow!(SILENT))??;
        match r.status() {
            StatusCode::OK => {}
            // Старая версия пачками не умеет.
            StatusCode::NOT_FOUND => {
                yard.packs.store(false, Ordering::Relaxed);
                return Ok(());
            }
            StatusCode::UNAUTHORIZED => return Err(Fatal::new(EXPIRED)),
            s => bail!("Отправитель ответил: {s}"),
        }
        let silence = self.silence();
        let mut body = r.into_body();
        let mut spare = Bytes::new();
        let mut landed = Vec::new();
        let r = async {
            while let Some(p) = lot.front_mut() {
                let mut data = Vec::with_capacity(p.size as usize);
                while (data.len() as u64) < p.size {
                    if spare.is_empty() {
                        spare = next(&mut body, silence, progress).await?.context(SHORT)?;
                        continue;
                    }
                    let n = spare.len().min(p.size as usize - data.len());
                    data.extend_from_slice(&spare.split_to(n));
                    p.count(data.len() as u64, progress);
                }
                let p = lot.pop_front().unwrap();
                let part = p.part.clone();
                landed.push((p, self.disk.spawn_blocking(move || save(&part, &data))));
            }
            // Соединение годится для следующего запроса, только если дочитать до конца.
            while spare.is_empty() {
                let Some(more) = next(&mut body, silence, progress).await? else { return Ok(()) };
                spare = more;
            }
            Err(Fatal::new(LONG))
        }
        .await;
        for (mut p, job) in landed {
            p.hash = Some(job.await??);
            yard.put(p, progress);
        }
        r
    }

    /// Докачивает файл с того места, где остановились, и считает хеш.
    async fn deliver(&mut self, p: &mut Piece, progress: &Progress) -> Result<()> {
        if p.hash.is_some() {
            return Ok(());
        }
        let mut opts = tokio::fs::OpenOptions::new();
        opts.create(true).read(true).write(true).truncate(false);
        // Вторая копия Bitrix не должна писать в тот же файл.
        #[cfg(windows)]
        opts.share_mode(1 | 4);
        let mut file = opts.open(&p.part).await.context("Не удалось открыть файл в папке загрузок")?;
        let mut have = file.metadata().await?.len();
        if have > p.size {
            file.set_len(0).await?;
            have = 0;
        }
        let mut hasher = blake3::Hasher::new();
        if have > 0 {
            let mut buf = vec![0; 1 << 20];
            loop {
                let n = file.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
        }
        p.count(have, progress);
        if have < p.size {
            let url = format!("{}/f/{}", self.base, p.i);
            let req = Request::get(url).header(header::RANGE, format!("bytes={have}-")).header("x-live", "1");
            let r = tokio::time::timeout(PATIENCE, self.send(req, String::new())).await.map_err(|_| anyhow!(SILENT))??;
            match r.status() {
                StatusCode::PARTIAL_CONTENT => {}
                StatusCode::GONE => return Err(Fatal::new(CHANGED)),
                StatusCode::NOT_FOUND => return Err(Fatal::new("Раздача закрыта")),
                StatusCode::UNAUTHORIZED => return Err(Fatal::new(EXPIRED)),
                s => bail!("Отправитель ответил: {s}"),
            }
            progress.note(Note::Fine);
            let mut body = r.into_body();
            let silence = self.silence();
            while let Some(data) = next(&mut body, silence, progress).await? {
                have += data.len() as u64;
                if have > p.size {
                    return Err(Fatal::new(LONG));
                }
                hasher.update(&data);
                file.write_all(&data).await.map_err(disk)?;
                p.count(have, progress);
            }
        }
        file.flush().await.map_err(disk)?;
        if have != p.size {
            bail!(SHORT);
        }
        file.sync_all().await.map_err(disk)?;
        p.hash = Some(hasher.finalize());
        Ok(())
    }

    /// Сколько ждём следующих байт, прежде чем переподключиться.
    fn silence(&self) -> Duration {
        Duration::from_secs(if matches!(&*self.dialer, Dialer::Onion { .. } | Dialer::Contact { .. }) { 60 } else { 30 })
    }

    /// Хеш файла у отправителя.
    async fn want(&mut self, i: usize, size: u64) -> Result<String> {
        let r = tokio::time::timeout(patience(size), self.get(&format!("h/{i}"))).await.map_err(|_| anyhow!(SILENT))??;
        match r.status() {
            StatusCode::OK => Ok(String::from_utf8_lossy(&small(r.into_body()).await?).into_owned()),
            StatusCode::INTERNAL_SERVER_ERROR => Err(Fatal::new(CHANGED)),
            s => bail!("Не удалось сверить файл: {s}"),
        }
    }

    /// Хеши сразу всех файлов. Внешний `None` — старая версия так не умеет,
    /// внутренний — отправитель больше не может прочитать этот файл.
    async fn all_hashes(&mut self, count: usize, size: u64) -> Result<Option<Vec<Option<String>>>> {
        let ask = async {
            let r = self.get("h").await?;
            match r.status() {
                StatusCode::OK => {}
                StatusCode::NOT_FOUND => return Ok(None),
                s => bail!("Не удалось сверить файлы: {s}"),
            }
            let raw = http_body_util::Limited::new(r.into_body(), 32 << 20).collect().await.map_err(|e| anyhow!("{e}"))?;
            let list: Vec<Option<String>> = serde_json::from_slice(&raw.to_bytes())?;
            if list.len() != count {
                bail!("Непонятный ответ отправителя");
            }
            Ok(Some(list))
        };
        tokio::time::timeout(patience(size), ask).await.map_err(|_| anyhow!(SILENT))?
    }

    async fn wants(
        &mut self,
        got: &[Piece],
        count: usize,
        crew: &mut [Client],
        progress: &Progress,
    ) -> Result<Vec<Option<String>>> {
        let mut nerve = Nerve::new(progress);
        loop {
            progress.note(Note::Checking);
            match self.all_hashes(count, got.iter().map(|p| p.size).sum()).await {
                Ok(Some(list)) => return Ok(list),
                Ok(None) => break,
                Err(e) => {
                    self.conn = None;
                    nerve.rest(e, progress).await?;
                }
            }
        }
        let queue = Mutex::new(got.iter().map(|p| (p.i, p.size)).collect::<Vec<_>>());
        let out = Mutex::new(vec![None; count]);
        let next = || queue.lock().unwrap().pop();
        let work = crew.iter_mut().map(|c| async {
            let mut nerve = Nerve::new(progress);
            while let Some((i, size)) = next() {
                loop {
                    match c.want(i, size).await {
                        Ok(h) => break out.lock().unwrap()[i] = Some(h),
                        Err(e) => {
                            c.conn = None;
                            nerve.rest(e, progress).await?;
                            progress.note(Note::Checking);
                        }
                    }
                }
            }
            anyhow::Ok(())
        });
        futures_util::future::try_join_all(work).await?;
        Ok(out.into_inner().unwrap())
    }
}

/// Больше этого — файл крупный: такие идут друг за другом, чтобы не дёргать диск.
const LARGE: u64 = 32 << 20;
/// Меньше этого — файл едет в пачке с другими.
const TINY: u64 = 1 << 20;
const PACK: u64 = 4 << 20;

const SILENT: &str = "Отправитель не отвечает";
const CHANGED: &str = "Отправитель убрал или изменил файл";
const EXPIRED: &str = "Сессия закончилась, введите PIN-код снова";
const SHORT: &str = "Файл пришёл не целиком";
const LONG: &str = "Файл оказался больше заявленного";

/// Файл в пути.
struct Piece {
    i: usize,
    size: u64,
    part: PathBuf,
    target: PathBuf,
    /// Сколько его байт уже учтено в общем ходе.
    counted: u64,
    /// Хеш того, что пришло целиком.
    hash: Option<blake3::Hash>,
    broken: u32,
}

impl Piece {
    fn count(&mut self, now: u64, progress: &Progress) {
        if now >= self.counted {
            progress.done.fetch_add(now - self.counted, Ordering::Relaxed);
        } else {
            progress.done.fetch_sub(self.counted - now, Ordering::Relaxed);
        }
        self.counted = now;
    }

    fn intact(&self, want: &str) -> bool {
        self.hash.is_some_and(|h| h.to_hex().as_str() == want)
    }

    /// Хеш не сошёлся: файл начнётся сначала. Ошибка, если это уже в третий раз.
    async fn spoil(&mut self) -> Result<()> {
        self.hash = None;
        self.broken += 1;
        tokio::fs::File::create(&self.part).await.map_err(disk)?;
        if self.broken == 3 {
            return Err(Fatal::new("Файл повреждается при передаче"));
        }
        Ok(())
    }

    async fn publish(self) -> Result<PathBuf> {
        publish(&self.part, &self.target).await.map_err(|e| Fatal::new(format!("{e:#}")))
    }
}

/// Общая очередь работников.
struct Yard {
    large: Mutex<VecDeque<Piece>>,
    small: Mutex<VecDeque<Piece>>,
    ready: Mutex<Vec<Piece>>,
    packs: AtomicBool,
}

impl Yard {
    /// Крупные файлы берёт только первый работник, мелкие — все, по целой пачке.
    fn take(&self, lead: bool) -> Option<VecDeque<Piece>> {
        if lead && let Some(p) = self.large.lock().unwrap().pop_front() {
            return Some([p].into());
        }
        let mut small = self.small.lock().unwrap();
        // Начатый в прошлый раз файл надо докачать, а не брать заново.
        let fits = |p: &Piece| p.size <= TINY && std::fs::metadata(&p.part).map_or(0, |m| m.len()) == 0;
        let first = small.pop_front()?;
        let (mut sum, mut open) = (first.size, fits(&first));
        let mut lot = VecDeque::from([first]);
        while open && lot.len() < 256 {
            let next = small.pop_front_if(|p| sum + p.size <= PACK && fits(p));
            open = next.is_some();
            sum += next.as_ref().map_or(0, |p| p.size);
            lot.extend(next);
        }
        Some(lot)
    }

    fn put(&self, p: Piece, progress: &Progress) {
        progress.ready.fetch_add(1, Ordering::Relaxed);
        self.ready.lock().unwrap().push(p);
    }
}

/// Терпение к обрывам. Пока байты прибывают, обрывов может быть сколько угодно.
struct Nerve {
    tries: u32,
    seen: u64,
    grew: Instant,
}

impl Nerve {
    fn new(progress: &Progress) -> Self {
        Self { tries: 0, seen: progress.arrived.load(Ordering::Relaxed), grew: Instant::now() }
    }

    /// Пережидает обрыв или говорит, что ждать больше нечего.
    async fn rest(&mut self, e: anyhow::Error, progress: &Progress) -> Result<()> {
        if e.is::<Fatal>() {
            return Err(e);
        }
        let arrived = progress.arrived.load(Ordering::Relaxed);
        if arrived > self.seen {
            *self = Self { tries: 0, seen: arrived, grew: Instant::now() };
        }
        self.tries += 1;
        let refused = e.chain().any(|c| {
            c.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused)
        });
        if self.tries > 2 && self.grew.elapsed() > Duration::from_secs(if refused { 15 } else { 60 }) {
            return Err(e.context("Связь с отправителем пропала"));
        }
        tracing::info!("обрыв, попытка {}: {e:#}", self.tries);
        progress.note(Note::Reconnecting);
        tokio::time::sleep(Duration::from_millis((200 << self.tries.min(5)).min(4000))).await;
        Ok(())
    }
}

/// Отправитель читает файл целиком, на медленном диске это долго.
fn patience(size: u64) -> Duration {
    PATIENCE + Duration::from_secs(size / 20_000_000)
}

/// Следующий кусок ответа.
async fn next(body: &mut Body, silence: Duration, progress: &Progress) -> Result<Option<Bytes>> {
    while let Some(frame) =
        tokio::time::timeout(silence, body.frame()).await.map_err(|_| anyhow!("Соединение замолчало"))?
    {
        if let Ok(data) = frame?.into_data()
            && !data.is_empty()
        {
            progress.arrived.fetch_add(data.len() as u64, Ordering::Relaxed);
            progress.note(Note::Fine);
            return Ok(Some(data));
        }
    }
    Ok(None)
}

/// Кладёт маленький файл на диск целиком.
fn save(part: &Path, data: &[u8]) -> Result<blake3::Hash> {
    let write = || {
        let mut f = std::fs::File::create(part)?;
        std::io::Write::write_all(&mut f, data)?;
        f.sync_all()
    };
    write().map_err(disk)?;
    Ok(blake3::hash(data))
}

async fn small(b: Body) -> Result<Bytes> {
    Ok(http_body_util::Limited::new(b, 64 << 10).collect().await.map_err(|e| anyhow!("{e}"))?.to_bytes())
}

/// Ошибка, после которой повторять запрос бесполезно.
#[derive(Debug)]
struct Fatal {
    text: String,
    stopped: bool,
}
impl Fatal {
    fn new(text: impl Into<String>) -> anyhow::Error {
        Self { text: text.into(), stopped: false }.into()
    }
}
impl std::fmt::Display for Fatal {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}
impl std::error::Error for Fatal {}

pub(crate) fn stopped() -> anyhow::Error {
    Fatal { text: "Отправитель остановил раздачу".into(), stopped: true }.into()
}

fn is_stopped(e: &anyhow::Error) -> bool {
    e.downcast_ref::<Fatal>().is_some_and(|f| f.stopped)
}

fn disk(e: std::io::Error) -> anyhow::Error {
    if e.kind() == std::io::ErrorKind::StorageFull {
        return Fatal::new("На диске закончилось место");
    }
    Fatal::new(format!("Не удалось записать файл: {e}"))
}

fn prepare_dirs(root: &Path, names: &[PathBuf], created: &Mutex<Vec<PathBuf>>) -> Result<()> {
    std::fs::create_dir_all(root).map_err(disk)?;
    let mut dirs = BTreeSet::new();
    for name in names {
        for dir in name.ancestors().skip(1) {
            if dir.as_os_str().is_empty() || !dirs.insert(dir) {
                break;
            }
        }
    }
    // В порядке путей родитель предшествует своим подпапкам.
    for dir in dirs {
        let path = root.join(dir);
        match std::fs::create_dir(&path) {
            Ok(()) => created.lock().unwrap().push(path),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && path.is_dir() => {}
            Err(e) => return Err(disk(e)),
        }
    }
    Ok(())
}

fn component_len(name: &str) -> usize {
    #[cfg(windows)]
    return name.encode_utf16().count();
    #[cfg(not(windows))]
    return name.len();
}

fn part_path(target: &Path, base: &str, index: usize) -> PathBuf {
    let id = blake3::hash(format!("{base}/{index}").as_bytes()).to_hex();
    // Оставляем старое имя для докачки, если оно помещается на диске.
    let leaf = target.file_name().unwrap().to_string_lossy();
    let name = format!("{leaf}.{}.part", &id[..8]);
    if component_len(&name) <= 255 {
        target.with_file_name(name)
    } else {
        target.with_file_name(format!(".bitrix-{id}.part"))
    }
}

/// Метка «из интернета», как у браузеров: по ней Windows предупреждает о чужих
/// программах. Откуда файл, не пишем. На дисках без таких меток обходимся без неё.
fn mark(_file: &Path) {
    #[cfg(windows)]
    {
        let mut name = _file.as_os_str().to_owned();
        name.push(":Zone.Identifier");
        if let Err(e) = std::fs::write(name, "[ZoneTransfer]\r\nZoneId=3\r\n") {
            tracing::debug!("метка не поставилась: {e}");
        }
    }
}

/// Переименовывает готовый файл, не затирая существующие.
pub async fn publish(part: &Path, target: &Path) -> Result<PathBuf> {
    let mut stem = target.file_stem().unwrap_or_default().to_string_lossy().into_owned();
    let mut ext = target.extension().map(|e| format!(".{}", e.to_string_lossy())).unwrap_or_default();
    for n in 0..10_000 {
        let to = if n == 0 {
            target.to_owned()
        } else {
            let suffix = format!(" ({n})");
            // Оставляем место под номер, даже если исходное имя занимало весь лимит.
            if component_len(&ext) + component_len(&suffix) >= 255 {
                stem.push_str(&ext);
                ext.clear();
            }
            while component_len(&stem) + component_len(&suffix) + component_len(&ext) > 255 {
                stem.pop();
            }
            target.with_file_name(format!("{stem}{suffix}{ext}"))
        };
        // create_new занимает имя атомарно, rename затем заменяет пустышку. Между ними
        // нет ожиданий, поэтому отмена не оставит пустой файл.
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&to) {
            Ok(f) => {
                drop(f);
                mark(part);
                if let Err(e) = std::fs::rename(part, &to) {
                    let _ = std::fs::remove_file(&to);
                    return Err(e).with_context(|| format!("Не удалось сохранить {}", to.display()));
                }
                return Ok(to);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| format!("Не удалось сохранить {}", to.display())),
        }
    }
    bail!("Слишком много файлов с таким именем")
}

/// Имя приходит от чужого устройства: пускаем только обычные относительные
/// пути, иначе можно записать файл за пределы папки загрузок.
pub fn safe_path(name: &str) -> Result<PathBuf> {
    // Эти знаки разворачивают текст: «фотоgpj.exe» выглядело бы как «фотоexe.jpg».
    let name = &name.replace(|c| matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'), "");
    const RESERVED: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];
    let mut out = PathBuf::new();
    for part in name.split('/') {
        let stem = part.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
        let device = RESERVED.contains(&stem.as_str())
            || (stem.len() >= 4
                && (stem.starts_with("COM") || stem.starts_with("LPT"))
                && stem.chars().count() == 4
                && stem.chars().nth(3).is_some_and(|c| c.is_ascii_digit() || "¹²³".contains(c)));
        let bad = part.is_empty()
            || component_len(part) > 255
            || part.ends_with(['.', ' '])
            || device
            || part.chars().any(|c| c.is_control() || r#"\:*?"<>|"#.contains(c));
        if bad || !matches!(Path::new(part).components().next(), Some(Component::Normal(_))) {
            bail!("Отправитель прислал недопустимое имя файла: {}", name.escape_debug());
        }
        out.push(part);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[tokio::test]
    async fn review_unicode_filename() -> Result<()> {
        let dir = crate::Work::new("review")?;
        let leaf = format!("{}.txt", "ф".repeat(251));
        let target = dir.dir.join(safe_path(&leaf)?);
        std::fs::write(&target, b"original")?;
        assert!(safe_path(&format!("{leaf}x")).is_err());
        let part = part_path(&target, "test", 0);
        std::fs::write(&part, b"download")?;
        let saved = publish(&part, &target).await?;
        assert_eq!(std::fs::read(target)?, b"original");
        assert_eq!(std::fs::read(saved)?, b"download");
        Ok(())
    }

    #[tokio::test]
    async fn review_cancel_keeps_preexisting_folders() -> Result<()> {
        let dir = crate::Work::new("review")?;
        let original = dir.dir.join("existing");
        std::fs::create_dir(&original)?;
        let dialer = Dialer::Tcp { host: "127.0.0.1".into(), port: 0 };
        let mut c = Client::over(dialer, String::new(), None, String::new());
        prepare_dirs(&dir.dir, &[PathBuf::from("existing/new/nested/file.txt")], &c.created_dirs)?;
        assert!(original.join("new/nested").is_dir());
        c.parts.push(original.join("planned.txt.00000000.part"));
        c.discard().await;
        assert!(original.is_dir(), "удалена ранее существовавшая папка");
        assert!(!original.join("new").exists());
        Ok(())
    }

    #[test]
    fn names_show_their_real_ending() {
        assert_eq!(safe_path("фото\u{202E}gpj.exe").unwrap(), Path::new("фотоgpj.exe"));
        assert_eq!(safe_path("\u{2066}a\u{2069}/b").unwrap(), Path::new("a/b"));
        assert!(safe_path(".\u{202E}.").is_err() && safe_path("\u{202E}").is_err());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn received_files_are_marked() -> Result<()> {
        let dir = crate::Work::new("mark")?;
        let (part, target) = (dir.dir.join("a.part"), dir.dir.join("setup.exe"));
        for name in ["setup.exe", "setup (1).exe"] {
            std::fs::write(&part, b"MZ")?;
            let saved = publish(&part, &target).await?;
            assert_eq!(saved, dir.dir.join(name));
            assert_eq!(std::fs::read(&saved)?, b"MZ");
            let zone = std::fs::read_to_string(format!("{}:Zone.Identifier", saved.display()))?;
            assert_eq!(zone, "[ZoneTransfer]\r\nZoneId=3\r\n");
        }
        Ok(())
    }

    #[test]
    fn hostile_names_are_rejected() {
        for n in [
            "../x", "a/../b", "/etc/x", "C:/x", "C:x", "a\\..\\b", "", "a//b", ".", "..", "nul", "NUL.txt", "com1.log",
            "x.", "x ", "a\0b", "f:stream",
        ] {
            assert!(safe_path(n).is_err(), "{n:?} должно быть отклонено");
        }
        for n in ["a.txt", "Папка/файл 1.pdf", ".gitignore", "command.txt", "a..b"] {
            assert!(safe_path(n).is_ok(), "{n:?} должно пройти");
        }
    }

    #[test]
    fn links() {
        let t = "AAAAAAAAAAAAAAAAAAAAAA";
        assert!(matches!(Link::parse(&format!(" http://192.168.1.2:7878/s/{t}#{t}\n")), Ok(Link::Http { port: 7878, .. })));
        assert!(matches!(Link::parse(&format!("https://a.ngrok-free.app/s/{t}#{t}")), Ok(Link::Https { port: 443, .. })));
        assert!(matches!(Link::parse("bitrix://near/192.168.1.2:7878"), Ok(Link::Near { port: 7878, .. })));
        assert!(Link::parse(&format!("http://192.168.1.2:7878/s/{t}")).is_err(), "без ключа шифрования");
        assert!(matches!(Link::parse(&format!("http://abc.onion/s/{t}")), Ok(Link::Onion { port: 80, .. })));
        for bad in ["", "hello", "https://example.com/", "bitrix://p2p/!!", "http://h/s/short"] {
            assert!(Link::parse(bad).is_err(), "{bad:?}");
        }
    }
}
