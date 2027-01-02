//! Раздача: список файлов, PIN-код и HTTP-маршруты.
//!
//! Один и тот же роутер обслуживает все каналы (LAN, P2P, Tor, Ngrok):
//! каналу достаточно отдать сюда двунаправленный поток байт через [`serve`].

use std::{
    collections::{HashMap, HashSet, VecDeque},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Context, Result, bail};
use axum::{
    Router,
    body::{Body, Bytes},
    extract::{Path as UrlPath, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::Aead};
use rand::Rng;
use serde::{Deserialize, Serialize};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use crate::{clean::Clean, sealed::Key};

const FREE_ATTEMPTS: u32 = 5;
const FIRST_LOCK: Duration = Duration::from_secs(30);
const MAX_LOCK: Duration = Duration::from_secs(3600);

#[derive(Clone, Debug)]
pub struct Entry {
    /// Относительный путь через `/`, как его увидит получатель.
    pub name: String,
    pub path: PathBuf,
    /// Сколько байт уйдёт получателю.
    pub size: u64,
    /// Очищенный вид файла, если из него убраны метаданные.
    pub clean: Option<Arc<Clean>>,
    original: u64,
    stamp: Option<SystemTime>,
}

/// Файл в том виде, в каком его увидит получатель.
pub struct Reader {
    file: std::fs::File,
    clean: Option<Arc<Clean>>,
    original: u64,
    pub pos: u64,
}

impl std::io::Read for Reader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = match &self.clean {
            Some(c) => c.read_at(&self.file, self.original, self.pos, buf)?,
            None => crate::clean::pread(&self.file, buf, self.pos)?,
        };
        self.pos += n as u64;
        Ok(n)
    }
}

impl Entry {
    /// Если файл с тех пор изменился, очистка уже неверна: не отдаём ничего.
    pub fn open(&self) -> std::io::Result<Reader> {
        let file = std::fs::File::open(&self.path)?;
        let m = file.metadata()?;
        if m.len() != self.original || m.modified().ok() != self.stamp {
            return Err(std::io::Error::other("файл изменился после создания ссылки"));
        }
        Ok(Reader { file, clean: self.clean.clone(), original: self.original, pos: 0 })
    }

    /// Можно раздавать исходный файл под его собственным именем.
    pub fn untouched(&self) -> bool {
        self.clean.is_none() && self.path.ends_with(Path::new(&self.name))
    }
}

/// Файл, который не удалось очистить, и причина.
pub type Dirty = (String, String);

/// Убирает метаданные из всех файлов. Возвращает те, где это не вышло.
pub fn scrub(files: &mut [Entry]) -> Vec<Dirty> {
    let dirty = Mutex::new(Vec::new());
    let queue = Mutex::new(files.iter_mut().enumerate());
    std::thread::scope(|s| {
        for _ in 0..std::thread::available_parallelism().map_or(2, |n| n.get().div_ceil(2)).min(4) {
            s.spawn(|| {
                loop {
                    let Some((i, f)) = queue.lock().unwrap().next() else { return };
                    match crate::clean::clean(&f.path) {
                        Ok(Some(c)) => {
                            f.size = c.len();
                            f.clean = Some(Arc::new(c));
                        }
                        Ok(None) => {}
                        Err(e) => dirty.lock().unwrap().push((i, (f.name.clone(), format!("{e:#}")))),
                    }
                }
            });
        }
    });
    let mut dirty = dirty.into_inner().unwrap();
    dirty.sort_by_key(|d| d.0);
    dirty.into_iter().map(|d| d.1).collect()
}

/// Имена файлов тоже рассказывают о владельце: оставляем номер и расширение.
pub fn number(files: &mut [Entry]) {
    for (i, f) in files.iter_mut().enumerate() {
        let leaf = f.name.rsplit('/').next().unwrap_or_default();
        let ext = leaf.rsplit_once('.').map(|x| x.1).filter(|e| e.len() <= 5 && e.chars().all(|c| c.is_ascii_alphanumeric()));
        f.name = match ext {
            Some(e) => format!("{}.{}", i + 1, e.to_lowercase()),
            None => (i + 1).to_string(),
        };
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Remote {
    pub name: String,
    pub size: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Manifest {
    pub files: Vec<Remote>,
}

impl Manifest {
    pub fn total(&self) -> u64 {
        self.files.iter().map(|f| f.size).sum()
    }
}

#[derive(Default)]
struct Gate {
    /// Попытки по ссылке.
    link: Tries,
    /// Попытки соседей по сети. Ссылка для них не нужна, поэтому счёт отдельный:
    /// иначе кто угодно запер бы раздачу и для тех, у кого ссылка есть.
    near: Tries,
    sessions: HashSet<String>,
    /// Выданы под шифром PIN-кода: первое использование докажет, что код верный.
    pending: HashSet<String>,
}

/// Счётчик неверных PIN-кодов. Он общий для всех, кто пришёл этим путём: адреса
/// клиентов в Tor и Ngrok подменить легко, поэтому считать по адресам бессмысленно.
#[derive(Default)]
struct Tries {
    fails: u32,
    locked_until: Option<Instant>,
}

impl Tries {
    fn check(&self) -> Result<(), PinError> {
        let left = self.locked_until.map_or(Duration::ZERO, |t| t.saturating_duration_since(Instant::now()));
        if left.is_zero() { Ok(()) } else { Err(PinError::Locked { wait: left.as_secs() + 1 }) }
    }

    fn fail(&mut self) -> PinError {
        self.fails += 1;
        if self.fails % FREE_ATTEMPTS == 0 {
            let step = (self.fails / FREE_ATTEMPTS - 1).min(7);
            let lock = (FIRST_LOCK * 2u32.pow(step)).min(MAX_LOCK);
            self.locked_until = Some(Instant::now() + lock);
            return PinError::Locked { wait: lock.as_secs() };
        }
        PinError::Wrong { left: FREE_ATTEMPTS - self.fails % FREE_ATTEMPTS }
    }

    fn pass(&mut self) {
        self.fails = 0;
        self.locked_until = None;
    }
}

#[derive(Debug, PartialEq)]
pub enum PinError {
    Wrong { left: u32 },
    Locked { wait: u64 },
}

/// Что сейчас делает получатель.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Stage {
    /// Смотрит список файлов.
    Look,
    Go,
    Done,
    /// Отменил сам.
    Left,
    /// Пропал без предупреждения.
    Lost,
}

/// Bitrix-получатель сам сообщает, сколько байт дошло: по отданным байтам
/// судить нельзя, десятки мегабайт могут лежать в буферах по дороге.
#[derive(Debug, Serialize, Deserialize)]
pub struct Report {
    pub stage: Stage,
    pub done: u64,
    pub file: usize,
    /// Сколько файлов пришло, если они идут пачкой.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready: Option<usize>,
}

impl From<Stage> for Report {
    fn from(stage: Stage) -> Self {
        Self { stage, done: 0, file: 0, ready: None }
    }
}

struct Peer {
    /// Отдано байт по файлам: для браузера точнее ничего нет.
    sent: HashMap<usize, u64>,
    done: u64,
    file: usize,
    ready: Option<usize>,
    stage: Stage,
    /// Присылает отчёты сам.
    reports: bool,

    started: Instant,
    last: Instant,
}

impl Peer {
    fn enter(&mut self, stage: Stage) {
        let now = Instant::now();
        if stage == Stage::Go && self.stage != Stage::Go {
            self.started = now;
        }
        self.stage = stage;
        self.last = now;
    }
}

/// Ход передачи. Если получателей несколько, это их общий прогресс.
#[derive(Clone, Debug, PartialEq)]
pub struct Flow {
    pub done: u64,
    pub total: u64,
    pub file: String,
    /// Сколько файлов дошло и сколько всего, если они идут пачкой.
    pub ready: Option<(usize, usize)>,
    pub people: usize,
    /// Давно нет вестей.
    pub quiet: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Audience {
    Nobody,
    Looking,
    Left,
    Lost,
    Loading(Flow),
    Finished,
}

const QUIET: Duration = Duration::from_secs(5);
const LOST: Duration = Duration::from_secs(30);

tokio::task_local! {
    /// Сколько файлов прямо сейчас отдаёт это соединение.
    static BUSY: Arc<AtomicUsize>;
}

struct Streaming(Option<Arc<AtomicUsize>>);
impl Streaming {
    fn new() -> Self {
        let busy = BUSY.try_with(Clone::clone).ok();
        if let Some(b) = &busy {
            b.fetch_add(1, Ordering::Relaxed);
        }
        Self(busy)
    }
}
impl Drop for Streaming {
    fn drop(&mut self) {
        if let Some(b) = &self.0 {
            b.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

pub struct Share {
    pub secret: [u8; 16],
    /// Ключ сквозного шифрования: есть только в ссылке после `#`.
    key: Key,
    browser: bool,
    pub pin: Option<String>,
    pub files: Vec<Entry>,
    gate: Mutex<Gate>,
    hashes: Vec<tokio::sync::OnceCell<String>>,
    peers: Mutex<HashMap<String, Peer>>,
    /// Раздача остановлена: файлы больше не отдаём, получателям говорим об этом.
    closed: CancellationToken,
    /// Все предупреждены, соединения закрываются.
    gone: CancellationToken,
    conns: TaskTracker,
}

pub fn random_id() -> String {
    URL_SAFE_NO_PAD.encode(rand::rng().random::<[u8; 16]>())
}

pub fn random_pin(digits: usize) -> String {
    let mut rng = rand::rng();
    (0..digits).map(|_| char::from(rng.random_range(b'0'..=b'9'))).collect()
}

impl Share {
    pub fn new(files: Vec<Entry>, pin: Option<String>, browser: bool) -> Arc<Self> {
        Arc::new(Self {
            secret: rand::rng().random(),
            key: rand::rng().random(),
            browser,
            pin,
            hashes: files.iter().map(|_| Default::default()).collect(),
            files,
            gate: Default::default(),
            peers: Default::default(),
            closed: Default::default(),
            gone: Default::default(),
            conns: Default::default(),
        })
    }

    pub fn token(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.secret)
    }

    /// Хвост ссылки для каналов со сквозным шифрованием.
    pub fn path(&self) -> String {
        format!("/s/{}#{}", self.token(), URL_SAFE_NO_PAD.encode(self.key))
    }

    pub fn total(&self) -> u64 {
        self.files.iter().map(|f| f.size).sum()
    }

    pub fn manifest(&self) -> Manifest {
        Manifest {
            files: self
                .files
                .iter()
                .map(|f| Remote { name: f.name.clone(), size: f.size })
                .collect(),
        }
    }

    /// Проверяет PIN и выдаёт сессию. Проверка и учёт попытки идут под одной
    /// блокировкой, поэтому параллельными запросами лимит не обойти.
    pub fn unlock(&self, attempt: &str) -> Result<String, PinError> {
        let mut gate = self.gate.lock().unwrap();
        let Some(pin) = &self.pin else {
            return Ok("open".into());
        };
        gate.link.check()?;
        if bool::from(pin.as_bytes().ct_eq(attempt.as_bytes())) {
            gate.link.pass();
            let id = random_id();
            gate.sessions.insert(id.clone());
            return Ok(id);
        }
        Err(gate.link.fail())
    }

    /// Знакомство с соседом по PIN-коду (SPAKE2). Обе стороны доказывают, что
    /// знают код, а подслушавший или самозванец получает одну догадку за
    /// попытку. Верный ли код, выяснится позже, поэтому попытку засчитываем сразу.
    fn pair(&self, theirs: &[u8]) -> Result<Paired, PinError> {
        let mut gate = self.gate.lock().unwrap();
        let pin = self.pin.as_ref().ok_or(PinError::Wrong { left: 0 })?;
        gate.near.check()?;
        let left = match gate.near.fail() {
            PinError::Wrong { left } => left,
            PinError::Locked { .. } => 0,
        };
        let (state, ours) = spake(pin);
        let key = state.finish(theirs).map_err(|_| PinError::Wrong { left })?;
        let session = random_id();
        gate.pending.insert(session.clone());
        let secret = [&self.secret[..], &self.key, session.as_bytes()].concat();
        let sealed = pair_box(&key).encrypt(&[0; 12].into(), &secret[..]).unwrap();
        Ok(Paired { ours: URL_SAFE_NO_PAD.encode(ours), sealed: URL_SAFE_NO_PAD.encode(sealed), left })
    }

    /// Возвращает идентификатор сессии, если запрос имеет право на файлы.
    fn session(&self, headers: &HeaderMap) -> Option<String> {
        let sent = headers
            .get("x-session")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            .or_else(|| {
                let raw = headers.get(header::COOKIE)?.to_str().ok()?;
                raw.split(';')
                    .find_map(|c| c.trim().strip_prefix("bx="))
                    .map(str::to_owned)
            });
        if self.pin.is_none() {
            // Без PIN сессия нужна только для отображения прогресса.
            return Some(sent.filter(|s| s.len() <= 64).unwrap_or_else(|| "open".into()));
        }
        let mut gate = self.gate.lock().unwrap();
        let id = sent?;
        if gate.pending.remove(&id) {
            gate.near.pass();
            gate.sessions.insert(id.clone());
        }
        gate.sessions.contains(&id).then_some(id)
    }

    fn peer(&self, id: &str, change: impl FnOnce(&mut Peer)) {
        let mut peers = self.peers.lock().unwrap();
        if peers.len() > 256 && !peers.contains_key(id) {
            return;
        }
        let now = Instant::now();
        change(peers.entry(id.to_owned()).or_insert_with(|| Peer {
            sent: HashMap::new(),
            done: 0,
            file: 0,
            ready: None,
            stage: Stage::Look,
            reports: false,

            started: now,
            last: now,
        }));
    }

    /// Отдали байты тому, кто о себе не сообщает.
    fn note(&self, session: &str, file: usize, upto: u64) {
        let total = self.total();
        self.peer(session, |p| {
            if p.reports {
                return;
            }
            let pos = p.sent.entry(file).or_default();
            *pos = (*pos).max(upto);
            p.done = p.sent.values().sum();
            p.file = file;
            p.enter(if p.done >= total { Stage::Done } else { Stage::Go });
        });
    }

    fn report(&self, session: &str, r: &Report) {
        self.peer(session, |p| {
            p.reports = true;

            p.done = if r.stage == Stage::Done { self.total() } else { r.done.min(self.total()) };
            p.file = r.file.min(self.files.len().saturating_sub(1));
            p.ready = r.ready.map(|n| n.min(self.files.len()));
            p.enter(r.stage);
        });
    }

    pub fn forget(&self, id: &str) {
        self.peers.lock().unwrap().remove(id);
    }

    /// Участник торрента: сколько мы ему отдали и на связи ли он.
    pub fn observe(&self, id: &str, sent: u64, total: u64, live: bool) {
        self.peer(id, |p| {
            let done = (sent.min(total) as u128 * self.total() as u128 / total.max(1) as u128) as u64;
            let grew = done > p.done;
            p.done = done;
            if sent >= total {
                // Последние куски ещё в пути: закончил, когда отключился или давно молчит.
                if p.stage != Stage::Done && (!live || p.last.elapsed() > Duration::from_secs(3)) {
                    p.enter(Stage::Done);
                } else if grew {
                    p.enter(Stage::Go);
                }
            } else if live && (grew || p.stage != Stage::Go) {
                p.enter(Stage::Go);
            } else if !live && p.stage != Stage::Lost {
                p.enter(Stage::Lost);
            }
        });
    }

    /// Что показать отправителю.
    pub fn audience(&self) -> Audience {
        let peers = self.peers.lock().unwrap();
        let active = |p: &Peer| p.stage == Stage::Go && p.last.elapsed() < LOST;
        if let Some(since) = peers.values().filter(|p| active(p)).map(|p| p.started).min() {
            // Закончившие остаются в общем счёте, пока качают остальные: иначе процент скакнёт назад.
            let group: Vec<_> =
                peers.values().filter(|p| active(p) || (p.stage == Stage::Done && p.last > since)).collect();
            let newest = group.iter().filter(|p| active(p)).max_by_key(|p| p.started).unwrap();
            return Audience::Loading(Flow {
                done: group.iter().map(|p| p.done).sum(),
                total: self.total() * group.len() as u64,
                file: self.files.get(newest.file).map(|f| f.name.clone()).unwrap_or_default(),
                ready: newest.ready.map(|n| (n, self.files.len())),
                people: group.len(),
                quiet: group.iter().filter(|p| active(p)).all(|p| p.last.elapsed() > QUIET),
            });
        }
        if peers.values().any(|p| p.stage == Stage::Done) {
            return Audience::Finished;
        }
        match peers.values().max_by_key(|p| p.last) {
            Some(p) if p.stage == Stage::Look && p.last.elapsed() < LOST => Audience::Looking,
            Some(p) if p.stage == Stage::Left => Audience::Left,
            Some(p) if matches!(p.stage, Stage::Lost | Stage::Go) => Audience::Lost,
            _ => Audience::Nobody,
        }
    }

    /// Останавливает раздачу: обрывает передачу файлов, ждёт, пока получатели
    /// узнают об этом и попрощаются, и только потом закрывает соединения.
    /// Одного ответа мало: в Tor он теряется вместе с закрытой цепочкой.
    pub async fn wind_down(&self, grace: Duration) {
        self.closed.cancel();
        let end = Instant::now() + grace;
        let waiting = || {
            self.peers.lock().unwrap().values().any(|p| {
                p.reports && matches!(p.stage, Stage::Look | Stage::Go) && p.last.elapsed() < Duration::from_secs(10)
            })
        };
        while waiting() && Instant::now() < end {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        self.gone.cancel();
        self.conns.close();
        let _ = tokio::time::timeout(Duration::from_secs(2), self.conns.wait()).await;
    }

    /// Обслуживает соединение в фоне, пока раздача жива.
    pub fn attend<S>(self: &Arc<Self>, io: S, router: Router)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        tokio::spawn(self.conns.track_future(serve(io, self.clone(), router)));
    }

    async fn hash(&self, i: usize) -> Result<String> {
        let f = self.files[i].clone();
        self.hashes[i]
            .get_or_try_init(|| async move {
                tokio::task::spawn_blocking(move || {
                    let mut h = blake3::Hasher::new();
                    h.update_reader(f.open()?)?;
                    Ok::<_, anyhow::Error>(h.finalize().to_hex().to_string())
                })
                .await?
            })
            .await
            .cloned()
    }

    /// Роутер для каналов, где байты видит кто-то ещё: своя сеть и Ngrok.
    /// `visible` — раздача объявлена соседям, и они могут открыть её одним PIN-кодом, без ссылки.
    pub fn outer(self: &Arc<Self>, visible: bool) -> Router {
        let mut r = Router::new().route("/x", post(sealed));
        if visible && self.pin.is_some() {
            r = r.route("/k", post(near));
        }
        let r = r.with_state(self.clone());
        if self.browser { r.merge(self.router()) } else { r }
    }

    /// Дверь для контакта: всё под ключом этой пары, а чужому не видно даже, что здесь раздача.
    /// `road` — ссылка P2P, если контакту разрешён прямой путь и он уже открыт.
    pub fn private(self: &Arc<Self>, key: Key, road: Arc<std::sync::OnceLock<String>>) -> Router {
        let s = self.clone();
        let hello = move || async move {
            if s.closed.is_cancelled() {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
            axum::Json(Hello { token: s.token(), road: road.get().cloned() }).into_response()
        };
        let inner = self.router().route("/c", get(hello));
        Router::new().route(
            "/x",
            post(move |body: Bytes| {
                let inner = inner.clone();
                async move { crate::sealed::serve(&key, inner, body).await }
            }),
        )
    }

    pub fn router(self: &Arc<Self>) -> Router {
        Router::new()
            .route("/s/{token}", get(page))
            .route("/s/{token}/pin", post(pin))
            .route("/s/{token}/manifest", get(manifest))
            .route("/s/{token}/f/{i}", get(file))
            .route("/s/{token}/p", post(pack))
            .route("/s/{token}/h", get(hashes))
            .route("/s/{token}/h/{i}", get(hash))
            .layer(axum::middleware::from_fn_with_state(self.clone(), guard))
            .route("/s/{token}/live", post(live))
            .with_state(self.clone())
    }

    fn check(&self, token: &str) -> bool {
        token.as_bytes().ct_eq(self.token().as_bytes()).into()
    }
}

/// Обслуживает одно соединение любого канала.
async fn serve<S>(io: S, share: Arc<Share>, router: Router)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let busy = Arc::new(AtomicUsize::new(0));
    let work = async {
        let service = hyper_util::service::TowerToHyperService::new(router);
        let conn = hyper::server::conn::http1::Builder::new()
            .timer(hyper_util::rt::TokioTimer::new())
            .header_read_timeout(Duration::from_secs(60))
            // По точному ходу часов можно узнать один и тот же компьютер в Tor и вне его.
            .auto_date_header(false)
            .serve_connection(hyper_util::rt::TokioIo::new(io), service);
        tokio::pin!(conn);
        tokio::select! {
            _ = conn.as_mut() => return,
            _ = share.closed.cancelled() => {}
        }
        // Посреди файла рвём сразу. Остальные соединения ещё ответят, что раздача остановлена.
        if busy.load(Ordering::Relaxed) > 0 {
            return;
        }
        tokio::select! {
            _ = conn.as_mut() => return,
            _ = share.gone.cancelled() => {}
        }
        conn.as_mut().graceful_shutdown();
        let _ = tokio::time::timeout(Duration::from_secs(5), conn).await;
    };
    BUSY.scope(busy.clone(), work).await
}

/// После остановки на любой запрос один ответ.
async fn guard(State(s): State<Arc<Share>>, req: Request, next: Next) -> Response {
    if s.closed.is_cancelled() {
        return (StatusCode::SERVICE_UNAVAILABLE, html(crate::web::closed())).into_response();
    }
    next.run(req).await
}

async fn live(State(s): State<Arc<Share>>, UrlPath(token): UrlPath<String>, headers: HeaderMap, body: Bytes) -> Response {
    if !s.check(&token) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(session) = s.session(&headers) else { return deny() };
    let Ok(r) = serde_json::from_slice::<Report>(&body) else { return StatusCode::BAD_REQUEST.into_response() };
    let stopped = s.closed.is_cancelled();
    s.report(&session, &r);
    secured(axum::Json(serde_json::json!({ "stopped": stopped })).into_response())
}

/// Ответ контакту: есть раздача, и вот как её открыть.
#[derive(Serialize, Deserialize)]
pub struct Hello {
    pub token: String,
    pub road: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct Paired {
    pub ours: String,
    pub sealed: String,
    pub left: u32,
}

pub fn spake(pin: &str) -> (Spake2<Ed25519Group>, Vec<u8>) {
    Spake2::<Ed25519Group>::start_symmetric(&Password::new(pin.as_bytes()), &Identity::new(b"bitrix-near-1"))
}

/// Ключ одноразовый, поэтому нулевой nonce безопасен.
pub fn pair_box(key: &[u8]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(&(*blake3::hash(key).as_bytes()).into())
}

async fn sealed(State(s): State<Arc<Share>>, body: Bytes) -> Response {
    crate::sealed::serve(&s.key, s.router(), body).await
}

async fn near(State(s): State<Arc<Share>>, body: Bytes) -> Response {
    if s.closed.is_cancelled() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    secured(match s.pair(&body) {
        Ok(p) => axum::Json(p).into_response(),
        Err(PinError::Locked { wait }) => {
            (StatusCode::TOO_MANY_REQUESTS, axum::Json(serde_json::json!({ "wait": wait }))).into_response()
        }
        Err(PinError::Wrong { .. }) => StatusCode::NOT_FOUND.into_response(),
    })
}

/// Разворачивает выбранные файлы и папки в плоский список.
pub fn collect(paths: &[PathBuf]) -> Result<Vec<Entry>> {
    fn walk(path: &Path, name: String, out: &mut Vec<Entry>) -> Result<()> {
        let meta = std::fs::symlink_metadata(path)
            .with_context(|| format!("Не удалось открыть {}", path.display()))?;
        if meta.is_dir() {
            let mut kids: Vec<_> = std::fs::read_dir(path)?.collect::<Result<_, _>>()?;
            kids.sort_by_key(|k| k.file_name());
            for kid in kids {
                walk(&kid.path(), format!("{name}/{}", kid.file_name().to_string_lossy()), out)?;
            }
        } else if meta.is_file() {
            let (size, stamp) = (meta.len(), meta.modified().ok());
            out.push(Entry { name, path: path.to_owned(), size, clean: None, original: size, stamp });
        }
        // Символические ссылки внутри папок пропускаем: они могут вести
        // к файлам, которые человек не выбирал.
        Ok(())
    }
    let mut out = Vec::new();
    for p in paths {
        let name = p.file_name().context("У пути нет имени")?.to_string_lossy().into_owned();
        walk(p, name, &mut out)?;
    }
    if out.is_empty() {
        bail!("В выбранном нет файлов");
    }
    Ok(out)
}

fn deny() -> Response {
    (StatusCode::UNAUTHORIZED, axum::Json(serde_json::json!({ "pin": true }))).into_response()
}

fn secured(mut r: Response) -> Response {
    let h = r.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    r
}

async fn page(State(s): State<Arc<Share>>, UrlPath(token): UrlPath<String>, headers: HeaderMap) -> Response {
    if !s.check(&token) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let body = match s.session(&headers) {
        Some(_) => crate::web::files(&token, &s.manifest()),
        None => crate::web::pin(&token, None),
    };
    html(body)
}

fn html(body: (String, String)) -> Response {
    let csp = format!(
        "default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-{}'; form-action 'self'; base-uri 'none'",
        body.1
    );
    secured(
        (
            [(header::CONTENT_TYPE, "text/html; charset=utf-8".to_owned()), (header::CONTENT_SECURITY_POLICY, csp)],
            body.0,
        )
            .into_response(),
    )
}

async fn pin(
    State(s): State<Arc<Share>>,
    UrlPath(token): UrlPath<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !s.check(&token) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let raw = std::str::from_utf8(&body).unwrap_or_default();
    let attempt = raw.split('&').find_map(|p| p.strip_prefix("pin=")).unwrap_or_default();
    let api = headers.get(header::ACCEPT).is_some_and(|v| v == "application/json");
    match s.unlock(attempt) {
        Ok(session) if api => secured(axum::Json(serde_json::json!({ "session": session })).into_response()),
        Ok(session) => secured(
            (
                StatusCode::SEE_OTHER,
                [
                    (header::SET_COOKIE, format!("bx={session}; Path=/s/{token}; HttpOnly; SameSite=Strict")),
                    (header::LOCATION, format!("/s/{token}")),
                ],
            )
                .into_response(),
        ),
        Err(e) => {
            let (code, left, wait) = match e {
                PinError::Wrong { left } => (StatusCode::FORBIDDEN, left, 0),
                PinError::Locked { wait } => (StatusCode::TOO_MANY_REQUESTS, 0, wait),
            };
            let mut r = if api {
                axum::Json(serde_json::json!({ "left": left, "wait": wait })).into_response()
            } else {
                html(crate::web::pin(&token, Some(&pin_message(left, wait))))
            };
            *r.status_mut() = code;
            secured(r)
        }
    }
}

pub fn pin_message(left: u32, wait: u64) -> String {
    if wait > 0 {
        format!("{} {wait} {}", crate::i18n::t("Слишком много попыток. Подождите"), crate::i18n::t("с"))
    } else {
        format!("{}: {left}", crate::i18n::t("Неверный PIN-код. Осталось попыток"))
    }
}

async fn manifest(State(s): State<Arc<Share>>, UrlPath(token): UrlPath<String>, headers: HeaderMap) -> Response {
    if !s.check(&token) {
        return StatusCode::NOT_FOUND.into_response();
    }
    if s.session(&headers).is_none() {
        return deny();
    }
    secured(axum::Json(s.manifest()).into_response())
}

async fn hash(
    State(s): State<Arc<Share>>,
    UrlPath((token, i)): UrlPath<(String, usize)>,
    headers: HeaderMap,
) -> Response {
    if !s.check(&token) || i >= s.files.len() {
        return StatusCode::NOT_FOUND.into_response();
    }
    if s.session(&headers).is_none() {
        return deny();
    }
    match s.hash(i).await {
        Ok(h) => secured(h.into_response()),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// Хеши всех файлов сразу. `null` у тех, что пропали или изменились.
async fn hashes(State(s): State<Arc<Share>>, UrlPath(token): UrlPath<String>, headers: HeaderMap) -> Response {
    if !s.check(&token) {
        return StatusCode::NOT_FOUND.into_response();
    }
    if s.session(&headers).is_none() {
        return deny();
    }
    let mut out = Vec::with_capacity(s.files.len());
    for i in 0..s.files.len() {
        out.push(s.hash(i).await.ok());
    }
    secured(axum::Json(out).into_response())
}

/// `bytes=A-`, `bytes=A-B` или `bytes=-N` → полуинтервал.
fn parse_range(raw: &str, size: u64) -> Option<(u64, u64)> {
    let (a, b) = raw.strip_prefix("bytes=")?.split_once('-')?;
    let (start, end) = match (a.is_empty(), b.is_empty()) {
        (true, false) => (size.saturating_sub(b.parse().ok()?), size),
        (false, true) => (a.parse().ok()?, size),
        (false, false) => (a.parse().ok()?, b.parse::<u64>().ok()?.saturating_add(1).min(size)),
        (true, true) => return None,
    };
    (start < end).then_some((start, end))
}

async fn file(
    State(s): State<Arc<Share>>,
    UrlPath((token, i)): UrlPath<(String, usize)>,
    headers: HeaderMap,
) -> Response {
    if !s.check(&token) || i >= s.files.len() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Some(session) = s.session(&headers) else {
        return deny();
    };
    let entry = s.files[i].clone();
    let e = entry.clone();
    let Ok(Ok(mut f)) = tokio::task::spawn_blocking(move || e.open()).await else {
        return StatusCode::GONE.into_response();
    };
    // У пустого файла нет последнего байта для Content-Range (RFC 9110 §14.2).
    let range = headers.get(header::RANGE).filter(|_| entry.size > 0).and_then(|v| v.to_str().ok());
    let (start, end, code) = match range {
        None => (0, entry.size, StatusCode::OK),
        Some(raw) => match parse_range(raw, entry.size) {
            Some((a, b)) => (a, b, StatusCode::PARTIAL_CONTENT),
            None => {
                return (
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    [(header::CONTENT_RANGE, format!("bytes */{}", entry.size))],
                )
                    .into_response();
            }
        },
    };
    f.pos = start;
    // Bitrix считает сам, см. `Report`.
    let counted = headers.contains_key("x-live");
    if !counted {
        s.note(&session, i, start);
    }
    let mut feed = Feed { share: s.clone(), next: Default::default(), now: None };
    feed.begin(i, f, end);
    let stream = pour(feed, end - start, move |share, sent| {
        if !counted {
            share.note(&session, i, start + sent);
        }
    });
    let leaf = entry.name.rsplit('/').next().unwrap_or("file");
    let mut r = Response::builder()
        .status(code)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, end - start)
        .header(header::CONTENT_DISPOSITION, format!("attachment; filename*=UTF-8''{}", crate::web::percent(leaf)));
    if code == StatusCode::PARTIAL_CONTENT {
        r = r.header(header::CONTENT_RANGE, format!("bytes {start}-{}/{}", end - 1, entry.size));
    }
    secured(r.body(Body::from_stream(stream)).unwrap())
}

/// Несколько файлов подряд одним ответом. Где кончается один и начинается
/// другой, получатель знает из списка файлов.
async fn pack(State(s): State<Arc<Share>>, UrlPath(token): UrlPath<String>, headers: HeaderMap, body: Bytes) -> Response {
    if !s.check(&token) {
        return StatusCode::NOT_FOUND.into_response();
    }
    if s.session(&headers).is_none() {
        return deny();
    }
    let list = serde_json::from_slice::<VecDeque<usize>>(&body).unwrap_or_default();
    if list.is_empty() || list.len() > 1024 || list.iter().any(|i| *i >= s.files.len()) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let total = list.iter().map(|i| s.files[*i].size).sum();
    let stream = pour(Feed { share: s.clone(), next: list, now: None }, total, |_, _| {});
    let r = Response::builder()
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, total);
    secured(r.body(Body::from_stream(stream)).unwrap())
}

/// Читает файлы подряд и по дороге считает их хеши, чтобы потом не читать заново.
struct Feed {
    share: Arc<Share>,
    next: VecDeque<usize>,
    /// Номер, сам файл, где остановиться и хеш, если файл уходит целиком.
    now: Option<(usize, Reader, u64, Option<blake3::Hasher>)>,
}

impl Feed {
    fn begin(&mut self, i: usize, f: Reader, end: u64) {
        let whole = f.pos == 0 && end == self.share.files[i].size && self.share.hashes[i].get().is_none();
        self.now = Some((i, f, end, whole.then(blake3::Hasher::new)));
    }

    fn chunk(&mut self, limit: usize) -> std::io::Result<Vec<u8>> {
        let mut buf = vec![0; limit];
        let mut len = 0;
        while len < limit {
            let Some((i, f, end, hasher)) = &mut self.now else {
                let Some(i) = self.next.pop_front() else { break };
                let entry = &self.share.files[i];
                let (f, end) = (entry.open()?, entry.size);
                self.begin(i, f, end);
                continue;
            };
            if f.pos < *end {
                let room = (limit - len).min((*end - f.pos).min(limit as u64) as usize);
                let n = std::io::Read::read(f, &mut buf[len..len + room])?;
                if n == 0 {
                    return Err(std::io::Error::other("файл стал короче"));
                }
                if let Some(h) = hasher {
                    h.update(&buf[len..len + n]);
                }
                len += n;
            }
            if f.pos >= *end {
                // Файл могли поменять, пока он уходил: тогда такому хешу верить нельзя.
                if let Some(h) = hasher
                    && self.share.files[*i].open().is_ok()
                {
                    let _ = self.share.hashes[*i].set(h.finalize().to_hex().to_string());
                }
                self.now = None;
            }
        }
        buf.truncate(len);
        Ok(buf)
    }
}

/// Отдаёт `total` байт кусками. После каждого говорит, сколько уже ушло.
fn pour(
    feed: Feed,
    total: u64,
    note: impl Fn(&Share, u64) + Clone + Send + 'static,
) -> impl futures_util::Stream<Item = std::io::Result<Bytes>> + Send + 'static {
    futures_util::stream::try_unfold((feed, 0, Streaming::new()), move |(mut feed, sent, guard)| {
        let note = note.clone();
        async move {
            if sent >= total {
                return Ok(None);
            }
            if feed.share.closed.is_cancelled() {
                return Err(std::io::Error::other("раздача остановлена"));
            }
            let limit = (total - sent).min(256 * 1024) as usize;
            let (feed, chunk) =
                tokio::task::spawn_blocking(move || feed.chunk(limit).map(|c| (feed, c))).await??;
            if chunk.is_empty() {
                return Err(std::io::Error::other("файл стал короче"));
            }
            let sent = sent + chunk.len() as u64;
            note(&feed.share, sent);
            Ok(Some((Bytes::from(chunk), (feed, sent, guard))))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_locks_after_five_failures_even_for_the_right_code() {
        let s = Share::new(vec![], Some("123456".into()), true);
        for left in [4, 3, 2, 1] {
            assert_eq!(s.unlock("000000"), Err(PinError::Wrong { left }));
        }
        assert_eq!(s.unlock("000000"), Err(PinError::Locked { wait: 30 }));
        assert!(matches!(s.unlock("123456"), Err(PinError::Locked { .. })));
    }

    /// Сосед без ссылки не мешает тем, у кого она есть, а вне своей сети его и не слушают.
    #[tokio::test]
    async fn strangers_cannot_lock_the_link() {
        let s = Share::new(vec![], Some("123456".into()), true);
        let knock = |visible| {
            let r = s.outer(visible);
            async move {
                let req = Request::post("/k").body(Body::from("junk")).unwrap();
                tower::ServiceExt::oneshot(r, req).await.unwrap().status()
            }
        };
        for _ in 0..20 {
            assert_eq!(knock(false).await, StatusCode::NOT_FOUND);
        }
        assert_eq!(s.gate.lock().unwrap().near.fails, 0, "без объявления соседей не слушаем");
        for _ in 0..5 {
            knock(true).await;
        }
        assert_eq!(knock(true).await, StatusCode::TOO_MANY_REQUESTS);
        assert!(s.unlock("123456").is_ok(), "чужие попытки заперли вход по ссылке");
        assert_eq!(knock(true).await, StatusCode::TOO_MANY_REQUESTS, "вход по ссылке не снимает замок с соседей");
    }

    #[test]
    fn right_pin_opens_a_session() {
        let s = Share::new(vec![], Some("123456".into()), true);
        let id = s.unlock("123456").unwrap();
        let mut h = HeaderMap::new();
        assert!(s.session(&h).is_none());
        h.insert("x-session", "forged".parse().unwrap());
        assert!(s.session(&h).is_none());
        h.insert("x-session", id.parse().unwrap());
        assert_eq!(s.session(&h), Some(id));
    }

    #[tokio::test]
    async fn review_empty_file_ranges_have_no_last_byte() -> Result<()> {
        let tmp = crate::Work::new("review")?;
        let path = tmp.dir.join("empty");
        std::fs::write(&path, [])?;
        let share = Share::new(collect(&[path])?, None, true);
        for value in ["bytes=0-", "bytes=0-0"] {
            let mut headers = HeaderMap::new();
            headers.insert(header::RANGE, HeaderValue::from_static(value));
            let response = file(State(share.clone()), UrlPath((share.token(), 0)), headers).await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CONTENT_LENGTH], "0");
            assert!(!response.headers().contains_key(header::CONTENT_RANGE));
        }
        Ok(())
    }

    #[test]
    fn ranges() {
        assert_eq!(parse_range("bytes=0-", 10), Some((0, 10)));
        assert_eq!(parse_range("bytes=4-5", 10), Some((4, 6)));
        assert_eq!(parse_range("bytes=-3", 10), Some((7, 10)));
        assert_eq!(parse_range("bytes=10-", 10), None);
        assert_eq!(parse_range("bytes=0-18446744073709551615", 10), Some((0, 10)));
        assert_eq!(parse_range("junk", 10), None);
    }
}
