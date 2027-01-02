//! Связывает интерфейс с сетью. Интерфейс только читает [`View`] и вызывает
//! методы [`Engine`]; вся работа идёт в фоновом рантайме.

use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use tokio::sync::mpsc;
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use crate::{
    client::{Client, Link, Progress, Unlock},
    config::Privacy,
    contacts::{Contact, Way},
    firewall::{self, Pass},
    lan,
    nat::{NatKind, NatOptions, Report},
    p2p,
    people::{Desk, People},
    share::{Dirty, Entry, Manifest, Remote, Share, collect, number, scrub},
    tor, torrent, tunnel,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    P2p,
    Lan,
    Torrent,
    Tor,
    Ngrok,
}

pub struct Live {
    pub channel: Channel,
    pub link: String,
    pub note: String,
    pub share: Arc<Share>,
    /// Раздача для контакта: вместо ссылки её находит он сам.
    pub to: Option<Contact>,
}

/// Всё, что нужно для новой раздачи.
#[derive(Clone)]
pub struct Job {
    pub paths: Vec<PathBuf>,
    pub channel: Channel,
    pub pin: Option<String>,
    pub nat: NatOptions,
    pub ngrok: String,
    pub privacy: Privacy,
    /// Подтвердить только последний показанный список для этих же путей.
    pub dirty: bool,
    /// Отправить контакту. Канал тогда не важен: это всегда Tor, а P2P — если он разрешён.
    pub to: Option<Contact>,
}

pub enum Send {
    Idle,
    Starting(String),
    /// Часть файлов очистить не вышло: решает человек.
    Unclean(Vec<Dirty>),
    Live(Live),
    Failed(String),
}

pub enum Recv {
    Idle,
    Connecting(String),
    Pin { error: Option<String>, busy: bool, digits: usize },
    Offer { manifest: Manifest, route: String },
    Loading { manifest: Manifest, progress: Arc<Progress> },
    Done { files: Vec<PathBuf>, total: u64, dir: PathBuf },
    Failed(String),
}

pub enum NatCheck {
    Unknown,
    Busy,
    Ready(Report),
    Failed(String),
}

pub struct View {
    pub send: Send,
    pub recv: Recv,
    pub nat: NatCheck,
    pub nearby: Vec<lan::Nearby>,
    pub people: People,
    pending: Option<Prepared>,
    send_gen: u64,
    recv_gen: u64,
}

enum Cmd {
    Pin(String),
    Download(PathBuf, bool),
}

type Repaint = Arc<dyn Fn() + std::marker::Send + Sync>;

pub struct Engine {
    rt: Option<tokio::runtime::Runtime>,
    view: Arc<Mutex<View>>,
    pub(crate) repaint: Repaint,
    pub(crate) desk: Desk,
    sending: Option<CancellationToken>,
    receiving: Option<(mpsc::UnboundedSender<Cmd>, CancellationToken)>,
    /// Новая раздача ждёт, пока старая закроется: ей нужны тот же порт и файлы.
    send_slot: Arc<tokio::sync::Mutex<()>>,
    recv_slot: Arc<tokio::sync::Mutex<()>>,
    pub(crate) tasks: TaskTracker,
    /// Окно закрывают: недокачанное оставляем, чтобы потом продолжить.
    quitting: Arc<AtomicBool>,
    nearby: Option<tokio::task::JoinHandle<()>>,
}

impl Engine {
    pub fn new(repaint: impl Fn() + std::marker::Send + Sync + 'static) -> Result<Self> {
        Self::with_book(repaint, crate::data_dir()?.join("contacts.bin"))
    }

    /// Со своим местом для списка контактов: проверкам нельзя трогать настоящий.
    pub fn with_book(repaint: impl Fn() + std::marker::Send + Sync + 'static, book: PathBuf) -> Result<Self> {
        crate::init();
        std::thread::spawn(crate::purge);
        let (desk, people) = Desk::new(book);
        Ok(Self {
            desk,
            rt: Some(tokio::runtime::Builder::new_multi_thread().enable_all().build()?),
            view: Arc::new(Mutex::new(View {
                send: Send::Idle,
                recv: Recv::Idle,
                nat: NatCheck::Unknown,
                nearby: vec![],
                people,
                pending: None,
                send_gen: 0,
                recv_gen: 0,
            })),
            repaint: Arc::new(repaint),
            sending: None,
            receiving: None,
            send_slot: Default::default(),
            recv_slot: Default::default(),
            tasks: Default::default(),
            quitting: Default::default(),
            nearby: None,
        })
    }

    pub fn view(&self) -> MutexGuard<'_, View> {
        self.view.lock().unwrap()
    }

    /// Для чтения снимка во время отрисовки, не занимая сам движок.
    pub fn handle(&self) -> Arc<Mutex<View>> {
        self.view.clone()
    }

    pub(crate) fn rt(&self) -> &tokio::runtime::Runtime {
        self.rt.as_ref().unwrap()
    }

    // ------------------------------------------------------------ отправка

    pub fn share(&mut self, job: Job) {
        let approved = if job.dirty { self.view().pending.take() } else { None };
        self.stop();
        let gen_id = {
            let mut v = self.view();
            v.send_gen += 1;
            v.send = Send::Starting("Готовим ссылку".into());
            v.send_gen
        };
        let (view, repaint) = (self.view.clone(), self.repaint.clone());
        let set = move |s: Send, pending: Option<Prepared>| {
            let mut v = view.lock().unwrap();
            if v.send_gen == gen_id {
                v.send = s;
                v.pending = pending;
            }
            drop(v);
            repaint();
        };
        let stop = CancellationToken::new();
        let token = stop.clone();
        let slot = self.send_slot.clone();
        let channel = job.channel;
        self.rt().spawn(self.tasks.track_future(async move {
            let _slot = slot.lock().await;
            let started = tokio::select! {
                biased;
                _ = token.cancelled() => return crate::settle().await,
                r = async {
                    let status = |s: &str| set(Send::Starting(s.into()), None);
                    let pass = guests(&job, &status).await;
                    start(job, approved, status).await.map(|(live, running)| (live, running, pass))
                } => r,
            };
            match started {
                Err(e) => match e.downcast::<Unclean>() {
                    Ok(u) => set(Send::Unclean(u.0), Some(u.1)),
                    Err(e) => set(Send::Failed(format!("{e:#}")), None),
                },
                Ok((live, running, _pass)) => {
                    let share = live.share.clone();
                    set(Send::Live(live), None);
                    loop {
                        tokio::select! {
                            _ = token.cancelled() => break,
                            _ = tokio::time::sleep(Duration::from_millis(500)) => {
                                if let Running::Torrent(t) = &running {
                                    t.count(&share);
                                }
                            }
                        }
                    }
                    let grace = match channel {
                        _ if matches!(running, Running::Contact(..)) => 8,
                        Channel::Tor => 8,
                        Channel::Ngrok => 4,
                        _ => 3,
                    };
                    share.wind_down(Duration::from_secs(grace)).await;
                    running.close().await;
                    crate::settle().await;
                }
            }
        }));
        self.sending = Some(stop);
    }

    pub fn stop(&mut self) {
        if let Some(stop) = self.sending.take() {
            stop.cancel();
        }
        let mut v = self.view();
        v.send_gen += 1;
        v.send = Send::Idle;
        v.pending = None;
    }

    // ----------------------------------------------------------- получение

    pub fn connect(&mut self, link: &str, nat: NatOptions, hide_ip: bool) {
        self.cancel();
        match Link::parse(link) {
            Ok(l) => self.open(From::Link(l), nat, hide_ip),
            Err(e) => self.view().recv = Recv::Failed(format!("{e:#}")),
        }
    }

    /// Открывает то, что передаёт контакт.
    pub fn call(&mut self, id: &str, nat: NatOptions, hide_ip: bool) {
        self.cancel();
        let c = self.view().people.get(id).map(|p| p.contact.clone());
        match c {
            Some(c) => self.open(From::Contact(c), nat, hide_ip),
            None => self.view().recv = Recv::Failed("Этого контакта больше нет".into()),
        }
    }

    fn open(&mut self, from: From, nat: NatOptions, hide_ip: bool) {
        let gen_id = {
            let mut v = self.view();
            v.recv_gen += 1;
            v.recv = Recv::Connecting("Подключаемся".into());
            v.recv_gen
        };
        let (view, repaint) = (self.view.clone(), self.repaint.clone());
        let set = move |s: Recv| {
            let mut v = view.lock().unwrap();
            if v.recv_gen == gen_id {
                v.recv = s;
            }
            drop(v);
            repaint();
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let stop = CancellationToken::new();
        let people = self.view.clone();
        let (token, slot, quitting) = (stop.clone(), self.recv_slot.clone(), self.quitting.clone());
        self.rt().spawn(self.tasks.track_future(async move {
            let _slot = slot.lock().await;
            let mut loading = None;
            let work = async {
                let _pass = if !hide_ip && from.direct() {
                    Some(firewall::pass(Some(&|| set(Recv::Connecting(ASK.into())))).await)
                } else {
                    None
                };
                match from {
                    From::Link(Link::Magnet(m)) if !hide_ip => receive_torrent(m, &nat, rx, &set).await,
                    From::Link(l) => receive(l, nat, hide_ip, rx, &set, &mut loading).await,
                    From::Contact(c) => {
                        let status = |s: &str| set(Recv::Connecting(s.into()));
                        let (mut client, token) = Box::pin(Client::call(&c, &nat, hide_ip, status)).await?;
                        let route = crate::i18n::t(&client.route).replacen("Через", "через", 1).replacen("По ", "по ", 1);
                        client.route = format!("{}, {route}", c.title());
                        Box::pin(accept(client, &mut rx, &set, &mut loading)).await?;
                        people.lock().unwrap().people.took(&c.id, token);
                        Ok(())
                    }
                }
            };
            let r = tokio::select! {
                biased;
                _ = token.cancelled() => None,
                r = work => Some(r),
            };
            crate::settle().await;
            match r {
                Some(Ok(())) => {}
                Some(Err(e)) => set(Recv::Failed(format!("{e:#}"))),
                None => {
                    if let Some(mut client) = loading {
                        if !quitting.load(Ordering::Relaxed) {
                            client.discard().await;
                        }
                        client.leave().await;
                    }
                }
            }
        }));
        self.receiving = Some((tx, stop));
    }

    pub fn unlock(&self, pin: String) {
        if let Recv::Pin { error, busy, .. } = &mut self.view().recv {
            *busy = true;
            *error = None;
        }
        self.cmd(Cmd::Pin(pin));
    }

    /// `batch` — сначала получить все файлы, потом проверить, а не каждый по очереди.
    pub fn download(&self, dest: PathBuf, batch: bool) {
        self.cmd(Cmd::Download(dest, batch));
    }

    fn cmd(&self, c: Cmd) {
        if let Some((tx, _)) = &self.receiving {
            let _ = tx.send(c);
        }
    }

    pub fn cancel(&mut self) {
        if let Some((_, stop)) = self.receiving.take() {
            stop.cancel();
        }
        let mut v = self.view();
        v.recv_gen += 1;
        v.recv = Recv::Idle;
    }

    // -------------------------------------------------------------- прочее

    pub fn check_nat(&self, opt: NatOptions) {
        self.view().nat = NatCheck::Busy;
        let (view, repaint) = (self.view.clone(), self.repaint.clone());
        self.rt().spawn(async move {
            // Проверяем сеть такой, какой она будет во время передачи.
            let _pass = firewall::pass(None).await;
            let r = match p2p::probe(&opt).await {
                Ok(r) => NatCheck::Ready(r),
                Err(e) => NatCheck::Failed(format!("{e:#}")),
            };
            view.lock().unwrap().nat = r;
            repaint();
        });
    }

    /// Включили «Скрывать IP»: останавливаем раздачу и выходим из всех сетей,
    /// где адрес виден, а не только перестаём ими пользоваться.
    pub fn go_dark(&mut self) {
        let open = match &self.view().send {
            Send::Live(l) => l.channel != Channel::Tor,
            Send::Starting(_) => true,
            _ => false,
        };
        if open {
            self.stop();
        }
        self.cancel();
        self.look_around(false);
        self.rt().spawn(async {
            p2p::leave().await;
            torrent::leave().await;
        });
    }

    /// Соседей ищем, только пока открыт экран получения.
    pub fn look_around(&mut self, on: bool) {
        if on == self.nearby.is_some() {
            return;
        }
        if let Some(t) = self.nearby.take() {
            t.abort();
            self.view().nearby.clear();
            return;
        }
        let (view, repaint) = (self.view.clone(), self.repaint.clone());
        self.nearby = Some(self.rt().spawn(async move {
            let _pass = firewall::pass(None).await;
            let _ = lan::watch(|list| {
                view.lock().unwrap().nearby = list;
                repaint();
            })
            .await;
        }));
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.quitting.store(true, Ordering::Relaxed);
        self.look_around(false);
        self.close_book();
        self.cancel();
        self.stop();

        let Some(rt) = self.rt.take() else { return };
        // Успеваем предупредить собеседника, убрать проброс портов и временные файлы.
        self.tasks.close();
        let _ = rt.block_on(async { tokio::time::timeout(Duration::from_secs(9), self.tasks.wait()).await });
        rt.shutdown_timeout(Duration::from_millis(500));
        firewall::finish();
    }
}

const ASK: &str = "Ждём разрешение Windows";

/// Пускает входящие, если каналу они нужны: через Tor и Ngrok мы выходим сами.
async fn guests(job: &Job, status: &(impl Fn(&str) + Sync)) -> Option<Pass> {
    let direct = match &job.to {
        Some(c) => c.p2p,
        None => matches!(job.channel, Channel::P2p | Channel::Lan | Channel::Torrent),
    };
    if !direct || job.privacy.hide_ip {
        return None;
    }
    Some(firewall::pass(Some(&|| status(ASK))).await)
}

/// Откуда получаем.
enum From {
    Link(Link),
    Contact(Contact),
}

impl From {
    /// Понадобятся ли встречные подключения.
    fn direct(&self) -> bool {
        match self {
            Self::Link(l) => matches!(l, Link::P2p(_) | Link::Magnet(_)),
            Self::Contact(c) => c.p2p,
        }
    }
}

enum Running {
    /// Адрес в Tor и, если контакту разрешено, прямой путь.
    Contact(tor::Host, Option<p2p::Host>),
    P2p(p2p::Host),
    Lan(lan::Host),
    Torrent(torrent::Host),
    Tor(tor::Host),
    Ngrok(#[allow(dead_code)] tunnel::Host),
}

impl Running {
    async fn close(self) {
        match self {
            Self::Contact(tor, road) => {
                let road = async {
                    if let Some(r) = road {
                        r.close().await;
                    }
                };
                tokio::join!(tor.close(), road);
            }
            Self::P2p(h) => h.close().await,
            Self::Lan(h) => h.close().await,
            Self::Torrent(h) => h.close().await,
            Self::Tor(h) => h.close().await,
            Self::Ngrok(_) => {}
        }
    }
}

fn p2p_note(r: &Report) -> String {
    match (r.open_port(), r.kind) {
        (true, _) => "Порт на роутере открыт",
        (_, NatKind::Open) => "Прямой внешний адрес",
        _ if !r.meet && !r.ipv6 => "Только своя сеть",
        (_, NatKind::Cone) => "NAT пробивается",
        (_, NatKind::Symmetric) => "Порт подберём сами",
        (_, NatKind::Blocked) => "Только своя сеть",
        (_, NatKind::Unknown) => "Без STUN",
    }
    .into()
}

fn browser_note(p: &Privacy) -> String {
    if p.browser { "В браузере без шифра" } else { "Только для Bitrix" }.into()
}

#[derive(Debug)]
struct Prepared {
    paths: Vec<PathBuf>,
    files: Vec<Entry>,
}

#[derive(Debug)]
struct Unclean(Vec<Dirty>, Prepared);
impl std::fmt::Display for Unclean {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "не удалось очистить файлов: {}", self.0.len())
    }
}
impl std::error::Error for Unclean {}

async fn start(job: Job, approved: Option<Prepared>, status: impl Fn(&str)) -> Result<(Live, Running)> {
    let Job { paths, channel, pin, nat, ngrok, privacy, to, .. } = job;
    let (channel, pin) = if to.is_some() { (Channel::Tor, None) } else { (channel, pin) };
    if privacy.hide_ip && channel != Channel::Tor {
        bail!("Включено «Скрывать IP»: работает только Tor");
    }
    if privacy.clean {
        status("Чистим метаданные");
    }
    let list = paths.clone();
    let p = privacy.clone();
    let files = tokio::task::spawn_blocking(move || -> Result<_> {
        let mut files = if let Some(batch) = approved.filter(|b| b.paths == list) {
            // Согласие относится к показанному набору. Не подбираем новые файлы
            // из папки и проверяем размер и дату изменения старых перед передачей.
            for f in &batch.files {
                f.open().with_context(|| format!("Файл {} изменился во время подготовки", f.name))?;
            }
            batch.files
        } else {
            let mut files = collect(&list)?;
            let left = if p.clean { scrub(&mut files) } else { vec![] };
            if !left.is_empty() {
                return Err(Unclean(left, Prepared { paths: list, files }).into());
            }
            files
        };
        if p.hide_names {
            number(&mut files);
        }
        Ok(files)
    })
    .await??;
    let share = Share::new(files, pin, privacy.browser);
    if let Some(c) = to {
        return Box::pin(start_for(c, share, &nat, &privacy, &status)).await;
    }
    let (link, note, running) = match channel {
        Channel::P2p => {
            status("Открываем путь через NAT");
            let h = p2p::Host::start(share.clone(), &nat).await?;
            (h.ticket.link(), p2p_note(&h.report), Running::P2p(h))
        }
        Channel::Lan => {
            let h = lan::Host::start(share.clone(), privacy.visible).await?;
            (h.link.clone(), browser_note(&privacy), Running::Lan(h))
        }
        Channel::Torrent => {
            let h = torrent::Host::start(&paths, &share, &nat, &status).await?;
            let note = if share.pin.is_some() {
                "Файлы зашифрованы"
            } else {
                "Для любого клиента"
            };
            (h.link.clone(), note.into(), Running::Torrent(h))
        }
        Channel::Tor => {
            let h = tor::Host::start(share.clone(), &status).await?;
            (h.link.clone(), "Откроется в Tor Browser".into(), Running::Tor(h))
        }
        Channel::Ngrok => {
            status("Подключаемся к Ngrok");
            let h = tunnel::Host::start(share.clone(), &ngrok).await?;
            (h.link.clone(), browser_note(&privacy), Running::Ngrok(h))
        }
    };
    Ok((Live { channel, link, note, share, to: None }, running))
}

/// Раздача для контакта. Адрес в Tor существует, только пока она идёт.
async fn start_for(
    c: Contact,
    share: Arc<Share>,
    nat: &NatOptions,
    privacy: &Privacy,
    status: &impl Fn(&str),
) -> Result<(Live, Running)> {
    let road = Arc::new(std::sync::OnceLock::new());
    let (s, router) = (share.clone(), share.private(c.key(Way::Out), road.clone()));
    let door = Box::pin(tor::Host::open(c.seed(Way::Out), Arc::new(move |io| s.attend(io, router.clone())), status));
    let direct = Box::pin(async {
        if !c.p2p || privacy.hide_ip {
            return None;
        }
        // Не вышло напрямую — останется Tor.
        let h = p2p::Host::start(share.clone(), nat).await.inspect_err(|e| tracing::info!("P2P для контакта: {e:#}")).ok()?;
        let _ = road.set(h.ticket.link());
        Some(h)
    });
    let (direct, door) = tokio::join!(direct, door);
    let door = match door {
        Ok(d) => d,
        Err(e) => {
            if let Some(d) = direct {
                d.close().await;
            }
            return Err(e);
        }
    };
    let (channel, note) = if direct.is_some() { (Channel::P2p, "Tor и P2P") } else { (Channel::Tor, "Tor") };
    let live = Live { channel, link: String::new(), note: note.into(), share, to: Some(c) };
    Ok((live, Running::Contact(door, direct)))
}

async fn want_pin(rx: &mut mpsc::UnboundedReceiver<Cmd>) -> Result<String> {
    loop {
        if let Cmd::Pin(p) = rx.recv().await.context("отменено")? {
            return Ok(p);
        }
    }
}

async fn want_dest(rx: &mut mpsc::UnboundedReceiver<Cmd>) -> Result<(PathBuf, bool)> {
    loop {
        if let Cmd::Download(d, batch) = rx.recv().await.context("отменено")? {
            tokio::fs::create_dir_all(&d).await.context("Не удалось создать папку загрузок")?;
            return Ok((d, batch));
        }
    }
}

async fn receive(
    link: Link,
    nat: NatOptions,
    hide_ip: bool,
    mut rx: mpsc::UnboundedReceiver<Cmd>,
    set: &(impl Fn(Recv) + Sync),
    // Сюда попадает клиент, которому при отмене надо попрощаться и убрать за собой.
    slot: &mut Option<Client>,
) -> Result<()> {
    let client = match link {
        Link::Near { host, port } if !hide_ip => {
            let mut error = None;
            loop {
                set(Recv::Pin { error: error.take(), busy: false, digits: 6 });
                let pin = want_pin(&mut rx).await?;
                match Client::near(&host, port, &pin).await? {
                    Ok(c) => break c,
                    Err(e) => error = Some(e),
                }
            }
        }
        link => Client::connect(link, &nat, hide_ip, |s: &str| set(Recv::Connecting(s.into()))).await?,
    };
    accept(client, &mut rx, set, slot).await
}

/// Соединение есть: спрашиваем PIN-код, если нужен, показываем файлы и качаем.
async fn accept(
    client: Client,
    rx: &mut mpsc::UnboundedReceiver<Cmd>,
    set: &(impl Fn(Recv) + Sync),
    slot: &mut Option<Client>,
) -> Result<()> {
    let client = slot.insert(client);
    let manifest = loop {
        if let Some(m) = client.manifest().await? {
            break m;
        }
        let mut error = None;
        loop {
            set(Recv::Pin { error: error.take(), busy: false, digits: 6 });
            let pin = want_pin(rx).await?;
            match client.unlock(&pin).await? {
                Unlock::Open => break,
                Unlock::Denied(e) => error = Some(e),
            }
        }
    };
    set(Recv::Offer { manifest: manifest.clone(), route: client.route.clone() });
    let (dir, batch) = tokio::select! {
        d = want_dest(rx) => d?,
        e = client.watch() => return Err(e),
    };
    let progress = Arc::new(Progress::default());
    progress.total.store(manifest.total(), Ordering::Relaxed);
    set(Recv::Loading { manifest: manifest.clone(), progress: progress.clone() });
    let files = client.download(&manifest, &dir, batch, &progress).await?;
    set(Recv::Done { files, total: manifest.total(), dir });
    Ok(())
}

async fn receive_torrent(
    m: torrent::Magnet,
    nat: &NatOptions,
    mut rx: mpsc::UnboundedReceiver<Cmd>,
    set: &impl Fn(Recv),
) -> Result<()> {
    // Путь ищем сразу: пока человек вводит PIN-код, он успеет открыться.
    let road = torrent::Road::new(&m, nat).await;
    let road = road.as_ref();
    let (key, manifest) = if let Some(seal) = &m.seal {
        let mut error = None;
        let key = loop {
            set(Recv::Pin { error: error.take(), busy: false, digits: seal.digits });
            let pin = want_pin(&mut rx).await?;
            match m.unlock(&pin).await? {
                Some(k) => break k,
                None => error = Some("Неверный PIN-код".to_owned()),
            }
        };
        // Имена зашифрованы и станут известны после скачивания.
        let one = Remote { name: crate::i18n::t("Зашифрованный архив").into(), size: m.size };
        (Some(key), Manifest { files: vec![one] })
    } else {
        set(Recv::Connecting("Ищем раздающих".into()));
        (None, torrent::peek(&m, road).await?)
    };
    set(Recv::Offer { manifest: manifest.clone(), route: "Через BitTorrent".into() });
    // Торрент проверяет каждый кусок сам.
    let (dir, _) = want_dest(&mut rx).await?;
    let progress = Arc::new(Progress::default());
    set(Recv::Loading { manifest: manifest.clone(), progress: progress.clone() });
    let files = torrent::download(&m, road, key, &dir, &progress).await?;
    set(Recv::Done { files, total: manifest.total(), dir });
    Ok(())
}

#[cfg(test)]
#[test]
fn review_new_unclean_files_need_a_new_confirmation() -> Result<()> {
    crate::init();
    tor::stub::on();
    let tmp = crate::Work::new("review")?;
    let folder = tmp.dir.join("docs");
    std::fs::create_dir(&folder)?;
    std::fs::write(folder.join("first.rar"), b"Rar!\x1a\x07\0")?;
    let job = Job {
        paths: vec![folder.clone()],
        channel: Channel::Tor,
        pin: None,
        nat: Default::default(),
        ngrok: String::new(),
        privacy: Default::default(),
        // Без сохранённого предупреждения один флаг не даёт согласия.
        dirty: true,
        to: Some(Contact::new(rand::random(), true)),
    };
    let (tx, rx) = std::sync::mpsc::channel();
    let repaint = move || {
        let _ = tx.send(());
    };
    let mut engine = Engine::with_book(repaint, tmp.dir.join("contacts.bin"))?;
    let view = engine.handle();
    let mut send = || -> Result<()> {
        engine.share(job.clone());
        while matches!(engine.view().send, Send::Starting(_)) {
            rx.recv_timeout(Duration::from_secs(10))?;
        }
        Ok(())
    };
    send()?;
    assert!(matches!(&view.lock().unwrap().send, Send::Unclean(list) if list.len() == 1));
    std::fs::write(folder.join("second.rar"), b"Rar!\x1a\x07\0")?;
    send()?;
    {
        let state = view.lock().unwrap();
        let Send::Live(live) = &state.send else { panic!("подтверждённая раздача не началась") };
        assert_eq!(live.share.files.len(), 1);
        assert_eq!(live.share.files[0].path, folder.join("first.rar"));
    }
    send()?;
    assert!(matches!(&view.lock().unwrap().send, Send::Unclean(list) if list.len() == 2));
    std::fs::write(folder.join("first.rar"), b"changed!")?;
    send()?;
    assert!(matches!(&view.lock().unwrap().send, Send::Failed(_)));
    Ok(())
}

/// Скорость, сглаженная за последние секунды.
#[derive(Default)]
pub struct Meter {
    last: Option<(Instant, u64)>,
    pub speed: f64,
}

impl Meter {
    pub fn update(&mut self, bytes: u64) {
        let now = Instant::now();
        match self.last {
            None => self.last = Some((now, bytes)),
            Some((t, b)) if bytes < b => {
                let _ = t;
                *self = Self { last: Some((now, bytes)), speed: 0.0 };
            }
            Some((t, b)) => {
                let dt = (now - t).as_secs_f64();
                if dt >= 0.5 {
                    let v = (bytes - b) as f64 / dt;
                    self.speed = if self.speed == 0.0 { v } else { self.speed * 0.7 + v * 0.3 };
                    self.last = Some((now, bytes));
                }
            }
        }
    }
}
