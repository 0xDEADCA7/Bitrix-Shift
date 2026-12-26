//! Tor: одноразовый onion-сервис внутри приложения, без установленного Tor.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, bail};
use arti_client::{
    DataStream, StreamPrefs, TorClient, TorClientConfig,
    config::{BoolOrAuto, TorClientConfigBuilder, onion_service::OnionServiceConfigBuilder},
};
use futures_util::StreamExt;
use safelog::DisplayRedacted;
use tokio::{sync::OnceCell, task::JoinSet};
use tor_cell::relaycell::msg::Connected;
use tor_hscrypto::pk::{HsId, HsIdKey, HsIdKeypair};
use tor_keymgr::config::ArtiKeystoreKind;
use tor_llcrypto::pk::ed25519;
use tor_proto::stream::IncomingStreamRequest;
use tor_rtcompat::PreferredRuntime;

use crate::{client::Io, data_dir, share::Share};

static CLIENT: OnceCell<Arc<TorClient<PreferredRuntime>>> = OnceCell::const_new();

/// Папка Tor этого процесса и замок на ней. Замок держим до выхода.
static STATE: std::sync::OnceLock<(PathBuf, std::fs::File)> = std::sync::OnceLock::new();

/// Папка Tor, если он уже запускался.
pub fn state() -> Option<PathBuf> {
    STATE.get().map(|s| s.0.clone())
}

/// Второму открытому Bitrix достаётся своя папка: в общей программы стирали бы
/// записи друг друга. Заодно убирает следы прошлых раздач из всех свободных папок.
/// Ключи там оставляли прежние версии: они доказывали бы, что раздачу вёл этот компьютер.
fn own_state(dir: &Path) -> Result<PathBuf> {
    let mut mine = None;
    for n in 0..16 {
        let state = dir.join(if n == 0 { "state".into() } else { format!("state-{n}") });
        if mine.is_some() && !state.exists() {
            break;
        }
        std::fs::create_dir_all(&state)?;
        let open = |p: PathBuf, new| std::fs::OpenOptions::new().read(true).write(true).create(new).truncate(false).open(p);
        let lock = open(state.join("bitrix.lock"), true)?;
        // Прежние версии своего замка не ставили, но ставил сам Tor.
        let old = open(state.join("state").join("state.lock"), false);
        if lock.try_lock().is_err() || old.is_ok_and(|f| f.try_lock().is_err()) {
            continue;
        }
        let _ = std::fs::remove_dir_all(state.join("hss"));
        let _ = std::fs::remove_dir_all(state.join("keystore").join("hss"));
        mine.get_or_insert((state, lock));
    }
    let (state, lock) = mine.context("Открыто слишком много копий Bitrix")?;
    Ok(STATE.get_or_init(|| (state, lock)).0.clone())
}

async fn client() -> Result<Arc<TorClient<PreferredRuntime>>> {
    CLIENT
        .get_or_try_init(|| async {
            let dir = data_dir()?.join("tor");
            let state = match STATE.get() {
                Some(s) => s.0.clone(),
                None => own_state(&dir)?,
            };
            let mut cfg = TorClientConfigBuilder::from_directories(state, dir.join("cache"));
            // Ключи адресов живут только в памяти: на диске они пережили бы сбой программы,
            // а по адресу контакта его можно узнать и без пароля от списка.
            cfg.storage().keystore().primary().kind(ArtiKeystoreKind::Ephemeral.into());
            let cfg: TorClientConfig = cfg.build()?;
            let boot = TorClient::create_bootstrapped(cfg);
            tokio::time::timeout(Duration::from_secs(120), boot)
                .await
                .context("Tor не отвечает. Возможно, он заблокирован в этой сети")?
                .context("Не удалось подключиться к Tor")
        })
        .await
        .cloned()
}

/// Отдельная линия в Tor: своя память об адресах и свои цепочки, по которым её
/// не связать с другими.
#[derive(Clone)]
pub struct Line(Option<Arc<TorClient<PreferredRuntime>>>);

impl Line {
    pub async fn new() -> Result<Self> {
        #[cfg(test)]
        if stub::is_on() {
            return Ok(Self(None));
        }
        Ok(Self(Some(client().await?.isolated_client())))
    }

    pub async fn connect(&self, host: &str, port: u16) -> Result<Box<dyn Io>> {
        #[cfg(test)]
        if self.0.is_none() {
            return stub::connect(host).await;
        }
        let mut prefs = StreamPrefs::new();
        prefs.connect_to_onion_services(BoolOrAuto::Explicit(true));
        let tor = self.0.as_ref().context("Tor не запущен")?;
        match tor.connect_with_prefs((host, port), &prefs).await {
            Ok(io) => Ok(Box::new(io)),
            Err(e) => {
                // Подробности Tor длинные и по-английски, человеку они не помогут.
                tracing::debug!("onion-адрес не отвечает: {e:#}");
                bail!("Собеседник в Tor не отвечает")
            }
        }
    }
}

pub async fn connect(host: &str, port: u16) -> Result<Box<dyn Io>> {
    Line(Some(client().await?)).connect(host, port).await
}

/// Открытый ключ onion-адреса.
pub fn public(seed: &[u8; 32]) -> [u8; 32] {
    ed25519::Keypair::from_bytes(seed).verifying_key().to_bytes()
}

/// Сам адрес, вместе с `.onion`.
pub fn address(public: &[u8; 32]) -> Result<String> {
    let id: HsId = HsIdKey::from(ed25519::PublicKey::from_bytes(public).context("Адрес повреждён")?).into();
    Ok(id.display_unredacted().to_string())
}

/// Обычный сайт через выходной узел: он видит адрес Tor, а не ваш.
pub async fn connect_site(host: &str, port: u16) -> Result<DataStream> {
    client().await?.connect((host, port)).await.context("Сайт не отвечает через Tor")
}

/// Записи Tor об одной раздаче на диске. Стираются, даже если её отменили на полпути.
struct Traces(String);

impl Traces {
    fn wipe(&self) -> bool {
        let Some((state, _)) = STATE.get() else { return true };
        let hss = state.join("hss");
        let _ = std::fs::remove_dir_all(hss.join(&self.0));
        let _ = std::fs::remove_file(hss.join(format!("{}.lock", self.0)));
        !hss.join(&self.0).exists()
    }
}

impl Drop for Traces {
    fn drop(&mut self) {
        // Служба могла ещё не отпустить файлы.
        let me = std::mem::ManuallyDrop::new(Self(std::mem::take(&mut self.0)));
        if !me.0.is_empty() && !me.wipe() {
            std::thread::spawn(move || (0..30).any(|_| {
                std::thread::sleep(Duration::from_millis(100));
                me.wipe()
            }));
        }
    }
}

/// Что делать с пришедшим соединением.
type Attend = Arc<dyn Fn(Box<dyn Io>) + Send + Sync>;

pub struct Host {
    pub link: String,
    traces: Traces,
    /// Пусто только в проверках, где Tor заменяет заглушка.
    service: Option<Arc<tor_hsservice::RunningOnionService>>,
    tasks: JoinSet<()>,
}

impl Host {
    /// Останавливает адрес и стирает его следы с диска.
    pub async fn close(mut self) {
        self.tasks.shutdown().await;
        if self.service.take().is_none() {
            return;
        }
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if self.traces.wipe() {
                return;
            }
        }
        tracing::warn!("записи об onion-адресе не стёрлись, удалим при следующем запуске");
    }

    pub fn is_real(&self) -> bool {
        self.service.is_some()
    }

    pub async fn start(share: Arc<Share>, status: impl Fn(&str)) -> Result<Self> {
        let (router, token) = (share.router(), share.token());
        // Новый адрес на каждую раздачу: старые ссылки не связать с новыми.
        let mut host = Self::launch(None, Arc::new(move |io| share.attend(io, router.clone())), status).await?;
        host.link = format!("http://{}/s/{token}", host.link);
        Ok(host)
    }

    /// Адрес с заранее известным ключом: его вычислит и тот, кого мы ждём.
    pub async fn open(seed: [u8; 32], attend: Attend, status: impl Fn(&str)) -> Result<Self> {
        #[cfg(test)]
        if stub::is_on() {
            return stub::open(address(&public(&seed))?, attend).await;
        }
        Self::launch(Some(seed), attend, status).await
    }

    async fn launch(seed: Option<[u8; 32]>, attend: Attend, status: impl Fn(&str)) -> Result<Self> {
        status("Подключаемся к Tor");
        let tor = client().await?;
        let nick = format!("bx{:016x}", rand::random::<u64>());
        let cfg = OnionServiceConfigBuilder::default().nickname(nick.parse()?).build()?;
        // Объявлены раньше службы, поэтому при отмене стираются уже после её остановки.
        let traces = Traces(nick);
        let key = seed.map(|s| HsIdKeypair::from(ed25519::ExpandedKeypair::from(&ed25519::Keypair::from_bytes(&s))));
        let (service, requests) = match key {
            Some(k) => tor.launch_onion_service_with_hsid(cfg, k)?.map(|(s, r)| (s, r.boxed())),
            None => tor.launch_onion_service(cfg)?.map(|(s, r)| (s, r.boxed())),
        }
        .context("Onion-сервисы отключены")?;
        let onion = service.onion_address().context("Tor не выдал адрес")?.display_unredacted().to_string();

        let mut tasks = JoinSet::new();
        let came = Arc::new(tokio::sync::Notify::new());
        let first = came.clone();
        tasks.spawn(async move {
            let streams = tor_hsservice::handle_rend_requests(requests);
            tokio::pin!(streams);
            while let Some(req) = streams.next().await {
                came.notify_one();
                let attend = attend.clone();
                tokio::spawn(async move {
                    match req.request() {
                        IncomingStreamRequest::Begin(b) if b.port().get() == 80 => {
                            if let Ok(io) = req.accept(Connected::new_empty()).await {
                                attend(Box::new(io));
                            }
                        }
                        _ => drop(req.shutdown_circuit()),
                    }
                });
            }
        });

        status("Публикуем адрес в Tor");
        let mut events = service.status_events();
        let ready = async {
            if service.status().state().is_fully_reachable() {
                return true;
            }
            while let Some(s) = events.next().await {
                if s.state().is_fully_reachable() {
                    return true;
                }
            }
            false
        };
        // Адрес раскладывается по нескольким узлам, и последний бывает нерасторопным.
        // Раз гость уже нашёл дорогу, ждать остальных незачем.
        let ready = async {
            tokio::select! {
                ok = ready => ok,
                _ = first.notified() => true,
            }
        };
        if !tokio::time::timeout(Duration::from_secs(180), ready).await.unwrap_or(false) {
            bail!("Tor не опубликовал адрес за три минуты. Попробуйте ещё раз");
        }
        Ok(Self { link: onion, traces, service: Some(service), tasks })
    }
}

/// Замена Tor для проверок: те же адреса, но на этом компьютере. В готовую программу не входит.
#[cfg(test)]
pub(crate) mod stub {
    use std::{
        collections::HashMap,
        sync::{
            Mutex,
            atomic::{AtomicBool, Ordering},
        },
    };

    use super::*;

    static ON: AtomicBool = AtomicBool::new(false);
    static DOORS: std::sync::LazyLock<Mutex<HashMap<String, std::net::SocketAddr>>> =
        std::sync::LazyLock::new(Default::default);

    pub fn on() {
        ON.store(true, Ordering::Relaxed);
    }

    pub fn is_on() -> bool {
        ON.load(Ordering::Relaxed)
    }

    /// Все поднятые сейчас адреса.
    pub fn doors() -> Vec<String> {
        DOORS.lock().unwrap().keys().cloned().collect()
    }

    pub async fn connect(host: &str) -> Result<Box<dyn Io>> {
        let at = DOORS.lock().unwrap().get(host).copied().context("Собеседник в Tor не отвечает")?;
        Ok(Box::new(tokio::net::TcpStream::connect(at).await?))
    }

    struct Door(String);
    impl Drop for Door {
        fn drop(&mut self) {
            DOORS.lock().unwrap().remove(&self.0);
        }
    }

    pub async fn open(link: String, attend: Attend) -> Result<Host> {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let was = DOORS.lock().unwrap().insert(link.clone(), l.local_addr()?);
        anyhow::ensure!(was.is_none(), "адрес уже занят");
        let door = Door(link.clone());
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let _door = door;
            while let Ok((io, _)) = l.accept().await {
                attend(Box::new(io));
            }
        });
        Ok(Host { link, traces: Traces(String::new()), service: None, tasks })
    }
}