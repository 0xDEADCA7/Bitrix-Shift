//! Прямая передача по QUIC без серверов между людьми.
//!
//! Ссылка содержит секрет, отпечаток сертификата и адреса отправителя.
//! Чтобы оба NAT пропустили пакеты, отправитель должен узнать адрес
//! получателя. Для этого получатель кладёт его в DHT BitTorrent,
//! зашифрованным ключом из ссылки, и стороны одновременно пишут друг другу.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, aead::Aead};
use mainline::{MutableItem, SigningKey, async_dht::AsyncDht};
use sha2::{Digest, Sha256};
use tokio::{
    io::{Join, join},
    sync::{Mutex, watch},
    task::JoinSet,
};

pub use crate::nat::{Candidate, NatKind, NatOptions, Report, Via};
use crate::{
    nat::{self, Event, Events, Node, Ports},
    relay::{self, Relay},
    share::Share,
};

const VERSION: u8 = 1;
/// Имя протокола идёт открытым текстом, поэтому такое же, как у обычных сайтов.
const ALPN: &[u8] = b"h3";
const CLOSED: &[u8] = b"closed";
/// Нужно библиотеке, по сети не передаётся.
const PEER: &str = "localhost";
const MAX_CANDIDATES: usize = 8;
const PUNCH_EVERY: Duration = Duration::from_millis(200);
const GIVE_UP: Duration = Duration::from_secs(60);
/// Столько не стучимся в чужой роутер первыми.
const SOFT: Duration = Duration::from_secs(20);

pub type Stream = Join<quinn::RecvStream, quinn::SendStream>;

/// Что делать с пришедшим потоком: отдать файлы раздачи или связать с торрентом.
type Serve = Arc<dyn Fn(Stream, &quinn::Connection) + Send + Sync>;

/// Кто стоит за местными соединениями туннеля: адрес на этом компьютере → получатель.
pub type Callers = Arc<std::sync::Mutex<HashMap<SocketAddr, String>>>;

#[derive(Clone, Debug, PartialEq)]
pub struct Ticket {
    secret: [u8; 16],
    fingerprint: [u8; 16],
    symmetric: bool,
    /// Отправитель умеет проверять свой порт снаружи. Старые версии верят роутеру.
    fresh: bool,
    /// Отправителю негде обменяться адресами.
    mute: bool,
    candidates: Vec<Candidate>,
}

const SYMMETRIC: u8 = 1;
const FRESH: u8 = 2;
const MUTE: u8 = 4;

fn write_candidates(out: &mut Vec<u8>, flags: u8, list: &[Candidate]) {
    out.push(flags);
    for c in list.iter().take(MAX_CANDIDATES) {
        match c.addr {
            SocketAddr::V4(a) => {
                out.push(c.via as u8);
                out.extend(a.ip().octets());
            }
            SocketAddr::V6(a) => {
                out.push(c.via as u8 | 0x80);
                out.extend(a.ip().octets());
            }
        }
        out.extend(c.addr.port().to_be_bytes());
    }
}

fn read_candidates(mut b: &[u8]) -> Option<(u8, Vec<Candidate>)> {
    let (&flag, rest) = b.split_first()?;
    b = rest;
    let mut out = Vec::new();
    while let Some((&tag, rest)) = b.split_first() {
        let via = Via::from_u8(tag & 0x7F)?;
        let ip: std::net::IpAddr;
        if tag & 0x80 == 0 {
            ip = <[u8; 4]>::try_from(rest.get(..4)?).ok()?.into();
            b = &rest[4..];
        } else {
            ip = <[u8; 16]>::try_from(rest.get(..16)?).ok()?.into();
            b = &rest[16..];
        }
        let port = u16::from_be_bytes(b.get(..2)?.try_into().ok()?);
        b = &b[2..];
        if port == 0 || ip.is_multicast() || ip.is_unspecified() || out.len() == MAX_CANDIDATES {
            return None;
        }
        out.push(Candidate { addr: SocketAddr::new(ip, port), via });
    }
    Some((flag, out))
}

impl Ticket {
    pub fn encode(&self) -> String {
        let mut b = vec![VERSION];
        b.extend(self.secret);
        b.extend(self.fingerprint);
        let bit = |on: bool, b: u8| if on { b } else { 0 };
        let flags = bit(self.symmetric, SYMMETRIC) | bit(self.fresh, FRESH) | bit(self.mute, MUTE);
        write_candidates(&mut b, flags, &self.candidates);
        URL_SAFE_NO_PAD.encode(b)
    }

    pub fn decode(raw: &str) -> Result<Self> {
        let b = URL_SAFE_NO_PAD.decode(raw.trim_end_matches('/')).context("Ссылка повреждена")?;
        if b.len() < 34 {
            bail!("Ссылка обрезана");
        }
        if b[0] != VERSION {
            bail!("Ссылка создана другой версией Bitrix");
        }
        let (flags, candidates) = read_candidates(&b[33..]).context("Ссылка повреждена")?;
        Ok(Self {
            secret: b[1..17].try_into()?,
            fingerprint: b[17..33].try_into()?,
            symmetric: flags & SYMMETRIC != 0,
            fresh: flags & FRESH != 0,
            mute: flags & MUTE != 0,
            candidates,
        })
    }

    pub fn link(&self) -> String {
        format!("bitrix://p2p/{}", self.encode())
    }

    pub fn token(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.secret)
    }
}

fn derive(secret: &[u8; 16], label: &str) -> [u8; 32] {
    let mut out = [0; 32];
    hkdf::Hkdf::<Sha256>::new(Some(b"bitrix-p2p-1"), secret).expand(label.as_bytes(), &mut out).unwrap();
    out
}

fn fingerprint(cert: &[u8]) -> [u8; 16] {
    Sha256::digest(cert)[..16].try_into().unwrap()
}

// ---------------------------------------------------------------- DHT

static DHT: Mutex<Option<AsyncDht>> = Mutex::const_new(None);

async fn dht() -> Result<AsyncDht> {
    let mut slot = DHT.lock().await;
    if let Some(d) = &*slot {
        return Ok(d.clone());
    }
    let d = tokio::task::spawn_blocking(|| {
        let more = ["router.utorrent.com:6881", "dht.aelitis.com:6881"];
        let all = [&mainline::DEFAULT_BOOTSTRAP_NODES[..], &more].concat();
        mainline::Dht::builder().bootstrap(&all).build().map(|d| d.as_async())
    })
    .await??;
    if !d.bootstrapped().await {
        bail!("не нашлось ни одного узла DHT");
    }
    *slot = Some(d.clone());
    Ok(d)
}

/// Уходит из DHT: там виден IP-адрес.
pub async fn leave() {
    DHT.lock().await.take();
}

fn seal(secret: &[u8; 16], body: &[u8]) -> Vec<u8> {
    let nonce: [u8; 12] = rand::random();
    let aead = ChaCha20Poly1305::new(&derive(secret, "rendezvous-box").into());
    let mut out = nonce.to_vec();
    out.extend(aead.encrypt(&nonce.into(), body).unwrap());
    out
}

fn unseal(secret: &[u8; 16], raw: &[u8]) -> Option<Vec<u8>> {
    let nonce: [u8; 12] = raw.get(..12)?.try_into().ok()?;
    ChaCha20Poly1305::new(&derive(secret, "rendezvous-box").into()).decrypt(&nonce.into(), &raw[12..]).ok()
}

fn now_micros() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_micros() as i64
}

/// Общий ключ записи, известный только тем, у кого есть ссылка.
fn board(secret: &[u8; 16], label: &str) -> SigningKey {
    SigningKey::from_bytes(&derive(secret, label))
}

fn note(secret: &[u8; 16], symmetric: bool, list: &[Candidate]) -> Vec<u8> {
    let mut body = Vec::new();
    write_candidates(&mut body, symmetric as u8, list);
    seal(secret, &body)
}

const ON_DHT: &str = "rendezvous-key";
const ON_RELAY: &str = "relay-key";

/// Кладёт адрес получателя в DHT. Возвращает номер записи.
async fn announce(dht: &AsyncDht, secret: &[u8; 16], symmetric: bool, list: &[Candidate], seq: i64) -> Result<i64> {
    let (key, body) = (board(secret, ON_DHT), note(secret, symmetric, list));
    if dht.put_mutable(MutableItem::new(key.clone(), &body, seq, None), None).await.is_ok() {
        return Ok(seq);
    }
    // Там запись новее: у другого получателя часы спешат.
    let known = dht.get_mutable_most_recent(&key.verifying_key().to_bytes(), None).await.map_or(seq, |i| i.seq());
    let seq = seq.max(known) + 1;
    dht.put_mutable(MutableItem::new(key, &body, seq, None), None).await.map_err(|e| anyhow!("{e}"))?;
    Ok(seq)
}

/// Можно ли вообще обменяться адресами из этой сети.
async fn meeting_place() -> bool {
    let relay = async { Relay::default().get(&rand::random()).await.is_ok() };
    let dht = async { dht().await.is_ok() };
    tokio::pin!(relay, dht);
    let either = async {
        tokio::select! {
            ok = &mut relay => ok || dht.await,
            ok = &mut dht => ok || relay.await,
        }
    };
    tokio::time::timeout(Duration::from_secs(6), either).await.unwrap_or(false)
}
// ---------------------------------------------------------------- TLS

fn transport(fast: bool) -> Arc<quinn::TransportConfig> {
    let mut t = quinn::TransportConfig::default();
    t.keep_alive_interval(Some(Duration::from_secs(8)));
    t.max_idle_timeout(Some(Duration::from_secs(40).try_into().unwrap()));
    t.stream_receive_window((16u32 << 20).into());
    t.receive_window((32u32 << 20).into());
    t.send_window(32 << 20);
    // В Wi-Fi и мобильной сети пакеты запаздывают и меняются местами, это ещё не потеря.
    t.time_threshold(1.5);
    t.packet_threshold(6);
    if fast {
        t.congestion_controller_factory(Arc::new(crate::pace::Pace));
    } else {
        t.congestion_controller_factory(Arc::new(quinn::congestion::CubicConfig::default()));
    }
    t.max_concurrent_uni_streams(0u8.into());
    t.max_concurrent_bidi_streams(16u8.into());
    Arc::new(t)
}

fn server_config(fast: bool) -> Result<(quinn::ServerConfig, [u8; 16])> {
    let cert = rcgen::generate_simple_self_signed(vec![PEER.into()])?;
    let der = cert.cert.der().clone();
    let fp = fingerprint(&der);
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_provider(crate::crypto())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![der], key.into())?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(quinn::crypto::rustls::QuicServerConfig::try_from(tls)?));
    cfg.transport_config(transport(fast));
    Ok((cfg, fp))
}

/// Вместо удостоверяющего центра сверяем отпечаток из ссылки.
#[derive(Debug)]
struct Pinned([u8; 16], Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        cert: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        if fingerprint(cert) == self.0 {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General("чужой сертификат".into()))
        }
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("нужен TLS 1.3".into()))
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(msg, cert, dss, &self.1.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.1.signature_verification_algorithms.supported_schemes()
    }
}

fn client_config(fp: [u8; 16], fast: bool) -> Result<quinn::ClientConfig> {
    let provider = crate::crypto();
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pinned(fp, provider)))
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    tls.enable_sni = false;
    let mut cfg = quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::try_from(tls)?));
    cfg.transport_config(transport(fast));
    Ok(cfg)
}

// ---------------------------------------------------------------- отправитель

pub struct Host {
    pub ticket: Ticket,
    pub report: Report,
    node: Arc<Node>,
    ports: Arc<Mutex<Ports>>,
    pub callers: Callers,
    _tasks: JoinSet<()>,
}

/// Имя получателя для счёта: адрес и который он по счёту с этого адреса.
pub fn caller(ip: IpAddr, place: usize) -> String {
    format!("{ip}#{place}")
}

impl Host {
    pub async fn start(share: Arc<Share>, opt: &NatOptions) -> Result<Self> {
        let (secret, serve) = Self::files(share);
        Self::launch(secret, serve, opt).await
    }

    fn files(share: Arc<Share>) -> ([u8; 16], Serve) {
        let router = share.router();
        (share.secret, Arc::new(move |io, _| share.attend(io, router.clone())))
    }

    /// Проводит получателей к программе на этом же компьютере, которая слушает `port`.
    pub async fn tunnel(port: u16, opt: &NatOptions) -> Result<Self> {
        let callers = Callers::default();
        let host = Self::launch(rand::random(), Self::to_port(port, callers.clone()), opt).await?;
        Ok(Self { callers, ..host })
    }

    fn to_port(port: u16, callers: Callers) -> Serve {
        let seats = std::sync::Mutex::new(Vec::<(IpAddr, quinn::Connection)>::new());
        Arc::new(move |io, conn| {
            // Вернувшийся после обрыва занимает прежнее место, а второй человек
            // с того же адреса получает своё.
            let (ip, seat) = (conn.remote_address().ip().to_canonical(), &mut *seats.lock().unwrap());
            let known = seat.iter().position(|s| s.1.stable_id() == conn.stable_id());
            let at = known.or_else(|| seat.iter().position(|s| s.0 == ip && s.1.close_reason().is_some()));
            let at = at.unwrap_or(seat.len());
            match seat.get_mut(at) {
                Some(s) => s.1 = conn.clone(),
                None => seat.push((ip, conn.clone())),
            }
            let place = seat[..at].iter().filter(|s| s.0 == ip).count();
            let (who, callers) = (caller(ip, place), callers.clone());
            tokio::spawn(async move {
                if let Ok(local) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                    if let Ok(a) = local.local_addr() {
                        callers.lock().unwrap().insert(a, who);
                    }
                    weld(io, local).await;
                }
            });
        })
    }

    async fn launch(secret: [u8; 16], serve: Serve, opt: &NatOptions) -> Result<Self> {
        let (cfg, fp) = server_config(opt.fast)?;
        let (node, mut events) = Node::bind(derive(&secret, "probe"), Some(cfg), opt.ipv6)?;
        let (mut got, meet) =
            tokio::join!(nat::gather(&node, &mut events, opt), async { opt.punch && meeting_place().await });
        if got.candidates.is_empty() {
            bail!("Нет подключения к сети");
        }
        got.report.meet = meet;
        Ok(Self::run((secret, serve), opt, fp, Arc::new(node), events, got, None))
    }

    fn run(
        (secret, serve): ([u8; 16], Serve),
        opt: &NatOptions,
        fp: [u8; 16],
        node: Arc<Node>,
        mut events: Events,
        got: nat::Gathered,
        preset: Option<AsyncDht>,
    ) -> Self {
        let mut tasks = JoinSet::new();
        for ep in [Some(&node.v4), node.v6.as_ref()].into_iter().flatten().map(|s| s.endpoint.clone()) {
            let serve = serve.clone();
            tasks.spawn(async move {
                while let Some(incoming) = ep.accept().await {
                    let serve = serve.clone();
                    tokio::spawn(async move {
                        let Ok(conn) = incoming.await else { return };
                        while let Ok((tx, rx)) = conn.accept_bi().await {
                            serve(join(rx, tx), &conn);
                        }
                    });
                }
            });
        }
        let n = node.clone();
        tasks.spawn(async move {
            while let Some(ev) = events.recv().await {
                if let Event::Ping(from) = ev {
                    n.pong(from);
                }
            }
        });
        if opt.punch {
            let g = Arc::new(Greeter { node: node.clone(), secret, predict: opt.predict, active: Default::default() });
            if preset.is_none() {
                tasks.spawn(watch_relay(g.clone()));
            }
            tasks.spawn(watch_dht(g, preset));
        }
        let ports = Arc::new(Mutex::new(got.ports));
        let (n, l) = (node.clone(), ports.clone());
        tasks.spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(15));
            for i in 1u64.. {
                tick.tick().await;
                if let Some(s) = got.keepalive {
                    n.stun(s);
                }
                if i % 100 == 0 {
                    l.lock().await.renew().await;
                }
            }
        });
        Self {
            ticket: Ticket {
                secret,
                fingerprint: fp,
                symmetric: got.report.kind == NatKind::Symmetric,
                fresh: true,
                mute: !got.report.meet,
                candidates: got.candidates,
            },
            report: got.report,
            node,
            ports,
            callers: Default::default(),
            _tasks: tasks,
        }
    }

    /// Закрывает соединения и убирает проброс портов с роутера.
    pub async fn close(self) {
        for s in [Some(&self.node.v4), self.node.v6.as_ref()].into_iter().flatten() {
            s.endpoint.close(0u8.into(), CLOSED);
            let _ = tokio::time::timeout(Duration::from_millis(500), s.endpoint.wait_idle()).await;
        }
        self.ports.lock().await.close().await;
    }
}

/// Соединяет два потока, пока не закроются оба.
pub(crate) async fn weld(
    mut a: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    mut b: tokio::net::TcpStream,
) {
    let _ = b.set_nodelay(true);
    let _ = tokio::io::copy_bidirectional_with_sizes(&mut a, &mut b, 1 << 18, 1 << 18).await;
}

/// Пишет навстречу получателям, чьи адреса нашлись.
struct Greeter {
    node: Arc<Node>,
    secret: [u8; 16],
    predict: bool,
    /// Когда об адресе напомнили в последний раз.
    active: std::sync::Mutex<HashMap<SocketAddr, Instant>>,
}

impl Greeter {
    const LASTS: Duration = Duration::from_secs(25);

    /// Идёт загрузка: лишние запросы только отнимают канал.
    fn busy(&self) -> bool {
        [Some(&self.node.v4), self.node.v6.as_ref()].into_iter().flatten().any(|s| s.endpoint.open_connections() > 0)
    }

    fn meet(self: &Arc<Self>, raw: &[u8]) {
        let Some((flags, list)) = unseal(&self.secret, raw).as_deref().and_then(read_candidates) else {
            return;
        };
        let symmetric = flags & SYMMETRIC != 0;
        tracing::info!("получатель на связи: {list:?}");
        for c in list {
            let mut active = self.active.lock().unwrap();
            if active.insert(c.addr, Instant::now()).is_some() || active.len() > 256 {
                continue;
            }
            drop(active);
            let (me, spray) = (Arc::downgrade(self), symmetric && self.predict && c.via == Via::Punch);
            tokio::spawn(async move {
                for round in 0u32.. {
                    let Some(me) = me.upgrade() else { return };
                    {
                        let mut active = me.active.lock().unwrap();
                        if active.get(&c.addr).is_none_or(|t| t.elapsed() > Self::LASTS) {
                            active.remove(&c.addr);
                            return;
                        }
                    }
                    me.node.ping(c.addr);
                    if spray && round % 5 == 0 {
                        nat::predicted(c.addr).for_each(|a| me.node.ping(a));
                    }
                    drop(me);
                    tokio::time::sleep(PUNCH_EVERY).await;
                }
            });
        }
    }
}

/// Ждёт в DHT адреса получателя. Номер записи сравниваем только с прошлыми
/// записями, а не со своими часами: у людей они расходятся на минуты.
async fn watch_dht(g: Arc<Greeter>, ready: Option<AsyncDht>) {
    let dht = match ready {
        Some(d) => d,
        None => loop {
            match dht().await {
                Ok(d) => break d,
                Err(e) => tracing::warn!("DHT недоступна: {e:#}"),
            }
            tokio::time::sleep(Duration::from_secs(10)).await;
        },
    };
    let key = board(&g.secret, ON_DHT).verifying_key().to_bytes();
    let mut last = i64::MIN;
    loop {
        if let Some(item) = dht.get_mutable_most_recent(&key, None).await
            && item.seq() > last
        {
            last = item.seq();
            g.meet(item.value());
        }
        tokio::time::sleep(Duration::from_secs(if g.busy() { 8 } else { 2 })).await;
    }
}

/// То же на запасных серверах: DHT может быть закрыта у любой из сторон.
async fn watch_relay(g: Arc<Greeter>) {
    let key = board(&g.secret, ON_RELAY).verifying_key().to_bytes();
    let (mut relay, mut last, started) = (Relay::default(), i64::MIN, Instant::now());
    loop {
        match relay.get(&key).await {
            Ok(Some((seq, body))) if seq > last => {
                last = seq;
                g.meet(&body);
            }
            Ok(_) => {}
            Err(e) => tracing::info!("{e:#}"),
        }
        // Чужие серверы лишний раз не нагружаем.
        let calm = g.busy() || started.elapsed() > Duration::from_secs(600);
        tokio::time::sleep(Duration::from_secs(if calm { 12 } else { 4 })).await;
    }
}
// ---------------------------------------------------------------- получатель

struct Active {
    conn: quinn::Connection,
    via: Via,
    _node: Arc<Node>,
    /// Порт, открытый у получателя, нужен до конца загрузки.
    _ports: Arc<Mutex<Ports>>,
    _answer: JoinSet<()>,
}

type Status<'a> = &'a (dyn Fn(&str) + Send + Sync);

pub struct Dialer {
    ticket: Ticket,
    opt: NatOptions,
    active: Mutex<Active>,
}

impl Dialer {
    pub async fn connect(ticket: Ticket, opt: NatOptions, status: Status<'_>) -> Result<Self> {
        let active = Mutex::new(reach(&ticket, &opt, status).await?);
        Ok(Self { ticket, opt, active })
    }

    pub async fn route(&self) -> String {
        self.active.lock().await.via.title().into()
    }

    pub async fn open(&self) -> Result<Stream> {
        let mut a = self.active.lock().await;
        if let Some(why) = a.conn.close_reason() {
            // Отправитель закрыл раздачу сам, искать новый путь незачем.
            if matches!(&why, quinn::ConnectionError::ApplicationClosed(c) if c.reason == CLOSED) {
                return Err(crate::client::stopped());
            }
            *a = reach(&self.ticket, &self.opt, &|_| {}).await?;
        }
        let (tx, rx) = a.conn.open_bi().await?;
        Ok(join(rx, tx))
    }
}

async fn reach(ticket: &Ticket, opt: &NatOptions, status: Status<'_>) -> Result<Active> {
    let (node, events) = Node::bind(derive(&ticket.secret, "probe"), None, opt.ipv6)?;
    reach_with(ticket, opt, Arc::new(node), events, None, status).await
}

/// Свои адреса, о которых надо сообщить отправителю.
type Mine = (bool, Vec<Candidate>);

/// Держит запись на виду, пока ищем путь.
async fn post_dht(ready: Option<AsyncDht>, secret: [u8; 16], mut mine: watch::Receiver<Mine>, posted: Arc<AtomicBool>) {
    let dht = match ready {
        Some(d) => d,
        None => loop {
            match dht().await {
                Ok(d) => break d,
                Err(e) => tracing::warn!("DHT недоступна: {e:#}"),
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        },
    };
    let mut seq = 0;
    loop {
        let (symmetric, list) = mine.borrow_and_update().clone();
        match announce(&dht, &secret, symmetric, &list, now_micros().max(seq + 1)).await {
            Ok(s) => {
                seq = s;
                posted.store(true, Ordering::Relaxed);
            }
            Err(e) => tracing::warn!("не удалось записать адрес в DHT: {e:#}"),
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(12)) => {}
            Ok(()) = mine.changed() => {}
        }
    }
}

async fn post_relay(secret: [u8; 16], mut mine: watch::Receiver<Mine>, posted: Arc<AtomicBool>) {
    let key = board(&secret, ON_RELAY);
    let mut seq = 0;
    loop {
        let (symmetric, list) = mine.borrow_and_update().clone();
        if let Ok(Some((known, _))) = Relay::default().get(&key.verifying_key().to_bytes()).await {
            seq = seq.max(known);
        }
        seq = now_micros().max(seq + 1);
        if relay::put(&key, seq, &note(&secret, symmetric, &list)).await > 0 {
            posted.store(true, Ordering::Relaxed);
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(15)) => {}
            Ok(()) = mine.changed() => {}
        }
    }
}

async fn reach_with(
    ticket: &Ticket,
    opt: &NatOptions,
    node: Arc<Node>,
    mut events: Events,
    preset: Option<(AsyncDht, Vec<Candidate>)>,
    status: Status<'_>,
) -> Result<Active> {
    status("Ищем прямой путь");
    let cfg = client_config(ticket.fingerprint, opt.fast)?;
    let mut attempts: JoinSet<Option<(quinn::Connection, Via)>> = JoinSet::new();
    let dial = |set: &mut JoinSet<_>, addr: SocketAddr, via: Via, wait: Duration, repeat: bool| {
        let Some(ep) = node.endpoint(&addr).cloned() else {
            return;
        };
        let cfg = cfg.clone();
        set.spawn(async move {
            tokio::time::sleep(wait).await;
            loop {
                if let Ok(c) = ep.connect_with(cfg.clone(), addr, PEER)
                    && let Ok(Ok(conn)) = tokio::time::timeout(Duration::from_secs(8), c).await
                {
                    return Some((conn, via));
                }
                if !repeat {
                    return None;
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        });
    };
    let allowed = |via: Via| match via {
        Via::Host => true,
        Via::Ipv6 => opt.ipv6,
        // Чужой проброшенный порт для нас обычный открытый адрес.
        Via::Upnp | Via::Pmp => true,
        Via::Punch => opt.punch,
    };
    let mut targets: Vec<_> = ticket.candidates.iter().copied().filter(|c| allowed(c.via)).collect();
    if !ticket.fresh && opt.punch {
        // Старая версия называла порт открытым, даже если он открыт только на словах.
        for c in targets.iter_mut().filter(|c| matches!(c.via, Via::Upnp | Via::Pmp)) {
            c.via = Via::Punch;
        }
    }
    for c in &targets {
        // За этим адресом роутер: первым должен написать отправитель, см. `Node::knock`.
        let wait = if c.via == Via::Punch { SOFT } else { Duration::ZERO };
        dial(&mut attempts, c.addr, c.via, wait, true);
    }

    // Свои адреса узнаём параллельно с прямыми попытками.
    let started = Instant::now();
    let mut answered = None;
    let mut publish: JoinSet<()> = JoinSet::new();
    let (mine, external) = match &preset {
        Some((_, c)) => ((false, c.clone()), None),
        None if !opt.punch => ((false, vec![]), None),
        None => {
            // Порт на роутере пока не трогаем: в своей сети он не понадобится.
            let quiet = NatOptions { upnp: false, natpmp: false, ..opt.clone() };
            let gather = nat::gather(&node, &mut events, &quiet);
            tokio::pin!(gather);
            loop {
                tokio::select! {
                    g = &mut gather => break ((g.report.kind == NatKind::Symmetric, g.candidates), g.report.external),
                    Some(r) = attempts.join_next() => {
                        if let Ok(Some(ok)) = r { answered = Some(ok); break ((false, vec![]), None) }
                    }
                }
            }
        }
    };
    let posted = Arc::new(AtomicBool::new(false));
    let (mine_tx, mine_rx) = watch::channel(mine);
    let ports = Arc::new(Mutex::new(Ports::default()));
    let searching = answered.is_none() && opt.punch;
    if searching {
        publish.spawn(post_dht(preset.as_ref().map(|p| p.0.clone()), ticket.secret, mine_rx.clone(), posted.clone()));
        if preset.is_none() {
            publish.spawn(post_relay(ticket.secret, mine_rx, posted.clone()));
        }
    }
    // Если у отправителя порт закрыт, хватит и открытого у нас.
    let opening = nat::open_ports(node.v4.port, opt);
    tokio::pin!(opening);
    let mut opening_now = searching && preset.is_none();

    let mut tick = tokio::time::interval(PUNCH_EVERY);
    let mut round = 0u32;
    let mut heard: HashMap<SocketAddr, Instant> = HashMap::new();
    let mut told = false;
    let (conn, via) = loop {
        if let Some(ok) = answered.take() {
            break ok;
        }
        if !told && posted.load(Ordering::Relaxed) {
            told = true;
            status("Ждём ответа отправителя");
        }
        if started.elapsed() > GIVE_UP {
            if !heard.is_empty() {
                bail!("Отправитель отвечает, но соединение не держится. Попробуйте ещё раз или выберите Tor");
            }
            if !opt.punch {
                bail!("Прямой путь не нашёлся. Включите пробивание NAT в настройках или выберите Tor");
            }
            if !posted.load(Ordering::Relaxed) {
                bail!("Провайдер не даёт обменяться адресами. Попробуйте другую сеть или выберите Tor");
            }
            if !ticket.fresh {
                bail!("У отправителя старая версия Bitrix. Обновите её и создайте ссылку заново");
            }
            if ticket.mute {
                bail!("Провайдер отправителя не даёт обменяться адресами. Поменяйтесь ролями или выберите Tor");
            }
            bail!("Отправитель не ответил. Проверьте, что раздача ещё открыта, или выберите Tor");
        }
        tokio::select! {
            Some(r) = attempts.join_next() => {
                if let Ok(Some(ok)) = r { answered = Some(ok) }
            }
            opened = &mut opening, if opening_now => {
                opening_now = false;
                let (good, held) = opened.admit(external);
                *ports.lock().await = held;
                if !good.is_empty() {
                    tracing::info!("открыли порт у себя: {good:?}");
                    mine_tx.send_modify(|m| {
                        for c in good {
                            // Тот же адрес мог найтись через STUN, но открытый надёжнее.
                            m.1.retain(|x| x.addr != c.addr);
                            m.1.insert(0, c);
                        }
                    });
                }
            }
            Some(ev) = events.recv() => {
                let (Event::Ping(from) | Event::Pong(from)) = ev else { continue };
                if matches!(ev, Event::Ping(_)) {
                    node.pong(from);
                }
                // Встречный пакет дошёл, значит путь открыт: сразу звоним туда.
                let fresh = heard.get(&from).is_none_or(|t| t.elapsed() > Duration::from_secs(3));
                if fresh && heard.len() < 64 {
                    status("Путь найден, соединяемся");
                    told = true;
                    heard.insert(from, Instant::now());
                    let via = targets.iter().find(|c| c.addr == from).map_or(Via::Punch, |c| c.via);
                    dial(&mut attempts, from, via, Duration::ZERO, false);
                }
            }
            _ = tick.tick(), if opt.punch => {
                for c in &targets {
                    let soft = c.via == Via::Punch && started.elapsed() < SOFT;
                    // NAT провайдера стоит через несколько узлов, поэтому заходим всё дальше.
                    let hops = [5, 6, 7, 8][(round as usize / 5).min(3)];
                    let write = |a| if soft { node.knock(a, hops) } else { node.ping(a) };
                    write(c.addr);
                    if ticket.symmetric && opt.predict && c.via == Via::Punch && round % 5 == 0 {
                        nat::predicted(c.addr).for_each(write);
                    }
                }
                round += 1;
            }
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
    };
    tracing::info!("соединение с {} ({via:?})", conn.remote_address());
    let mut answer = JoinSet::new();
    let (n, p) = (node.clone(), Arc::downgrade(&ports));
    answer.spawn(async move {
        let mut renew = tokio::time::interval(Duration::from_secs(1500));
        renew.tick().await;
        loop {
            tokio::select! {
                ev = events.recv() => match ev {
                    Some(Event::Ping(from)) => n.pong(from),
                    Some(_) => {}
                    None => return,
                },
                _ = renew.tick() => {
                    let Some(p) = p.upgrade() else { return };
                    p.lock().await.renew().await;
                }
            }
        }
    });
    Ok(Active { conn, via, _node: node, _ports: ports, _answer: answer })
}

/// Проверка сети для экрана настроек.
pub async fn probe(opt: &NatOptions) -> Result<Report> {
    let (node, mut events) = Node::bind(rand::random(), None, opt.ipv6)?;
    let (mut got, meet) =
        tokio::join!(nat::gather(&node, &mut events, opt), async { opt.punch && meeting_place().await });
    got.report.meet = meet;
    got.ports.close().await;
    Ok(got.report)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// Замер на разных линиях: `BITRIX_LINE="100 40 0.001 60 bbr"`.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "замер, а не проверка"]
    async fn speed() {
        measure(&std::env::var("BITRIX_LINE").unwrap_or_else(|_| "100 40 0 60 now".into())).await;
    }

    /// Редкие потери не должны ронять скорость: Cubic здесь даёт 4 Мбит/с из 100.
    #[tokio::test(flavor = "multi_thread")]
    async fn losses_do_not_slow_down() {
        let got = measure("100 40 0.01 60 now").await;
        assert!(got > 60.0, "{got} Мбит/с");
    }

    async fn measure(raw: &str) -> f64 {
        crate::init();
        let v: Vec<&str> = raw.split(' ').collect();
        let n = |i: usize| v[i].parse::<f64>().unwrap();
        let line = crate::line_sim::Line {
            mbit: n(0),
            rtt_ms: n(1) as u64,
            loss: n(2),
            queue_ms: n(3) as u64,
            jitter_ms: v.get(5).map_or(0, |x| x.parse().unwrap()),
        };
        let tune = |t: Arc<quinn::TransportConfig>| {
            let mut t = Arc::into_inner(t).unwrap();
            match v[4] {
                "bbr" => drop(t.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()))),
                "cubic" => drop(t.congestion_controller_factory(Arc::new(quinn::congestion::CubicConfig::default()))),
                _ => {}
            }
            Arc::new(t)
        };
        let (mut cfg, fp) = server_config(true).unwrap();
        cfg.transport_config(tune(transport(v[4] != "std")));
        let (host, _e) = Node::bind_at([1; 32], Some(cfg), false, Ipv4Addr::LOCALHOST).unwrap();
        let ep = host.v4.endpoint.clone();
        tokio::spawn(async move {
            let conn = ep.accept().await.unwrap().await.unwrap();
            let (mut tx, _rx) = conn.accept_bi().await.unwrap();
            let c = conn.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(9)).await;
                let s = c.stats();
                println!(
                    "  окно {} КБ, rtt {} мс, потеряно {} из {}, MTU {}",
                    s.path.cwnd >> 10,
                    s.path.rtt.as_millis(),
                    s.path.lost_packets,
                    s.path.sent_packets,
                    s.path.current_mtu
                );
            });
            let data = vec![7; 1 << 18];
            while tx.write_all(&data).await.is_ok() {}
        });
        let (me, _e2) = Node::bind_at([1; 32], None, false, Ipv4Addr::LOCALHOST).unwrap();
        let to = crate::line_sim::between(([127, 0, 0, 1], host.v4.port).into(), line);
        let mut cc = client_config(fp, true).unwrap();
        cc.transport_config(tune(transport(v[4] != "std")));
        let conn = me.v4.endpoint.connect_with(cc, to, PEER).unwrap().await.unwrap();
        let (mut tx, mut rx) = conn.open_bi().await.unwrap();
        tx.write_all(b"x").await.unwrap();
        let (t, mut got, mut at) = (Instant::now(), 0u64, vec![]);
        while t.elapsed() < Duration::from_secs(10) {
            let c = rx.read_chunk(1 << 20, true).await.unwrap().unwrap();
            got += c.bytes.len() as u64;
            if t.elapsed().as_secs() as usize > at.len() {
                at.push(got * 8 / 1_000_000);
            }
        }
        let steps: Vec<_> = at.windows(2).map(|w| w[1] - w[0]).collect();
        println!("{raw}: {:.1} Мбит/с, по секундам {} {steps:?}", got as f64 * 8.0 / 1e6 / 10.0, at[0]);
        got as f64 * 8.0 / 1e6 / 10.0
    }

    /// «Стандартный» в настройках — это обычный Cubic, «Быстрый» — своё управление скоростью.
    #[tokio::test(flavor = "multi_thread")]
    async fn algorithm_choice_matters() {
        crate::init();
        let (standard, fast) = tokio::join!(measure("50 40 0.002 60 std"), measure("50 40 0.002 60 now"));
        assert!(fast > 35.0 && standard < fast * 0.6, "стандартный {standard}, быстрый {fast}");
    }

    fn ticket() -> Ticket {
        Ticket {
            secret: [7; 16],
            fingerprint: [9; 16],
            symmetric: true,
            fresh: true,
            mute: false,
            candidates: vec![
                Candidate { addr: "192.168.1.5:4000".parse().unwrap(), via: Via::Host },
                Candidate { addr: "[2001:db8::1]:5000".parse().unwrap(), via: Via::Ipv6 },
                Candidate { addr: "203.0.113.4:6000".parse().unwrap(), via: Via::Punch },
            ],
        }
    }

    #[test]
    fn ticket_roundtrip_and_garbage() {
        let t = ticket();
        let raw = t.encode();
        assert_eq!(Ticket::decode(&raw).unwrap(), t);
        for cut in 0..raw.len() {
            let _ = Ticket::decode(&raw[..cut]);
        }
    }

    #[test]
    fn rendezvous_box_needs_the_secret() {
        let s = seal(&[1; 16], b"addr");
        assert_eq!(unseal(&[1; 16], &s).unwrap(), b"addr");
        assert!(unseal(&[2; 16], &s).is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn dht_exchange() {
        let net = tokio::task::spawn_blocking(|| mainline::Testnet::builder(10).build().unwrap()).await.unwrap();
        let boot = net.bootstrap.clone();
        let make = move || {
            mainline::Dht::builder().bootstrap(&boot).bind_address(Ipv4Addr::LOCALHOST).build().unwrap().as_async()
        };
        let (d1, d2) = tokio::task::spawn_blocking(move || (make(), make())).await.unwrap();
        assert_eq!(announce(&d1, &[5; 16], false, &ticket().candidates, 1000).await.unwrap(), 1000);
        // Запись с отставшими часами не теряется, а получает следующий номер.
        // На занятом компьютере узлы отвечают не сразу, поэтому, как и приложение, повторяем.
        let again = async {
            while !announce(&d1, &[5; 16], false, &ticket().candidates, 500).await.is_ok_and(|n| n > 1000) {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            let key = SigningKey::from_bytes(&derive(&[5; 16], "rendezvous-key")).verifying_key().to_bytes();
            loop {
                if let Some(item) = d2.get_mutable_most_recent(&key, None).await {
                    break item;
                }
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        };
        let item = tokio::time::timeout(Duration::from_secs(20), again).await.unwrap();
        assert_eq!(read_candidates(&unseal(&[5; 16], item.value()).unwrap()).unwrap().1.len(), 3);
    }

    /// Настоящая сеть: cargo test --release --lib real_dht -- --ignored --nocapture
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "нужен интернет"]
    async fn real_dht() {
        let d = dht().await.unwrap();
        let secret = rand::random();
        let t = Instant::now();
        announce(&d, &secret, false, &ticket().candidates, now_micros()).await.unwrap();
        println!("запись: {:?}", t.elapsed());
        let key = SigningKey::from_bytes(&derive(&secret, "rendezvous-key")).verifying_key().to_bytes();
        let other = tokio::task::spawn_blocking(|| mainline::Dht::client().unwrap().as_async()).await.unwrap();
        let item = other.get_mutable_most_recent(&key, None).await.unwrap();
        println!("чтение: {:?}", t.elapsed());
        assert_eq!(read_candidates(&unseal(&secret, item.value()).unwrap()).unwrap().1.len(), 3);
    }

    async fn local_dht(net: &[String]) -> AsyncDht {
        let boot = net.to_vec();
        tokio::task::spawn_blocking(move || {
            mainline::Dht::builder().bootstrap(&boot).bind_address(Ipv4Addr::LOCALHOST).build().unwrap().as_async()
        })
        .await
        .unwrap()
    }

    async fn testnet() -> mainline::Testnet {
        tokio::task::spawn_blocking(|| mainline::Testnet::builder(10).build().unwrap()).await.unwrap()
    }

    /// У получателя отстали часы, а до него приходил другой, с часами вперёд.
    /// Отправитель обязан заметить обоих.
    #[tokio::test(flavor = "multi_thread")]
    async fn wrong_clocks_do_not_matter() {
        crate::init();
        let net = testnet().await;
        let (d1, d2) = tokio::join!(local_dht(&net.bootstrap), local_dht(&net.bootstrap));
        let share = Share::new(vec![], None, true);
        let secret = share.secret;
        let (cfg, fp) = server_config(true).unwrap();
        let (a, ev) = Node::bind_at(derive(&secret, "probe"), Some(cfg), false, Ipv4Addr::LOCALHOST).unwrap();
        let got =
            nat::Gathered { candidates: vec![], report: Report::default(), ports: Ports::default(), keepalive: None };
        let opt = NatOptions { upnp: false, natpmp: false, ipv6: false, ..Default::default() };
        let _host = Host::run(Host::files(share), &opt, fp, Arc::new(a), ev, got, Some(d1));
        let year = 365 * 86_400_000_000i64;
        for seq in [now_micros() - year, now_micros() + year, now_micros()] {
            let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let me = Candidate { addr: s.local_addr().unwrap(), via: Via::Punch };
            announce(&d2, &secret, false, &[me], seq).await.unwrap();
            let mut buf = [0; 100];
            let r = tokio::time::timeout(Duration::from_secs(10), s.recv_from(&mut buf)).await;
            assert_eq!(r.expect("отправитель не заметил получателя").unwrap().0, 24);
        }
    }

    /// Роутеры разных видов у обеих сторон. Не хватает только пар, где обе стороны
    /// закрыты и хотя бы одна меняет порт для каждого собеседника.
    #[tokio::test(flavor = "multi_thread")]
    async fn every_pair_of_routers() {
        use crate::nat_sim::{Kind::*, Nat};
        crate::init();
        let net = testnet().await;
        let mut set = JoinSet::new();
        for (ka, kb, lie) in [
            (Open, Open, false),
            (Open, Cone, false),
            (Open, Clash, false),
            (Open, Symmetric, false),
            (Cone, Open, false),
            (Clash, Open, false),
            (Symmetric, Open, false),
            (Cone, Cone, false),
            (Cone, Clash, false),
            (Clash, Cone, false),
            (Clash, Clash, false),
            // Роутер сказал, что порт открыт, а сам стоит за роутером провайдера.
            (Cone, Cone, true),
            (Cone, Clash, true),
            (Clash, Cone, true),
            (Clash, Clash, true),
        ] {
            let boot = net.bootstrap.clone();
            set.spawn(async move {
                let (d1, d2) = tokio::join!(local_dht(&boot), local_dht(&boot));
                let share = Share::new(vec![], None, true);
                let (cfg, fp) = server_config(true).unwrap();
                let key = derive(&share.secret, "probe");
                let (a, ev_a) = Node::bind_at(key, Some(cfg), false, Ipv4Addr::LOCALHOST).unwrap();
                let (b, ev_b) = Node::bind_at(key, None, false, Ipv4Addr::LOCALHOST).unwrap();
                let behind = |n: &Node, k| {
                    let r = Nat::new(k, n.v4.port);
                    n.nat.set(r.clone()).unwrap();
                    (Candidate { addr: r.addr(), via: if k == Open || lie { Via::Pmp } else { Via::Punch } }, r)
                };
                let ((ca, ra), (cb, _)) = (behind(&a, ka), behind(&b, kb));
                let opt = NatOptions { upnp: false, natpmp: false, ipv6: false, ..Default::default() };
                let got = nat::Gathered {
                    candidates: vec![ca],
                    report: Report::default(),
                    ports: Ports::default(),
                    keepalive: None,
                };
                let mut host = Host::run(Host::files(share), &opt, fp, Arc::new(a), ev_a, got, Some(d1));
                // Так врут только старые версии: новая проверяет порт сама.
                host.ticket.fresh = !lie;
                if ka != Open {
                    // Незваного гостя такой роутер не пускает.
                    let c = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
                    let direct = c.connect_with(client_config(fp, true).unwrap(), ca.addr, PEER).unwrap();
                    assert!(tokio::time::timeout(Duration::from_secs(1), direct).await.is_err());
                    assert!(ra.dropped.load(Ordering::Relaxed) > 0);
                }
                let t = Instant::now();
                let r = tokio::time::timeout(
                    Duration::from_secs(18),
                    reach_with(&host.ticket, &opt, Arc::new(b), ev_b, Some((d2, vec![cb])), &|_| {}),
                )
                .await;
                let ok = match r {
                    Ok(Ok(active)) => active.conn.open_bi().await.is_ok(),
                    _ => false,
                };
                (
                    format!("отправитель {ka:?}, получатель {kb:?}{}", if lie { ", роутеры врут" } else { "" }),
                    ok,
                    t.elapsed(),
                )
            });
        }
        let all = set.join_all().await;
        for (n, ok, t) in &all {
            println!("{n}: {} {:.1} с", if *ok { "есть" } else { "НЕТ" }, t.as_secs_f64());
        }
        assert!(all.iter().all(|x| x.1));
    }

    /// Настоящая сеть. Адреса отправителя в ссылке негодные, поэтому соединиться
    /// можно, только если он сам найдёт получателя и напишет ему.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "нужен интернет"]
    async fn real_reverse_connection() {
        crate::init();
        let opt = NatOptions::default();
        let share = Share::new(vec![], None, true);
        let t = Instant::now();
        let mut host = Host::start(share, &opt).await.unwrap();
        println!("раздача готова за {:?}: {:?}", t.elapsed(), host.report);
        assert!(host.report.meet);
        host.ticket.candidates = vec![Candidate { addr: "203.0.113.7:9".parse().unwrap(), via: Via::Punch }];
        let t = Instant::now();
        let said = std::sync::Mutex::new(vec![]);
        let active = reach(&host.ticket, &opt, &|s| {
            said.lock().unwrap().push(format!("{:.1} с: {s}", t.elapsed().as_secs_f64()))
        })
        .await;
        println!("{:#?}", said.lock().unwrap());
        let active = active.unwrap();
        println!("соединились за {:?} с {}", t.elapsed(), active.conn.remote_address());
        println!("порт у получателя открыт: {}", active._ports.lock().await.len());
        drop(active);
        host.close().await;
        crate::settle().await;
    }
    #[tokio::test]
    async fn wrong_fingerprint_is_refused() {
        crate::init();
        let (cfg, fp) = server_config(true).unwrap();
        let ep = quinn::Endpoint::server(cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = ep.local_addr().unwrap();
        tokio::spawn(async move {
            while let Some(i) = ep.accept().await {
                tokio::spawn(async move { i.await.map(|c| std::mem::forget(c)) });
            }
        });
        let c = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        assert!(c.connect_with(client_config(fp, true).unwrap(), addr, PEER).unwrap().await.is_ok());
        assert!(c.connect_with(client_config([0; 16], true).unwrap(), addr, PEER).unwrap().await.is_err());
    }
}
