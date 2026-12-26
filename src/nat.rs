//! Способы пройти NAT: адреса интерфейсов, IPv6, STUN, UPnP, NAT-PMP и PCP.

use std::{
    io::{self, IoSliceMut},
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use anyhow::Result;
use quinn::{
    AsyncUdpSocket, Runtime, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

const STUN_SERVERS: [&str; 4] =
    ["stun.cloudflare.com:3478", "stun.l.google.com:19302", "stun1.l.google.com:19302", "stun.nextcloud.com:3478"];
/// Эти серверы умеют отвечать с другого адреса, которому мы ещё не писали.
const STRANGERS: [&str; 5] = [
    "stun.sipgate.net:3478",
    "stun.1und1.de:3478",
    "stun.dcalling.de:3478",
    "stun.voipgate.com:3478",
    "stun.radiojar.com:3478",
];
const COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
/// Подпись проброса на роутере: без названия программы.
const NOTE: &str = "UDP";
const LEASE: u32 = 3600;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct NatOptions {
    pub ipv6: bool,
    pub upnp: bool,
    pub natpmp: bool,
    pub punch: bool,
    pub predict: bool,
    /// Своё управление скоростью вместо обычного Cubic. Решает сторона, которая отдаёт.
    pub fast: bool,
}

impl Default for NatOptions {
    fn default() -> Self {
        Self { ipv6: true, upnp: true, natpmp: true, punch: true, predict: true, fast: true }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    Host = 0,
    Ipv6 = 1,
    Upnp = 2,
    Pmp = 3,
    Punch = 4,
}

impl Via {
    pub fn from_u8(b: u8) -> Option<Self> {
        [Self::Host, Self::Ipv6, Self::Upnp, Self::Pmp, Self::Punch].get(b as usize).copied()
    }
    pub fn title(self) -> &'static str {
        match self {
            Self::Host => "По локальной сети",
            Self::Ipv6 => "Через IPv6",
            Self::Upnp => "Через UPnP",
            Self::Pmp => "Через NAT-PMP или PCP",
            Self::Punch => "Через UDP hole punching",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub addr: SocketAddr,
    pub via: Via,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum NatKind {
    #[default]
    Unknown,
    /// Внешний адрес совпал с местным.
    Open,
    /// Порт одинаков для всех собеседников: hole punching работает.
    Cone,
    /// Для каждого собеседника новый порт: остаётся подбирать.
    Symmetric,
    /// Ни один STUN-сервер не ответил.
    Blocked,
}

#[derive(Clone, Debug, Default)]
pub struct Report {
    pub external: Option<SocketAddr>,
    pub kind: NatKind,
    pub upnp: bool,
    pub natpmp: bool,
    pub ipv6: bool,
    /// Есть где обменяться адресами: DHT или запасной сервер.
    pub meet: bool,
    /// Пакет от незнакомца дошёл: порт открыт на самом деле, а не со слов роутера.
    pub reached: bool,
}

impl Report {
    /// Роутер обещает многое, поэтому верим только проверке снаружи.
    pub fn open_port(&self) -> bool {
        self.reached && (self.upnp || self.natpmp)
    }
}

pub enum Event {
    Stun { id: [u8; 12], mapped: SocketAddr, from: SocketAddr },
    Ping(SocketAddr),
    Pong(SocketAddr),
}

pub type Events = mpsc::Receiver<Event>;

/// Обёртка над UDP-сокетом QUIC. На том же порту нужно принимать ответы STUN и
/// встречные пакеты, поэтому перехватываем их до того, как их увидит quinn.
#[derive(Debug)]
struct Tap {
    inner: Arc<dyn AsyncUdpSocket>,
    tx: mpsc::Sender<Event>,
    key: [u8; 32],
    #[cfg(test)]
    nat: Router,
}

/// Для тестов: роутер, за которым стоит компьютер.
#[cfg(test)]
pub type Router = Arc<std::sync::OnceLock<Arc<crate::nat_sim::Nat>>>;

impl Tap {
    fn classify(&self, buf: &[u8], from: SocketAddr) -> Option<Event> {
        if let Some((id, mapped)) = parse_stun(buf) {
            return Some(Event::Stun { id, mapped, from });
        }
        let (salt, mac) = buf.split_first_chunk::<8>().filter(|x| x.1.len() == 16)?;
        if mac == &probe_mac(&self.key, 0, salt)[..] {
            Some(Event::Ping(from))
        } else if mac == &probe_mac(&self.key, 1, salt)[..] {
            Some(Event::Pong(from))
        } else {
            None
        }
    }
}

impl AsyncUdpSocket for Tap {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        #[cfg(test)]
        if let Some(n) = self.nat.get() {
            return self.inner.try_send(&Transmit {
                destination: n.outside(transmit.destination),
                ecn: transmit.ecn,
                contents: transmit.contents,
                segment_size: transmit.segment_size,
                src_ip: None,
            });
        }
        self.inner.try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let n = std::task::ready!(self.inner.poll_recv(cx, bufs, meta))?;
        for (buf, m) in bufs.iter().zip(meta.iter_mut()).take(n) {
            #[cfg(test)]
            if let Some(n) = self.nat.get() {
                match n.sender(m.addr) {
                    Some(a) => m.addr = a,
                    None => {
                        m.len = 0;
                        continue;
                    }
                }
            }
            // Забираем только распознанное: всё остальное принадлежит QUIC.
            if m.len == 0 || buf[0] & 0xC0 != 0 {
                continue;
            }
            let mut ours = false;
            for one in buf[..m.len].chunks(m.stride.max(1)) {
                if let Some(ev) = self.classify(one, m.addr) {
                    ours = true;
                    // Очередь ограничена: при переполнении пакет просто теряется.
                    let _ = self.tx.try_send(ev);
                }
            }
            if ours {
                m.len = 0;
            }
        }
        Poll::Ready(Ok(n))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

fn probe_mac(key: &[u8; 32], kind: u8, salt: &[u8; 8]) -> [u8; 16] {
    blake3::keyed_hash(key, &[&[kind][..], salt].concat()).as_bytes()[..16].try_into().unwrap()
}

/// Встречный пакет выглядит случайным набором байт: провайдер не узнает по нему
/// программу. Два старших бита свободны, по ним отличаем его от QUIC.
fn probe(key: &[u8; 32], kind: u8) -> Vec<u8> {
    let mut salt: [u8; 8] = rand::random();
    salt[0] &= 0x3F;
    [&salt[..], &probe_mac(key, kind, &salt)].concat()
}

pub struct Sock {
    raw: std::net::UdpSocket,
    pub endpoint: quinn::Endpoint,
    pub port: u16,
}

pub struct Node {
    pub v4: Sock,
    pub v6: Option<Sock>,
    key: [u8; 32],
    #[cfg(test)]
    pub nat: Router,
}

impl Node {
    pub fn bind(key: [u8; 32], server: Option<quinn::ServerConfig>, ipv6: bool) -> Result<(Self, Events)> {
        Self::bind_at(key, server, ipv6, Ipv4Addr::UNSPECIFIED)
    }

    pub fn bind_at(
        key: [u8; 32],
        server: Option<quinn::ServerConfig>,
        ipv6: bool,
        ip: Ipv4Addr,
    ) -> Result<(Self, Events)> {
        let (tx, rx) = mpsc::channel(1024);
        #[cfg(test)]
        let nat = Router::default();
        let make = |addr: SocketAddr| -> Result<Sock> {
            let raw = std::net::UdpSocket::bind(addr)?;
            raw.set_nonblocking(true)?;
            let s = socket2::SockRef::from(&raw);
            let _ = s.set_recv_buffer_size(4 << 20);
            let _ = s.set_send_buffer_size(4 << 20);
            let inner = quinn::TokioRuntime.wrap_udp_socket(raw.try_clone()?)?;
            let tap = Arc::new(Tap {
                inner,
                tx: tx.clone(),
                key,
                #[cfg(test)]
                nat: nat.clone(),
            });
            // Без этого quinn случайно сбрасывает бит, по которому мы отличаем QUIC.
            let mut cfg = quinn::EndpointConfig::default();
            cfg.grease_quic_bit(false);
            let endpoint =
                quinn::Endpoint::new_with_abstract_socket(cfg, server.clone(), tap, Arc::new(quinn::TokioRuntime))?;
            let port = raw.local_addr()?.port();
            Ok(Sock { raw, endpoint, port })
        };
        let v4 = make(SocketAddr::from((ip, 0)))?;
        let v6 = (ipv6 && public_v6().is_some())
            .then(|| make(SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0))).ok())
            .flatten();
        Ok((
            Self {
                v4,
                v6,
                key,
                #[cfg(test)]
                nat,
            },
            rx,
        ))
    }

    pub fn endpoint(&self, addr: &SocketAddr) -> Option<&quinn::Endpoint> {
        if addr.is_ipv4() { Some(&self.v4.endpoint) } else { self.v6.as_ref().map(|s| &s.endpoint) }
    }

    fn send(&self, data: &[u8], to: SocketAddr) {
        #[cfg(test)]
        let to = self.nat.get().map_or(to, |n| n.outside(to));
        let sock = if to.is_ipv4() { Some(&self.v4) } else { self.v6.as_ref() };
        if let Some(s) = sock {
            let _ = s.raw.send_to(data, to);
        }
    }

    pub fn ping(&self, to: SocketAddr) {
        self.send(&probe(&self.key, 0), to);
    }

    /// Открывает путь на своём роутере, не доходя до чужого. Многие роутеры, увидев
    /// незваный пакет раньше своего, меняют порт, и собеседники расходятся.
    pub fn knock(&self, to: SocketAddr, hops: u32) {
        #[cfg(test)]
        if let Some(n) = self.nat.get() {
            n.outside(to);
            return;
        }
        let Ok(usual) = self.v4.raw.ttl() else { return };
        if to.is_ipv4() && self.v4.raw.set_ttl(hops).is_ok() {
            self.ping(to);
            let _ = self.v4.raw.set_ttl(usual);
        }
    }

    pub fn pong(&self, to: SocketAddr) {
        self.send(&probe(&self.key, 1), to);
    }

    /// Поддерживает запись в таблице NAT живой.
    pub fn stun(&self, server: SocketAddr) -> [u8; 12] {
        self.ask(server, false)
    }

    /// `stranger` просит ответить с другого адреса и порта (RFC 5780).
    fn ask(&self, server: SocketAddr, stranger: bool) -> [u8; 12] {
        let id: [u8; 12] = rand::random();
        let mut p = vec![0, 1, 0, if stranger { 8 } else { 0 }];
        p.extend(COOKIE);
        p.extend(id);
        if stranger {
            p.extend([0, 3, 0, 4, 0, 0, 0, 6]);
        }
        self.send(&p, server);
        id
    }
}

fn parse_stun(b: &[u8]) -> Option<([u8; 12], SocketAddr)> {
    if b.len() < 20 || b[..2] != [1, 1] || b[4..8] != COOKIE {
        return None;
    }
    let id: [u8; 12] = b[8..20].try_into().ok()?;
    let mut rest = b.get(20..20 + u16::from_be_bytes([b[2], b[3]]) as usize)?;
    while rest.len() >= 4 {
        let kind = u16::from_be_bytes([rest[0], rest[1]]);
        let len = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        let v = rest.get(4..4 + len)?;
        if kind == 0x0020 && len >= 8 {
            let port = u16::from_be_bytes([v[2] ^ COOKIE[0], v[3] ^ COOKIE[1]]);
            let mask = [&COOKIE[..], &id].concat();
            let ip: IpAddr = match (v[1], len) {
                (1, 8) => <[u8; 4]>::try_from(xor(&v[4..8], &mask)).ok()?.into(),
                (2, 20) => <[u8; 16]>::try_from(xor(&v[4..20], &mask)).ok()?.into(),
                _ => return None,
            };
            return Some((id, SocketAddr::new(ip, port)));
        }
        rest = rest.get(4 + len.next_multiple_of(4)..).unwrap_or_default();
    }
    None
}

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(x, y)| x ^ y).collect()
}

/// Адрес, с которого система ходит в интернет. `connect` у UDP пакетов не шлёт.
fn route_ip(bind: &str, to: &str) -> Option<IpAddr> {
    let s = std::net::UdpSocket::bind(bind).ok()?;
    s.connect(to).ok()?;
    Some(s.local_addr().ok()?.ip())
}

pub fn lan_ip() -> Option<Ipv4Addr> {
    match route_ip("0.0.0.0:0", "1.1.1.1:53")? {
        IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}

fn public_v6() -> Option<std::net::Ipv6Addr> {
    match route_ip("[::]:0", "[2606:4700:4700::1111]:53")? {
        IpAddr::V6(ip) if ip.segments()[0] & 0xE000 == 0x2000 => Some(ip),
        _ => None,
    }
}

pub fn is_public(ip: &Ipv4Addr) -> bool {
    let [a, b, ..] = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || (a == 100 && (64..128).contains(&b)))
}

/// Проброшенный на роутере порт. Живёт, пока идёт раздача.
pub enum Lease {
    Upnp { gw: igd_next::aio::Gateway<igd_next::aio::tokio::Tokio>, port: u16, local: SocketAddr },
    Pmp(crab_nat::PortMapping),
}

impl Lease {
    pub async fn renew(&mut self) {
        match self {
            Self::Upnp { gw, port, local } => {
                let _ = gw.add_port(igd_next::PortMappingProtocol::UDP, *port, *local, LEASE, NOTE).await;
            }
            Self::Pmp(m) => {
                let _ = m.renew().await;
            }
        }
    }

    pub async fn release(self) {
        match self {
            Self::Upnp { gw, port, .. } => {
                let _ = gw.remove_port(igd_next::PortMappingProtocol::UDP, port).await;
            }
            Self::Pmp(m) => {
                let _ = m.try_drop().await;
            }
        }
    }
}

async fn give_back(leases: Vec<Lease>) {
    for l in leases {
        let _ = tokio::time::timeout(Duration::from_secs(2), l.release()).await;
    }
}

/// Открытые порты. Закрываются сами, даже если поиск пути отменили.
#[derive(Default)]
pub struct Ports(Vec<Lease>);

impl Ports {
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub async fn renew(&mut self) {
        for l in &mut self.0 {
            l.renew().await;
        }
    }
    pub async fn close(&mut self) {
        give_back(std::mem::take(&mut self.0)).await;
    }
}

impl Drop for Ports {
    fn drop(&mut self) {
        let left = std::mem::take(&mut self.0);
        if !left.is_empty()
            && let Ok(rt) = tokio::runtime::Handle::try_current()
        {
            rt.spawn(crate::CLEANING.track_future(give_back(left)));
        }
    }
}

/// Что удалось открыть на роутере. Годится ли это, видно только по внешнему адресу.
#[derive(Default)]
pub struct Opened {
    found: Vec<(Option<IpAddr>, u16, Via)>,
    ports: Ports,
}

impl Opened {
    /// Оставляет порты, которые видны снаружи: роутер может сам стоять за NAT провайдера.
    pub fn admit(mut self, external: Option<SocketAddr>) -> (Vec<Candidate>, Ports) {
        let (mut good, mut keep, mut rest) = (vec![], Ports::default(), Ports::default());
        for ((ip, port, via), lease) in self.found.drain(..).zip(std::mem::take(&mut self.ports.0)) {
            let seen = external.map(|e| e.ip());
            let fits = |ip: &IpAddr| match (ip, seen) {
                (ip, Some(e)) => *ip == e,
                (IpAddr::V4(ip), None) => is_public(ip),
                _ => false,
            };
            match ip.or(seen).filter(fits) {
                Some(ip) => {
                    good.push(Candidate { addr: SocketAddr::new(ip, port), via });
                    keep.0.push(lease);
                }
                None => rest.0.push(lease),
            }
        }
        (good, keep)
    }
}

/// Просит роутер открыть порт. Работает в своей задаче: если передумали на
/// полпути, открытое закроется.
pub async fn open_ports(port: u16, opt: &NatOptions) -> Opened {
    let Some(lan) = lan_ip().filter(|_| opt.upnp || opt.natpmp) else {
        return Opened::default();
    };
    let (want_upnp, want_pmp) = (opt.upnp, opt.natpmp);
    let (tx, rx) = tokio::sync::oneshot::channel();
    crate::CLEANING.spawn(async move {
        let limit = Duration::from_secs(4);
        let (a, b) = tokio::join!(
            async { if want_upnp { tokio::time::timeout(limit, upnp(lan, port)).await.ok()? } else { None } },
            async {
                if want_pmp {
                    tokio::time::timeout(limit, pmp(lan, port, crab_nat::InternetProtocol::Udp)).await.ok()?
                } else {
                    None
                }
            },
        );
        let mut out = Opened::default();
        if let Some((addr, lease)) = a {
            out.found.push((Some(addr.ip()), addr.port(), Via::Upnp));
            out.ports.0.push(lease);
        }
        if let Some((ip, p, lease)) = b {
            out.found.push((ip, p, Via::Pmp));
            out.ports.0.push(lease);
        }
        let _ = tx.send(out);
    });
    rx.await.unwrap_or_default()
}

async fn upnp(lan: Ipv4Addr, port: u16) -> Option<(SocketAddr, Lease)> {
    let mut opts = igd_next::SearchOptions::default();
    opts.bind_addr = SocketAddr::from((lan, 0));
    opts.timeout = Some(Duration::from_secs(3));
    let gw = igd_next::aio::tokio::search_gateway(opts).await.ok()?;
    let local = SocketAddr::from((lan, port));
    let udp = igd_next::PortMappingProtocol::UDP;
    if gw.add_port(udp, port, local, LEASE, NOTE).await.is_err() {
        // Старые роутеры принимают только бессрочные правила.
        gw.add_port(udp, port, local, 0, NOTE).await.ok()?;
    }
    let lease = Lease::Upnp { gw: gw.clone(), port, local };
    match gw.get_external_ip().await {
        Ok(ip) => Some((SocketAddr::new(ip, port), lease)),
        Err(_) => {
            lease.release().await;
            None
        }
    }
}

/// Порт для обычных торрент-клиентов. Через UPnP его открывает сама библиотека.
pub async fn open_tcp(port: u16, opt: &NatOptions) -> Ports {
    let Some(lan) = lan_ip().filter(|_| opt.natpmp) else {
        return Ports::default();
    };
    let (tx, rx) = tokio::sync::oneshot::channel();
    crate::CLEANING.spawn(async move {
        let got = tokio::time::timeout(Duration::from_secs(4), pmp(lan, port, crab_nat::InternetProtocol::Tcp)).await;
        let _ = tx.send(Ports(got.ok().flatten().map(|x| x.2).into_iter().collect()));
    });
    rx.await.unwrap_or_default()
}

async fn pmp(lan: Ipv4Addr, port: u16, kind: crab_nat::InternetProtocol) -> Option<(Option<IpAddr>, u16, Lease)> {
    let gw = tokio::task::spawn_blocking(netdev::get_default_gateway).await.ok()?.ok()?;
    let gw = *gw.ipv4.first()?;
    let mut wish = crab_nat::PortMappingOptions::default();
    wish.external_port = port.try_into().ok();
    wish.lifetime_seconds = Some(LEASE);
    let m =
        crab_nat::PortMapping::new(crab_nat::GatewayAddress::IpV4(gw), lan.into(), kind, port.try_into().ok()?, wish)
            .await
            .ok()?;
    let ip = match m.mapping_type() {
        crab_nat::PortMappingType::Pcp { external_ip, .. } => Some(external_ip),
        // Роутер может сам стоять за роутером провайдера, тогда его порт снаружи не виден.
        _ => crab_nat::natpmp::external_address(crab_nat::GatewayAddress::IpV4(gw), None).await.ok().map(IpAddr::V4),
    };
    Some((ip, m.external_port().get(), Lease::Pmp(m)))
}

pub struct Gathered {
    pub candidates: Vec<Candidate>,
    pub report: Report,
    pub ports: Ports,
    /// Сервер, которым поддерживаем запись в NAT.
    pub keepalive: Option<SocketAddr>,
}

/// Собирает все адреса, по которым к нам, возможно, получится достучаться.
pub async fn gather(node: &Node, events: &mut Events, opt: &NatOptions) -> Gathered {
    let limit = Duration::from_secs(4);
    let lan = lan_ip();
    let port = node.v4.port;

    let stun = async {
        let mut servers = Vec::new();
        for r in futures_util::future::join_all(STUN_SERVERS.map(tokio::net::lookup_host)).await {
            if let Some(a) = r.ok().and_then(|mut it| it.find(|a| a.is_ipv4()))
                && !servers.contains(&a)
            {
                servers.push(a);
            }
        }
        let mut asked = Vec::new();
        let mut seen: Vec<(SocketAddr, SocketAddr)> = Vec::new();
        for round in 0..4 {
            for s in &servers {
                if !seen.iter().any(|(who, _)| who == s) {
                    asked.push((node.stun(*s), *s));
                }
            }
            let pause = tokio::time::sleep(Duration::from_millis(250 << round));
            tokio::pin!(pause);
            loop {
                tokio::select! {
                    _ = &mut pause => break,
                    ev = events.recv() => {
                        let Some(Event::Stun { id, mapped, .. }) = ev else { if ev.is_none() { break } else { continue } };
                        if let Some((_, who)) = asked.iter().find(|(x, _)| *x == id)
                            && !seen.iter().any(|(w, _)| w == who)
                        {
                            seen.push((*who, mapped));
                        }
                        if seen.len() == servers.len() { break }
                    }
                }
            }
            if seen.len() >= servers.len().min(3) {
                break;
            }
        }
        seen
    };
    let want_stun = opt.punch || opt.predict;
    let (seen, opened) = tokio::join!(
        async { if want_stun { tokio::time::timeout(limit, stun).await.unwrap_or_default() } else { vec![] } },
        open_ports(port, opt)
    );

    let mut out: Vec<Candidate> = Vec::new();
    let mut add = |addr: SocketAddr, via| {
        if !out.iter().any(|c| c.addr == addr) {
            out.push(Candidate { addr, via });
        }
    };
    let mut report = Report { ipv6: node.v6.is_some(), ..Default::default() };

    report.external = seen.last().map(|(_, m)| *m);
    report.kind = match (&seen[..], lan) {
        _ if !want_stun => NatKind::Unknown,
        ([], _) => NatKind::Blocked,
        (s, _) if s.windows(2).any(|w| w[0].1 != w[1].1) => NatKind::Symmetric,
        ([(_, m), ..], Some(ip)) if m.ip() == IpAddr::V4(ip) => NatKind::Open,
        _ => NatKind::Cone,
    };
    if let Some(ip) = lan {
        add(SocketAddr::from((ip, port)), Via::Host);
    }
    if let (Some(s), Some(ip)) = (&node.v6, public_v6()) {
        add(SocketAddr::from((ip, s.port)), Via::Ipv6);
    }
    let (good, ports) = opened.admit(report.external);
    for c in good {
        report.upnp |= c.via == Via::Upnp;
        report.natpmp |= c.via == Via::Pmp;
        add(c.addr, c.via);
    }
    if let Some(e) = report.external
        && opt.punch
    {
        add(e, Via::Punch);
    }
    if report.upnp || report.natpmp {
        report.reached =
            tokio::time::timeout(Duration::from_secs(2), strangers_reach(node, events)).await.unwrap_or(false);
    }
    if !report.reached {
        // Непроверенный порт считаем закрытым: в него нельзя стучаться первым, см. `Node::knock`.
        for c in &mut out {
            if matches!(c.via, Via::Upnp | Via::Pmp) {
                c.via = Via::Punch;
            }
        }
    }
    Gathered { candidates: out, report, ports, keepalive: seen.first().map(|(s, _)| *s) }
}

/// Проверяет, что до нас доходят пакеты с адреса, которому мы не писали.
async fn strangers_reach(node: &Node, events: &mut Events) -> bool {
    let found = futures_util::future::join_all(STRANGERS.map(tokio::net::lookup_host)).await;
    let servers: Vec<SocketAddr> = found.into_iter().filter_map(|r| r.ok()?.find(SocketAddr::is_ipv4)).collect();
    let mut asked = Vec::new();
    loop {
        asked.extend(servers.iter().map(|s| node.ask(*s, true)));
        let pause = tokio::time::sleep(Duration::from_millis(500));
        tokio::pin!(pause);
        loop {
            tokio::select! {
                _ = &mut pause => break,
                ev = events.recv() => match ev {
                    // Часть серверов просьбу не понимает и отвечает со своего адреса.
                    Some(Event::Stun { id, from, .. }) if asked.contains(&id) && servers.iter().all(|s| s.ip() != from.ip()) => {
                        tracing::info!("незнакомец достучался: {from}");
                        return true;
                    }
                    Some(_) => {}
                    None => return false,
                }
            }
        }
    }
}

/// Порты, которые симметричный NAT, вероятно, выдаст следующими.
pub fn predicted(base: SocketAddr) -> impl Iterator<Item = SocketAddr> {
    (1..=48u16).filter_map(move |d| {
        let SocketAddr::V4(v4) = base else {
            return None;
        };
        Some(SocketAddr::V4(SocketAddrV4::new(*v4.ip(), v4.port().checked_add(d)?)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_response_from_rfc5769() {
        // Пример из RFC 5769, раздел 2.2: 192.0.2.1:32853.
        let raw = hex::decode(concat!(
            "0101003c2112a442b7e7a701bc34d686fa87dfae",
            "8022000b7465737420766563746f7220",
            "002000080001a147e112a643",
            "000800142b91f599fd9e90c38c7489f92af9ba53f06be7d7",
            "80280004c07d4c96"
        ))
        .unwrap();
        let (_, addr) = parse_stun(&raw).unwrap();
        assert_eq!(addr, "192.0.2.1:32853".parse().unwrap());
        for cut in 0..raw.len() {
            let _ = parse_stun(&raw[..cut]);
        }
    }

    #[test]
    fn carrier_nat_is_not_public() {
        assert!(!is_public(&"100.64.1.1".parse().unwrap()));
        assert!(!is_public(&"192.168.1.1".parse().unwrap()));
        assert!(is_public(&"8.8.8.8".parse().unwrap()));
    }
}
