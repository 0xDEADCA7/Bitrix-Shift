//! Домашний роутер для тестов: подменяет адреса и не пускает незваные пакеты.

use std::{
    collections::{HashMap, HashSet},
    net::{SocketAddr, UdpSocket},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    /// Порт открыт для всех: UPnP или NAT-PMP.
    Open,
    /// Один внешний порт, но отвечать могут только те, кому писали.
    Cone,
    /// Как `Cone`, но тому, кто постучался раньше времени, достаётся другой порт:
    /// так ведёт себя Linux, на котором работает большинство роутеров.
    Clash,
    /// Свой внешний порт для каждого собеседника.
    Symmetric,
}

#[derive(Debug)]
struct Flow {
    /// С этого адреса компьютер за роутером «видит» собеседника.
    face: UdpSocket,
    main: bool,
}

#[derive(Debug)]
pub struct Nat {
    kind: Kind,
    inner: SocketAddr,
    main: UdpSocket,
    flows: Mutex<HashMap<SocketAddr, Arc<Flow>>>,
    back: Mutex<HashMap<SocketAddr, SocketAddr>>,
    strangers: Mutex<HashSet<SocketAddr>>,
    pub dropped: AtomicUsize,
}

fn socket() -> UdpSocket {
    UdpSocket::bind("127.0.0.1:0").unwrap()
}

/// Windows сообщает в сокет о чужих закрытых портах, это не конец.
fn pump(s: UdpSocket, mut f: impl FnMut(&[u8], SocketAddr) + Send + 'static) {
    std::thread::spawn(move || {
        let mut buf = vec![0; 65536];
        loop {
            if let Ok((n, from)) = s.recv_from(&mut buf) {
                f(&buf[..n], from);
            }
        }
    });
}

impl Nat {
    pub fn new(kind: Kind, port: u16) -> Arc<Self> {
        let nat = Arc::new(Self {
            kind,
            inner: ([127, 0, 0, 1], port).into(),
            main: socket(),
            flows: Default::default(),
            back: Default::default(),
            strangers: Default::default(),
            dropped: Default::default(),
        });
        let n = nat.clone();
        pump(nat.main.try_clone().unwrap(), move |data, from| {
            let known = n.flows.lock().unwrap().get(&from).cloned();
            match known {
                Some(f) if f.main => drop(f.face.send_to(data, n.inner)),
                None if n.kind == Kind::Open => {
                    n.outside(from);
                    let f = n.flows.lock().unwrap()[&from].clone();
                    let _ = f.face.send_to(data, n.inner);
                }
                _ => {
                    n.strangers.lock().unwrap().insert(from);
                    n.dropped.fetch_add(1, Relaxed);
                }
            }
        });
        nat
    }

    /// Адрес, который видят снаружи.
    pub fn addr(&self) -> SocketAddr {
        self.main.local_addr().unwrap()
    }

    /// Куда на самом деле послать пакет, чтобы он ушёл к `to` через роутер.
    pub fn outside(self: &Arc<Self>, to: SocketAddr) -> SocketAddr {
        let mut flows = self.flows.lock().unwrap();
        if let Some(f) = flows.get(&to) {
            return f.face.local_addr().unwrap();
        }
        let main = match self.kind {
            Kind::Open | Kind::Cone => true,
            Kind::Clash => !self.strangers.lock().unwrap().contains(&to),
            Kind::Symmetric => false,
        };
        let out = if main { self.main.try_clone().unwrap() } else { socket() };
        let flow = Arc::new(Flow { face: socket(), main });
        let face = flow.face.local_addr().unwrap();
        flows.insert(to, flow.clone());
        self.back.lock().unwrap().insert(face, to);
        if !main {
            let (n, f) = (self.clone(), flow.clone());
            pump(out.try_clone().unwrap(), move |data, from| {
                if from == to {
                    let _ = f.face.send_to(data, n.inner);
                } else {
                    n.dropped.fetch_add(1, Relaxed);
                }
            });
        }
        pump(flow.face.try_clone().unwrap(), move |data, _| drop(out.send_to(data, to)));
        face
    }

    /// Кто на самом деле прислал пакет.
    pub fn sender(&self, face: SocketAddr) -> Option<SocketAddr> {
        self.back.lock().unwrap().get(&face).copied()
    }
}