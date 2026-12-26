//! Медленная и ненадёжная сеть между двумя копиями Bitrix.

use std::{
    collections::HashMap,
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
        mpsc::sync_channel,
    },
    time::{Duration, Instant},
};

#[derive(Clone)]
pub struct Net {
    pub port: u16,
    /// Сколько байт дошло до получателя.
    pub passed: Arc<AtomicU64>,
    down: Arc<AtomicBool>,
    dead: Arc<AtomicBool>,
    open: Arc<Mutex<Vec<TcpStream>>>,
}

impl Net {
    fn new(port: u16) -> Self {
        Self {
            port,
            passed: Default::default(),
            down: Default::default(),
            dead: Default::default(),
            open: Default::default(),
        }
    }
    /// Обрывает связь. Новые соединения тоже не проходят, пока её не вернут.
    pub fn cut(&self) {
        self.down.store(true, Relaxed);
        for s in self.open.lock().unwrap().drain(..) {
            let _ = s.shutdown(Shutdown::Both);
        }
    }
    /// Как будто программу отправителя убили: порт больше никто не слушает.
    pub fn kill(&self) {
        self.dead.store(true, Relaxed);
        self.cut();
    }
    pub fn restore(&self) {
        self.down.store(false, Relaxed);
    }

    /// `rate` — байт в секунду от отправителя к получателю.
    pub fn tcp(target: String, rate: usize) -> Self {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let net = Self::new(l.local_addr().unwrap().port());
        let n = net.clone();
        l.set_nonblocking(true).unwrap();
        std::thread::spawn(move || {
            while !n.dead.load(Relaxed) {
                let Ok((a, _)) = l.accept() else {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                };
                a.set_nonblocking(false).unwrap();
                if n.down.load(Relaxed) {
                    continue;
                }
                let Ok(b) = TcpStream::connect(&target) else {
                    continue;
                };
                n.open.lock().unwrap().extend([a.try_clone().unwrap(), b.try_clone().unwrap()]);
                for (mut from, mut to, slow) in [(a.try_clone().unwrap(), b.try_clone().unwrap(), false), (b, a, true)]
                {
                    let n = n.clone();
                    std::thread::spawn(move || {
                        let mut buf = [0; 16384];
                        while let Ok(k @ 1..) = from.read(&mut buf) {
                            if slow {
                                std::thread::sleep(Duration::from_secs_f64(k as f64 / rate as f64));
                            }
                            if to.write_all(&buf[..k]).is_err() {
                                break;
                            }
                            if slow {
                                n.passed.fetch_add(k as u64, Relaxed);
                            }
                        }
                        let _ = to.shutdown(Shutdown::Both);
                        let _ = from.shutdown(Shutdown::Both);
                    });
                }
            }
        });
        net
    }

    /// Как домашний роутер: очередь на полмегабайта, лишние пакеты теряются.
    pub fn udp(target: SocketAddr, rate: usize, delay: u64) -> Self {
        let front = UdpSocket::bind("127.0.0.1:0").unwrap();
        let net = Self::new(front.local_addr().unwrap().port());
        let n = net.clone();
        std::thread::spawn(move || {
            let mut paths: HashMap<SocketAddr, UdpSocket> = HashMap::new();
            let mut buf = [0; 65536];
            loop {
                // Windows сообщает сюда же о закрытом порте получателя.
                let Ok((k, who)) = front.recv_from(&mut buf) else {
                    continue;
                };
                if n.down.load(Relaxed) {
                    continue;
                }
                let back = paths.entry(who).or_insert_with(|| {
                    let back = UdpSocket::bind("0.0.0.0:0").unwrap();
                    let (rx, tx, n) = (back.try_clone().unwrap(), front.try_clone().unwrap(), n.clone());
                    let passed = n.passed.clone();
                    let (put, take) = sync_channel::<(Instant, Vec<u8>)>(400);
                    std::thread::spawn(move || {
                        let mut buf = [0; 65536];
                        loop {
                            let Ok((k, _)) = rx.recv_from(&mut buf) else {
                                continue;
                            };
                            if !n.down.load(Relaxed) {
                                let _ = put.try_send((Instant::now() + Duration::from_millis(delay), buf[..k].to_vec()));
                            }
                        }
                    });
                    let n = passed;
                    std::thread::spawn(move || {
                        let mut due = Instant::now();
                        for (from, p) in take {
                            due = due.max(from).max(Instant::now() - Duration::from_millis(20))
                                + Duration::from_secs_f64(p.len() as f64 / rate as f64);
                            if let Some(d) = due.checked_duration_since(Instant::now()).filter(|d| d.as_millis() > 1) {
                                std::thread::sleep(d);
                            }
                            let _ = tx.send_to(&p, who);
                            n.fetch_add(p.len() as u64, Relaxed);
                        }
                    });
                    back
                });
                let _ = back.send_to(&buf[..k], target);
            }
        });
        net
    }
}
