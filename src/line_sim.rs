//! Линия между двумя городами для замеров: полоса, задержка, очередь и потери.

use std::{
    collections::HashMap,
    net::{SocketAddr, UdpSocket},
    sync::{Arc, mpsc::channel},
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug)]
pub struct Line {
    /// Мегабит в секунду от отправителя к получателю.
    pub mbit: f64,
    pub rtt_ms: u64,
    /// Доля случайно потерянных пакетов.
    pub loss: f64,
    /// Сколько миллисекунд данных помещается в очередь роутера.
    pub queue_ms: u64,
    /// Случайная добавка к задержке, как в Wi-Fi и мобильной сети.
    pub jitter_ms: u64,
}

/// Поток, который выпускает пакеты не раньше срока.
fn lane(l: Line, limited: bool, out: impl Fn(&[u8]) + Send + 'static) -> impl FnMut(&[u8]) + Send {
    let (put, take) = channel::<(Instant, Vec<u8>)>();
    std::thread::spawn(move || {
        for (due, p) in take {
            if let Some(d) = due.checked_duration_since(Instant::now()) {
                std::thread::sleep(d);
            }
            out(&p);
        }
    });
    let born = Instant::now();
    let mut free = born;
    let mut dice = 0x9E37_79B9_7F4A_7C15u64;
    move |p| {
        dice ^= dice << 13;
        dice ^= dice >> 7;
        dice ^= dice << 17;
        let now = Instant::now();
        if (dice >> 11) as f64 / (1u64 << 53) as f64 <= l.loss {
            return;
        }
        if limited {
            free = free.max(now);
            if free - now > Duration::from_millis(l.queue_ms) {
                return;
            }
            free += Duration::from_secs_f64(p.len() as f64 * 8.0 / (l.mbit * 1e6));
        }
        let start = if limited { free } else { now };
        let extra = (now.duration_since(born).as_millis() as u64 / 20).wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 40;
        let extra = if l.jitter_ms == 0 { 0 } else { extra % (l.jitter_ms * 1000) };
        let _ = put.send((start + Duration::from_micros(l.rtt_ms * 500 + extra), p.to_vec()));
    }
}

/// Адрес, по которому `target` виден через эту линию.
pub fn between(target: SocketAddr, l: Line) -> SocketAddr {
    let front = UdpSocket::bind("127.0.0.1:0").unwrap();
    let _ = socket2::SockRef::from(&front).set_recv_buffer_size(16 << 20);
    let addr = front.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut ways: HashMap<SocketAddr, Box<dyn FnMut(&[u8]) + Send>> = HashMap::new();
        let mut buf = vec![0; 65536];
        loop {
            let Ok((n, who)) = front.recv_from(&mut buf) else { continue };
            let up = ways.entry(who).or_insert_with(|| {
                let back = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
                let _ = socket2::SockRef::from(&*back).set_recv_buffer_size(16 << 20);
                let (rx, f) = (back.clone(), front.try_clone().unwrap());
                std::thread::spawn(move || {
                    let mut down = lane(l, true, move |p| drop(f.send_to(p, who)));
                    let mut buf = vec![0; 65536];
                    loop {
                        if let Ok((n, _)) = rx.recv_from(&mut buf) {
                            down(&buf[..n]);
                        }
                    }
                });
                Box::new(lane(l, false, move |p| drop(back.send_to(p, target))))
            });
            up(&buf[..n]);
        }
    });
    addr
}
