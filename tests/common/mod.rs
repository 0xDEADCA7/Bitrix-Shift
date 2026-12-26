//! Общее для сквозных проверок.
#![allow(dead_code)]

pub mod net;

use std::{
    path::{Path, PathBuf},
    sync::atomic::Ordering::Relaxed,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bitrix::{
    client::Note,
    config::Privacy,
    engine::{Channel, Engine, Job, Recv, Send},
    nat::NatOptions,
    share::Audience,
};
use net::Net;

pub fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bitrix-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

pub fn wait<T>(what: &str, secs: u64, mut f: impl FnMut() -> Option<T>) -> T {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(secs) {
        if let Some(v) = f() {
            return v;
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    panic!("не дождались: {what}");
}

pub fn link_of(e: &Engine) -> String {
    wait("ссылка", 40, || match &e.view().send {
        Send::Live(l) => Some(l.link.clone()),
        Send::Failed(m) => panic!("{m}"),
        _ => None,
    })
}

pub fn job(paths: Vec<PathBuf>, channel: Channel, pin: Option<&str>) -> Job {
    Job {
        paths,
        channel,
        pin: pin.map(Into::into),
        nat: NatOptions::default(),
        ngrok: String::new(),
        // Образцы — случайные байты, очистка для них проверяется отдельно.
        privacy: Privacy { clean: false, visible: false, ..Default::default() },
        dirty: false,
        to: None,
    }
}

pub const MB: usize = 1_000_000;
pub const STOPPED: &str = "Отправитель остановил раздачу";

pub fn big(dir: &Path, name: &str, size: usize) -> PathBuf {
    let data: Vec<u8> = (0..size as u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8).collect();
    std::fs::write(dir.join(name), data).unwrap();
    dir.join(name)
}

/// Та же ссылка, но путь лежит через медленную сеть.
pub fn slow(link: &str, rate: usize) -> (String, Net) {
    far(link, rate, 0)
}

/// То же, но ответ идёт ещё и `delay` миллисекунд. Только для P2P.
pub fn far(link: &str, rate: usize, delay: u64) -> (String, Net) {
    if let Some(raw) = link.strip_prefix("bitrix://p2p/") {
        let mut b = URL_SAFE_NO_PAD.decode(raw).unwrap();
        // Первый адрес в списке — в своей сети, IPv4: метка, адрес, порт.
        assert!(b[34] < 0x80);
        let port = u16::from_be_bytes([b[39], b[40]]);
        let net = Net::udp(([b[35], b[36], b[37], b[38]], port).into(), rate, delay);
        b.truncate(35);
        b.extend([127, 0, 0, 1]);
        b.extend(net.port.to_be_bytes());
        return (format!("bitrix://p2p/{}", URL_SAFE_NO_PAD.encode(b)), net);
    }
    let (host, tail) = link.strip_prefix("http://").unwrap().split_once('/').unwrap();
    let net = Net::tcp(host.into(), rate);
    (format!("http://127.0.0.1:{}/{tail}", net.port), net)
}

pub fn engine() -> Engine {
    Engine::new(|| {}).unwrap()
}

pub fn sender(files: Vec<PathBuf>, ch: Channel) -> (Engine, String) {
    let mut a = engine();
    a.share(job(files, ch, None));
    let link = link_of(&a);
    (a, link)
}

pub fn offer(b: &mut Engine, link: &str) {
    b.connect(link, NatOptions::default(), false);
    wait("список файлов", 60, || match &b.view().recv {
        Recv::Offer { .. } => Some(()),
        Recv::Failed(m) => panic!("{m}"),
        _ => None,
    });
}

pub fn load(link: &str, dest: &Path) -> Engine {
    load_as(link, dest, false)
}

pub fn load_as(link: &str, dest: &Path, batch: bool) -> Engine {
    let mut b = engine();
    offer(&mut b, link);
    b.download(dest.into(), batch);
    b
}

pub fn audience(a: &Engine) -> Audience {
    match &a.view().send {
        Send::Live(l) => l.share.audience(),
        _ => panic!("раздача не идёт"),
    }
}

/// Сколько процентов показывает отправитель.
pub fn sent(a: &Engine) -> Option<f64> {
    match audience(a) {
        Audience::Loading(f) => Some(f.done as f64 * 100.0 / f.total as f64),
        Audience::Finished => Some(100.0),
        _ => None,
    }
}

/// Сколько процентов показывает получатель.
pub fn got(b: &Engine) -> f64 {
    match &b.view().recv {
        Recv::Loading { progress, .. } => {
            progress.done.load(Relaxed) as f64 * 100.0 / progress.total.load(Relaxed).max(1) as f64
        }
        Recv::Done { .. } => 100.0,
        Recv::Failed(m) => panic!("{m}"),
        _ => 0.0,
    }
}

pub fn note(b: &Engine) -> Option<Note> {
    match &b.view().recv {
        Recv::Loading { progress, .. } => Some(progress.noted()),
        _ => None,
    }
}

pub fn reach(b: &Engine, percent: f64) {
    wait("ход загрузки", 60, || (got(b) >= percent).then_some(()));
}

pub fn finish(b: &Engine) {
    wait("конец загрузки", 60, || match &b.view().recv {
        Recv::Done { .. } => Some(()),
        Recv::Failed(m) => panic!("{m}"),
        _ => None,
    });
}

pub fn failure(b: &Engine, secs: u64) -> String {
    wait("ошибка у получателя", secs, || match &b.view().recv {
        Recv::Failed(m) => Some(m.clone()),
        Recv::Done { .. } => panic!("файл докачался"),
        _ => None,
    })
}

pub fn left_in(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect()
}
