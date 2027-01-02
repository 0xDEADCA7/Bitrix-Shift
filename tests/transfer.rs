//! Сквозные проверки: два движка в одном процессе, настоящие сокеты.

mod common;

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use bitrix::{
    config::Privacy,
    engine::{Channel, Engine, Job, Recv, Send},
    nat::NatOptions,
    share::Audience,
};
use common::{job, link_of, temp, wait};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn sources(dir: &Path) -> (Vec<PathBuf>, Vec<u8>) {
    let big: Vec<u8> = (0..20_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    std::fs::create_dir_all(dir.join("Папка/внутри")).unwrap();
    std::fs::write(dir.join("большой файл.bin"), &big).unwrap();
    std::fs::write(dir.join("Папка/внутри/пусто.txt"), "").unwrap();
    std::fs::write(dir.join("Папка/заметка.txt"), "привет").unwrap();
    (vec![dir.join("большой файл.bin"), dir.join("Папка")], big)
}

fn full_cycle(name: &str, channel: Channel, nat: NatOptions) -> String {
    let dir = temp(name);
    let (paths, big) = sources(&dir);
    let dest = dir.join("загрузки");
    let mut a = Engine::new(|| {}).unwrap();
    let mut b = Engine::new(|| {}).unwrap();
    a.share(Job { nat: nat.clone(), ..job(paths, channel, Some("481902")) });
    let link = link_of(&a);
    println!("{link}");

    b.connect(&link, nat, false);
    let ask = |b: &Engine| {
        wait("запрос PIN", 70, || match &b.view().recv {
            Recv::Pin { error, busy: false, .. } => Some(error.clone()),
            Recv::Failed(m) => panic!("{m}"),
            _ => None,
        })
    };
    assert_eq!(ask(&b), None);
    b.unlock("111111".into());
    assert!(ask(&b).unwrap().contains("Неверный"));
    b.unlock("481902".into());
    let route = wait("список файлов", 20, || match &b.view().recv {
        Recv::Offer { manifest, route } => {
            assert_eq!(manifest.files.len(), 3);
            Some(route.clone())
        }
        Recv::Failed(m) => panic!("{m}"),
        _ => None,
    });
    b.download(dest.clone(), false);
    wait("скачивание", 60, || match &b.view().recv {
        Recv::Done { files, .. } => Some(assert_eq!(files.len(), 3)),
        Recv::Failed(m) => panic!("{m}"),
        _ => None,
    });
    assert!(std::fs::read(dest.join("большой файл.bin")).unwrap() == big);
    assert_eq!(std::fs::read(dest.join("Папка/заметка.txt")).unwrap(), "привет".as_bytes());
    assert_eq!(std::fs::read(dest.join("Папка/внутри/пусто.txt")).unwrap(), b"");
    if let Send::Live(l) = &a.view().send {
        assert_eq!(l.share.audience(), Audience::Finished);
    };
    drop((a, b));
    std::fs::remove_dir_all(dir).unwrap();
    route
}

#[test]
fn lan_with_pin() {
    assert_eq!(full_cycle("lan", Channel::Lan, NatOptions::default()), "Локальная сеть");
}

#[test]
fn p2p_with_pin() {
    println!("{}", full_cycle("p2p", Channel::P2p, NatOptions::default()));
}

/// Путь телефона: страница, форма с PIN-кодом, cookie, скачивание.
#[test]
fn browser_flow() {
    let dir = temp("web");
    let (paths, big) = sources(&dir);
    let mut e = Engine::new(|| {}).unwrap();
    e.share(job(paths, Channel::Lan, Some("481902")));
    let link = link_of(&e);
    let rest = link.strip_prefix("http://").unwrap().split_once('#').expect("ключ в ссылке").0;
    let (host, path) = rest.split_once('/').unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    let ask = |raw: String| {
        rt.block_on(async {
            let mut s = tokio::net::TcpStream::connect(host).await.unwrap();
            s.write_all(raw.as_bytes()).await.unwrap();
            let mut out = Vec::new();
            s.read_to_end(&mut out).await.unwrap();
            out
        })
    };
    let get =
        |p: &str, extra: &str| ask(format!("GET /{p} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{extra}\r\n"));
    let post = |body: &str| {
        ask(format!(
            "POST /{path}/pin HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ))
    };
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();

    let page = text(&get(path, ""));
    assert!(!page.to_lowercase().contains("\r\ndate:"), "часы компьютера видны снаружи");
    assert!(page.contains("Введите PIN-код") && !page.contains("большой"), "{page}");
    assert!(text(&get(&format!("{path}/f/0"), "")).starts_with("HTTP/1.1 401"));
    assert!(text(&get(&format!("{path}/manifest"), "")).starts_with("HTTP/1.1 401"));
    assert!(text(&get(&format!("{path}/h/0"), "")).starts_with("HTTP/1.1 401"));
    assert!(text(&get("s/AAAAAAAAAAAAAAAAAAAAAA", "")).starts_with("HTTP/1.1 404"));
    assert!(text(&get("", "")).starts_with("HTTP/1.1 404"));
    assert!(text(&post("pin=000000")).starts_with("HTTP/1.1 403"));

    let ok = text(&post("pin=481902"));
    assert!(ok.starts_with("HTTP/1.1 303"), "{ok}");
    let cookie = ok.lines().find_map(|l| l.strip_prefix("set-cookie: ")).unwrap().split(';').next().unwrap();
    let auth = format!("Cookie: {cookie}\r\n");
    let page = text(&get(path, &auth));
    assert!(page.contains("большой файл.bin") && page.contains("3 файла"), "{page}");
    let r = get(&format!("{path}/f/0"), &format!("{auth}Range: bytes=100-199\r\n"));
    let at = r.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    assert!(text(&r[..at]).starts_with("HTTP/1.1 206"));
    assert_eq!(&r[at..], &big[100..200]);

    for _ in 0..5 {
        post("pin=000000");
    }
    assert!(text(&post("pin=481902")).starts_with("HTTP/1.1 429"), "блокировка перебора");
    assert!(text(&get(&format!("{path}/manifest"), &auth)).starts_with("HTTP/1.1 200"), "открытая сессия живёт");
    drop(e);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Записывает всё, что идёт по проводу между двумя копиями Bitrix.
fn wiretap(target: String) -> (u16, std::sync::Arc<std::sync::Mutex<Vec<u8>>>) {
    use std::io::{Read, Write};
    let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let out = log.clone();
    std::thread::spawn(move || {
        for a in l.incoming().flatten() {
            let b = std::net::TcpStream::connect(&target).unwrap();
            for (mut from, mut to) in [(a.try_clone().unwrap(), b.try_clone().unwrap()), (b, a)] {
                let log = log.clone();
                std::thread::spawn(move || {
                    let mut buf = [0; 65536];
                    while let Ok(n @ 1..) = from.read(&mut buf) {
                        log.lock().unwrap().extend(&buf[..n]);
                        if to.write_all(&buf[..n]).is_err() {
                            break;
                        }
                    }
                    let _ = to.shutdown(std::net::Shutdown::Write);
                });
            }
        }
    });
    (port, out)
}

fn has(b: &[u8], s: &[u8]) -> bool {
    b.windows(s.len()).any(|w| w == s)
}

/// В своей сети соседи не видят ни имён, ни PIN-кода, ни содержимого, а
/// получатель не узнаёт имя компьютера и метаданные.
#[test]
fn nothing_identifies_the_sender() {
    let dir = temp("privacy");
    let photo = dir.join("Паспорт Иванова.jpg");
    let original = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/samples/a.jpg")).unwrap();
    std::fs::write(&photo, &original).unwrap();
    let note = dir.join("заметка.txt");
    std::fs::write(&note, "очень личный текст").unwrap();
    let pin = "481902";
    let mut a = Engine::new(|| {}).unwrap();
    a.share(Job {
        privacy: Privacy { visible: true, browser: false, hide_names: true, ..Default::default() },
        ..job(vec![photo.clone(), note], Channel::Lan, Some(pin))
    });
    let link = link_of(&a);
    let (host, tail) = link.strip_prefix("http://").unwrap().split_once('/').unwrap();
    let (token, key) = tail.strip_prefix("s/").unwrap().split_once('#').unwrap();
    let (port, log) = wiretap(host.to_owned());

    for (i, link) in
        [format!("http://127.0.0.1:{port}/{tail}"), format!("bitrix://near/127.0.0.1:{port}")].iter().enumerate()
    {
        let dest = dir.join(format!("d{i}"));
        let mut b = Engine::new(|| {}).unwrap();
        b.connect(link, NatOptions::default(), false);
        let ask = |b: &Engine| {
            wait("запрос PIN", 20, || match &b.view().recv {
                Recv::Pin { error, busy: false, .. } => Some(error.clone()),
                Recv::Failed(m) => panic!("{m}"),
                _ => None,
            })
        };
        assert_eq!(ask(&b), None);
        b.unlock("111111".into());
        assert!(ask(&b).expect("отказ").contains("Осталось попыток: 4"), "верный вход сбрасывает счётчик");
        b.unlock(pin.into());
        let names = wait("список", 20, || match &b.view().recv {
            Recv::Offer { manifest, .. } => {
                let raw = serde_json::to_string(manifest).unwrap().to_lowercase();
                let pc = std::env::var("COMPUTERNAME")
                    .or_else(|_| std::env::var("HOSTNAME"))
                    .unwrap_or_default()
                    .to_lowercase();
                assert!(pc.is_empty() || !raw.contains(&pc), "имя компьютера в списке файлов");
                Some(manifest.files.iter().map(|f| f.name.clone()).collect::<Vec<_>>())
            }
            Recv::Failed(m) => panic!("{m}"),
            _ => None,
        });
        assert_eq!(names, ["1.jpg", "2.txt"]);
        b.download(dest.clone(), false);
        wait("скачивание", 20, || match &b.view().recv {
            Recv::Done { .. } => Some(()),
            Recv::Failed(m) => panic!("{m}"),
            _ => None,
        });
        let got = std::fs::read(dest.join("1.jpg")).unwrap();
        assert!(got.starts_with(&[0xFF, 0xD8]) && !has(&got, b"SECRET"), "метаданные дошли до получателя");
        assert_eq!(std::fs::read(dest.join("2.txt")).unwrap(), "очень личный текст".as_bytes());
    }
    let wire = log.lock().unwrap().clone();
    assert!(wire.len() > 3000);
    for s in ["Паспорт", "1.jpg", "личный текст", "манифест", "manifest", token, key, pin, "bitrix", "Bitrix"]
    {
        assert!(!has(&wire, s.as_bytes()), "по сети открыто прошло: {s}");
    }
    assert_eq!(std::fs::read(&photo).unwrap(), original, "исходный файл изменился");
    // Браузер выключен: страница по той же ссылке не открывается.
    let mut s = std::net::TcpStream::connect(host).unwrap();
    std::io::Write::write_all(
        &mut s,
        format!("GET /s/{token} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .unwrap();
    let mut page = String::new();
    std::io::Read::read_to_string(&mut s, &mut page).unwrap();
    assert!(page.starts_with("HTTP/1.1 404"), "{page}");
    drop(a);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Пять догадок по объявлению в сети, и соседям вход закрыт даже с верным кодом. По ссылке он открыт.
#[test]
fn nearby_pin_cannot_be_guessed() {
    let dir = temp("guess");
    let f = dir.join("a.txt");
    std::fs::write(&f, "x").unwrap();
    let mut a = Engine::new(|| {}).unwrap();
    let job = job(vec![f], Channel::Lan, Some("481902"));
    a.share(Job { privacy: Privacy { visible: true, ..job.privacy.clone() }, ..job });
    let link = link_of(&a);
    let host = link.strip_prefix("http://").unwrap().split_once('/').unwrap().0.to_owned();
    let (ip, port) = host.rsplit_once(':').unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        use bitrix::client::Client;
        let port = port.parse().unwrap();
        for _ in 0..5 {
            assert!(Client::near(ip, port, "000000").await.unwrap().is_err());
        }
        let e = Client::near(ip, port, "481902").await.unwrap().err().expect("блокировка");
        assert!(e.contains("Подождите"), "{e}");
        let by_link = bitrix::client::Link::parse(&link).unwrap();
        let mut c = Client::connect(by_link, &NatOptions::default(), false, |_| {}).await.unwrap();
        assert!(matches!(c.unlock("481902").await.unwrap(), bitrix::client::Unlock::Open));
    });
    drop(a);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Настоящая сеть Tor: файл доходит при скрытом IP, а ключи адреса стираются.
#[test]
#[ignore = "нужен интернет"]
fn real_tor_leaves_no_keys() {
    let dir = temp("tor");
    let f = dir.join("a.jpg");
    std::fs::copy(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/samples/a.jpg"), &f).unwrap();
    let privacy = Privacy { hide_ip: true, ..Default::default() };
    let mut a = Engine::new(|| {}).unwrap();
    a.share(Job { privacy, ..job(vec![f], Channel::Tor, None) });
    let link = wait("onion-адрес", 170, || match &a.view().send {
        Send::Live(l) => Some(l.link.clone()),
        Send::Failed(m) => panic!("{m}"),
        _ => None,
    });
    let state = bitrix::tor::state().unwrap();
    let traces = || {
        ["hss", "keystore/hss"]
            .iter()
            .flat_map(|d| std::fs::read_dir(state.join(d)).into_iter().flatten().flatten())
            .map(|e| e.path())
            .collect::<Vec<_>>()
    };
    assert!(!traces().is_empty(), "проверка смотрит не туда");
    let mut b = Engine::new(|| {}).unwrap();
    b.connect(&link, NatOptions::default(), true);
    wait("список", 100, || match &b.view().recv {
        Recv::Offer { route, .. } => Some(assert!(route.contains("Tor"))),
        Recv::Failed(m) => panic!("{m}"),
        _ => None,
    });
    b.download(dir.join("d"), false);
    wait("скачивание", 60, || match &b.view().recv {
        Recv::Done { .. } => Some(()),
        Recv::Failed(m) => panic!("{m}"),
        _ => None,
    });
    assert!(!has(&std::fs::read(dir.join("d/a.jpg")).unwrap(), b"SECRET"));
    a.stop();
    wait("стирание ключей", 10, || traces().is_empty().then_some(()));

    // Большой файл: проценты сходятся, отмена доходит, ключи снова стираются.
    let big = dir.join("b.bin");
    std::fs::write(&big, (0..40_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 11) as u8).collect::<Vec<_>>())
        .unwrap();
    a.share(Job {
        privacy: Privacy { hide_ip: true, clean: false, ..Default::default() },
        ..job(vec![big], Channel::Tor, None)
    });
    let link = wait("второй onion-адрес", 170, || match &a.view().send {
        Send::Live(l) => Some(l.link.clone()),
        Send::Failed(m) => panic!("{m}"),
        _ => None,
    });
    b.connect(&link, NatOptions::default(), true);
    wait("список", 100, || match &b.view().recv {
        Recv::Offer { .. } => Some(()),
        Recv::Failed(m) => panic!("{m}"),
        _ => None,
    });
    b.download(dir.join("d2"), false);
    let done = || match &b.view().recv {
        Recv::Loading { progress, .. } => progress.done.load(std::sync::atomic::Ordering::Relaxed),
        Recv::Failed(m) => panic!("{m}"),
        _ => 0,
    };
    let (t, mut worst) = (std::time::Instant::now(), 0i64);
    while done() < 12_000_000 && t.elapsed() < Duration::from_secs(25) {
        if let Send::Live(l) = &a.view().send
            && let Audience::Loading(f) = l.share.audience()
        {
            worst = worst.max((f.done as i64 - done() as i64).abs());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let speed = done() as f64 / t.elapsed().as_secs_f64();
    println!(
        "Tor: {:.1} МБ/с, расхождение до {:.2} МБ ({:.1} с)",
        speed / 1e6,
        worst as f64 / 1e6,
        worst as f64 / speed
    );
    assert!((worst as f64) < speed * 5.0, "{worst}");
    let t = std::time::Instant::now();
    a.stop();
    wait("получатель узнал", 15, || {
        matches!(&b.view().recv, Recv::Failed(m) if m == "Отправитель остановил раздачу").then_some(())
    });
    println!("Tor: получатель узнал через {} мс", t.elapsed().as_millis());
    wait("стирание ключей", 12, || traces().is_empty().then_some(()));
    drop((a, b));
    std::fs::remove_dir_all(dir).unwrap();
}

/// «Скрывать IP» не даёт ни отправить, ни открыть ничего мимо Tor.
#[test]
fn hidden_ip_allows_only_tor() {
    let dir = temp("dark");
    let f = dir.join("a.txt");
    std::fs::write(&f, "x").unwrap();
    let mut e = Engine::new(|| {}).unwrap();
    for ch in [Channel::P2p, Channel::Lan, Channel::Torrent, Channel::Ngrok] {
        e.share(Job { privacy: Privacy { hide_ip: true, ..Default::default() }, ..job(vec![f.clone()], ch, None) });
        wait("отказ", 5, || matches!(&e.view().send, Send::Failed(m) if m.contains("Скрывать IP")).then_some(()));
    }
    let t = "A".repeat(22);
    for link in [
        format!("http://127.0.0.1:9/s/{t}#{t}"),
        "bitrix://near/127.0.0.1:9".into(),
        "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567".into(),
    ] {
        e.connect(&link, NatOptions::default(), true);
        wait("отказ", 5, || matches!(&e.view().recv, Recv::Failed(m) if m.contains("раскроет")).then_some(()));
    }
    drop(e);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Обрыв посередине: клиент докачивает хвост и сходится по хешу.
#[test]
fn resumes_partial_file() {
    let dir = temp("resume");
    let (paths, big) = sources(&dir);
    let dest = dir.join("d");
    let mut a = Engine::new(|| {}).unwrap();
    a.share(job(paths[..1].to_vec(), Channel::Lan, None));
    let link = link_of(&a);
    let base = format!("/s/{}/0", link.rsplit('/').next().unwrap().split('#').next().unwrap());
    std::fs::create_dir_all(&dest).unwrap();
    let part = dest.join(format!("большой файл.bin.{}.part", &blake3::hash(base.as_bytes()).to_hex()[..8]));
    std::fs::write(&part, &big[..15_000_000]).unwrap();
    let mut b = Engine::new(|| {}).unwrap();
    b.connect(&link, NatOptions::default(), false);
    wait("список", 10, || matches!(b.view().recv, Recv::Offer { .. }).then_some(()));
    b.download(dest.clone(), false);
    wait("скачивание", 30, || matches!(b.view().recv, Recv::Done { .. }).then_some(()));
    assert!(std::fs::read(dest.join("большой файл.bin")).unwrap() == big);
    assert!(!part.exists());
    drop((a, b));
    std::fs::remove_dir_all(dir).unwrap();
}
