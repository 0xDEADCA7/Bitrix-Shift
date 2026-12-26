//! Доставка пачкой: сначала приходят все файлы, потом все сверяются.

mod common;

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

use axum::{
    Router,
    extract::Path as Url,
    http::StatusCode,
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bitrix::{
    client::Note,
    engine::{Channel, Recv, Send},
    share::Audience,
};
use common::*;

/// Папка со множеством мелких файлов, пустыми, вложенными и парой крупных.
fn album(dir: &Path, small: usize, large: usize) -> PathBuf {
    let root = dir.join("Альбом");
    for i in 0..small {
        let d = root.join(format!("{}/{}", i % 7, i % 3));
        std::fs::create_dir_all(&d).unwrap();
        big(&d, &format!("{i}.bin"), if i % 50 == 0 { 0 } else { i * 7919 % 40_000 });
    }
    for i in 0..large {
        big(&root, &format!("крупный {i}.bin"), 36 * MB + i);
    }
    big(&root, "средний.bin", 3 * MB);
    root
}

/// Все файлы папки по порядку, с содержимым.
fn tree(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    fn walk(d: &Path, root: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            let p = e.path();
            if p.is_dir() {
                walk(&p, root, out);
            } else {
                out.push((p.strip_prefix(root).unwrap().into(), std::fs::read(&p).unwrap()));
            }
        }
    }
    let mut out = vec![];
    walk(root, root, &mut out);
    out.sort();
    out
}

fn same(a: &Path, b: &Path) {
    let (a, b) = (tree(a), tree(b));
    assert_eq!(a.iter().map(|x| &x.0).collect::<Vec<_>>(), b.iter().map(|x| &x.0).collect::<Vec<_>>());
    assert!(a == b, "содержимое отличается");
}

fn whole(ch: Channel, name: &str) {
    let dir = temp(name);
    let root = album(&dir, 700, 1);
    // Файл с тем же именем из другой папки не должен затереть первый.
    let twin = dir.join("x/средний.bin");
    std::fs::create_dir(dir.join("x")).unwrap();
    std::fs::write(&twin, "другой").unwrap();
    std::fs::write(dir.join("средний.bin"), "первый").unwrap();
    let (a, link) = sender(vec![root.clone(), dir.join("средний.bin"), twin], ch);
    let (link, _net) = slow(&link, 12 * MB);
    let dest = dir.join("d");
    let b = load_as(&link, &dest, true);
    let (mut last, mut worst, mut ready, mut hidden) = (0f64, 0f64, 0, true);
    while !matches!(b.view().recv, Recv::Done { .. }) {
        let before = got(&b);
        if let Audience::Loading(f) = audience(&a) {
            let s = f.done as f64 * 100.0 / f.total as f64;
            worst = worst.max(s - got(&b)).max(before - s);
            assert!(s >= last, "процент откатился назад: {last} → {s}");
            last = s;
            if let Some((n, of)) = f.ready {
                assert!(of == 704 && n >= ready, "{ready} → {n} из {of}");
                ready = n;
            }
        }
        if before < 90.0 {
            hidden &= tree(&dest).iter().all(|f| f.0.to_string_lossy().ends_with(".part"));
        }
        std::thread::sleep(Duration::from_millis(40));
    }
    println!("{name}: расхождение до {worst:.1}%, отправитель видел {ready} из 704");
    assert!(worst < 12.0 && ready > 300);
    assert!(hidden, "непроверенный файл лежал под настоящим именем");
    assert_eq!(audience(&a), Audience::Finished);
    same(&root, &dest.join("Альбом"));
    assert_eq!(std::fs::read(dest.join("средний.bin")).unwrap(), "первый".as_bytes());
    assert_eq!(std::fs::read(dest.join("средний (1).bin")).unwrap(), "другой".as_bytes());
    assert_eq!(tree(&dest).len(), 704, "лишние файлы");
    drop((a, b));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn whole_lan() {
    whole(Channel::Lan, "batch-lan");
}

#[test]
fn whole_p2p() {
    whole(Channel::P2p, "batch-p2p");
}

/// Ради чего всё затевалось: много мелочи по далёкой линии.
#[test]
fn faster_on_a_long_line() {
    let dir = temp("batch-far");
    let root = dir.join("Мелочь");
    std::fs::create_dir(&root).unwrap();
    for i in 0..150 {
        big(&root, &format!("{i}.bin"), 3000 + i);
    }
    let (a, link) = sender(vec![root.clone()], Channel::P2p);
    let (link, _net) = far(&link, 6 * MB, 60);
    let time = |batch: bool| {
        let dest = dir.join(format!("{batch}"));
        let mut b = engine();
        offer(&mut b, &link);
        let t = Instant::now();
        b.download(dest.clone(), batch);
        finish(&b);
        let t = t.elapsed();
        same(&root, &dest.join("Мелочь"));
        t
    };
    let (one, all) = (time(false), time(true));
    println!("150 файлов, ответ за 60 мс: по одному {one:.2?}, пачкой {all:.2?}");
    assert!(all * 5 < one);
    drop(a);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Отмена с любой стороны не оставляет ни файлов, ни пустых папок.
fn cancelled(ch: Channel, name: &str, by_sender: bool) {
    let dir = temp(name);
    let root = album(&dir, 400, 2);
    let (mut a, link) = sender(vec![root], ch);
    let (link, net) = slow(&link, 6 * MB);
    let dest = dir.join("d");
    let mut b = load_as(&link, &dest, true);
    reach(&b, 20.0);
    assert!(!tree(&dest).is_empty());
    if by_sender {
        a.stop();
        assert_eq!(failure(&b, 5), STOPPED);
    } else {
        b.cancel();
        wait("отправитель видит отмену", 5, || (audience(&a) == Audience::Left).then_some(()));
    }
    wait("уборка", 5, || left_in(&dest).is_empty().then_some(()));
    std::thread::sleep(Duration::from_millis(1500));
    let before = net.passed.load(Relaxed);
    std::thread::sleep(Duration::from_millis(1000));
    assert!(net.passed.load(Relaxed) - before < 100_000, "после отмены всё ещё идут данные");
    assert_eq!(left_in(&dest), [""; 0]);
    drop((a, b));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn sender_stops_lan() {
    cancelled(Channel::Lan, "batch-stop-lan", true);
}

#[test]
fn sender_stops_p2p() {
    cancelled(Channel::P2p, "batch-stop-p2p", true);
}

#[test]
fn receiver_cancels_lan() {
    cancelled(Channel::Lan, "batch-cancel-lan", false);
}

#[test]
fn receiver_cancels_p2p() {
    cancelled(Channel::P2p, "batch-cancel-p2p", false);
}

/// Окно закрыли посреди пачки, потом скачали остальное; по дороге пропала сеть.
fn resumed(ch: Channel, name: &str) {
    let dir = temp(name);
    let root = album(&dir, 400, 2);
    let (a, link) = sender(vec![root.clone()], ch);
    let (link, net) = slow(&link, 6 * MB);
    let dest = dir.join("d");
    let b = load_as(&link, &dest, true);
    reach(&b, 50.0);
    drop(b);
    let before = net.passed.load(Relaxed);
    let b = load_as(&link, &dest, true);
    wait("учтено прежнее", 10, || (got(&b) > 45.0).then_some(()));
    reach(&b, 60.0);
    net.cut();
    std::thread::sleep(Duration::from_millis(2500));
    let stuck = got(&b);
    if ch == Channel::Lan {
        assert_eq!(note(&b), Some(Note::Reconnecting));
    }
    net.restore();
    wait("продолжение", 25, || (got(&b) > stuck + 5.0).then_some(()));
    finish(&b);
    let again = net.passed.load(Relaxed) - before;
    println!("{name}: после перезапуска пришло ещё {} МБ из 83", again / MB as u64);
    assert!(again < 58 * MB as u64, "докачка началась сначала: {again}");
    assert_eq!(audience(&a), Audience::Finished);
    same(&root, &dest.join("Альбом"));
    assert_eq!(left_in(&dest).len(), 1);
    drop((a, b));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn resumed_lan() {
    resumed(Channel::Lan, "batch-resume-lan");
}

#[test]
fn resumed_p2p() {
    resumed(Channel::P2p, "batch-resume-p2p");
}

/// Один файл поменяли на полпути: об этом сказано прямо.
#[test]
fn file_changes_midway() {
    let dir = temp("batch-change");
    let root = album(&dir, 300, 1);
    let (a, link) = sender(vec![root.clone()], Channel::Lan);
    let (link, _net) = slow(&link, 6 * MB);
    let b = load_as(&link, &dir.join("d"), true);
    reach(&b, 30.0);
    std::fs::write(root.join("крупный 0.bin"), "новое").unwrap();
    let m = failure(&b, 30);
    assert!(m.contains("убрал или изменил"), "{m}");
    assert_eq!(audience(&a), Audience::Left);
    drop((a, b));
    std::fs::remove_dir_all(dir).unwrap();
}

/// Отправитель старой версии: ни пачек, ни общего списка хешей. Файл №3
/// первые `spoiled` раз приходит испорченным.
fn old_sender(count: usize, spoiled: usize) -> (String, Arc<AtomicUsize>, tokio::runtime::Runtime) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let body = |i: usize| vec![i as u8; 1000 + i];
    let asked = Arc::new(AtomicUsize::new(0));
    let seen = asked.clone();
    let files: Vec<_> =
        (0..count).map(|i| serde_json::json!({ "name": format!("{i}.bin"), "size": 1000 + i })).collect();
    let inner = Router::new()
        .route("/s/{t}/manifest", get(move || async move { serde_json::json!({ "files": files }).to_string() }))
        .route(
            "/s/{t}/f/{i}",
            get(move |Url((_, i)): Url<(String, usize)>| async move {
                let mut b = body(i);
                if i == 3 && seen.fetch_add(1, Relaxed) < spoiled {
                    b[500] ^= 1;
                }
                (StatusCode::PARTIAL_CONTENT, b)
            }),
        )
        .route(
            "/s/{t}/h/{i}",
            get(move |Url((_, i)): Url<(String, usize)>| async move { blake3::hash(&body(i)).to_hex().to_string() }),
        );
    let key = [7u8; 16];
    let app = Router::new().route(
        "/x",
        post(move |raw: axum::body::Bytes| async move { bitrix::sealed::serve(&key, inner, raw).await }),
    );
    let l = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let port = l.local_addr().unwrap().port();
    rt.spawn(async move { axum::serve(l, app).await });
    (format!("http://127.0.0.1:{port}/s/{}#{}", "A".repeat(22), URL_SAFE_NO_PAD.encode(key)), asked, rt)
}

/// Испорченный файл скачивается заново, остальные второй раз не едут.
#[test]
fn spoiled_file_is_fetched_again() {
    for batch in [false, true] {
        let dir = temp(&format!("batch-bad-{batch}"));
        let (link, asked, _rt) = old_sender(40, 2);
        let b = load_as(&link, &dir, batch);
        finish(&b);
        assert_eq!(asked.load(Relaxed), 3);
        let files = tree(&dir);
        assert_eq!(files.len(), 40);
        for (name, data) in files {
            let i: usize = name.file_stem().unwrap().to_str().unwrap().parse().unwrap();
            assert!(data == vec![i as u8; 1000 + i], "{name:?}");
        }
        drop(b);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// Файл портится всегда: ошибка, а под настоящими именами только целые.
#[test]
fn hopeless_file_is_never_kept() {
    let dir = temp("batch-hopeless");
    let (link, asked, _rt) = old_sender(40, 1000);
    let b = load_as(&link, &dir, true);
    let m = failure(&b, 20);
    assert!(m.contains("повреждается"), "{m}");
    assert_eq!(asked.load(Relaxed), 3);
    let kept: Vec<_> = left_in(&dir).into_iter().filter(|n| !n.ends_with(".part")).collect();
    assert_eq!(kept.len(), 39);
    assert!(!kept.contains(&"3.bin".to_owned()));
    drop(b);
    std::fs::remove_dir_all(dir).unwrap();
}

/// Много мелочи по быстрой сети: сколько стоит запись на диск.
#[test]
#[ignore]
fn thousands() {
    let dir = temp("batch-many");
    let root = dir.join("Мелочь");
    std::fs::create_dir(&root).unwrap();
    for i in 0..5000 {
        big(&root, &format!("{i}.bin"), 20_000 + i);
    }
    let (a, link) = sender(vec![root.clone()], Channel::P2p);
    assert!(matches!(a.view().send, Send::Live(_)));
    for batch in [true, false] {
        let t = Instant::now();
        let b = load_as(&link, &dir.join(format!("{batch}")), batch);
        finish(&b);
        println!("5000 файлов, пачкой: {batch}, {:.1?}", t.elapsed());
    }
    drop(a);
    std::fs::remove_dir_all(dir).unwrap();
}
