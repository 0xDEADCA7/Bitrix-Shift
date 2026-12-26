//! Проценты, отмена и обрывы: обе стороны должны видеть одно и то же.
//! Сеть нарочно медленная, иначе буферы по дороге не успевают наполниться.

mod common;

use std::{
    io::{Read, Write},
    sync::atomic::Ordering::Relaxed,
    time::{Duration, Instant},
};

use bitrix::{
    client::Note,
    engine::{Channel, Recv, Send},
    nat::NatOptions,
    share::Audience,
};
use common::*;

fn percents_agree(ch: Channel, name: &str) {
    let dir = temp(name);
    let f = big(&dir, "a.bin", 24 * MB);
    let (a, link) = sender(vec![f.clone()], ch);
    let (link, _net) = slow(&link, 5 * MB);
    let b = load(&link, &dir.join("d"));
    reach(&b, 3.0);
    let (mut worst, mut last, mut n) = (0f64, 0f64, 0);
    while !matches!(b.view().recv, Recv::Done { .. }) {
        let before = got(&b);
        let s = sent(&a).expect("отправитель видит ход передачи");
        let after = got(&b);
        // Верный ответ — любой между двумя снимками получателя.
        worst = worst.max(s - after).max(before - s);
        assert!(s >= last, "процент откатился назад: {last} → {s}");
        assert!(audience(&a) != Audience::Finished || after >= 100.0, "«отправлено» раньше, чем дошло");
        (last, n) = (s, n + 1);
        std::thread::sleep(Duration::from_millis(40));
    }
    // Отчёт идёт до отправителя какое-то время, поэтому меряем отставание в секундах.
    let late = worst / 100.0 * 24.0 / 5.0;
    println!("{name}: наибольшее расхождение {worst:.1}% ({late:.2} с) за {n} замеров");
    assert!(n > 40 && late < 0.5, "расхождение {worst:.1}%, замеров {n}");
    assert_eq!(audience(&a), Audience::Finished);
    assert!(std::fs::read(dir.join("d/a.bin")).unwrap() == std::fs::read(f).unwrap());
    drop((a, b));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn percents_agree_lan() {
    percents_agree(Channel::Lan, "percent-lan");
}

#[test]
fn percents_agree_p2p() {
    percents_agree(Channel::P2p, "percent-p2p");
}

/// Отправитель нажал «Отменить» (или закрыл окно) посреди скачивания.
fn sender_stops(ch: Channel, name: &str, quit: bool) {
    let dir = temp(name);
    let sub = dir.join("Папка");
    std::fs::create_dir(&sub).unwrap();
    big(&sub, "a.bin", 60 * MB);
    let (mut a, link) = sender(vec![sub], ch);
    let (link, net) = slow(&link, 6 * MB);
    let b = load(&link, &dir.join("d"));
    reach(&b, 15.0);
    let t = Instant::now();
    if quit {
        drop(a);
    } else {
        a.stop();
        assert!(matches!(a.view().send, Send::Idle));
    }
    assert_eq!(failure(&b, 5), STOPPED);
    println!("{name}: получатель узнал через {} мс", t.elapsed().as_millis());
    assert!(t.elapsed() < Duration::from_secs(4));
    std::thread::sleep(Duration::from_millis(1500));
    let before = net.passed.load(Relaxed);
    std::thread::sleep(Duration::from_millis(1500));
    let more = net.passed.load(Relaxed) - before;
    assert!(more < 100_000, "после отмены всё ещё идут данные: {more}");
    assert_eq!(left_in(&dir.join("d")), [""; 0], "остался недокачанный файл");
    drop(b);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn sender_stops_lan() {
    sender_stops(Channel::Lan, "stop-lan", false);
}

#[test]
fn sender_stops_p2p() {
    sender_stops(Channel::P2p, "stop-p2p", false);
}

#[test]
fn sender_quits_lan() {
    sender_stops(Channel::Lan, "quit-lan", true);
}

#[test]
fn sender_quits_p2p() {
    sender_stops(Channel::P2p, "quit-p2p", true);
}

/// Получатель отменил, потом скачал заново, потом закрыл окно и продолжил.
fn receiver_leaves(ch: Channel, name: &str) {
    let dir = temp(name);
    let f = big(&dir, "a.bin", 20 * MB);
    let (a, link) = sender(vec![f], ch);
    let (link, net) = slow(&link, 6 * MB);
    let dest = dir.join("d");
    let mut b = load(&link, &dest);
    reach(&b, 20.0);
    b.cancel();
    wait("отправитель видит отмену", 4, || (audience(&a) == Audience::Left).then_some(()));
    wait("уборка недокачанного", 3, || left_in(&dest).is_empty().then_some(()));

    offer(&mut b, &link);
    assert_eq!(audience(&a), Audience::Looking);
    b.download(dest.clone(), false);
    reach(&b, 40.0);
    assert!(matches!(audience(&a), Audience::Loading(f) if f.people == 1 && f.file == "a.bin"));
    let t = Instant::now();
    drop(b);
    println!("{name}: окно получателя закрылось за {} мс", t.elapsed().as_millis());
    assert!(t.elapsed() < Duration::from_secs(5));
    wait("отправитель видит уход", 4, || (audience(&a) == Audience::Left).then_some(()));
    assert_eq!(left_in(&dest).len(), 1, "закрытое окно не повод терять скачанное");

    let before = net.passed.load(Relaxed);
    let b = load(&link, &dest);
    finish(&b);
    let again = net.passed.load(Relaxed) - before;
    assert!(again < 14 * MB as u64, "докачка началась сначала: {again}");
    assert_eq!(audience(&a), Audience::Finished);
    // Ещё раз, уже скачанное: у отправителя снова виден ход, а не застывшие 100%.
    let c = load(&link, &dir.join("d2"));
    reach(&c, 10.0);
    assert!(sent(&a).unwrap() < 60.0);
    finish(&c);
    drop((a, b, c));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn receiver_leaves_lan() {
    receiver_leaves(Channel::Lan, "leave-lan");
}

#[test]
fn receiver_leaves_p2p() {
    receiver_leaves(Channel::P2p, "leave-p2p");
}

/// Связь пропала на несколько секунд и вернулась.
fn network_blinks(ch: Channel, name: &str) {
    let dir = temp(name);
    let f = big(&dir, "a.bin", 20 * MB);
    let (a, link) = sender(vec![f.clone()], ch);
    let (link, net) = slow(&link, 5 * MB);
    let b = load(&link, &dir.join("d"));
    reach(&b, 30.0);
    net.cut();
    std::thread::sleep(Duration::from_millis(6500));
    let stuck = got(&b);
    assert!(matches!(audience(&a), Audience::Loading(f) if f.quiet), "отправитель видит, что получатель молчит");
    if ch == Channel::Lan {
        assert_eq!(note(&b), Some(Note::Reconnecting));
    }
    net.restore();
    wait("продолжение", 20, || (got(&b) > stuck + 5.0).then_some(()));
    assert_eq!(note(&b), Some(Note::Fine));
    assert!((sent(&a).unwrap() - got(&b)).abs() < 5.0);
    finish(&b);
    assert_eq!(audience(&a), Audience::Finished);
    assert!(std::fs::read(dir.join("d/a.bin")).unwrap() == std::fs::read(f).unwrap());
    drop((a, b));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn network_blinks_lan() {
    network_blinks(Channel::Lan, "blink-lan");
}

#[test]
fn network_blinks_p2p() {
    network_blinks(Channel::P2p, "blink-p2p");
}

/// Связь пропала совсем: никто не ждёт вечно, а скачанное не теряется.
#[test]
fn network_dies() {
    let dir = temp("dead");
    let f = big(&dir, "a.bin", 20 * MB);
    let (a, link) = sender(vec![f], Channel::Lan);
    let (link, net) = slow(&link, 6 * MB);
    let b = load(&link, &dir.join("d"));
    reach(&b, 20.0);
    net.kill();
    wait("отправитель понял", 33, || (audience(&a) == Audience::Lost).then_some(()));
    let m = failure(&b, 50);
    assert!(m.contains("Связь с отправителем пропала"), "{m}");
    assert_eq!(left_in(&dir.join("d")).len(), 1);
    drop((a, b));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn two_receivers() {
    let dir = temp("two");
    let f = big(&dir, "a.bin", 20 * MB);
    let (a, link) = sender(vec![f], Channel::Lan);
    let ((fast, _n1), (late, _n2)) = (slow(&link, 8 * MB), slow(&link, 4 * MB));
    let c = load(&late, &dir.join("c"));
    reach(&c, 10.0);
    let b = load(&fast, &dir.join("b"));
    reach(&b, 5.0);
    let mut last = 0.0;
    loop {
        match audience(&a) {
            Audience::Loading(f) => {
                assert_eq!(f.people, 2);
                let p = f.done as f64 * 100.0 / f.total as f64;
                assert!(p >= last, "процент откатился: {last} → {p}");
                assert!((p - (got(&b) + got(&c)) / 2.0).abs() < 5.0);
                last = p;
            }
            Audience::Finished => break,
            x => panic!("{x:?}"),
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    finish(&b);
    finish(&c);
    drop((a, b, c));
    std::fs::remove_dir_all(dir).unwrap();
}

/// Раздачу остановили, пока получатель ещё смотрел список; сразу за ней новая.
fn stop_before_download(ch: Channel, name: &str) {
    let dir = temp(name);
    let f = big(&dir, "a.bin", 2 * MB);
    let (mut a, link) = sender(vec![f.clone()], ch);
    let mut b = engine();
    offer(&mut b, &link);
    wait("отправитель видит гостя", 4, || (audience(&a) == Audience::Looking).then_some(()));
    a.share(job(vec![f], ch, None));
    assert_eq!(failure(&b, 5), STOPPED);
    let next = link_of(&a);
    assert_ne!(next, link);
    offer(&mut b, &next);
    b.download(dir.join("d"), false);
    finish(&b);
    // Старая ссылка больше не открывается и не держит человека в ожидании.
    if ch == Channel::Lan {
        b.connect(&link, NatOptions::default(), false);
        println!("старая ссылка: {}", failure(&b, 15));
    }
    drop((a, b));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn stop_before_download_lan() {
    stop_before_download(Channel::Lan, "early-lan");
}

#[test]
fn stop_before_download_p2p() {
    stop_before_download(Channel::P2p, "early-p2p");
}

/// Быстрые нажатия туда-сюда ничего не ломают.
#[test]
fn impatient_clicks() {
    let dir = temp("clicks");
    let f = big(&dir, "a.bin", 3 * MB);
    let mut a = engine();
    for ch in [Channel::Lan, Channel::P2p, Channel::Lan] {
        a.share(job(vec![f.clone()], ch, None));
        std::thread::sleep(Duration::from_millis(120));
        a.stop();
        a.stop();
    }
    a.share(job(vec![f], Channel::Lan, Some("481902")));
    let link = link_of(&a);
    let mut b = engine();
    for ms in [0, 20, 150] {
        b.connect(&link, NatOptions::default(), false);
        std::thread::sleep(Duration::from_millis(ms));
        b.cancel();
        assert!(matches!(b.view().recv, Recv::Idle));
    }
    b.connect(&link, NatOptions::default(), false);
    wait("PIN", 20, || matches!(b.view().recv, Recv::Pin { .. }).then_some(()));
    b.unlock("481902".into());
    wait("список", 10, || matches!(b.view().recv, Recv::Offer { .. }).then_some(()));
    b.download(dir.join("d"), false);
    b.download(dir.join("d"), false);
    finish(&b);
    assert_eq!(left_in(&dir.join("d")), ["a.bin"]);
    drop((a, b));
    std::fs::remove_dir_all(dir).unwrap();
}

/// Пустые файлы: ноль байт — тоже готово, а не вечное ожидание.
#[test]
fn empty_file() {
    let dir = temp("empty");
    std::fs::write(dir.join("a.txt"), "").unwrap();
    let (a, link) = sender(vec![dir.join("a.txt")], Channel::Lan);
    let b = load(&link, &dir.join("d"));
    finish(&b);
    assert_eq!(audience(&a), Audience::Finished);
    assert_eq!(std::fs::metadata(dir.join("d/a.txt")).unwrap().len(), 0);
    drop((a, b));
    std::fs::remove_dir_all(dir).unwrap();
}

/// Файл поменяли, пока он передавался: понятная ошибка, а не бесконечные попытки.
#[test]
fn file_changes_midway() {
    let dir = temp("change");
    let f = big(&dir, "a.bin", 20 * MB);
    let (a, link) = sender(vec![f.clone()], Channel::Lan);
    let (link, _net) = slow(&link, 6 * MB);
    let b = load(&link, &dir.join("d"));
    reach(&b, 20.0);
    std::fs::OpenOptions::new().append(true).open(&f).unwrap().write_all(b"more").unwrap();
    let m = failure(&b, 30);
    assert!(m.contains("убрал или изменил"), "{m}");
    assert_eq!(audience(&a), Audience::Left);
    drop((a, b));
    std::fs::remove_dir_all(dir).unwrap();
}

/// Браузер и старые версии о себе не сообщают: считаем отданное, но отмена
/// действует и на них.
#[test]
fn browser_is_cut_off_too() {
    let dir = temp("browser");
    let f = big(&dir, "a.bin", 60 * MB);
    let (mut a, link) = sender(vec![f], Channel::Lan);
    let (link, _net) = slow(&link, 6 * MB);
    let (host, tail) = link.strip_prefix("http://").unwrap().split_once('/').unwrap();
    let path = tail.split('#').next().unwrap();
    let ask = |what: &str| {
        let mut s = std::net::TcpStream::connect(host).unwrap();
        s.write_all(format!("GET /{path}{what} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
        s
    };
    let mut s = ask("/f/0");
    let (mut have, mut buf, mut gap) = (0usize, [0; 65536], 0f64);
    while have < 12 * MB {
        have += s.read(&mut buf).unwrap();
        if have > MB {
            gap = gap.max(sent(&a).unwrap() - have as f64 * 100.0 / (60 * MB) as f64);
        }
    }
    println!("браузер: отправитель впереди не больше чем на {gap:.1}% ({:.1} МБ)", gap * 0.6);
    let mut idle = std::net::TcpStream::connect(host).unwrap();
    a.stop();
    let t = Instant::now();
    while let Ok(n @ 1..) = s.read(&mut buf) {
        have += n;
    }
    println!("браузер: соединение закрыто через {} мс, получено {} МБ", t.elapsed().as_millis(), have / MB);
    assert!(have < 40 * MB && t.elapsed() < Duration::from_secs(5));
    idle.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    assert!(!matches!(idle.read(&mut buf), Ok(1..)));
    drop(a);
    std::fs::remove_dir_all(dir).unwrap();
}
