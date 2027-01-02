//! Проверка экранов без окна: интерфейс рисуется вне экрана, кнопки нажимаются по подписям.
//! Картинки сохраняются, если задана переменная BITRIX_SHOTS.

use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

use bitrix::{
    engine::{NatCheck, Recv, Send},
    firewall::Access,
    nat::{NatKind, Report},
    share::Audience,
};
use eframe::egui::{self, OutputCommand, vec2};
use egui_kittest::{Harness, kittest::Queryable};

use super::{App, Tab};
use crate::{
    scan,
    ui::{H, W},
};

/// Программный рендерер Windows (d3d10warp) падает, если рисовать из нескольких потоков сразу.
fn alone() -> std::sync::MutexGuard<'static, ()> {
    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    ONE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Свой список контактов для каждого окна.
pub fn book() -> PathBuf {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let path = tempdir("book").join(format!("contacts-{n}.bin"));
    *BOOK.lock().unwrap() = path.clone();
    path
}

/// Список последнего открытого окна.
static BOOK: std::sync::Mutex<PathBuf> = std::sync::Mutex::new(PathBuf::new());

fn write(h: &mut Harness<'_, App>, field: &'static str, what: &str) {
    h.ctx.memory_mut(|m| m.request_focus(egui::Id::unique(field)));
    h.step();
    h.key_press_modifiers(egui::Modifiers::COMMAND, egui::Key::A);
    h.step();
    h.event(egui::Event::Text(what.into()));
    settle(h);
}

fn open(files: Vec<PathBuf>) -> Harness<'static, App> {
    Harness::builder().with_size(vec2(W, H)).with_pixels_per_point(2.0).wgpu().build_eframe(move |cc| {
        let mut app = App::new(cc, files).unwrap();
        app.cfg = Default::default();
        app.ngrok = String::new();
        app.ngrok_saved = String::new();
        app
    })
}

fn shot(h: &mut Harness<'_, App>, name: &str) -> image::RgbaImage {
    let img = h.render().unwrap();
    if let Some(d) = std::env::var_os("BITRIX_SHOTS") {
        std::fs::create_dir_all(&d).unwrap();
        img.save(PathBuf::from(d).join(format!("{name}.png"))).unwrap();
    }
    img
}

/// Даёт анимациям закончиться.
fn settle(h: &mut Harness<'_, App>) {
    for _ in 0..4 {
        h.step();
    }
}

fn until(h: &mut Harness<'_, App>, what: &str, secs: u64, ok: impl Fn(&App) -> bool) {
    let end = Instant::now() + Duration::from_secs(secs);
    loop {
        h.step();
        if ok(h.state()) {
            return;
        }
        assert!(Instant::now() < end, "не дождались: {what}");
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn read_qr(img: image::RgbaImage) -> Option<String> {
    scan::decode(&image::DynamicImage::from(img).to_luma8())
}

#[test]
fn send_and_receive_by_hand() {
    let _one = alone();
    let dir = tempdir("flow");
    let (a, b) = (dir.join("Отпуск, день 1.mp4"), dir.join("Договор аренды квартиры, подписанный.pdf"));
    std::fs::File::create(&a).unwrap().set_len(600_000_000).unwrap();
    std::fs::write(&b, vec![7u8; 2_400_000]).unwrap();

    let mut tx = open(vec![a, b]);
    until(&mut tx, "список файлов", 5, |s| s.items.len() == 2);
    settle(&mut tx);
    shot(&mut tx, "02-files");
    tx.get_by_label("Сеть").click();
    settle(&mut tx);
    tx.get_by_label("Создать ссылку").click();
    // Внутри этих файлов нули: очистить их нельзя, и приложение обязано спросить.
    until(&mut tx, "вопрос про метаданные", 20, |s| matches!(&s.engine.view().send, Send::Unclean(l) if l.len() == 2));
    settle(&mut tx);
    shot(&mut tx, "17-unclean");
    tx.get_by_label("Отправить так").click();
    until(&mut tx, "ссылка", 20, |s| matches!(s.engine.view().send, Send::Live(_)));
    settle(&mut tx);
    let (link, pin) = match &tx.state().engine.view().send {
        Send::Live(l) => (l.link.clone(), l.share.pin.clone().unwrap()),
        _ => unreachable!(),
    };
    assert_eq!(read_qr(shot(&mut tx, "03-share")).as_deref(), Some(link.as_str()), "QR не читается с экрана");
    tx.get_by_label("Скопировать ссылку").click();
    tx.step();
    let copied =
        tx.output().platform_output.commands.iter().any(|c| matches!(c, OutputCommand::CopyText(t) if *t == link));
    assert!(copied, "ссылка не попала в буфер обмена");
    settle(&mut tx);

    let mut rx = open(vec![]);
    let dest = dir.join("получено");
    rx.state_mut().cfg.downloads = dest.clone();
    rx.get_by_label("Получить").click();
    settle(&mut rx);
    shot(&mut rx, "05-receive");
    let near = link.replace("http://", "bitrix://near/").split("/s/").next().unwrap().to_owned();
    until(&mut rx, "устройство рядом", 15, |s| s.engine.view().nearby.iter().any(|n| n.link == near));
    let name = rx.state().engine.view().nearby.iter().find(|n| n.link == near).unwrap().name.clone();
    // Оставляем в списке только своего, чтобы карточка не сменилась под курсором.
    rx.state().engine.view().nearby.retain(|n| n.link == near);
    settle(&mut rx);
    shot(&mut rx, "05b-nearby");
    rx.get_by_label(&name).click();
    until(&mut rx, "запрос PIN", 10, |s| matches!(s.engine.view().recv, Recv::Pin { busy: false, .. }));
    settle(&mut rx);
    shot(&mut rx, "06-pin");
    let wrong = if pin == "111111" { "2" } else { "1" };
    for _ in 0..6 {
        rx.get_by_label(wrong).click();
        rx.step();
    }
    until(&mut rx, "отказ", 10, |s| matches!(s.engine.view().recv, Recv::Pin { error: Some(_), busy: false, .. }));
    settle(&mut rx);
    shot(&mut rx, "06b-pin-wrong");
    for c in pin.chars() {
        rx.get_by_label(&c.to_string()).click();
        rx.step();
    }
    until(&mut rx, "список файлов у получателя", 10, |s| {
        matches!(s.engine.view().recv, Recv::Offer { .. })
    });
    settle(&mut rx);
    shot(&mut rx, "07-incoming");
    rx.get_by_label("Скачать").click();
    until(&mut rx, "ход загрузки", 20, |s| match &s.engine.view().recv {
        Recv::Loading { progress, .. } => progress.done.load(std::sync::atomic::Ordering::Relaxed) > 60_000_000,
        Recv::Done { .. } => true,
        _ => false,
    });
    shot(&mut rx, "08-loading");
    tx.step();
    shot(&mut tx, "04-sending");
    until(&mut rx, "конец загрузки", 40, |s| matches!(s.engine.view().recv, Recv::Done { .. }));
    settle(&mut rx);
    shot(&mut rx, "09-done");
    settle(&mut tx);
    shot(&mut tx, "04b-sent");
    assert_eq!(std::fs::metadata(dest.join("Отпуск, день 1.mp4")).unwrap().len(), 600_000_000);
    assert_eq!(std::fs::read(dest.join("Договор аренды квартиры, подписанный.pdf")).unwrap(), vec![7u8; 2_400_000]);
    drop((tx, rx));
    let _ = std::fs::remove_dir_all(dir);
}

/// Экраны, до которых трудно дойти руками, и самые длинные надписи.
#[test]
fn other_screens() {
    let _one = alone();
    let mut h = open(vec![]);
    settle(&mut h);
    shot(&mut h, "01-main");

    let handle = h.state().engine.handle();
    handle.lock().unwrap().send = Send::Starting("Публикуем onion-сервис".into());
    settle(&mut h);
    shot(&mut h, "11-starting");
    handle.lock().unwrap().send = Send::Failed(
        "Ngrok не обслуживает ваш IP-адрес из-за санкций США. Токен ни при чём. Выберите P2P или Tor".into(),
    );
    settle(&mut h);
    shot(&mut h, "12-failed");
    handle.lock().unwrap().send = Send::Idle;
    settle(&mut h);

    // В Torrent PIN-код длиннее: двенадцать цифр в одну строку.
    handle.lock().unwrap().recv = Recv::Pin { error: None, busy: false, digits: 12 };
    h.get_by_label("Получить").click();
    settle(&mut h);
    for c in "1234567".chars() {
        h.get_by_label(&c.to_string()).click();
        h.step();
    }
    settle(&mut h);
    assert_eq!(h.state().pin, "1234567", "код ушёл раньше времени");
    shot(&mut h, "06c-pin-long");
    h.state_mut().pin.clear();
    handle.lock().unwrap().recv = Recv::Idle;
    h.get_by_label("Отправить").click();
    settle(&mut h);

    h.get_by_label("Ngrok").click();
    h.state_mut().items.push(super::Item {
        path: "a".into(),
        name: "Фотографии с моря".into(),
        size: 5 << 30,
        files: 1312,
    });
    settle(&mut h);
    shot(&mut h, "13-folder");
    h.get_by_label("Создать ссылку").click();
    settle(&mut h);
    assert!(h.state().tab == Tab::Settings, "без токена Ngrok должны открыться настройки");
    shot(&mut h, "14-need-token");

    h.state_mut().notice = None;
    handle.lock().unwrap().nat = NatCheck::Ready(Report {
        external: Some("203.0.113.24:51820".parse().unwrap()),
        kind: NatKind::Symmetric,
        upnp: true,
        natpmp: true,
        ipv6: true,
        meet: true,
        reached: true,
    });
    settle(&mut h);
    shot(&mut h, "10-settings");
    h.state_mut().jump = true;
    settle(&mut h);
    settle(&mut h);
    shot(&mut h, "10b-settings-end");
    // Колесо мыши возвращает наверх.
    h.hover_at(egui::pos2(W / 2.0, H / 2.0));
    let wheel = |h: &mut Harness<'_, App>, times: usize, dy: f32| {
        for _ in 0..times {
            h.event(egui::Event::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: vec2(0.0, dy),
                phase: egui::TouchPhase::Move,
                source: egui::MouseWheelSource::Unknown,
                modifiers: Default::default(),
            });
            settle(h);
        }
    };
    wheel(&mut h, 12, 200.0);
    shot(&mut h, "16-privacy");
    wheel(&mut h, 3, -100.0);
    assert_eq!(h.state().cfg.firewall, Access::Transfer, "по умолчанию открыт только на время передачи");
    for (name, access) in [("Постоянно", Access::Always), ("Отключить", Access::Off), ("При передаче", Access::Transfer)] {
        h.get_by_label(name).click();
        settle(&mut h);
        settle(&mut h);
        assert_eq!(h.state().cfg.firewall, access);
        shot(&mut h, &format!("17-firewall-{access:?}"));
    }
    for (name, picked) in [("Стандартный", false), ("Быстрый", true)] {
        h.get_by_label(name).click();
        settle(&mut h);
        assert_eq!(h.state().cfg.nat.fast, picked);
    }
    h.get_by_label("Все сразу").click();
    settle(&mut h);
    assert!(h.state().cfg.batch);
    settle(&mut h);
    shot(&mut h, "16c-transfer");
    h.get_by_label("По одному").click();
    settle(&mut h);
    assert!(!h.state().cfg.batch);
    wheel(&mut h, 12, 200.0);
    h.get_by_label("Скрывать IP").click();
    settle(&mut h);
    assert!(h.state().cfg.privacy.hide_ip && h.state().channel == super::Channel::Tor);
    shot(&mut h, "16b-hidden");
    h.get_by_label("Настройки").click();
    settle(&mut h);
    assert!(h.state().tab == Tab::Send, "вторая кнопка настроек возвращает назад");
    h.get_by_label("P2P").click();
    settle(&mut h);
    assert!(h.state().channel == super::Channel::Tor, "при скрытом IP другой канал не выбирается");
    shot(&mut h, "18-main-hidden");
    h.state_mut().notice = None;
    settle(&mut h);
    shot(&mut h, "18b-main-hidden");
}

/// Что видят обе стороны, когда передача прерывается.
#[test]
fn interrupted_screens() {
    let _one = alone();
    let dir = tempdir("broken");
    let f = dir.join("Отпуск, день 1.mp4");
    std::fs::write(&f, vec![7u8; 3_000_000]).unwrap();
    let mut h = open(vec![f]);
    h.state_mut().cfg.pin = false;
    h.state_mut().cfg.privacy.clean = false;
    until(&mut h, "файл", 5, |s| s.items.len() == 1);
    settle(&mut h);
    h.get_by_label("Сеть").click();
    settle(&mut h);
    h.get_by_label("Создать ссылку").click();
    until(&mut h, "ссылка", 20, |s| matches!(s.engine.view().send, Send::Live(_)));
    let (link, share) = match &h.state().engine.view().send {
        Send::Live(l) => (l.link.clone(), l.share.clone()),
        _ => unreachable!(),
    };
    let mut b = bitrix::engine::Engine::new(|| {}).unwrap();
    b.connect(&link, Default::default(), false);
    until(&mut h, "гость", 10, |_| share.audience() == Audience::Looking);
    settle(&mut h);

    shot(&mut h, "19-looking");
    b.cancel();
    until(&mut h, "отмена", 10, |_| share.audience() == Audience::Left);
    settle(&mut h);

    shot(&mut h, "20-left");
    share.observe("a", 1_000_000, 3_000_000, true);
    share.observe("b", 2_000_000, 3_000_000, true);
    settle(&mut h);
    shot(&mut h, "21-two");
    std::thread::sleep(Duration::from_millis(5100));
    settle(&mut h);
    shot(&mut h, "22-quiet");

    let mut rx = open(vec![]);
    rx.get_by_label("Получить").click();
    settle(&mut rx);
    let handle = rx.state().engine.handle();
    let progress = std::sync::Arc::new(bitrix::client::Progress::default());
    progress.total.store(3_000_000, std::sync::atomic::Ordering::Relaxed);
    progress.done.store(2_280_000, std::sync::atomic::Ordering::Relaxed);
    progress.note(bitrix::client::Note::Reconnecting);
    handle.lock().unwrap().recv = Recv::Loading { manifest: share.manifest(), progress };
    settle(&mut rx);
    shot(&mut rx, "23-reconnecting");
    if let Recv::Loading { progress, .. } = &handle.lock().unwrap().recv {
        progress.batch.store(true, std::sync::atomic::Ordering::Relaxed);
        progress.note(bitrix::client::Note::Checking);
    }
    settle(&mut rx);
    shot(&mut rx, "23b-batch");
    handle.lock().unwrap().recv = Recv::Connecting("Путь найден, соединяемся".into());
    settle(&mut rx);
    shot(&mut rx, "25-path");
    handle.lock().unwrap().recv = Recv::Failed(
        "Отправитель не ответил. Проверьте, что раздача открыта и у обоих свежая версия, или выберите Tor".into(),
    );
    settle(&mut rx);
    shot(&mut rx, "26-silent");
    handle.lock().unwrap().recv = Recv::Failed("Отправитель остановил раздачу".into());
    settle(&mut rx);
    shot(&mut rx, "24-stopped");
    drop((h, rx, b));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn share_without_pin() {
    let _one = alone();
    let dir = tempdir("nopin");
    let f = dir.join("заметка.txt");
    std::fs::write(&f, "привет").unwrap();
    let mut h = open(vec![f]);
    h.state_mut().cfg.pin = false;
    until(&mut h, "файл", 5, |s| s.items.len() == 1);
    settle(&mut h);
    h.get_by_label("Сеть").click();
    settle(&mut h);
    h.get_by_label("Создать ссылку").click();
    until(&mut h, "ссылка", 20, |s| matches!(&s.engine.view().send, Send::Live(l) if l.share.pin.is_none()));
    settle(&mut h);
    shot(&mut h, "15-no-pin");
    drop(h);
    let _ = std::fs::remove_dir_all(dir);
}

/// Мозаика белеет сверху вниз, а цифры на белых плитках становятся тёмными.
#[test]
fn mosaic() {
    let _one = alone();
    let mut last = 0.0;
    for percent in [0, 3, 18, 42, 46, 50, 54, 57, 81, 99, 100] {
        let mut fresh = true;
        let mut h = Harness::builder().with_size(vec2(W, H)).with_pixels_per_point(2.0).wgpu().build_ui(move |u| {
            if std::mem::take(&mut fresh) {
                crate::ui::fonts(u.ctx());
                return u.ctx().request_repaint();
            }
            u.painter().rect_filled(u.max_rect(), 0.0, crate::ui::BG);
            crate::ui::progress(u, percent as f32 / 100.0);
        });
        h.run();
        let img = h.render().unwrap();
        if let Some(d) = std::env::var_os("BITRIX_SHOTS") {
            std::fs::create_dir_all(&d).unwrap();
            img.save(PathBuf::from(d).join(format!("30-mosaic-{percent:03}.png"))).unwrap();
        }
        let sq = crate::ui::square();
        // Доля белого в полосе квадрата, левее и правее цифр.
        let white = |from: f32, to: f32| {
            let (mut lit, mut all) = (0, 0);
            for y in ((sq.top() + sq.height() * from) * 2.0) as u32..((sq.top() + sq.height() * to) * 2.0) as u32 {
                for x in (sq.left() as u32 * 2 + 8)..(sq.left() as u32 * 2 + 100) {
                    all += 1;
                    lit += (img.get_pixel(x, y).0[0] > 200) as u32;
                }
            }
            lit as f32 / all as f32
        };
        let now = white(0.0, 1.0);
        assert!(now >= last, "{percent}%: белого стало меньше");
        last = now;
        match percent {
            0 => assert_eq!(now, 0.0),
            100 => assert!(now > 0.7),
            50 => assert!(white(0.0, 0.3) > 0.7 && white(0.7, 1.0) == 0.0, "заливка не сверху вниз"),
            _ => {}
        }
    }
}

/// Generate a fresh v1 QR fixture without creating a live onion service.
fn test_invite() -> String {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use rand::RngCore;

    let mut payload = [0u8; 49];
    payload[0] = 1;
    rand::rng().fill_bytes(&mut payload[1..]);
    let link = format!("bitrix://contact/{}", URL_SAFE_NO_PAD.encode(payload));
    bitrix::meet::Invite::parse(&link).expect("invalid test invitation");
    link
}

fn contact(n: u8, extra: &str) -> bitrix::contacts::Contact {
    let root: Vec<u8> = (0..32).map(|i| i * 7 + n * 31).collect();
    serde_json::from_str(&format!(r#"{{"id":"c{n}","root":{root:?},"host":true{extra}}}"#)).unwrap()
}

/// Весь путь по контактам: пароль, список, карточка, отправка и приём.
#[test]
fn contacts() {
    use bitrix::{
        contacts::Vault,
        engine::Live,
        people::{Book, Meet},
    };
    let _one = alone();
    let dir = tempdir("friends");
    let file = dir.join("Договор.pdf");
    std::fs::write(&file, vec![7u8; 2_400_000]).unwrap();
    let mut h = open(vec![file]);
    let path = BOOK.lock().unwrap().clone();
    until(&mut h, "файл", 5, |s| s.items.len() == 1);
    h.get_by_label("Контакты").click();
    settle(&mut h);
    write(&mut h, "new-password", "коротко");
    write(&mut h, "same-password", "другое");
    h.get_by_label("Создать").click();
    settle(&mut h);
    shot(&mut h, "40-new-password");
    assert!(h.state().engine.view().people.book == Book::Absent && !path.exists(), "приняли слабый пароль");
    write(&mut h, "new-password", "верный пароль");
    write(&mut h, "same-password", "верный пароль");
    h.get_by_label("Создать").click();
    until(&mut h, "список", 20, |s| s.engine.view().people.book == Book::Open);
    settle(&mut h);
    shot(&mut h, "41-nobody");
    h.get_by_label("Закрыть контакты").click();
    settle(&mut h);

    {
        let (v, _) = Vault::open(&path, "верный пароль").unwrap().unwrap();
        let mut list = vec![
            contact(1, r#","name":"Маша","checked":true,"p2p":true"#),
            contact(2, r#","name":"Редакция, отдел расследований, дежурный","checked":true"#),
            contact(3, ""),
        ];
        list.extend((4..12).map(|n| contact(n, r#","name":"Источник","checked":true"#)));
        v.save(&list).unwrap();
    }
    write(&mut h, "password", "неверный пароль");
    h.get_by_label("Открыть").click();
    until(&mut h, "отказ", 20, |s| {
        matches!(&s.engine.view().people.book, Book::Locked { error: Some(_), busy: false })
    });
    settle(&mut h);
    shot(&mut h, "42-locked");
    h.get_by_label("Забыли пароль").click();
    settle(&mut h);
    shot(&mut h, "42b-wipe");
    h.get_by_label("Оставить").click();
    settle(&mut h);
    write(&mut h, "password", "верный пароль");
    h.get_by_label("Открыть").click();
    until(&mut h, "список", 20, |s| s.engine.view().people.book == Book::Open);
    // Дальше сеть не нужна.
    h.state_mut().engine.stop_looking();
    h.state().engine.view().people.trouble = None;
    let ring = |h: &Harness<'_, App>, n: usize| h.state().engine.view().people.list[n].offer = Some("x".into());
    ring(&h, 1);
    settle(&mut h);
    shot(&mut h, "43-list");

    h.get_by_label("Без имени").click();
    settle(&mut h);
    shot(&mut h, "44-unchecked");
    h.get_by_label("Совпали").click();
    settle(&mut h);
    write(&mut h, "person-name", "Новый друг");
    h.get_by_label("P2P с контактом").click();
    settle(&mut h);
    shot(&mut h, "45-card");
    h.get_by_label("Отправить файлы").click();
    settle(&mut h);
    settle(&mut h);
    {
        let v = h.state().engine.view();
        let c = &v.people.list[2].contact;
        assert!(c.checked && c.p2p && c.name == "Новый друг", "{} {} {}", c.checked, c.p2p, c.name);
    }
    assert!(h.state().tab == Tab::Send && h.state().to.as_deref() == Some("c3"));
    shot(&mut h, "46-send-to");
    let files = bitrix::share::collect(&[dir.join("Договор.pdf")]).unwrap();
    let c = h.state().engine.view().people.list[2].contact.clone();
    let share = bitrix::share::Share::new(files, None, false);
    h.state().engine.view().send = Send::Live(Live {
        channel: super::Channel::P2p,
        link: String::new(),
        note: "Tor и P2P".into(),
        share: share.clone(),
        to: Some(c),
    });
    settle(&mut h);
    shot(&mut h, "47-waiting-contact");
    h.state().engine.view().send = Send::Idle;
    settle(&mut h);
    h.get_by_label("Отправить по ссылке").click();
    settle(&mut h);
    h.get_by_label("Создать ссылку");

    h.get_by_label("Получить").click();
    settle(&mut h);
    shot(&mut h, "48-receive-call");
    h.get_by_label("Контакты").click();
    settle(&mut h);
    let invite = test_invite();
    h.state().engine.view().people.meet = Meet::Invite(invite.clone());
    settle(&mut h);
    assert_eq!(read_qr(shot(&mut h, "49-invite")).as_deref(), Some(invite.as_str()), "приглашение не читается с экрана");
    h.get_by_label("Отменить").click();
    settle(&mut h);
    assert_eq!(h.state().engine.view().people.meet, Meet::Idle);

    // Приглашение вставляют туда же, куда и обычную ссылку.
    h.get_by_label("Получить").click();
    settle(&mut h);
    write(&mut h, "link", &invite[..invite.len() - 4]);
    h.get_by_label("Подключиться").click();
    settle(&mut h);
    settle(&mut h);
    assert!(h.state().tab == Tab::People);
    assert!(matches!(h.state().engine.view().people.meet, Meet::Failed(_)));
    h.get_by_label("Назад").click();
    settle(&mut h);

    h.get_by_label("Маша").click();
    settle(&mut h);
    h.get_by_label("Удалить").click();
    settle(&mut h);
    assert_eq!(h.state().engine.view().people.list.len(), 11, "удалили с первого нажатия");
    h.get_by_label("Точно удалить").click();
    settle(&mut h);
    assert_eq!(h.state().engine.view().people.list.len(), 10);
    h.state().engine.view().people.trouble = Some("Tor не отвечает. Возможно, он заблокирован в этой сети".into());
    settle(&mut h);
    shot(&mut h, "50-trouble");
    h.get_by_label("Закрыть контакты").click();
    settle(&mut h);
    let (_v, list) = Vault::open(&path, "верный пароль").unwrap().unwrap();
    assert!(list.len() == 10 && list[1].name == "Новый друг" && list[1].p2p);
    drop((h, _v));
    let _ = std::fs::remove_dir_all(dir);
}

/// Самые длинные ссылки тоже должны считываться.
#[test]
fn dense_codes_are_readable() {
    let _one = alone();
    let tor = format!("http://{}.onion/s/{}", "a2b7".repeat(14), "Zx81_kQ-Zx81_kQ-Zx81_k");
    let magnet = format!(
        "magnet:?xt=urn:btih:{}&dn=Bitrix&tr={}",
        "0123456789abcdef0123456789abcdef01234567", "udp%3A%2F%2Ftracker.example%3A1337%2Fannounce"
    );
    let invite = test_invite();
    for link in [tor, magnet, invite] {
        for scale in [1.0, 1.25, 1.5, 2.0] {
            let l = link.clone();
            let mut h =
                Harness::builder().with_size(vec2(W, H)).with_pixels_per_point(scale).wgpu().build_ui(move |u| {
                    u.painter().rect_filled(u.max_rect(), 0.0, crate::ui::BG);
                    crate::ui::Qr::new(&l).unwrap().paint(u.painter(), crate::ui::square());
                });
            h.step();
            let img = h.render().unwrap();
            assert_eq!(read_qr(img).as_deref(), Some(link.as_str()), "масштаб {scale}");
        }
    }
}

fn tempdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bitrix-ui-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn language_switch() {
    use bitrix::i18n::{LANGUAGES, Language, t};
    let _one = alone();
    let mut h = open(vec![]);
    settle(&mut h);
    for lang in LANGUAGES {
        h.get_by_label(t("Настройки")).click();
        settle(&mut h);
        h.get_by_label(t("Язык")).click();
        settle(&mut h);
        h.event(egui::Event::PointerGone);
        settle(&mut h);
        if lang == Language::En {
            shot(&mut h, "language-menu");
            h.key_press(egui::Key::ArrowDown);
            settle(&mut h);
            h.key_press(egui::Key::Enter);
        } else {
            h.get_by_label(lang.name()).click();
        }
        settle(&mut h);
        h.event(egui::Event::PointerGone);
        settle(&mut h);
        assert_eq!(h.state().cfg.language, lang);
        let _ = h.get_by_label(lang.translate("Скрывать IP"));
        shot(&mut h, &format!("{}-settings", lang.code()));
        let (html, _) = bitrix::web::pin("demo", None);
        assert!(html.contains(&format!("lang=\"{}\"", lang.code())));
        assert!(html.contains(lang.translate("Введите PIN-код")));
        h.get_by_label(t("Настройки")).click();
        settle(&mut h);
        let _ = h.get_by_label(lang.translate("Создать ссылку"));
        h.state_mut().notice = Some(t("Настройки сбросились, IP скрывается").into());
        h.event(egui::Event::PointerGone);
        settle(&mut h);
        shot(&mut h, &format!("{}-send", lang.code()));
        h.get_by_label(t("Получить")).click();
        settle(&mut h);
        h.event(egui::Event::PointerGone);
        settle(&mut h);
        shot(&mut h, &format!("{}-receive", lang.code()));
        h.get_by_label(t("Отправить")).click();
        settle(&mut h);
    }
    Language::Ru.activate();
}
