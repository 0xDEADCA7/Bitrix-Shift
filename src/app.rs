//! Экраны приложения.

use std::{
    path::PathBuf,
    sync::{Arc, atomic::Ordering, mpsc},
    time::{Duration, Instant},
};

use bitrix::i18n::t;
use bitrix::{
    client::Note,
    config::{self, Config},
    engine::{Channel, Engine, Job, Live, Meter, NatCheck, Recv, Send, View},
    firewall::{self, Access},
    human,
    meet::Invite,
    nat::NatKind,
    people::Person,
    plural_files,
    share::{Audience, collect, random_pin},
    torrent,
};
use eframe::egui::{
    self, Align2, CornerRadius, Id, Key, Rect, Sense, Ui, ViewportCommand,
    epaint::RectShape,
    pos2, vec2,
};

use crate::{
    scan::{self, Camera},
    ui::{self, BAD, BG, FULL, H, Icon, Kind, MUTED, Qr, RAISED, SURFACE, TEXT, W, X, rect, square, text},
};

#[path = "friends.rs"]
mod friends;
use friends::Change;

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Send,
    Receive,
    People,
    Settings,
}

struct Item {
    path: PathBuf,
    name: String,
    size: u64,
    files: usize,
}

/// Ответы фоновых потоков: диалоги и разбор папок не держат окно.
enum Reply {
    Added(Result<Vec<Item>, String>),
    Folder(PathBuf),
    Link(Result<String, String>),
}

/// Что сделать после отрисовки, когда снимок состояния уже отпущен.
enum Act {
    Share,
    /// Отправить и те файлы, которые не удалось очистить.
    ShareDirty,
    Stop,
    Connect,
    Unlock(String),
    Download,
    CancelReceive,
    CheckNat,
    GoDark,
    OpenBook(String),
    CloseBook,
    EraseBook,
    Invite,
    Join(String),
    EndMeet,
    Edit(String, Change),
    /// Принять то, что передаёт контакт.
    Call(String),
}

pub struct App {
    engine: Engine,
    cfg: Config,
    tab: Tab,
    /// Куда вернуться из настроек.
    back: Tab,
    /// Прокрутить настройки к токену Ngrok.
    jump: bool,
    items: Vec<Item>,
    adding: bool,
    channel: Channel,
    link: String,
    friends: friends::Screen,
    /// Кому отправляем. Пусто — любому, у кого будет ссылка.
    to: Option<String>,
    /// От кого получаем: понадобится, если придётся повторить.
    from: Option<String>,
    /// Сколько контактов сейчас что-то передают.
    ringing: usize,
    /// Открыли контакты: пора проверить, не зовёт ли кто.
    engine_hurry: bool,
    pin: String,
    pin_shown_error: bool,
    ngrok: String,
    ngrok_saved: String,
    notice: Option<String>,
    /// Какое сообщение на экране и с какого времени.
    toast: Option<(String, Instant)>,
    qr: Option<Qr>,
    show_code: bool,
    copied: Option<Instant>,
    meter: Meter,
    camera: Option<Camera>,
    preview: Option<egui::TextureHandle>,
    tx: mpsc::Sender<Reply>,
    rx: mpsc::Receiver<Reply>,
}

const TILES: [(Channel, Icon, &str); 5] = [
    (Channel::P2p, Icon::P2p, "P2P"),
    (Channel::Lan, Icon::Lan, "Сеть"),
    (Channel::Torrent, Icon::Torrent, "Torrent"),
    (Channel::Tor, Icon::Tor, "Tor"),
    (Channel::Ngrok, Icon::Ngrok, "Ngrok"),
];

/// Ссылка открывает файлы, поэтому не оставляем её в журнале буфера и облаке.
fn copy(ctx: &egui::Context, link: &str) {
    #[cfg(all(windows, not(test)))]
    {
        use arboard::SetExtWindows;
        let set = arboard::Clipboard::new().and_then(|mut c| {
            c.set().exclude_from_monitoring().exclude_from_cloud().exclude_from_history().text(link)
        });
        if set.is_ok() {
            return;
        }
    }
    ctx.copy_text(link.to_owned());
}

/// Проверки окна нажимают те же переключатели, но настоящие настройки не трогают.
fn save(cfg: &Config) {
    if !cfg!(test) {
        cfg.save();
    }
}

fn eta(left: u64, speed: f64) -> String {
    if speed < 1.0 {
        return "…".into();
    }
    let s = (left as f64 / speed).ceil() as u64;
    match s {
        0..60 => format!("{s} {}", t("с")),
        60..3600 => format!("{} {}", s.div_ceil(60), t("мин")),
        _ => format!("{} {} {} {}", s / 3600, t("ч"), s % 3600 / 60, t("мин")),
    }
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, files: Vec<PathBuf>) -> anyhow::Result<Self> {
        // egui всегда просит у Windows системную тень для окна без рамки. Вместе с ней
        // под окном остаётся белый прямоугольник, который виден за скруглёнными углами.
        #[cfg(windows)]
        if let Some(w) = cc.winit_window() {
            winit::platform::windows::WindowExtWindows::set_undecorated_shadow(&**w, false);
        }
        ui::fonts(&cc.egui_ctx);
        cc.egui_ctx.set_theme(egui::Theme::Dark);
        cc.egui_ctx.all_styles_mut(|s| {
            s.visuals.selection.bg_fill = egui::Color32::from_gray(80);
            s.visuals.selection.stroke.color = TEXT;
            s.visuals.weak_text_alpha = 1.0;
            s.visuals.popup_shadow = egui::Shadow::NONE;
            s.visuals.window_fill = RAISED;
            s.visuals.window_stroke = egui::Stroke::NONE;
            s.visuals.menu_corner_radius = CornerRadius::same(10);
            s.interaction.tooltip_delay = 0.6;
        });
        let ctx = cc.egui_ctx.clone();
        let (tx, rx) = mpsc::channel();
        let ngrok = config::ngrok_token();
        #[cfg(not(test))]
        let engine = Engine::new(move || ctx.request_repaint())?;
        // Проверки не должны задеть настоящий список контактов.
        #[cfg(test)]
        let engine = Engine::with_book(move || ctx.request_repaint(), uitest::book())?;
        let cfg = if cfg!(test) { Config::default() } else { Config::load() };
        cfg.language.activate();
        let mut app = Self {
            engine,
            cfg,
            tab: Tab::Send,
            back: Tab::Send,
            jump: false,
            items: vec![],
            adding: false,
            channel: Channel::Tor,
            link: String::new(),
            friends: Default::default(),
            to: None,
            from: None,
            ringing: 0,
            engine_hurry: false,
            pin: String::new(),
            pin_shown_error: false,
            ngrok_saved: ngrok.clone(),
            ngrok,
            notice: None,
            toast: None,
            qr: None,
            show_code: false,
            copied: None,
            meter: Meter::default(),
            camera: None,
            preview: None,
            tx,
            rx,
        };
        if !cfg!(test) {
            firewall::start(app.cfg.firewall);
        }
        if app.cfg.broken {
            app.notice = Some(t("Настройки сбросились, IP скрывается").into());
        }
        if !files.is_empty() {
            app.add(&cc.egui_ctx, files);
        }
        Ok(app)
    }

    fn background(&self, ctx: &egui::Context, f: impl FnOnce() -> Option<Reply> + std::marker::Send + 'static) {
        let (tx, ctx) = (self.tx.clone(), ctx.clone());
        std::thread::spawn(move || {
            if let Some(r) = f() {
                let _ = tx.send(r);
                ctx.request_repaint();
            }
        });
    }

    fn add(&mut self, ctx: &egui::Context, paths: Vec<PathBuf>) {
        self.adding = true;
        self.background(ctx, move || {
            let list = paths
                .into_iter()
                .map(|path| {
                    let all = collect(std::slice::from_ref(&path)).map_err(|e| format!("{e:#}"))?;
                    Ok(Item {
                        name: path.file_name().unwrap_or_default().to_string_lossy().into_owned(),
                        size: all.iter().map(|f| f.size).sum(),
                        files: all.len(),
                        path,
                    })
                })
                .collect();
            Some(Reply::Added(list))
        });
    }

    fn pick(&self, ctx: &egui::Context) {
        let (tx, c) = (self.tx.clone(), ctx.clone());
        std::thread::spawn(move || {
            let Some(paths) = rfd::FileDialog::new().set_title(t("Файлы для отправки")).pick_files() else { return };
            let list = paths
                .into_iter()
                .map(|path| {
                    let size = std::fs::metadata(&path).map_err(|e| e.to_string())?.len();
                    let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
                    Ok(Item { path, name, size, files: 1 })
                })
                .collect();
            let _ = tx.send(Reply::Added(list));
            c.request_repaint();
        });
    }

    fn replies(&mut self) -> Option<Act> {
        let mut act = None;
        while let Ok(r) = self.rx.try_recv() {
            match r {
                Reply::Added(Ok(list)) => {
                    self.adding = false;
                    self.notice = None;
                    for i in list {
                        // Одинаковые имена у получателя неразличимы.
                        self.items.retain(|x| x.path != i.path);
                        let name = i.name.to_lowercase();
                        if self.items.iter().any(|x| x.name.to_lowercase() == name) {
                            self.notice = Some(t("Файл с именем «{}» уже есть").replace("{}", &i.name));
                            continue;
                        }
                        self.items.push(i);
                    }
                }
                Reply::Added(Err(e)) => {
                    self.adding = false;
                    self.notice = Some(e);
                }
                Reply::Folder(p) => {
                    self.cfg.downloads = p;
                    save(&self.cfg);
                }
                Reply::Link(Ok(l)) => {
                    self.link = l;
                    self.notice = None;
                    if Invite::is(&self.link) || bitrix::client::Link::parse(&self.link).is_ok() {
                        act = Some(Act::Connect);
                    }
                }
                Reply::Link(Err(e)) => self.notice = Some(e),
            }
        }
        act
    }

    // -------------------------------------------------------------- шапка

    fn header(&mut self, u: &Ui, v: &View) -> Option<Act> {
        let ctx = u.ctx().clone();
        let drag = u.interact(rect(0.0, 0.0, W, 56.0), Id::unique("drag"), Sense::drag());
        if drag.drag_started_by(egui::PointerButton::Primary) {
            ctx.send_viewport_cmd(ViewportCommand::StartDrag);
        }
        ui::mark(u.painter(), rect(X, 17.0, 22.0, 22.0));
        let mut act = None;
        let mut x = 66.0;
        for (tab, label) in [(Tab::Send, t("Отправить")), (Tab::Receive, t("Получить"))] {
            let on = self.tab == tab;
            let t = ctx.animate_bool_with_time(Id::unique(("tab", label)), on, 0.15);
            let r = text(label)
                .weight(500.0)
                .color(MUTED.lerp_to_gamma(TEXT, t))
                .at(u.painter(), pos2(x, 28.0), Align2::LEFT_CENTER);
            let resp = ui::hit(u, ("tab", label), r.expand2(vec2(8.0, 10.0)), label, true);
            ui::focus(u, &resp, 10);
            if resp.clicked() {
                self.tab = tab;
                self.notice = None;
                if tab == Tab::Receive && matches!(v.recv, Recv::Done { .. } | Recv::Failed(_)) {
                    act = Some(Act::CancelReceive);
                }
            }
            x = r.right() + 20.0;
        }
        let at = |i: f32| rect(W - 16.0 - 36.0 * (3.0 - i), 10.0, 36.0, 36.0);
        let ink = if self.tab == Tab::People { TEXT } else { MUTED };
        if ui::icon_button(u, at(-1.0), Icon::People, t("Контакты"), BG, ink) {
            // Из карточки — к списку, из списка — на прежний экран.
            if self.tab != Tab::People {
                self.back = if self.tab == Tab::Settings { self.back } else { self.tab };
                self.tab = Tab::People;
                self.engine_hurry = true;
            } else if self.friends.card.take().is_none() {
                self.tab = self.back;
            }
            self.notice = None;
        }
        if v.people.list.iter().any(Person::calls) {
            let dot = Rect::from_center_size(at(-1.0).center() + vec2(10.0, -9.0), vec2(9.0, 9.0));
            u.painter().rect_filled(dot.expand(2.0), CornerRadius::same(5), BG);
            u.painter().rect_filled(dot, CornerRadius::same(3), TEXT);
        }
        let ink = if self.tab == Tab::Settings { TEXT } else { MUTED };
        if ui::icon_button(u, at(0.0), Icon::Settings, t("Настройки"), BG, ink) {
            // Повторное нажатие возвращает на прежний экран.
            (self.tab, self.back) = match self.tab {
                Tab::Settings => (self.back, self.back),
                Tab::People => (Tab::Settings, self.back),
                t => (Tab::Settings, t),
            };
            self.notice = None;
        }
        if ui::icon_button(u, at(1.0), Icon::Minimize, t("Свернуть"), BG, MUTED) {
            ctx.send_viewport_cmd(ViewportCommand::Minimized(true));
        }
        if ui::icon_button(u, at(2.0), Icon::Close, t("Закрыть"), BG, MUTED) {
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
        act
    }

    // ----------------------------------------------------------- отправка

    fn send(&mut self, u: &mut Ui, v: &View) -> Option<Act> {
        match &v.send {
            Send::Idle => self.compose(u, v),
            Send::Starting(label) => {
                ui::waiting(u, t(label));
                ui::button(u, rect(X, 612.0, FULL, 56.0), t("Отменить"), Kind::Alt).then_some(Act::Stop)
            }
            Send::Failed(m) => {
                ui::failed(u, t("Не получилось"), t(m));
                let half = (FULL - 12.0) / 2.0;
                if ui::button(u, rect(X, 612.0, half, 56.0), t("Назад"), Kind::Alt) {
                    return Some(Act::Stop);
                }
                ui::button(u, rect(X + half + 12.0, 612.0, half, 56.0), t("Повторить"), Kind::Main).then_some(Act::Share)
            }
            Send::Unclean(list) => {
                let p = u.painter().clone();
                p.rect_filled(square(), CornerRadius::same(36), SURFACE);
                text(t("Не очистились")).size(28.0).weight(600.0).at(&p, pos2(X + 28.0, 106.0), Align2::LEFT_CENTER);
                let n = t("{}, метаданные останутся внутри").replace("{}", &plural_files(list.len()));
                text(&n).color(MUTED).width(FULL - 56.0).at(&p, pos2(X + 28.0, 138.0), Align2::LEFT_CENTER);
                let area = rect(X + 28.0, 168.0, FULL - 56.0, 264.0);
                let mut child = u.new_child(egui::UiBuilder::new().max_rect(area));
                child.spacing_mut().item_spacing = vec2(0.0, 0.0);
                egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(&mut child, 66.0, list.len(), |u, range| {
                    for (name, why) in &list[range] {
                        let (r, _) = u.allocate_exact_size(vec2(area.width(), 66.0), Sense::hover());
                        let p = u.painter().clone();
                        let leaf = name.rsplit('/').next().unwrap_or(name);
                        text(leaf).weight(500.0).width(r.width()).at(&p, r.left_top() + vec2(0.0, 2.0), Align2::LEFT_TOP);
                        text(t(why)).size(14.0).color(MUTED).width(r.width()).rows(2).at(&p, r.left_top() + vec2(0.0, 22.0), Align2::LEFT_TOP);
                    }
                });
                text(t("Уберите эти файлы или отправьте их как есть"))
                    .color(MUTED)
                    .width(FULL - 8.0)
                    .rows(2)
                    .at(&p, pos2(X + 4.0, 486.0), Align2::LEFT_CENTER);
                let half = (FULL - 12.0) / 2.0;
                if ui::button(u, rect(X, 612.0, half, 56.0), t("Отправить так"), Kind::Alt) {
                    return Some(Act::ShareDirty);
                }
                ui::button(u, rect(X + half + 12.0, 612.0, half, 56.0), t("Назад"), Kind::Main).then_some(Act::Stop)
            }
            Send::Live(l) => self.live(u, l),
        }
    }

    fn compose(&mut self, u: &mut Ui, v: &View) -> Option<Act> {
        let ctx = u.ctx().clone();
        let sq = square();
        let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());
        let hover_progress = ctx.animate_bool_with_time(Id::unique("drop"), hovering, 0.15);
        let p = u.painter().clone();
        if self.items.is_empty() || hovering {
            let resp = ui::hit(u, "drop", sq, t("Выбрать файлы"), true);
            let glow = ctx.animate_bool_with_time(Id::unique("glow"), resp.hovered(), 0.15);
            p.rect_filled(sq, CornerRadius::same(36), SURFACE.lerp_to_gamma(RAISED, glow * 0.4).lerp_to_gamma(TEXT, hover_progress));
            ui::focus(u, &resp, 36);
            let c = sq.center() - vec2(0.0, 28.0);
            let side = 104.0 + 12.0 * hover_progress;
            p.rect_filled(
                Rect::from_center_size(c, vec2(side, side)),
                CornerRadius::same(32),
                TEXT.lerp_to_gamma(BG, hover_progress),
            );
            ui::icon(&p, Icon::Plus, c, 40.0, BG.lerp_to_gamma(TEXT, hover_progress));
            let label = if hovering { t("Отпустите") } else if self.adding { t("Считаем") } else { t("Перетащите файлы") };
            text(label).size(22.0).weight(600.0).color(TEXT.lerp_to_gamma(BG, hover_progress)).at(
                &p,
                c + vec2(0.0, 94.0),
                Align2::CENTER_CENTER,
            );
            if resp.clicked() {
                self.pick(&ctx);
            }
        } else {
            p.rect_filled(sq, CornerRadius::same(36), SURFACE);
            let total: u64 = self.items.iter().map(|i| i.size).sum();
            let count: usize = self.items.iter().map(|i| i.files).sum();
            summary(&p, total, count);
            if ui::icon_button(u, rect(X + FULL - 76.0, 80.0, 52.0, 52.0), Icon::Plus, t("Добавить файлы"), RAISED, TEXT) {
                self.pick(&ctx);
            }
            let rows: Vec<_> = self.items.iter().map(|i| (i.name.clone(), i.size, i.files)).collect();
            if let Some(i) = file_list(u, &rows, true) {
                self.items.remove(i);
            }
        }
        let ready = !self.items.is_empty() && !self.adding;
        let kind = if ready { Kind::Main } else { Kind::Off };
        let to = self.to.as_ref().and_then(|id| v.people.get(id));
        if let Some(who) = to {
            let c = &who.contact;
            let r = rect(X, 460.0, FULL, 64.0);
            ui::row(u, r);
            friends::pattern(&p, Rect::from_min_size(r.min + vec2(16.0, 12.0), vec2(40.0, 40.0)), c, TEXT);
            friends::line(&p, r, c.title(), t("Получатель"), 250.0);
            if ui::icon_button(u, rect(r.right() - 52.0, r.top() + 12.0, 40.0, 40.0), Icon::Close, t("Отправить по ссылке"), RAISED, TEXT) {
                self.to = None;
            }
            let mut act = None;
            if let Some(on) = self.direct(u, rect(X, 536.0, FULL, 64.0), c) {
                act = Some(Act::Edit(c.id.clone(), Change::Direct(on)));
            }
            if ui::button(u, rect(X, 612.0, FULL, 56.0), t("Отправить"), kind) {
                act = Some(Act::Share);
            }
            self.toast(u);
            return act;
        }
        // Список заперли или контакт удалили.
        self.to = None;
        let hidden = self.cfg.privacy.hide_ip;
        for (i, (ch, ic, label)) in TILES.into_iter().enumerate() {
            let label = t(label);
            let r = rect(X + i as f32 * 80.0, 460.0, 72.0, 72.0);
            let resp = ui::hit(u, ("tile", label), r, label, true);
            let on = ctx.animate_bool_with_time(resp.id.with("on"), self.channel == ch, 0.15);
            ui::plate(u, &resp, 20, SURFACE.lerp_to_gamma(TEXT, on));
            let off = hidden && ch != Channel::Tor;
            let ink = if off { RAISED.lerp_to_gamma(MUTED, 0.3) } else { MUTED.lerp_to_gamma(BG, on) };
            ui::icon(&p, ic, r.center_top() + vec2(0.0, 25.0), 24.0, ink);
            text(label).size(12.0).weight(500.0).color(ink).at(&p, r.center_top() + vec2(0.0, 53.0), Align2::CENTER_CENTER);
            if resp.clicked() && off {
                self.notice = Some(t("Включено «Скрывать IP»").into());
            } else if resp.clicked() {
                self.channel = ch;
                self.notice = None;
            }
        }
        let r = rect(X, 544.0, FULL, 56.0);
        ui::row(u, r);
        text(t("PIN-код")).weight(500.0).at(&p, r.left_center() + vec2(20.0, 0.0), Align2::LEFT_CENTER);
        if ui::switch(u, r.right_center() - vec2(20.0, 0.0), &mut self.cfg.pin, t("Защита PIN-кодом")) {
            save(&self.cfg);
        }
        if ui::button(u, rect(X, 612.0, FULL, 56.0), t("Создать ссылку"), kind) {
            if self.channel == Channel::Ngrok && self.ngrok.trim().is_empty() {
                self.tab = Tab::Settings;
                self.back = Tab::Send;
                self.jump = true;
                self.notice = Some(t("Для Ngrok нужен токен").into());
                return None;
            }
            return Some(Act::Share);
        }
        self.toast(u);
        None
    }

    /// Короткое сообщение поверх квадрата. Гаснет само.
    fn toast(&mut self, u: &Ui) {
        let Some(n) = &self.notice else { return };
        let since = match &self.toast {
            Some((shown, t)) if shown == n => *t,
            _ => {
                let now = Instant::now();
                self.toast = Some((n.clone(), now));
                now
            }
        };
        let left = Duration::from_secs(5).saturating_sub(since.elapsed());
        if left.is_zero() {
            (self.notice, self.toast) = (None, None);
            return;
        }
        u.ctx().request_repaint_after(left);
        let r = rect(X + 16.0, 448.0 - 16.0 - 48.0, FULL - 32.0, 48.0);
        u.painter().rect_filled(r, CornerRadius::same(20), RAISED);
        text(t(n)).weight(500.0).color(BAD).width(r.width() - 32.0).at(u.painter(), r.center(), Align2::CENTER_CENTER);
    }

    fn live(&mut self, u: &mut Ui, l: &Live) -> Option<Act> {
        let ctx = u.ctx().clone();
        ctx.request_repaint_after(Duration::from_millis(200));
        let p = u.painter().clone();
        let half = (FULL - 12.0) / 2.0;
        let who = l.share.audience();
        let mut wait = t("Ждём получателя");
        match &who {
            Audience::Nobody => {}
            Audience::Looking => wait = t("Получатель выбирает"),
            Audience::Left => wait = t("Загрузка прервана"),
            Audience::Lost => wait = t("Получатель пропал"),
            Audience::Loading(f) => {
                self.meter.update(f.done);
                self.show_code = false;
                ui::progress(u, f.done as f32 / f.total.max(1) as f32);
                let first = if f.people > 1 {
                    (t("Получатели"), f.people.to_string())
                } else if let Some((ready, all)) = f.ready {
                    (t("Файлы"), format!("{ready} {} {all}", t("из")))
                } else {
                    (t("Файл"), f.file.rsplit('/').next().unwrap_or_default().to_owned())
                };
                let last = if f.quiet {
                    (t("Связь"), t("получатель молчит").to_owned())
                } else if f.done >= f.total {
                    (t("Осталось"), t("проверка").to_owned())
                } else {
                    (t("Осталось"), eta(f.total - f.done, self.meter.speed))
                };
                facts(&p, &[first, (t("Скорость"), format!("{}/{}", human(self.meter.speed as u64), t("с"))), last]);
                return ui::button(u, rect(X, 612.0, FULL, 56.0), t("Отменить"), Kind::Alt).then_some(Act::Stop);
            }
            Audience::Finished if !self.show_code => {
                ui::done(u, t("Файлы отправлены"));
                text(&format!("{}, {}", plural_files(l.share.files.len()), human(l.share.total())))
                    .weight(500.0)
                    .at(&p, pos2(X + 4.0, 530.0), Align2::LEFT_CENTER);
                if l.to.is_some() {
                    let done = ui::button(u, rect(X, 612.0, FULL, 56.0), t("Готово"), Kind::Main);
                    if done {
                        self.to = None;
                    }
                    return done.then_some(Act::Stop);
                }
                if ui::button(u, rect(X, 612.0, half, 56.0), t("Показать код"), Kind::Alt) {
                    self.show_code = true;
                }
                return ui::button(u, rect(X + half + 12.0, 612.0, half, 56.0), t("Готово"), Kind::Main)
                    .then_some(Act::Stop);
            }
            Audience::Finished => {}
        }
        if let Some(c) = &l.to {
            let sq = square();
            p.rect_filled(sq, CornerRadius::same(36), SURFACE);
            let at = Rect::from_center_size(sq.center() - vec2(0.0, 28.0), vec2(216.0, 216.0));
            friends::pattern(&p, at, c, TEXT);
            text(c.title()).size(22.0).weight(600.0).width(340.0).at(&p, pos2(sq.center().x, at.bottom() + 44.0), Align2::CENTER_CENTER);
            facts(&p, &[
                (t("Файлы"), format!("{}, {}", plural_files(l.share.files.len()), human(l.share.total()))),
                (t("Путь"), t(&l.note).to_owned()),
            ]);
            text(wait).weight(500.0).width(half).at(&p, pos2(X, 631.0), Align2::LEFT_CENTER);
            text(t("Bitrix нужен открытым")).size(14.0).color(MUTED).width(half).at(&p, pos2(X, 651.0), Align2::LEFT_CENTER);
            return ui::button(u, rect(X + half + 12.0, 612.0, half, 56.0), t("Остановить"), Kind::Alt).then_some(Act::Stop);
        }
        self.code_and_link(u, &l.link);
        match &l.share.pin {
            Some(pin) => ui::code_cells(&p, 528.0, pin, pin.len(), false),
            None => {
                text(t("Без PIN-кода. Файлы откроет любой, у кого есть ссылка"))
                    .color(MUTED)
                    .width(FULL - 8.0)
                    .rows(2)
                    .at(&p, pos2(X + 4.0, 557.0), Align2::LEFT_CENTER);
            }
        }
        text(wait).weight(500.0).width(half).at(&p, pos2(X, 631.0), Align2::LEFT_CENTER);
        text(t(&l.note)).size(14.0).color(MUTED).width(half).at(&p, pos2(X, 651.0), Align2::LEFT_CENTER);
        ui::button(u, rect(X + half + 12.0, 612.0, half, 56.0), t("Остановить"), Kind::Alt).then_some(Act::Stop)
    }

    // ---------------------------------------------------------- получение

    fn receive(&mut self, u: &mut Ui, v: &View) -> Option<Act> {
        let p = u.painter().clone();
        let half = (FULL - 12.0) / 2.0;
        let bottom = rect(X, 612.0, FULL, 56.0);
        match &v.recv {
            Recv::Idle => self.find(u, v),
            Recv::Connecting(label) => {
                ui::waiting(u, t(label));
                ui::button(u, bottom, t("Отменить"), Kind::Alt).then_some(Act::CancelReceive)
            }
            Recv::Failed(m) => {
                ui::failed(u, t("Не получилось"), t(m));
                if ui::button(u, rect(X, 612.0, half, 56.0), t("Назад"), Kind::Alt) {
                    return Some(Act::CancelReceive);
                }
                ui::button(u, rect(X + half + 12.0, 612.0, half, 56.0), t("Повторить"), Kind::Main).then_some(Act::Connect)
            }
            Recv::Pin { error, busy, digits } => self.ask_pin(u, error.as_deref(), *busy, *digits),
            Recv::Offer { manifest, route } => {
                p.rect_filled(square(), CornerRadius::same(36), SURFACE);
                summary(&p, manifest.total(), manifest.files.len());
                let rows: Vec<_> = manifest.files.iter().map(|f| (f.name.clone(), f.size, 1)).collect();
                file_list(u, &rows, false);
                text(t(route)).weight(500.0).width(FULL - 8.0).at(&p, pos2(X + 4.0, 496.0), Align2::LEFT_CENTER);
                let r = rect(X, 544.0, FULL, 56.0);
                ui::row(u, r);
                ui::icon(&p, Icon::Folder, r.left_center() + vec2(30.0, 0.0), 20.0, MUTED);
                text(&folder(&self.cfg.downloads)).width(210.0).at(&p, r.left_center() + vec2(52.0, 0.0), Align2::LEFT_CENTER);
                if small(u, rect(r.right() - 100.0, r.top() + 8.0, 92.0, 40.0), t("Изменить"), true) {
                    let from = self.cfg.downloads.clone();
                    self.background(u.ctx(), move || {
                        rfd::FileDialog::new().set_directory(from).pick_folder().map(Reply::Folder)
                    });
                }
                ui::button(u, bottom, t("Скачать"), Kind::Main).then_some(Act::Download)
            }
            Recv::Loading { manifest, progress } => {
                u.ctx().request_repaint_after(Duration::from_millis(100));
                let done = progress.done.load(Ordering::Relaxed);
                let total = progress.total.load(Ordering::Relaxed).max(1);
                self.meter.update(done);
                ui::progress(u, done as f32 / total as f32);
                let i = progress.file.load(Ordering::Relaxed).min(manifest.files.len() - 1);
                let name = manifest.files[i].name.rsplit('/').next().unwrap_or_default().to_owned();
                facts(&p, &[
                    match progress.counted() {
                        Some(ready) => (t("Файлы"), format!("{ready} {} {}", t("из"), manifest.files.len())),
                        None => (t("Файл"), name),
                    },
                    (t("Скорость"), format!("{}/{}", human(self.meter.speed as u64), t("с"))),
                    match progress.noted() {
                        Note::Fine => (t("Осталось"), eta(total.saturating_sub(done), self.meter.speed)),
                        Note::Checking => (t("Осталось"), t("проверка").into()),
                        Note::Reconnecting => (t("Связь"), t("восстанавливаем").into()),
                        Note::Alone => (t("Связь"), t("ждём отправителя").into()),
                    },
                ]);
                ui::button(u, bottom, t("Отменить"), Kind::Alt).then_some(Act::CancelReceive)
            }
            Recv::Done { files, total, dir } => {
                ui::done(u, t("Файлы получены"));
                text(&format!("{}, {}", plural_files(files.len()), human(*total)))
                    .weight(500.0)
                    .at(&p, pos2(X + 4.0, 520.0), Align2::LEFT_CENTER);
                text(&folder(dir)).color(MUTED).at(&p, pos2(X + 4.0, 542.0), Align2::LEFT_CENTER);
                if ui::button(u, rect(X, 612.0, half, 56.0), t("Готово"), Kind::Alt) {
                    return Some(Act::CancelReceive);
                }
                if ui::button(u, rect(X + half + 12.0, 612.0, half, 56.0), t("Открыть папку"), Kind::Main) {
                    open_folder(dir);
                }
                None
            }
        }
    }

    fn find(&mut self, u: &mut Ui, v: &View) -> Option<Act> {
        let ctx = u.ctx().clone();
        let sq = square();
        let p = u.painter().clone();
        let mut act = None;
        p.rect_filled(sq, CornerRadius::same(36), SURFACE);
        if let Some(cam) = &self.camera {
            let (frame, found, error) = {
                let mut s = cam.shot.lock().unwrap();
                (s.frame.take(), s.found.take(), s.error.take())
            };
            if let Some(f) = frame {
                let img = egui::ColorImage::from_rgb([f.width() as usize, f.height() as usize], f.as_raw());
                match &mut self.preview {
                    Some(t) => t.set(img, egui::TextureOptions::LINEAR),
                    None => self.preview = Some(ctx.load_texture("camera", img, egui::TextureOptions::LINEAR)),
                }
            }
            if let Some(t) = &self.preview {
                let uv = Rect::from_min_max(pos2(0.0, 0.0), pos2(1.0, 1.0));
                p.add(RectShape::filled(sq, CornerRadius::same(36), egui::Color32::WHITE).with_texture(t.id(), uv));
            }
            if let Some(l) = found {
                self.link = l;
                self.camera = None;
                act = Some(Act::Connect);
            } else if let Some(e) = error {
                self.notice = Some(e);
                self.camera = None;
            }
        }
        corners(&p, sq);
        let toggle = Rect::from_center_size(sq.center(), vec2(182.0, 48.0));
        if self.camera.is_none() {
            self.preview = None;
            if ui::button(u, toggle, t("Включить камеру"), Kind::Main) {
                let c = ctx.clone();
                self.notice = None;
                self.camera = Some(Camera::start(move || c.request_repaint()));
            }
        } else {
            if self.preview.is_none() {
                text(t("Включаем камеру")).at(&p, sq.center(), Align2::CENTER_CENTER);
            }
            if ui::icon_button(u, rect(sq.right() - 64.0, sq.top() + 24.0, 40.0, 40.0), Icon::Close, t("Выключить камеру"), RAISED, TEXT) {
                self.camera = None;
            }
        }

        let r = rect(X, 460.0, FULL, 56.0);
        ui::row(u, r);
        let edit = egui::TextEdit::singleline(&mut self.link)
            .id(Id::unique("link"))
            .hint_text(egui::RichText::new(t("Вставьте ссылку")).color(MUTED))
            .font(egui::FontId::proportional(15.0))
            .text_color(TEXT)
            .frame(egui::Frame::NONE)
            .margin(egui::Margin::ZERO)
            .align(Align2::LEFT_CENTER);
        let field = u.put(rect(r.left() + 20.0, r.top() + 14.0, 264.0, 28.0), edit);
        let enter = field.lost_focus() && ctx.input(|i| i.key_pressed(Key::Enter));
        if ui::icon_button(u, rect(r.right() - 96.0, r.top() + 8.0, 40.0, 40.0), Icon::Image, t("QR из картинки"), RAISED, TEXT) {
            self.background(&ctx, || {
                let f = rfd::FileDialog::new().add_filter(t("Картинки"), &["png", "jpg", "jpeg", "webp", "bmp"]).pick_file()?;
                Some(Reply::Link(scan::from_file(&f).map_err(|e| format!("{e:#}"))))
            });
        }
        if ui::icon_button(u, rect(r.right() - 48.0, r.top() + 8.0, 40.0, 40.0), Icon::Paste, t("Вставить из буфера"), RAISED, TEXT) {
            self.background(&ctx, || Some(Reply::Link(scan::from_clipboard().map_err(|e| format!("{e:#}")))));
        }

        let r = rect(X, 528.0, FULL, 72.0);
        if let Some(n) = &self.notice {
            text(t(n)).color(BAD).width(FULL - 8.0).rows(2).at(&p, r.left_center() + vec2(4.0, 0.0), Align2::LEFT_CENTER);
        } else if let Some(who) = v.people.list.iter().find(|p| p.calls()) {
            let c = &who.contact;
            let resp = ui::hit(u, "calls", r, t("Получить от контакта"), true);
            ui::plate(u, &resp, 20, SURFACE);
            friends::pattern(&p, Rect::from_min_size(r.min + vec2(16.0, 16.0), vec2(40.0, 40.0)), c, TEXT);
            friends::line(&p, r, c.title(), t("Передаёт файлы"), 300.0);
            if resp.clicked() {
                act = Some(Act::Call(c.id.clone()));
            }
        } else if let Some(n) = v.nearby.first() {
            // Если соседей несколько, карточки сменяются по кругу каждые три секунды.
            let turn = (ctx.input(|i| i.time) / 3.0) as usize % v.nearby.len();
            let n = v.nearby.get(turn).unwrap_or(n);
            if v.nearby.len() > 1 {
                ctx.request_repaint_after(Duration::from_millis(500));
            }
            let resp = ui::hit(u, "near", r, &n.name, true);
            ui::plate(u, &resp, 20, SURFACE);
            p.rect_filled(rect(r.left() + 16.0, r.top() + 16.0, 40.0, 40.0), CornerRadius::same(13), RAISED);
            ui::icon(&p, Icon::Lan, r.left_center() + vec2(36.0, 0.0), 20.0, TEXT);
            text(&n.name).weight(500.0).width(300.0).at(&p, r.left_center() + vec2(70.0, -10.0), Align2::LEFT_CENTER);
            text(t("В вашей сети, нужен PIN-код"))
                .color(MUTED)
                .width(300.0)
                .at(&p, r.left_center() + vec2(70.0, 11.0), Align2::LEFT_CENTER);
            if resp.clicked() {
                self.link = n.link.clone();
                act = Some(Act::Connect);
            }
        } else {
            let hidden = self.cfg.privacy.hide_ip;
            text(if hidden { t("Включено «Скрывать IP»: открываются ссылки Tor и Ngrok") } else { t("Устройства с Bitrix в вашей сети появятся здесь") })
                .color(MUTED)
                .width(FULL - 8.0)
                .rows(2)
                .at(&p, r.left_center() + vec2(4.0, 0.0), Align2::LEFT_CENTER);
        }
        let ready = !self.link.trim().is_empty();
        let kind = if ready { Kind::Main } else { Kind::Off };
        if ui::button(u, rect(X, 612.0, FULL, 56.0), t("Подключиться"), kind) || (enter && ready) {
            act = Some(Act::Connect);
        }
        act
    }

    fn ask_pin(&mut self, u: &mut Ui, error: Option<&str>, busy: bool, digits: usize) -> Option<Act> {
        let p = u.painter().clone();
        text(t("Введите PIN-код")).size(28.0).weight(600.0).at(&p, pos2(X + 4.0, 85.0), Align2::LEFT_CENTER);
        // Новая ошибка очищает поле один раз, дальше человек вводит заново.
        if error.is_some() && !self.pin_shown_error && !busy {
            self.pin.clear();
            self.pin_shown_error = true;
        }
        let (hint, ink) = match (error, busy) {
            (_, true) => (t("Проверяем"), MUTED),
            (Some(e), _) => (t(e), BAD),
            _ => (t("Его знает отправитель"), MUTED),
        };
        text(hint).color(ink).at(&p, pos2(X + 4.0, 114.0), Align2::LEFT_CENTER);
        ui::code_cells(&p, 150.0, &self.pin, digits, !busy);

        let mut typed = String::new();
        let mut back = false;
        if !busy {
            u.input(|i| {
                for e in &i.events {
                    match e {
                        egui::Event::Text(t) | egui::Event::Paste(t) => {
                            typed.extend(t.chars().filter(char::is_ascii_digit));
                        }
                        egui::Event::Key { key: Key::Backspace, pressed: true, .. } => back = true,
                        _ => {}
                    }
                }
            });
        }
        let w = (FULL - 24.0) / 3.0;
        for (i, k) in ["1", "2", "3", "4", "5", "6", "7", "8", "9", "x", "0", "<"].into_iter().enumerate() {
            let r = rect(X + (i % 3) as f32 * (w + 12.0), 288.0 + (i / 3) as f32 * 98.0, w, 86.0);
            match k {
                "x" => {
                    let resp = ui::hit(u, "pin-cancel", r, t("Отмена"), true);
                    ui::plate(u, &resp, 24, BG);
                    text(t("Отмена")).weight(500.0).color(MUTED).at(&p, r.center(), Align2::CENTER_CENTER);
                    if resp.clicked() {
                        return Some(Act::CancelReceive);
                    }
                }
                "<" => {
                    let resp = ui::hit(u, "pin-back", r, t("Стереть"), true);
                    ui::plate(u, &resp, 24, BG);
                    ui::icon(&p, Icon::Back, r.center(), 28.0, TEXT);
                    back |= resp.clicked() && !busy;
                }
                _ => {
                    let resp = ui::hit(u, ("pin", k), r, k, true);
                    ui::plate(u, &resp, 24, SURFACE);
                    text(k).size(28.0).weight(500.0).at(&p, r.center(), Align2::CENTER_CENTER);
                    if resp.clicked() && !busy {
                        typed.push_str(k);
                    }
                }
            }
        }
        if back {
            self.pin.pop();
        }
        for c in typed.chars() {
            if self.pin.len() < digits {
                self.pin.push(c);
            }
        }
        if !typed.is_empty() && self.pin.len() == digits {
            self.pin_shown_error = false;
            return Some(Act::Unlock(self.pin.clone()));
        }
        None
    }

    // ---------------------------------------------------------- настройки

    fn settings(&mut self, u: &mut Ui, v: &View) -> Option<Act> {
        let was = self.cfg.privacy.hide_ip;
        let mut changed = false;
        let mut check = false;
        let mut child = u.new_child(egui::UiBuilder::new().max_rect(rect(0.0, 56.0, W - 6.0, H - 57.0)));
        ui::scroll_style(&mut child);
        // Полоса не заходит на скруглённый угол окна.
        let bar = rect(0.0, 64.0, W - 6.0, H - 64.0 - 28.0);
        egui::ScrollArea::vertical().auto_shrink([false, false]).scroll_bar_rect(bar).show(&mut child, |u| {
            let (bar, _) = u.allocate_exact_size(vec2(W - 6.0, 52.0), Sense::hover());
            text(t("Язык")).weight(500.0).at(u.painter(), pos2(X + 4.0, bar.center().y), Align2::LEFT_CENTER);
            let languages = bitrix::i18n::LANGUAGES;
            let mut selected = self.cfg.language as usize;
            let r = rect(X + FULL - 192.0, bar.top() + 5.0, 192.0, 42.0);
            if ui::dropdown(u, "language", r, t("Язык"), &languages.map(|lang| lang.name()), &mut selected) {
                self.cfg.language = languages[selected];
                self.cfg.language.activate();
                changed = true;
                u.ctx().request_repaint();
            }
            let s = &mut self.cfg.privacy;
            let card = group(u, t("Приватность"), 3.0 * ROW);
            changed |= option(u, card, 0, t("Чистить метаданные"), t("Автор, место съёмки, камера, даты"), &mut s.clean);
            changed |= option(u, card, 1, t("Скрывать имена файлов"), t("Вместо них 1.jpg, 2.pdf"), &mut s.hide_names);
            changed |= option(u, card, 2, t("Скрывать IP"), t("Всё через Tor, остальное выключено"), &mut s.hide_ip);
            let card = group(u, t("Доступ"), 2.0 * ROW + TALL);
            changed |= option(u, card, 0, t("Видимость в сети"), t("Соседи найдут вас без ссылки"), &mut s.visible);
            changed |= option(u, card, 1, t("Открывать в браузере"), t("В сети и Ngrok это без шифрования"), &mut s.browser);
            let dark = s.hide_ip;
            if doors(u, card, 2, &mut self.cfg.firewall) {
                firewall::choose(self.cfg.firewall);
                changed = true;
            }

            let n = &mut self.cfg.nat;
            let card = group(u, t("Передача"), 2.0 * ROW);
            let names = [t("Стандартный"), t("Быстрый")];
            changed |= pick(u, card, 0, t("Алгоритм"), t("P2P и BitTorrent"), &mut n.fast, names, [112.0, 84.0]);
            let hint = if self.cfg.batch { t("Проверка в конце") } else { t("Проверка каждого") };
            let names = [t("По одному"), t("Все сразу")];
            changed |= pick(u, card, 1, t("Файлы"), hint, &mut self.cfg.batch, names, [96.0, 92.0]);

            let card = group(u, "P2P", 6.0 * ROW);
            check = network(u, card, &v.nat, dark);
            changed |= option(u, card, 1, t("IPv6 напрямую"), t("Без NAT, если есть у обоих"), &mut n.ipv6);
            changed |= option(u, card, 2, "UPnP", t("Роутер сам открывает порт"), &mut n.upnp);
            changed |= option(u, card, 3, t("NAT-PMP и PCP"), t("То же для других роутеров"), &mut n.natpmp);
            changed |= option(u, card, 4, "UDP hole punching", t("Встречные пакеты через STUN"), &mut n.punch);
            changed |= option(u, card, 5, t("Подбор портов"), t("Для симметричного NAT"), &mut n.predict);

            let card = group(u, "Ngrok", ROW);
            self.token(u, card);
        });
        if changed {
            save(&self.cfg);
        }
        if self.cfg.privacy.hide_ip && !was {
            self.channel = Channel::Tor;
            return Some(Act::GoDark);
        }
        check.then_some(Act::CheckNat)
    }

    fn token(&mut self, u: &mut Ui, card: Rect) {
        let p = u.painter().clone();
        let left = card.left() + 24.0;
        let edit = egui::TextEdit::singleline(&mut self.ngrok)
            .id(Id::unique("ngrok"))
            .password(true)
            .hint_text(egui::RichText::new(t("Вставьте токен")).color(MUTED))
            .font(egui::FontId::proportional(15.0))
            .text_color(TEXT)
            .frame(egui::Frame::NONE)
            .margin(egui::Margin::ZERO)
            .align(Align2::LEFT_CENTER);
        let line = Rect::from_min_size(pos2(left, card.center().y - 24.0), vec2(card.width() - 48.0, 28.0));
        let field = u.new_child(egui::UiBuilder::new().max_rect(line)).put(line, edit);
        if std::mem::take(&mut self.jump) {
            u.scroll_to_rect(card, Some(egui::Align::Center));
            field.request_focus();
        }
        let (hint, ink) = match &self.notice {
            Some(n) => (n.as_str(), BAD),
            None => (t("Он есть на dashboard.ngrok.com"), MUTED),
        };
        text(hint).size(14.0).color(ink).width(card.width() - 48.0).at(&p, pos2(left, card.center().y + 13.0), Align2::LEFT_CENTER);
        if !field.has_focus() && self.ngrok != self.ngrok_saved {
            self.save_ngrok();
        }
    }
    fn save_ngrok(&mut self) {
        self.ngrok = bitrix::tunnel::tidy(&self.ngrok);
        config::set_ngrok_token(&self.ngrok);
        self.ngrok_saved = self.ngrok.clone();
        if !self.ngrok.is_empty() {
            self.notice = None;
        }
    }

    fn run(&mut self, act: Act) {
        match act {
            Act::Share | Act::ShareDirty => {
                self.meter = Meter::default();
                self.show_code = false;
                self.copied = None;
                let paths = self.items.iter().map(|i| i.path.clone()).collect();
                let channel = if self.cfg.privacy.hide_ip { Channel::Tor } else { self.channel };
                let digits = if channel == Channel::Torrent { torrent::PIN } else { 6 };
                self.engine.share(Job {
                    paths,
                    to: self.to.as_ref().and_then(|id| self.engine.view().people.get(id).map(|p| p.contact.clone())),
                    channel,
                    pin: self.cfg.pin.then(|| random_pin(digits)),
                    nat: self.cfg.nat.clone(),
                    ngrok: self.ngrok.clone(),
                    privacy: self.cfg.privacy.clone(),
                    dirty: matches!(act, Act::ShareDirty),
                });
            }
            Act::GoDark => self.engine.go_dark(),
            Act::Stop => self.engine.stop(),
            Act::Connect => {
                self.camera = None;
                self.preview = None;
                self.notice = None;
                if let Some(id) = self.from.clone() {
                    return self.run(Act::Call(id));
                }
                if Invite::is(&self.link) {
                    self.friends.invite = Some(std::mem::take(&mut self.link));
                    self.friends.card = None;
                    (self.tab, self.back) = (Tab::People, Tab::Receive);
                    return;
                }
                self.pin.clear();
                self.pin_shown_error = false;
                self.engine.connect(&self.link, self.cfg.nat.clone(), self.cfg.privacy.hide_ip);
            }
            Act::Unlock(pin) => self.engine.unlock(pin),
            Act::Download => {
                self.meter = Meter::default();
                self.engine.download(self.cfg.downloads.clone(), self.cfg.batch);
            }
            Act::CancelReceive => {
                self.link.clear();
                self.from = None;
                self.engine.cancel();
            }
            Act::CheckNat => self.engine.check_nat(self.cfg.nat.clone()),
            Act::OpenBook(password) => self.engine.open_book(password),
            Act::CloseBook => self.engine.close_book(),
            Act::EraseBook => self.engine.erase_book(),
            Act::Invite => self.engine.invite(),
            Act::Join(link) => self.engine.join(&link),
            Act::EndMeet => self.engine.end_meet(),
            Act::Edit(id, change) => match change {
                Change::Checked => self.engine.edit(&id, |c| c.checked = true),
                Change::Direct(on) => self.engine.edit(&id, |c| c.p2p = on),
                Change::Name(n) => self.engine.edit(&id, |c| c.rename(&n)),
                Change::Forget => self.engine.forget(&id),
            },
            Act::Call(id) => {
                self.engine.call(&id, self.cfg.nat.clone(), self.cfg.privacy.hide_ip);
                self.from = Some(id);
                self.tab = Tab::Receive;
            }
        }
    }
}

impl eframe::App for App {
    fn clear_color(&self, _: &egui::Visuals) -> [f32; 4] {
        [0.0; 4]
    }

    fn ui(&mut self, u: &mut Ui, _: &mut eframe::Frame) {
        let ctx = u.ctx().clone();
        if ctx.input(|i| i.viewport().close_requested()) {
            // Собеседника ещё надо предупредить, но держать ради этого окно на экране незачем.
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
            if let Some(a) = self.friends.renamed(&ctx, true) {
                self.run(a);
            }
        }
        let whole = rect(0.0, 0.0, W, H);
        u.painter().rect_filled(whole, CornerRadius::same(28), BG);
        u.painter().rect_stroke(
            whole.shrink(0.5),
            CornerRadius::same(28),
            egui::Stroke::new(1.0, RAISED),
            egui::StrokeKind::Middle,
        );

        let mut acts: Vec<Act> = self.replies().into_iter().collect();
        let handle: Arc<_> = self.engine.handle();
        let v = handle.lock().unwrap();
        let dropped: Vec<PathBuf> =
            ctx.input(|i| i.raw.dropped_files.iter().map(|f| f.path().to_owned()).collect());
        if !dropped.is_empty() && matches!(v.send, Send::Idle) {
            self.tab = Tab::Send;
            self.add(&ctx, dropped);
        }
        acts.extend(self.header(u, &v));
        acts.extend(match self.tab {
            Tab::Send => self.send(u, &v),
            Tab::People => self.people(u, &v),
            Tab::Receive => self.receive(u, &v),
            Tab::Settings => self.settings(u, &v),
        });
        let looking = self.tab == Tab::Receive && matches!(v.recv, Recv::Idle);
        let ringing = v.people.list.iter().filter(|p| p.calls()).count();
        drop(v);
        if ringing > self.ringing && !ctx.input(|i| i.focused) {
            ctx.send_viewport_cmd(ViewportCommand::RequestUserAttention(egui::UserAttentionType::Informational));
        }
        self.ringing = ringing;
        if std::mem::take(&mut self.engine_hurry) {
            self.engine.hurry();
        }
        if self.tab != Tab::People {
            self.friends.card = None;
        }
        acts.extend(self.friends.renamed(&ctx, false));
        if !looking {
            self.camera = None;
        }
        if self.tab != Tab::Settings && self.ngrok != self.ngrok_saved {
            self.save_ngrok();
        }
        // Отказали в правах: переспрашивать при каждой передаче не будем.
        if firewall::denied() && self.cfg.firewall != Access::Off {
            self.cfg.firewall = Access::Off;
            save(&self.cfg);
        }
        self.engine.look_around(looking && !self.cfg.privacy.hide_ip);
        for a in acts {
            self.run(a);
            ctx.request_repaint();
        }
    }
}

// ------------------------------------------------------------ части экранов

/// Высота строки в настройках.
const ROW: f32 = 72.0;

/// Название категории и карточка под ним.
fn group(u: &mut Ui, title: &str, h: f32) -> Rect {
    let (r, _) = u.allocate_exact_size(vec2(W - 6.0, 48.0 + h + 16.0), Sense::hover());
    text(title).size(20.0).weight(600.0).at(u.painter(), pos2(X + 4.0, r.top() + 24.0), Align2::LEFT_CENTER);
    let card = rect(X, r.top() + 48.0, FULL, h);
    u.painter().rect_filled(card, CornerRadius::same(28), SURFACE);
    card
}

fn option(u: &Ui, card: Rect, i: usize, title: &str, hint: &str, on: &mut bool) -> bool {
    let y = card.top() + ROW * (i as f32 + 0.5);
    let left = card.left() + 24.0;
    let width = card.width() - 48.0 - 56.0;
    text(title).width(width).weight(500.0).at(u.painter(), pos2(left, y - 10.0), Align2::LEFT_CENTER);
    text(hint).width(width).rows(2).size(14.0).color(MUTED).at(u.painter(), pos2(left, y + 11.0), Align2::LEFT_CENTER);
    ui::switch(u, pos2(card.right() - 24.0, y), on, title)
}

#[allow(clippy::too_many_arguments)]
fn pick(
    u: &Ui,
    card: Rect,
    i: usize,
    title: &str,
    hint: &str,
    on: &mut bool,
    names: [&str; 2],
    widths: [f32; 2],
) -> bool {
    let y = card.top() + ROW * (i as f32 + 0.5);
    let left = card.left() + 24.0;
    let width = card.width() - 48.0 - widths[0] - widths[1] - 16.0;
    text(title).width(width).weight(500.0).at(u.painter(), pos2(left, y - 10.0), Align2::LEFT_CENTER);
    text(hint).width(width).rows(2).size(14.0).color(MUTED).at(u.painter(), pos2(left, y + 11.0), Align2::LEFT_CENTER);
    ui::choice(u, pos2(card.right() - 24.0, y), on, title, names, widths)
}

/// Строка, в которой под описанием стоит выбор на всю ширину.
const TALL: f32 = 144.0;

/// Когда Bitrix открыт в брандмауэре Windows.
fn doors(u: &Ui, card: Rect, i: usize, access: &mut Access) -> bool {
    let top = card.top() + ROW * i as f32;
    let left = card.left() + 24.0;
    let (hint, ink) = match access {
        Access::Off if firewall::denied() => (t("Windows не дала разрешение. Выберите режим ещё раз, чтобы повторить запрос"), BAD),
        Access::Transfer => (t("Windows пропускает подключения к Bitrix, только пока вы отправляете или получаете файлы"), MUTED),
        Access::Always => (t("Windows пропускает подключения к Bitrix всегда, даже когда вы ничего не передаёте"), MUTED),
        Access::Off => (t("Windows может не пропустить к вам телефон или собеседника по P2P"), MUTED),
    };
    text(t("Исключение брандмауэра")).weight(500.0).at(u.painter(), pos2(left, top + 26.0), Align2::LEFT_CENTER);
    let wide = card.width() - 48.0;
    text(hint).size(14.0).color(ink).width(wide).rows(2).at(u.painter(), pos2(left, top + 38.0), Align2::LEFT_TOP);

    let r = Rect::from_min_size(pos2(left, top + 86.0), vec2(wide, 38.0));
    let all = [(Access::Transfer, t("При передаче")), (Access::Always, t("Постоянно")), (Access::Off, t("Отключить"))];
    let w = (r.width() - 6.0) / all.len() as f32;
    let cell = |x: f32| Rect::from_min_size(r.min + vec2(3.0 + w * x, 3.0), vec2(w, 32.0));
    let at = all.iter().position(|a| a.0 == *access).unwrap_or(0) as f32;
    let at = u.ctx().animate_value_with_time(Id::unique("firewall"), at, 0.14);
    u.painter().rect_filled(r, CornerRadius::same(14), RAISED);
    u.painter().rect_filled(cell(at), CornerRadius::same(11), TEXT);
    let mut changed = false;
    for (i, (value, name)) in all.into_iter().enumerate() {
        let c = cell(i as f32);
        let picked = *access == value;
        let resp = u.interact(c, Id::unique(("firewall", i)), Sense::click()).on_hover_cursor(egui::CursorIcon::PointingHand);
        resp.widget_info(|| egui::WidgetInfo::selected(egui::Role::RadioButton, true, picked, name));
        let idle = if resp.hovered() { TEXT } else { MUTED };
        let near = (1.0 - (at - i as f32).abs()).max(0.0);
        text(name).size(14.0).weight(500.0).color(idle.lerp_to_gamma(BG, near)).at(u.painter(), c.center(), Align2::CENTER_CENTER);
        // Клавиша Tab может увести за край прокрутки.
        if resp.gained_focus() && !u.clip_rect().contains_rect(r) {
            u.scroll_to_rect(r.expand(24.0), None);
        }
        ui::focus(u, &resp, 11);
        if resp.clicked() && !picked {
            *access = value;
            changed = true;
        }
    }
    changed
}

/// Первая строка карточки P2P: что показала проверка сети.
fn network(u: &Ui, card: Rect, nat: &NatCheck, dark: bool) -> bool {
    let (title, hint, ink) = match nat {
        _ if dark => (t("Проверка выключена"), t("Включено «Скрывать IP»").to_owned(), MUTED),
        NatCheck::Unknown => (t("Сеть не проверена"), t("Узнайте, что сработает").to_owned(), MUTED),
        NatCheck::Busy => (t("Проверяем"), t("Обычно до пяти секунд").into(), MUTED),
        NatCheck::Failed(e) => (t("Проверка не удалась"), t(e).to_owned(), BAD),
        NatCheck::Ready(r) => {
            let title = match r.kind {
                _ if r.open_port() => t("Порт на роутере открыт"),
                NatKind::Cone | NatKind::Symmetric if !r.meet && !r.ipv6 => t("Прямой путь закрыт"),
                NatKind::Open => t("Прямой внешний адрес"),
                NatKind::Cone => t("NAT пробивается"),
                NatKind::Symmetric => t("Симметричный NAT"),
                NatKind::Blocked => t("UDP закрыт"),
                NatKind::Unknown => t("STUN выключен"),
            };
            let ways = [(r.upnp, "UPnP"), (r.natpmp, "NAT-PMP"), (r.ipv6, "IPv6")];
            let mut parts: Vec<_> = r.external.iter().map(|a| a.ip().to_string()).collect();
            parts.extend(ways.iter().filter(|x| x.0).map(|x| x.1.to_owned()));
            (title, if parts.is_empty() { t("Внешний адрес не найден").into() } else { parts.join(", ") }, MUTED)
        }
    };
    let y = card.top() + ROW / 2.0;
    let (left, width) = (card.left() + 24.0, card.width() - 48.0 - 112.0);
    text(title).weight(500.0).width(width).at(u.painter(), pos2(left, y - 10.0), Align2::LEFT_CENTER);
    let r = text(&hint).size(14.0).color(ink).width(width).at(u.painter(), pos2(left, y + 11.0), Align2::LEFT_CENTER);
    // Длинный ответ виден целиком, если навести на него.
    u.interact(r, Id::unique("nat-hint"), Sense::hover()).on_hover_text(&hint);
    let b = rect(card.right() - 24.0 - 100.0, y - 20.0, 100.0, 40.0);
    let free = !dark && !matches!(nat, NatCheck::Busy);
    small(u, b, t("Проверить"), free)
}
fn summary(p: &egui::Painter, total: u64, count: usize) {
    text(&human(total)).size(44.0).weight(600.0).width(270.0).at(p, pos2(X + 28.0, 108.0), Align2::LEFT_CENTER);
    text(&plural_files(count)).color(MUTED).at(p, pos2(X + 28.0, 146.0), Align2::LEFT_CENTER);
}

/// Возвращает номер строки, которую попросили убрать.
fn file_list(u: &mut Ui, rows: &[(String, u64, usize)], removable: bool) -> Option<usize> {
    let area = rect(X + 28.0, 176.0, FULL - 56.0, 256.0);
    let mut gone = None;
    let mut child = u.new_child(egui::UiBuilder::new().max_rect(area));
    child.spacing_mut().item_spacing = vec2(0.0, 0.0);
    egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(&mut child, 56.0, rows.len(), |u, range| {
        for i in range {
            let (name, size, files) = &rows[i];
            let (r, resp) = u.allocate_exact_size(vec2(area.width(), 56.0), Sense::hover());
            let p = u.painter().clone();
            let leaf = name.rsplit('/').next().unwrap_or(name);
            let badge = rect(r.left(), r.top() + 8.0, 40.0, 40.0);
            p.rect_filled(badge, CornerRadius::same(13), RAISED);
            match leaf.rsplit_once('.').map(|x| x.1.to_uppercase()).filter(|e| *files == 1 && (1..=4).contains(&e.chars().count())) {
                Some(e) => {
                    text(&e).size(11.0).weight(600.0).at(&p, badge.center(), Align2::CENTER_CENTER);
                }
                None => ui::icon(&p, if *files > 1 { Icon::Folder } else { Icon::Torrent }, badge.center(), 18.0, TEXT),
            }
            let hover = removable && (resp.hovered() || resp.contains_pointer());
            let right = if hover {
                let x = rect(r.right() - 36.0, r.top() + 10.0, 36.0, 36.0);
                let b = ui::hit(u, ("remove", i), x, t("Убрать"), true);
                ui::plate(u, &b, 12, RAISED);
                ui::icon(&p, Icon::Close, x.center(), 18.0, TEXT);
                if b.clicked() {
                    gone = Some(i);
                }
                x.left()
            } else {
                text(&human(*size)).size(14.0).color(MUTED).at(&p, r.right_center(), Align2::RIGHT_CENTER).left()
            };
            text(leaf).weight(500.0).width(right - r.left() - 66.0).at(&p, r.left_center() + vec2(54.0, 0.0), Align2::LEFT_CENTER);
        }
    });
    gone
}

fn facts(p: &egui::Painter, rows: &[(&str, String)]) {
    for (i, (k, v)) in rows.iter().enumerate() {
        let y = 488.0 + i as f32 * 42.0;
        text(k).color(MUTED).at(p, pos2(X + 4.0, y), Align2::LEFT_CENTER);
        text(v).weight(500.0).width(270.0).at(p, pos2(X + FULL - 4.0, y), Align2::RIGHT_CENTER);
    }
}

fn small(u: &Ui, r: Rect, label: &str, on: bool) -> bool {
    let resp = ui::hit(u, ("small", label), r, label, on);
    ui::plate(u, &resp, 13, RAISED);
    let ink = if on { TEXT } else { MUTED };
    text(label).size(14.0).weight(500.0).color(ink).at(u.painter(), r.center(), Align2::CENTER_CENTER);
    resp.clicked()
}

fn corners(p: &egui::Painter, sq: Rect) {
    let b = sq.shrink(76.0);
    let stroke = egui::Stroke::new(4.0, TEXT);
    let (rad, len) = (26.0, 44.0);
    for (c, sx, sy) in [
        (b.left_top(), 1.0, 1.0),
        (b.right_top(), -1.0, 1.0),
        (b.right_bottom(), -1.0, -1.0),
        (b.left_bottom(), 1.0, -1.0),
    ] {
        let mut pts = vec![c + vec2(0.0, len * sy)];
        pts.extend((0..=10).map(|i| {
            let a = std::f32::consts::FRAC_PI_2 * i as f32 / 10.0;
            c + vec2(rad * (1.0 - a.cos()) * sx, rad * (1.0 - a.sin()) * sy)
        }));
        pts.push(c + vec2(len * sx, 0.0));
        for e in [pts[0], pts[pts.len() - 1]] {
            p.circle_filled(e, 2.0, TEXT);
        }
        p.add(egui::Shape::line(pts, stroke));
    }
}

/// Короткий путь: две последние папки.
fn folder(p: &std::path::Path) -> String {
    let parts: Vec<_> = p.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
    parts[parts.len().saturating_sub(2)..].join(" / ")
}

fn open_folder(dir: &std::path::Path) {
    let program = if cfg!(windows) { "explorer" } else if cfg!(target_os = "macos") { "open" } else { "xdg-open" };
    let _ = std::process::Command::new(program).arg(dir).spawn();
}

#[cfg(test)]
#[path = "uitest.rs"]
mod uitest;
