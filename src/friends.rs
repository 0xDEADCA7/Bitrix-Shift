//! Экраны контактов: пароль, список, приглашение и карточка человека.

use std::time::{Duration, Instant};

use bitrix::i18n::t;
use bitrix::{
    contacts::{Contact, MAX_NAME, MIN_PASSWORD, SIDE},
    engine::View,
    people::{Book, Meet, Person},
};
use eframe::egui::{Align2, CornerRadius, Painter, Rect, Sense, Ui, UiBuilder, pos2, vec2};

use super::{Act, App, Tab, copy};
use crate::ui::{self, BAD, BG, FULL, Icon, Kind, MUTED, Qr, RAISED, SURFACE, TEXT, X, rect, square, text};

/// Что человек сейчас делает в контактах.
#[derive(Default)]
pub struct Screen {
    password: String,
    again: String,
    /// Замечание к паролю, которое нашли сами.
    remark: Option<&'static str>,
    /// Спрашиваем, точно ли удалить список.
    wiping: bool,
    /// Чья карточка открыта.
    pub card: Option<String>,
    name: String,
    /// Имя меняют прямо сейчас: сохраним, когда закончат.
    renaming: Option<(String, String)>,
    /// Первое нажатие «Удалить»: второе сработает.
    sure: Option<Instant>,
    /// Приглашение, которое открыли, пока список был заперт.
    pub invite: Option<String>,
}

impl Screen {
    pub fn show(&mut self, c: &Contact) {
        self.card = Some(c.id.clone());
        self.name = c.name.clone();
        self.sure = None;
    }

    /// Имя, которое пора сохранить: поле оставили или закрыли карточку.
    pub fn renamed(&mut self, ctx: &eframe::egui::Context, closing: bool) -> Option<Act> {
        let typing = ctx.memory(|m| m.has_focus(eframe::egui::Id::unique("person-name")));
        if typing && !closing && self.card.is_some() {
            return None;
        }
        self.renaming.take().map(|(id, name)| Act::Edit(id, Change::Name(name)))
    }

    /// Пароль не должен лежать в памяти дольше, чем нужно.
    fn take_password(&mut self) -> String {
        zeroize::Zeroize::zeroize(&mut self.again);
        self.remark = None;
        std::mem::take(&mut self.password)
    }
}

/// Узор контакта. Одинаков у обоих, поэтому подмену видно на глаз.
pub fn pattern(p: &Painter, r: Rect, c: &Contact, on: eframe::egui::Color32) {
    let gap = (r.width() / 40.0).round().max(1.0);
    let edge = |i: usize| (i as f32 * (r.width() + gap) / SIDE as f32).round();
    let radius = (r.width() / SIDE as f32 * 0.26).round() as u8;
    for (y, row) in c.tiles().iter().enumerate() {
        for (x, _) in row.iter().enumerate().filter(|t| *t.1) {
            let end = vec2(edge(x + 1), edge(y + 1)) - vec2(gap, gap);
            let cell = Rect::from_min_max(r.min + vec2(edge(x), edge(y)), r.min + end);
            p.rect_filled(cell, CornerRadius::same(radius), on);
        }
    }
}

impl App {
    pub(super) fn people(&mut self, u: &mut Ui, v: &View) -> Option<Act> {
        let p = &v.people;
        match &p.book {
            Book::Open => {}
            Book::Absent => return self.new_password(u, p.trouble.as_deref()),
            Book::Locked { error, busy } => return self.old_password(u, error.as_deref(), *busy),
        }
        if let Some(link) = self.friends.invite.take() {
            return Some(Act::Join(link));
        }
        let bottom = rect(X, 612.0, FULL, 56.0);
        let half = (FULL - 12.0) / 2.0;
        match &p.meet {
            Meet::Starting(s) | Meet::Joining(s) => {
                ui::waiting(u, t(s));
                return ui::button(u, bottom, t("Отменить"), Kind::Alt).then_some(Act::EndMeet);
            }
            Meet::Failed(e) => {
                ui::failed(u, t("Не получилось"), t(e));
                return ui::button(u, bottom, t("Назад"), Kind::Alt).then_some(Act::EndMeet);
            }
            Meet::Invite(link) => {
                self.code_and_link(u, link);
                let hint = t("Откройте на другом компьютере во вкладке «Получить». Сработает один раз");
                let at = pos2(X + 4.0, 562.0);
                text(hint).color(MUTED).width(FULL - 8.0).rows(2).at(u.painter(), at, Align2::LEFT_CENTER);
                text(t("Ждём человека")).weight(500.0).width(half).at(u.painter(), pos2(X, 640.0), Align2::LEFT_CENTER);
                let b = rect(X + half + 12.0, 612.0, half, 56.0);
                return ui::button(u, b, t("Отменить"), Kind::Alt).then_some(Act::EndMeet);
            }
            Meet::Met(id) => {
                if let Some(who) = p.get(id) {
                    self.friends.show(&who.contact);
                }
                return Some(Act::EndMeet);
            }
            Meet::Idle => {}
        }
        match self.friends.card.as_ref().and_then(|id| p.get(id)) {
            Some(who) => self.card(u, who),
            None => {
                self.friends.card = None;
                self.list(u, &p.list, p.trouble.as_deref())
            }
        }
    }

    fn new_password(&mut self, u: &mut Ui, error: Option<&str>) -> Option<Act> {
        let s = &mut self.friends;
        title(u, t("Пароль для контактов"), t("Восстановить его нельзя"));
        let first = field(u, rect(X, 150.0, FULL, 56.0), "new-password", t("Придумайте пароль"), &mut s.password, true, 128);
        let last = field(u, rect(X, 218.0, FULL, 56.0), "same-password", t("Повторите"), &mut s.again, true, 128);
        if first.changed || last.changed {
            s.remark = None;
        }
        if let Some(e) = s.remark.or(error) {
            text(t(e)).color(BAD).width(FULL - 8.0).rows(2).at(u.painter(), pos2(X + 4.0, 304.0), Align2::LEFT_CENTER);
        }
        let ready = !s.password.is_empty() && !s.again.is_empty();
        let kind = if ready { Kind::Main } else { Kind::Off };
        if ui::button(u, rect(X, 612.0, FULL, 56.0), t("Создать"), kind) || (last.enter && ready) {
            if s.password.chars().count() < MIN_PASSWORD {
                s.remark = Some(t("Слишком короткий: нужно хотя бы 8 символов"));
            } else if s.password != s.again {
                s.remark = Some(t("Пароли не совпали"));
            } else {
                return Some(Act::OpenBook(s.take_password()));
            }
        }
        None
    }

    fn old_password(&mut self, u: &mut Ui, error: Option<&str>, busy: bool) -> Option<Act> {
        let s = &mut self.friends;
        let half = (FULL - 12.0) / 2.0;
        let (left, right) = (rect(X, 612.0, half, 56.0), rect(X + half + 12.0, 612.0, half, 56.0));
        if busy {
            ui::waiting(u, t("Открываем контакты"));
            return None;
        }
        if s.wiping {
            title(u, t("Удалить контакты?"), t("Список и ключи сотрутся, вернуть их не выйдет"));
            if ui::button(u, left, t("Удалить список"), Kind::Alt) {
                s.wiping = false;
                return Some(Act::EraseBook);
            }
            if ui::button(u, right, t("Оставить"), Kind::Main) {
                s.wiping = false;
            }
            return None;
        }
        title(u, t("Контакты закрыты"), t("Введите пароль"));
        let f = field(u, rect(X, 150.0, FULL, 56.0), "password", t("Пароль"), &mut s.password, true, 128);
        if let Some(e) = error.filter(|_| s.password.is_empty()) {
            text(t(e)).color(BAD).width(FULL - 8.0).rows(2).at(u.painter(), pos2(X + 4.0, 236.0), Align2::LEFT_CENTER);
        }
        if ui::button(u, left, t("Забыли пароль"), Kind::Alt) {
            s.wiping = true;
        }
        let ready = !s.password.is_empty();
        let kind = if ready { Kind::Main } else { Kind::Off };
        (ui::button(u, right, t("Открыть"), kind) || (f.enter && ready)).then(|| Act::OpenBook(s.take_password()))
    }

    fn list(&mut self, u: &mut Ui, all: &[Person], trouble: Option<&str>) -> Option<Act> {
        let p = u.painter().clone();
        let mut act = None;
        text(t("Контакты")).size(28.0).weight(600.0).at(&p, pos2(X + 4.0, 85.0), Align2::LEFT_CENTER);
        if ui::icon_button(u, rect(X + FULL - 40.0, 65.0, 40.0, 40.0), Icon::Lock, t("Закрыть контакты"), RAISED, TEXT) {
            act = Some(Act::CloseBook);
        }
        if all.is_empty() {
            let c = rect(X, 124.0, FULL, 468.0);
            p.rect_filled(c, CornerRadius::same(36), SURFACE);
            text(t("Пока никого")).size(22.0).weight(600.0).at(&p, c.center() - vec2(0.0, 14.0), Align2::CENTER_CENTER);
            text(t("Ссылки и PIN-коды больше не понадобятся")).color(MUTED).at(&p, c.center() + vec2(0.0, 18.0), Align2::CENTER_CENTER);
        }
        let area = rect(X, 124.0, FULL + 12.0, 468.0);
        let mut child = u.new_child(UiBuilder::new().max_rect(area));
        ui::scroll_style(&mut child);
        let scroll = eframe::egui::ScrollArea::vertical().auto_shrink([false, false]);
        scroll.show_rows(&mut child, 80.0, all.len(), |u, range| {
            for who in &all[range] {
                let c = &who.contact;
                let (r, _) = u.allocate_exact_size(vec2(FULL, 80.0), Sense::hover());
                let r = Rect::from_min_size(r.min, vec2(FULL, 72.0));
                let resp = ui::hit(u, ("person", &c.id), r, c.title(), true);
                ui::plate(u, &resp, 20, SURFACE);
                let p = u.painter().clone();
                pattern(&p, Rect::from_min_size(r.min + vec2(16.0, 16.0), vec2(40.0, 40.0)), c, TEXT);
                let calls = who.calls();
                let width = if calls { 180.0 } else { 290.0 };
                let hint = if calls {
                    t("Передаёт файлы")
                } else if c.checked {
                    if c.p2p { t("Tor и P2P") } else { "Tor" }
                } else {
                    t("Сверьте узор")
                };
                line(&p, r, c.title(), hint, width);
                if resp.clicked() {
                    self.friends.show(c);
                }
                if calls {
                    let b = rect(r.right() - 116.0, r.top() + 16.0, 100.0, 40.0);
                    let resp = ui::hit(u, ("take", &c.id), b, t("Получить файлы"), true);
                    ui::plate(u, &resp, 13, TEXT);
                    text(t("Получить")).size(14.0).weight(500.0).color(BG).at(&p, b.center(), Align2::CENTER_CENTER);
                    if resp.clicked() {
                        act = Some(Act::Call(c.id.clone()));
                    }
                }
            }
        });
        if let Some(problem) = trouble {
            // Поверх списка, над кнопкой: без Tor контакты не найти.
            let r = rect(X, 536.0, FULL, 56.0);
            p.rect_filled(r, CornerRadius::same(20), RAISED);
            text(t(problem)).size(14.0).color(BAD).width(FULL - 40.0).rows(2).at(&p, r.left_center() + vec2(20.0, 0.0), Align2::LEFT_CENTER);
        }
        if ui::button(u, rect(X, 612.0, FULL, 56.0), t("Добавить"), Kind::Main) {
            act = Some(Act::Invite);
        }
        act
    }

    fn card(&mut self, u: &mut Ui, who: &Person) -> Option<Act> {
        let c = &who.contact;
        let p = u.painter().clone();
        let sq = square();
        let mut act = None;
        p.rect_filled(sq, CornerRadius::same(36), SURFACE);
        if ui::icon_button(u, rect(sq.left() + 20.0, sq.top() + 20.0, 40.0, 40.0), Icon::Back, t("К списку"), RAISED, TEXT) {
            self.friends.card = None;
        }
        // Пока узор не сверен, под ним просьба и кнопка.
        let (side, top) = if c.checked { (232.0, 56.0) } else { (200.0, 36.0) };
        let at = Rect::from_min_size(pos2(sq.center().x - side / 2.0, sq.top() + top), vec2(side, side));
        pattern(&p, at, c, TEXT);
        let y = at.bottom() + 40.0;
        text(&c.code()).size(28.0).weight(600.0).at(&p, pos2(sq.center().x, y), Align2::CENTER_CENTER);
        if !c.checked {
            text(t("Сверьте узор и число с этим человеком"))
                .size(14.0)
                .color(MUTED)
                .at(&p, pos2(sq.center().x, y + 29.0), Align2::CENTER_CENTER);
            let b = rect(sq.center().x - 70.0, y + 48.0, 140.0, 40.0);
            if ui::button(u, b, t("Совпали"), Kind::Main) {
                act = Some(Act::Edit(c.id.clone(), Change::Checked));
            }
        }
        let r = rect(X, 460.0, FULL, 56.0);
        let f = field(u, r, "person-name", t("Имя для себя"), &mut self.friends.name, false, MAX_NAME);
        if f.changed {
            self.friends.renaming = Some((c.id.clone(), self.friends.name.clone()));
        }
        let r = rect(X, 528.0, FULL, 72.0);
        if let Some(on) = self.direct(u, r, c) {
            act = Some(Act::Edit(c.id.clone(), Change::Direct(on)));
        }
        let half = (FULL - 12.0) / 2.0;
        let sure = self.friends.sure.is_some_and(|t| t.elapsed() < Duration::from_secs(4));
        if sure {
            u.ctx().request_repaint_after(Duration::from_millis(500));
        }
        let left = rect(X, 612.0, half, 56.0);
        if ui::button(u, left, if sure { t("Точно удалить") } else { t("Удалить") }, Kind::Alt) {
            if sure {
                self.friends.card = None;
                return Some(Act::Edit(c.id.clone(), Change::Forget));
            }
            self.friends.sure = Some(Instant::now());
        }
        let right = rect(X + half + 12.0, 612.0, half, 56.0);
        if who.calls() {
            if ui::button(u, right, t("Получить файлы"), Kind::Main) {
                act = Some(Act::Call(c.id.clone()));
            }
        } else if ui::button(u, right, t("Отправить файлы"), Kind::Main) {
            self.to = Some(c.id.clone());
            self.tab = Tab::Send;
        }
        act
    }

    /// Строка «P2P»: можно ли соединяться с этим человеком напрямую.
    pub(super) fn direct(&self, u: &Ui, r: Rect, c: &Contact) -> Option<bool> {
        ui::row(u, r);
        let hidden = self.cfg.privacy.hide_ip;
        let hint = if hidden { t("Включено «Скрывать IP»") } else { t("Быстрее Tor, если включено у обоих") };
        let at = r.left_center() + vec2(20.0, 0.0);
        text("P2P").weight(500.0).at(u.painter(), at - vec2(0.0, 10.0), Align2::LEFT_CENTER);
        text(hint).width(r.width() - 96.0).size(14.0).color(MUTED).at(u.painter(), at + vec2(0.0, 11.0), Align2::LEFT_CENTER);
        if hidden {
            return None;
        }
        let mut on = c.p2p;
        ui::switch(u, r.right_center() - vec2(20.0, 0.0), &mut on, t("P2P с контактом")).then_some(on)
    }

    /// QR-код во весь квадрат и ссылка под ним.
    pub(super) fn code_and_link(&mut self, u: &mut Ui, link: &str) {
        let p = u.painter().clone();
        if !self.qr.as_ref().is_some_and(|q| q.is_for(link)) {
            self.qr = Qr::new(link);
        }
        if let Some(q) = &self.qr {
            q.paint(&p, square());
        }
        let r = rect(X, 460.0, FULL, 56.0);
        ui::row(u, r);
        text(link).width(308.0).at(&p, r.left_center() + vec2(20.0, 0.0), Align2::LEFT_CENTER);
        let fresh = self.copied.is_some_and(|t| t.elapsed() < Duration::from_millis(1500));
        let (ic, label) = if fresh { (Icon::Check, t("Скопировано")) } else { (Icon::Copy, t("Скопировать ссылку")) };
        if ui::icon_button(u, rect(r.right() - 48.0, r.top() + 8.0, 40.0, 40.0), ic, label, TEXT, BG) {
            copy(u.ctx(), link);
            self.copied = Some(Instant::now());
        }
        if fresh {
            u.ctx().request_repaint_after(Duration::from_millis(200));
        }
    }
}

/// Правка контакта.
pub enum Change {
    Checked,
    Name(String),
    Direct(bool),
    Forget,
}

/// Имя и подпись справа от узора.
pub fn line(p: &Painter, r: Rect, name: &str, hint: &str, width: f32) {
    let at = r.left_center() + vec2(70.0, 0.0);
    text(name).weight(500.0).width(width).at(p, at - vec2(0.0, 10.0), Align2::LEFT_CENTER);
    text(hint).size(14.0).color(MUTED).width(width).at(p, at + vec2(0.0, 11.0), Align2::LEFT_CENTER);
}

fn title(u: &Ui, s: &str, hint: &str) {
    text(s).size(28.0).weight(600.0).at(u.painter(), pos2(X + 4.0, 85.0), Align2::LEFT_CENTER);
    text(hint).color(MUTED).width(FULL - 8.0).rows(2).at(u.painter(), pos2(X + 4.0, 104.0), Align2::LEFT_TOP);
}

struct Typed {
    changed: bool,
    enter: bool,
}

fn field(u: &mut Ui, r: Rect, id: &str, hint: &str, value: &mut String, secret: bool, limit: usize) -> Typed {
    ui::row(u, r);
    let edit = eframe::egui::TextEdit::singleline(value)
        .id(eframe::egui::Id::unique(id))
        .password(secret)
        .char_limit(limit)
        .hint_text(eframe::egui::RichText::new(hint).color(MUTED))
        .font(eframe::egui::FontId::proportional(15.0))
        .text_color(TEXT)
        .frame(eframe::egui::Frame::NONE)
        .margin(eframe::egui::Margin::ZERO)
        .align(Align2::LEFT_CENTER);
    let resp = u.put(rect(r.left() + 20.0, r.top() + 14.0, r.width() - 40.0, 28.0), edit);
    let enter = resp.lost_focus() && u.input(|i| i.key_pressed(eframe::egui::Key::Enter));
    Typed { changed: resp.changed(), enter }
}
