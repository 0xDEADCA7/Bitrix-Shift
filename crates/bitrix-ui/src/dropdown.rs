use crate::{Icon, Theme, hit, icon, plate, text};
use egui::{Align2, Frame, Key, Popup, Rect, Sense, Stroke, Ui, vec2};

/// A compact single-select menu. Use a stable key and unique option labels.
/// Returns true when the selected index changes. The caller owns the selection.
pub fn dropdown(
    ui: &Ui,
    key: impl std::hash::Hash + std::fmt::Debug,
    r: Rect,
    label: &str,
    options: &[&str],
    selected: &mut usize,
) -> bool {
    let Some(current) = options.get(*selected) else {
        return false;
    };
    let theme = Theme::current(ui.ctx());
    let button = hit(ui, ("dropdown", key), r, label, true);
    let popup = Popup::from_toggle_button_response(&button);
    let open = popup.is_open();
    let mut next = *selected;
    plate(ui, &button, 15, theme.surface);
    text(current)
        .color(theme.text)
        .weight(500.0)
        .width(r.width() - 54.0)
        .at(
            ui.painter(),
            r.left_center() + vec2(16.0, 0.0),
            Align2::LEFT_CENTER,
        );
    let c = r.right_center() - vec2(20.0, 0.0);
    let dy = if open { -2.5 } else { 2.5 };
    ui.painter().line(
        vec![c + vec2(-5.0, -dy), c + vec2(0.0, dy), c + vec2(5.0, -dy)],
        Stroke::new(1.7, theme.text),
    );
    let frame = Frame::NONE
        .inner_margin(5)
        .corner_radius(17)
        .fill(theme.raised);
    popup.frame(frame).width(r.width()).gap(4.0).show(|menu| {
        menu.spacing_mut().item_spacing = vec2(0.0, 0.0);
        let cursor = button.id.with("cursor");
        let mut index = if button.clicked() {
            *selected
        } else {
            menu.ctx()
                .data(|d| d.get_temp::<usize>(cursor))
                .unwrap_or(*selected)
                .min(options.len() - 1)
        };
        let (up, down, accept) = menu.input_mut(|i| {
            (
                i.consume_key(egui::Modifiers::NONE, Key::ArrowUp),
                i.consume_key(egui::Modifiers::NONE, Key::ArrowDown),
                i.consume_key(egui::Modifiers::NONE, Key::Enter),
            )
        });
        if up {
            index = (index + options.len() - 1) % options.len();
        }
        if down {
            index = (index + 1) % options.len();
        }
        for (i, &name) in options.iter().enumerate() {
            let (area, _) = menu.allocate_exact_size(vec2(r.width() - 10.0, 37.0), Sense::hover());
            let item = hit(menu, (button.id, i), area, name, true);
            if item.hovered() && menu.input(|i| i.pointer.delta() != egui::Vec2::ZERO) {
                index = i;
            }
            if i == index || item.has_focus() {
                menu.painter().rect_filled(area, 12, theme.surface);
            }
            text(name).weight(500.0).width(area.width() - 44.0).at(
                menu.painter(),
                area.left_center() + vec2(11.0, 0.0),
                Align2::LEFT_CENTER,
            );
            if i == *selected {
                icon(
                    menu.painter(),
                    Icon::Check,
                    area.right_center() - vec2(15.0, 0.0),
                    16.0,
                    theme.text,
                );
            }
            if item.clicked() || (accept && i == index && !button.clicked()) {
                next = i;
                menu.close();
                button.request_focus();
            }
        }
        menu.ctx().data_mut(|d| d.insert_temp(cursor, index));
    });
    let changed = next != *selected;
    *selected = next;
    changed
}
