use egui::{Color32, Context, FontFamily, Id};

/// Optional overrides. Unspecified fields inherit the application theme.
#[derive(Clone, Default)]
pub struct ButtonStyle {
    pub fill: Option<Color32>,
    pub ink: Option<Color32>,
    pub radius: Option<u8>,
    pub size: Option<f32>,
    pub weight: Option<f32>,
    pub family: Option<FontFamily>,
}

#[derive(Clone)]
pub struct Theme {
    pub motion: Motion,
    pub background: Color32,
    pub surface: Color32,
    pub raised: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub error: Color32,
    pub family: FontFamily,
    pub primary: ButtonStyle,
    pub secondary: ButtonStyle,
    pub disabled: ButtonStyle,
}

impl Default for Theme {
    fn default() -> Self {
        Self {
            motion: Motion::default(),
            background: crate::BG,
            surface: crate::SURFACE,
            raised: crate::RAISED,
            text: crate::TEXT,
            muted: crate::MUTED,
            error: crate::BAD,
            family: FontFamily::Proportional,
            primary: Default::default(),
            secondary: Default::default(),
            disabled: Default::default(),
        }
    }
}

impl Theme {
    pub fn install(self, ctx: &Context) {
        ctx.data_mut(|d| d.insert_temp(Id::unique("bitrix_ui.theme"), self));
        ctx.request_repaint();
    }
    pub fn current(ctx: &Context) -> Self {
        ctx.data(|d| d.get_temp(Id::unique("bitrix_ui.theme")))
            .unwrap_or_default()
    }
}
/// Transition times are in seconds. Pulse speed is in radians per second.
#[derive(Clone, Copy)]
pub struct Motion {
    pub hover: f32,
    pub toggle: f32,
    pub progress: f32,
    pub pulse: f64,
}
impl Default for Motion {
    fn default() -> Self {
        Self {
            hover: 0.12,
            toggle: 0.14,
            progress: 0.25,
            pulse: 2.4,
        }
    }
}
impl Motion {
    pub const OFF: Self = Self {
        hover: 0.0,
        toggle: 0.0,
        progress: 0.0,
        pulse: 0.0,
    };
}

/// Interpolate a normalized value with a stable id and a caller-defined easing curve.
pub fn transition(
    ctx: &Context,
    id: Id,
    active: bool,
    seconds: f32,
    ease: impl FnOnce(f32) -> f32,
) -> f32 {
    let target = if active { 1.0 } else { 0.0 };
    let t = ctx.animate_value_with_time(id, target, seconds.max(0.0));
    ease(t)
}
