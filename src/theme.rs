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
