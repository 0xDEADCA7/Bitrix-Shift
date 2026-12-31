#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod scan;
use bitrix_ui as ui;

use eframe::{egui, egui_wgpu::{WgpuSetup, wgpu}};

fn main() -> eframe::Result {
    // Эту копию Windows запустила с правами администратора: окно ей не нужно.
    if let Some(code) = bitrix::firewall::helper() {
        std::process::exit(code);
    }
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).init();
    let mut options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Bitrix")
            .with_inner_size([ui::W, ui::H])
            .with_resizable(false)
            .with_maximize_button(false)
            .with_decorations(false)
            .with_transparent(true)
            .with_icon(ui::app_icon(128)),
        centered: true,
        persist_window: false,
        ..Default::default()
    };
    // Без этого DirectX 12 рисует окно непрозрачным, и углы получаются чёрными.
    if let WgpuSetup::CreateNew(s) = &mut options.wgpu_options.wgpu_setup {
        s.instance_descriptor.backend_options.dx12.presentation_system = wgpu::Dx12SwapchainKind::DxgiFromVisual;
    }
    // Файлы из командной строки и «Отправить → Bitrix» сразу попадают в список.
    let files = std::env::args_os().skip(1).map(Into::into).collect();
    eframe::run_native("Bitrix", options, Box::new(|cc| Ok(Box::new(app::App::new(cc, files)?))))
}
