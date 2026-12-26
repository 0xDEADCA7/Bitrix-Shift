//! Чтение QR-кода с камеры, из картинки и из буфера обмена.

use std::{
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use image::{DynamicImage, GrayImage};

/// Находит на картинке ссылку или приглашение Bitrix; посторонние коды пропускает.
pub fn decode(img: &GrayImage) -> Option<String> {
    let mut p = rqrr::PreparedImage::prepare_from_greyscale(img.width() as usize, img.height() as usize, |x, y| {
        img.get_pixel(x as u32, y as u32).0[0]
    });
    p.detect_grids()
        .iter()
        .filter_map(|g| g.decode().ok())
        .map(|(_, s)| s)
        .find(|s| bitrix::meet::Invite::is(s) || bitrix::client::Link::parse(s).is_ok())
}

fn decode_any(img: DynamicImage) -> Result<String> {
    let big = img.width().max(img.height());
    let img = if big > 1600 { img.thumbnail(1600, 1600) } else { img };
    let gray = img.to_luma8();
    decode(&gray).or_else(|| {
        // Светлый код на тёмном фоне.
        let mut inv = gray;
        image::imageops::invert(&mut inv);
        decode(&inv)
    })
    .context("На картинке нет QR-кода Bitrix")
}

pub fn from_file(path: &Path) -> Result<String> {
    decode_any(image::ImageReader::open(path)?.with_guessed_format()?.decode().context("Не удалось открыть картинку")?)
}

/// Берёт из буфера ссылку или картинку с кодом.
pub fn from_clipboard() -> Result<String> {
    let mut c = arboard::Clipboard::new()?;
    if let Ok(t) = c.get_text()
        && !t.trim().is_empty()
    {
        return Ok(t.trim().to_owned());
    }
    let Ok(i) = c.get_image() else { bail!("Буфер обмена пуст") };
    let img = image::RgbaImage::from_raw(i.width as u32, i.height as u32, i.bytes.into_owned()).context("Повреждённая картинка")?;
    decode_any(img.into())
}

#[derive(Default)]
pub struct Shot {
    pub frame: Option<image::RgbImage>,
    pub found: Option<String>,
    pub error: Option<String>,
}

/// Камера живёт в своём потоке и выключается вместе с этим объектом.
pub struct Camera {
    pub shot: Arc<Mutex<Shot>>,
    stop: Arc<AtomicBool>,
}

impl Camera {
    pub fn start(repaint: impl Fn() + Send + 'static) -> Self {
        let shot = Arc::new(Mutex::new(Shot::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let (s, q) = (shot.clone(), stop.clone());
        std::thread::spawn(move || {
            if let Err(e) = run(&s, &q, &repaint) {
                tracing::warn!("камера: {e:#}");
                s.lock().unwrap().error = Some("Камера не найдена или занята".into());
                repaint();
            }
        });
        Self { shot, stop }
    }
}

impl Drop for Camera {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn run(shot: &Mutex<Shot>, stop: &AtomicBool, repaint: &impl Fn()) -> Result<()> {
    use nokhwa::{
        Camera,
        pixel_format::RgbFormat,
        utils::{CameraIndex, RequestedFormat, RequestedFormatType, Resolution},
    };
    let want = RequestedFormatType::HighestResolution(Resolution::new(1280, 720));
    let open = |t| Camera::new(CameraIndex::Index(0), RequestedFormat::new::<RgbFormat>(t));
    let mut cam = open(want).or_else(|_| open(RequestedFormatType::AbsoluteHighestFrameRate))?;
    cam.open_stream()?;
    let mut looked = Instant::now();
    let mut errors = 0;
    while !stop.load(Ordering::Relaxed) {
        let frame = match cam.frame().and_then(|b| b.decode_image::<RgbFormat>()) {
            Ok(f) => f,
            Err(e) => {
                errors += 1;
                if errors > 30 {
                    return Err(e.into());
                }
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        errors = 0;
        let (w, h) = frame.dimensions();
        let Some(img) = image::RgbImage::from_raw(w, h, frame.into_raw()) else { continue };
        let side = w.min(h);
        let img = image::imageops::crop_imm(&img, (w - side) / 2, (h - side) / 2, side, side).to_image();
        let found = if looked.elapsed() > Duration::from_millis(150) {
            looked = Instant::now();
            decode(&image::imageops::grayscale(&img))
        } else {
            None
        };
        let mut s = shot.lock().unwrap();
        s.frame = Some(img);
        if found.is_some() {
            s.found = found;
        }
        drop(s);
        repaint();
    }
    let _ = cam.stop_stream();
    Ok(())
}