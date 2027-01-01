//! Очистка метаданных без изменения оригинала и без временных копий.
//!
//! Результат очистки описан списком участков: «взять из оригинала», «вот эти
//! байты», «нули». Получатель видит уже чистый файл, на диск ничего не пишется.
//!
//! Правило одно: оставляем только то, что нужно для показа содержимого. Если
//! формат незнаком или файл повреждён, возвращаем ошибку, а не «чисто».

mod docs;
mod image;
mod media;
mod xml;
mod zip;

use std::{borrow::Cow, fs::File, io, path::Path};

use anyhow::{Context, Result, bail};
use bytes::Bytes;

/// Сколько готовы держать в памяти для форматов, которые разбираются целиком.
const IN_MEMORY: u64 = 1 << 30;
const DEPTH: u8 = 4;

// ---------------------------------------------------------------- источник

#[derive(Clone, Copy)]
pub(crate) enum Src<'a> {
    File(&'a File, u64),
    Mem(&'a [u8]),
}

pub(crate) fn pread(f: &File, buf: &mut [u8], off: u64) -> io::Result<usize> {
    #[cfg(windows)]
    return std::os::windows::fs::FileExt::seek_read(f, buf, off);
    #[cfg(unix)]
    return std::os::unix::fs::FileExt::read_at(f, buf, off);
}

impl<'a> Src<'a> {
    fn len(&self) -> u64 {
        match self {
            Self::File(_, n) => *n,
            Self::Mem(b) => b.len() as u64,
        }
    }

    fn read(&self, mut off: u64, mut buf: &mut [u8]) -> Result<()> {
        if off.checked_add(buf.len() as u64).is_none_or(|e| e > self.len()) {
            bail!("файл обрезан");
        }
        match self {
            Self::Mem(b) => buf.copy_from_slice(&b[off as usize..off as usize + buf.len()]),
            Self::File(f, _) => {
                while !buf.is_empty() {
                    let n = pread(f, buf, off)?;
                    if n == 0 {
                        bail!("файл обрезан");
                    }
                    off += n as u64;
                    buf = &mut buf[n..];
                }
            }
        }
        Ok(())
    }

    fn bytes(&self, off: u64, len: u64) -> Result<Vec<u8>> {
        if len > IN_MEMORY || off.checked_add(len).is_none_or(|e| e > self.len()) {
            bail!("файл обрезан");
        }
        let mut b = vec![0; len as usize];
        self.read(off, &mut b)?;
        Ok(b)
    }

    fn head(&self, n: u64) -> Result<Vec<u8>> {
        self.bytes(0, n.min(self.len()))
    }

    fn all(&self) -> Result<Cow<'a, [u8]>> {
        match self {
            Self::Mem(b) => Ok(Cow::Borrowed(b)),
            Self::File(_, n) if *n > IN_MEMORY => bail!("файл этого типа больше гигабайта"),
            Self::File(_, n) => Ok(Cow::Owned(self.bytes(0, *n)?)),
        }
    }
}

pub(crate) fn be16(b: &[u8], at: usize) -> Result<u16> {
    Ok(u16::from_be_bytes(b.get(at..at + 2).context("файл обрезан")?.try_into()?))
}
pub(crate) fn be32(b: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_be_bytes(b.get(at..at + 4).context("файл обрезан")?.try_into()?))
}
pub(crate) fn be64(b: &[u8], at: usize) -> Result<u64> {
    Ok(u64::from_be_bytes(b.get(at..at + 8).context("файл обрезан")?.try_into()?))
}
pub(crate) fn le16(b: &[u8], at: usize) -> Result<u16> {
    Ok(be16(b, at)?.swap_bytes())
}
pub(crate) fn le32(b: &[u8], at: usize) -> Result<u32> {
    Ok(be32(b, at)?.swap_bytes())
}

// ---------------------------------------------------------------- результат

#[derive(Debug)]
enum Kind {
    Copy(u64),
    Data(Bytes),
    Zero,
}

#[derive(Debug)]
struct Part {
    start: u64,
    len: u64,
    kind: Kind,
}

/// Чистый файл как список участков.
#[derive(Debug, Default)]
pub struct Clean {
    parts: Vec<Part>,
    len: u64,
}

impl Clean {
    pub fn len(&self) -> u64 {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn push(&mut self, len: u64, kind: Kind) {
        if len > 0 {
            self.parts.push(Part { start: self.len, len, kind });
            self.len += len;
        }
    }
    fn copy(&mut self, off: u64, len: u64) {
        if let Some(Part { len: n, kind: Kind::Copy(from), .. }) = self.parts.last_mut()
            && *from + *n == off
        {
            *n += len;
            self.len += len;
            return;
        }
        self.push(len, Kind::Copy(off));
    }
    fn put(&mut self, b: impl Into<Bytes>) {
        let b = b.into();
        self.push(b.len() as u64, Kind::Data(b));
    }
    fn zero(&mut self, len: u64) {
        self.push(len, Kind::Zero);
    }

    fn read_from(&self, src: &Src, pos: u64, buf: &mut [u8]) -> Result<usize> {
        if pos >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let i = self.parts.partition_point(|p| p.start + p.len <= pos);
        let p = &self.parts[i];
        let at = pos - p.start;
        let n = (p.len - at).min(buf.len() as u64) as usize;
        match &p.kind {
            Kind::Copy(from) => src.read(from + at, &mut buf[..n])?,
            Kind::Data(d) => buf[..n].copy_from_slice(&d[at as usize..at as usize + n]),
            Kind::Zero => buf[..n].fill(0),
        }
        Ok(n)
    }

    /// Читает кусок чистого файла; ноль означает конец.
    pub fn read_at(&self, file: &File, original: u64, pos: u64, buf: &mut [u8]) -> io::Result<usize> {
        self.read_from(&Src::File(file, original), pos, buf).map_err(io::Error::other)
    }

    /// Создаёт новый файл. Существующий путь может вести к самому оригиналу.
    pub fn save(&self, from: &Path, to: &Path) -> Result<()> {
        let f = File::open(from)?;
        let size = f.metadata()?.len();
        let mut out = io::BufWriter::with_capacity(1 << 20, File::create_new(to)?);
        let mut buf = vec![0; 1 << 20];
        let mut pos = 0;
        while pos < self.len {
            let n = self.read_at(&f, size, pos, &mut buf)?;
            io::Write::write_all(&mut out, &buf[..n])?;
            pos += n as u64;
        }
        out.into_inner().map_err(|e| e.into_error())?.sync_all()?;
        Ok(())
    }

    fn render(&self, src: &Src) -> Result<Vec<u8>> {
        if self.len > IN_MEMORY {
            bail!("файл этого типа больше гигабайта");
        }
        let mut out = vec![0; self.len as usize];
        let mut pos = 0;
        while pos < out.len() {
            pos += self.read_from(src, pos as u64, &mut out[pos..])?;
        }
        Ok(out)
    }
}

/// Правки поверх файла той же длины: смещения внутри контейнера не меняются.
#[derive(Default)]
struct Patches(Vec<(u64, u64, Option<Vec<u8>>)>);

impl Patches {
    fn set(&mut self, off: u64, data: Vec<u8>) {
        self.0.push((off, data.len() as u64, Some(data)));
    }
    fn wipe(&mut self, off: u64, len: u64) {
        self.0.push((off, len, None));
    }
    fn build(mut self, total: u64) -> Result<Clean> {
        // Стирание внутри уже стёртого обычно; более длинный участок важнее.
        self.0.sort_by_key(|p| (p.0, std::cmp::Reverse(p.1)));
        let mut out = Clean::default();
        let mut pos = 0;
        for (off, len, data) in self.0 {
            let end = off.checked_add(len).filter(|e| *e <= total).context("файл повреждён")?;
            if end <= pos {
                continue;
            }
            if off > pos {
                out.copy(pos, off - pos);
                pos = off;
            }
            match data {
                Some(d) => out.put(d[(pos - off) as usize..].to_vec()),
                None => out.zero(end - pos),
            }
            pos = end;
        }
        out.copy(pos, total - pos);
        Ok(out)
    }
}

// ---------------------------------------------------------------- выбор формата

/// `Ok(None)` значит, что в таком формате скрытых сведений не бывает.
pub fn clean(path: &Path) -> Result<Option<Clean>> {
    let f = File::open(path).context("файл не открывается")?;
    let len = f.metadata()?.len();
    let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    // Разбор чужих форматов не должен ронять приложение.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| scan(&Src::File(&f, len), &name, 0)))
        .unwrap_or_else(|_| bail!("файл повреждён"))
}

/// Чистит вложенный файл целиком в памяти.
fn nested(b: &[u8], name: &str, depth: u8) -> Result<Option<Vec<u8>>> {
    if depth >= DEPTH {
        bail!("слишком много вложенных архивов");
    }
    let src = Src::Mem(b);
    scan(&src, name, depth + 1)?.map(|c| c.render(&src)).transpose()
}

fn extension(name: &str) -> String {
    let leaf = name.rsplit(['/', '\\']).next().unwrap_or(name);
    leaf.rsplit_once('.').map(|x| x.1.to_ascii_lowercase()).unwrap_or_default()
}

/// Текстовые форматы, где автор или место записаны прямо в тексте.
const TELLING_TEXT: [&str; 14] =
    ["eml", "mbox", "ics", "vcf", "fb2", "gpx", "kml", "tcx", "xmp", "ps", "eps", "ai", "torrent", "url"];

fn scan(src: &Src, name: &str, depth: u8) -> Result<Option<Clean>> {
    if src.len() == 0 {
        return Ok(None);
    }
    let ext = extension(name);
    let h = src.head(1024)?;
    let at = |i: usize, s: &[u8]| h.get(i..i + s.len()) == Some(s);
    if at(0, &[0xFF, 0xD8, 0xFF]) {
        return image::jpeg(&src.all()?).map(Some);
    }
    if at(0, b"\x89PNG\r\n\x1a\n") {
        return image::png(&src.all()?).map(Some);
    }
    if at(0, b"GIF8") {
        return image::gif(&src.all()?).map(Some);
    }
    if at(0, b"RIFF") && at(8, b"WEBP") {
        return image::webp(&src.all()?).map(Some);
    }
    if at(0, b"RIFF") && at(8, b"WAVE") {
        return media::wav(src, true).map(Some);
    }
    if at(0, b"FORM") && (at(8, b"AIFF") || at(8, b"AIFC")) {
        return media::wav(src, false).map(Some);
    }
    if at(0, b"RIFF") && at(8, b"AVI ") {
        return media::avi(src).map(Some);
    }
    if at(0, b"II*\0") || at(0, b"MM\0*") {
        return image::tiff(&src.all()?).map(Some);
    }
    if [&b"ftyp"[..], b"moov", b"wide", b"mdat", b"free", b"skip", b"pnot"].iter().any(|t| at(4, t)) {
        return media::bmff(src).map(Some);
    }
    if at(0, &[0x1A, 0x45, 0xDF, 0xA3]) {
        return media::matroska(src).map(Some);
    }
    if at(0, b"fLaC") {
        return media::flac(src, 0).map(Some);
    }
    if at(0, b"OggS") {
        return media::ogg(src).map(Some);
    }
    let sync = h.len() > 1 && h[0] == 0xFF && h[1] & 0xE0 == 0xE0;
    if at(0, b"ID3") || (sync && ["mp3", "mp2", "aac"].contains(&ext.as_str())) {
        return media::mp3(src).map(Some);
    }
    if h.windows(5).any(|w| w == b"%PDF-") {
        return docs::pdf(&src.all()?, depth).map(Some);
    }
    if at(0, b"PK\x03\x04") || at(0, b"PK\x05\x06") {
        return zip::zip(src, depth).map(Some);
    }
    if at(0, b"{\\rtf") {
        return docs::rtf(&src.all()?).map(Some);
    }
    if at(4, b"jP  ") {
        return media::jp2(src).map(Some);
    }
    if at(0, &[1, 0, 0, 0]) && at(40, b" EMF") {
        return media::emf(src).map(Some);
    }
    if at(0, &[0xD7, 0xCD, 0xC6, 0x9A]) {
        return Ok(None);
    }
    // Шрифты внутри документов и книг описывают себя, а не автора документа.
    if depth > 0 && [&[0, 1, 0, 0, 0][..], b"OTTO", b"true", b"ttcf", b"wOFF", b"wOF2"].iter().any(|m| at(0, m)) {
        return Ok(None);
    }
    if is_program(&h, &ext) {
        return Ok(None);
    }
    for (magic, why) in [
        (&[0xD0, 0xCF, 0x11, 0xE0][..], "старый формат Office, сохраните как docx, xlsx или pptx"),
        (b"Rar!", "архив RAR не поддерживается, упакуйте в ZIP"),
        (b"7z\xBC\xAF", "архив 7z не поддерживается, упакуйте в ZIP"),
        (&[0x1F, 0x8B], "архив GZ не поддерживается, упакуйте в ZIP"),
    ] {
        if at(0, magic) {
            bail!("{why}");
        }
    }
    // У BMP и ICO нет полей для сведений об авторе.
    if at(0, b"BM") && ext == "bmp" && h.len() > 18 && [12, 40, 52, 56, 64].contains(&le32(&h, 14)?) {
        return Ok(None);
    }
    if at(0, &[0, 0, 1, 0]) && ext == "ico" {
        return Ok(None);
    }
    if TELLING_TEXT.contains(&ext.as_str()) || at(0, b"%!PS") {
        bail!("сведения записаны прямо в тексте файла");
    }
    if is_text(src)? {
        let low = String::from_utf8_lossy(&h).to_ascii_lowercase();
        if ext == "svg" || low.contains("<svg") {
            return docs::svg(&src.all()?, depth).map(Some);
        }
        if ["html", "htm", "xhtml", "mht", "mhtml"].contains(&ext.as_str()) || low.contains("<html") {
            if ext.starts_with("mht") {
                bail!("формат не поддерживается");
            }
            return docs::html(&src.all()?, depth).map(Some);
        }
        return Ok(None);
    }
    bail!("формат не поддерживается")
}

/// Программы и установщики отдаём как есть: любая правка сломает подпись или
/// самопроверку, а человек и так знает, что отправляет программу.
fn is_program(h: &[u8], ext: &str) -> bool {
    let office = h.starts_with(&[0xD0, 0xCF, 0x11, 0xE0]);
    [&b"MZ"[..], b"\x7FELF", b"dex\n", b"\0asm", b"!<arch>\n", &[0xED, 0xAB, 0xEE, 0xDB]].iter().any(|m| h.starts_with(m))
        || [[0xFE, 0xED, 0xFA, 0xCE], [0xFE, 0xED, 0xFA, 0xCF], [0xCE, 0xFA, 0xED, 0xFE], [0xCF, 0xFA, 0xED, 0xFE], [0xCA, 0xFE, 0xBA, 0xBE]]
            .iter()
            .any(|m| h.starts_with(m))
        || (office && ["msi", "msp", "mst"].contains(&ext))
        || ["dmg", "pkg"].contains(&ext)
}

/// Весь файл — читаемый текст: UTF-8, UTF-16 с меткой или старая кодировка.
fn is_text(src: &Src) -> Result<bool> {
    let h = src.head(2)?;
    if h == [0xFF, 0xFE] || h == [0xFE, 0xFF] {
        let b = src.all()?;
        let unit = if h[0] == 0xFF { u16::from_le_bytes } else { u16::from_be_bytes };
        let mut chars = char::decode_utf16(b.chunks_exact(2).map(|c| unit([c[0], c[1]])));
        return Ok(b.len() % 2 == 0 && chars.all(|c| c.is_ok_and(|c| c as u32 > 0x1F || printable(c as u8))));
    }
    let mut off = 0;
    let mut tail: Vec<u8> = Vec::new();
    while off < src.len() {
        let n = (src.len() - off).min(1 << 20);
        let mut b = std::mem::take(&mut tail);
        b.extend(src.bytes(off, n)?);
        off += n;
        if !b.iter().all(|c| printable(*c)) {
            return Ok(false);
        }
        match std::str::from_utf8(&b) {
            Ok(_) => {}
            Err(e) if e.error_len().is_none() && off < src.len() => tail = b[e.valid_up_to()..].to_vec(),
            // Старые кириллические тексты: один байт на букву, без управляющих символов.
            Err(_) => return Ok(src.len() < 16 << 20 && src.all()?.iter().all(|c| printable(*c))),
        }
    }
    Ok(true)
}

/// Управляющие символы в тексте не встречаются, зато есть в любом двоичном файле.
fn printable(c: u8) -> bool {
    c >= 0x20 || matches!(c, 9 | 10 | 12 | 13 | 0x1A | 0x1B)
}

#[cfg(test)]
mod tests;
