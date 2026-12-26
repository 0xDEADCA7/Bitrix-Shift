//! Видео и звук. Кадры не пересжимаются.
//!
//! MP4, MOV, HEIC, AVIF, MKV, WebM и AVI правим на месте: длина файла и все
//! смещения внутри остаются прежними, а сведения заменяются пустотой.

use anyhow::{Context, Result, bail};

use super::{Clean, Patches, Src, be16, be32, be64, image::icc_in_place, le32};

// ---------------------------------------------------------------- H.264 и HEVC

/// Камеры и кодировщики пишут подписи прямо в видеопоток (SEI, тип 5).
/// Заполняем их, не меняя длину блока.
fn sei(nal: &[u8], hevc: bool) -> Option<Vec<u8>> {
    let head = if hevc { 2 } else { 1 };
    let t = if hevc { (*nal.first()? >> 1) & 0x3F } else { *nal.first()? & 0x1F };
    if !(if hevc { t == 39 || t == 40 } else { t == 6 }) {
        return None;
    }
    let (mut raw, mut map, mut guards, mut zeros) = (Vec::new(), Vec::new(), Vec::new(), 0);
    for (i, &b) in nal.iter().enumerate().skip(head) {
        if zeros >= 2 && b == 3 {
            guards.push(i);
            zeros = 0;
            continue;
        }
        raw.push(b);
        map.push(i);
        zeros = if b == 0 { zeros + 1 } else { 0 };
    }
    let mut out: Option<Vec<u8>> = None;
    let mut p = 0;
    while p + 2 < raw.len() {
        let mut num = || {
            let mut v = 0usize;
            while *raw.get(p)? == 0xFF {
                v += 255;
                p += 1;
            }
            v += raw[p] as usize;
            p += 1;
            Some(v)
        };
        let (kind, size) = (num()?, num()?);
        // Обрезанный блок с подписью всё равно стираем до конца.
        let end = (p + size).min(raw.len());
        if kind == 5 && end > p {
            let o = out.get_or_insert_with(|| nal.to_vec());
            map[p..end].iter().for_each(|i| o[*i] = 0xFF);
            for g in guards.iter().filter(|g| (map[p]..=map[end - 1]).contains(*g)) {
                o[g - 2..*g].fill(0);
            }
        }
        p = end;
    }
    out
}

/// Проходит по кадру, где перед каждым блоком записана его длина.
fn frame(src: &Src, off: u64, len: u64, size: u64, hevc: bool, x: &mut Patches) -> Result<()> {
    let mut p = off;
    let end = off + len;
    while p + size + 2 <= end {
        let h = src.bytes(p, size + 1)?;
        let n = h[..size as usize].iter().fold(0u64, |a, b| a << 8 | *b as u64);
        let at = p + size;
        if n == 0 || at + n > end {
            return Ok(());
        }
        let t = if hevc { (h[size as usize] >> 1) & 0x3F } else { h[size as usize] & 0x1F };
        if (if hevc { t == 39 || t == 40 } else { t == 6 })
            && n < 4 << 20
            && let Some(new) = sei(&src.bytes(at, n)?, hevc)
        {
            x.set(at, new);
        }
        p = at + n;
    }
    Ok(())
}

/// Заголовок HEVC тоже может нести подпись кодировщика.
fn hvcc(b: &[u8]) -> Option<Vec<u8>> {
    let mut out = b.to_vec();
    let mut p = 23;
    for _ in 0..*b.get(22)? {
        let n = be16(b, p + 1).ok()?;
        p += 3;
        for _ in 0..n {
            let len = be16(b, p).ok()? as usize;
            let nal = b.get(p + 2..p + 2 + len)?;
            if let Some(new) = sei(nal, true) {
                out[p + 2..p + 2 + len].copy_from_slice(&new);
            }
            p += 2 + len;
        }
    }
    Some(out)
}

// ---------------------------------------------------------------- MP4, MOV, HEIC, AVIF

struct Bx {
    kind: [u8; 4],
    at: u64,
    /// Начало содержимого.
    data: u64,
    end: u64,
}

fn one(src: &Src, p: u64, end: u64) -> Result<Bx> {
    let h = src.bytes(p, 16.min(end - p))?;
    let kind: [u8; 4] = h.get(4..8).context("файл обрезан")?.try_into()?;
    let (head, mut len) = match be32(&h, 0)? {
        0 => (8, end - p),
        1 => (16, be64(&h, 8)?),
        n => (8, n as u64),
    };
    if &kind == b"mdat" {
        len = len.min(end - p);
    }
    if len < head || len > end - p {
        bail!("файл повреждён");
    }
    Ok(Bx { kind, at: p, data: p + head, end: p + len })
}

fn list(src: &Src, mut p: u64, end: u64) -> Result<Vec<Bx>> {
    let mut out = Vec::new();
    while p + 8 <= end {
        let b = one(src, p, end)?;
        p = b.end;
        out.push(b);
    }
    Ok(out)
}

impl Bx {
    fn body(&self, src: &Src) -> Result<Vec<u8>> {
        if self.end - self.data > 256 << 20 {
            bail!("файл повреждён");
        }
        src.bytes(self.data, self.end - self.data)
    }
    fn list(&self, src: &Src) -> Result<Vec<Bx>> {
        list(src, self.data, self.end)
    }
    fn free(&self, x: &mut Patches) {
        x.set(self.at + 4, b"free".to_vec());
        x.wipe(self.data, self.end - self.data);
    }
    /// Время создания и изменения.
    fn times(&self, src: &Src, x: &mut Patches) -> Result<()> {
        let v = src.bytes(self.data, 1)?[0];
        x.wipe(self.data + 4, if v == 1 { 16 } else { 8 });
        Ok(())
    }
}

pub(super) fn bmff(src: &Src) -> Result<Clean> {
    let mut x = Patches::default();
    let mut p = 0;
    let mut seen = false;
    let mut coded = Vec::new();
    while p + 8 <= src.len() {
        let b = match one(src, p, src.len()) {
            Ok(b) => b,
            // После самого файла телефоны иногда дописывают свои данные.
            Err(_) if seen => break,
            Err(e) => return Err(e),
        };
        match &b.kind {
            b"ftyp" | b"styp" | b"mdat" | b"mfra" | b"sidx" | b"ssix" | b"wide" | b"pdin" => {}
            b"moof" => {
                for t in b.list(src)? {
                    if &t.kind == b"uuid" {
                        t.free(&mut x);
                    } else if &t.kind == b"traf" {
                        fragment(src, b.at, &t, &coded, &mut x)?;
                    }
                }
            }
            b"moov" => {
                coded = movie(src, &b, &mut x)?;
                seen = true;
            }
            b"meta" => {
                items(src, &b, &mut x)?;
                seen = true;
            }
            _ => b.free(&mut x),
        }
        p = b.end;
    }
    if !seen {
        bail!("файл обрезан");
    }
    x.build(p)
}

/// Видеодорожка потокового MP4: кадры описаны не в заголовке, а по кускам.
struct Coded {
    track: u32,
    size: u64,
    hevc: bool,
    /// Длина кадра по умолчанию.
    sample: u32,
}

fn fragment(src: &Src, moof: u64, t: &Bx, coded: &[Coded], x: &mut Patches) -> Result<()> {
    let kids = t.list(src)?;
    kids.iter().filter(|c| &c.kind == b"uuid").for_each(|c| c.free(x));
    let h = kids.iter().find(|c| &c.kind == b"tfhd").context("файл повреждён")?.body(src)?;
    let track = be32(&h, 4)?;
    let Some(c) = coded.iter().find(|c| c.track == track) else { return Ok(()) };
    let flags = be32(&h, 0)?;
    let mut p = 8;
    let mut base = moof;
    if flags & 1 != 0 {
        base = be64(&h, p)?;
        p += 8;
    }
    p += 4 * ((flags >> 1 & 1) + (flags >> 3 & 1)) as usize;
    let same = if flags & 0x10 != 0 { be32(&h, p)? } else { c.sample };
    let mut at = base;
    for r in kids.iter().filter(|c| &c.kind == b"trun") {
        let d = r.body(src)?;
        let f = be32(&d, 0)?;
        let mut p = 8;
        if f & 1 != 0 {
            at = base.checked_add_signed(be32(&d, p)? as i32 as i64).context("файл повреждён")?;
            p += 4;
        }
        p += if f & 4 != 0 { 4 } else { 0 };
        for _ in 0..be32(&d, 4)? {
            p += if f & 0x100 != 0 { 4 } else { 0 };
            let mut n = same;
            if f & 0x200 != 0 {
                n = be32(&d, p)?;
                p += 4;
            }
            p += 4 * ((f >> 10 & 1) + (f >> 11 & 1)) as usize;
            // Иначе испорченный счётчик заставил бы крутиться впустую.
            if n == 0 || at + n as u64 > src.len() {
                return Ok(());
            }
            frame(src, at, n as u64, c.size, c.hevc, x)?;
            at += n as u64;
        }
    }
    Ok(())
}

fn movie(src: &Src, b: &Bx, x: &mut Patches) -> Result<Vec<Coded>> {
    let mut coded = Vec::new();
    let mut defaults = Vec::new();
    let kids = b.list(src)?;
    let fragments = kids.iter().any(|k| &k.kind == b"mvex");
    for c in kids {
        match &c.kind {
            b"mvhd" => c.times(src, x)?,
            b"trak" => {
                if let Some((track, size, hevc)) = track(src, &c, fragments, x)? {
                    coded.push(Coded { track, size, hevc, sample: 0 });
                }
            }
            b"mvex" => {
                for t in c.list(src)?.iter().filter(|t| &t.kind == b"trex") {
                    let d = t.body(src)?;
                    defaults.push((be32(&d, 4)?, be32(&d, 16)?));
                }
            }
            b"iods" => {}
            b"cmov" => bail!("сжатый заголовок QuickTime не поддерживается"),
            // Видеорегистраторы держат здесь адреса блоков с координатами.
            b"gps " => {
                let d = c.body(src)?;
                for i in 0..(be32(&d, 4)? as usize).min(d.len() / 8) {
                    let (Ok(off), Ok(len)) = (be32(&d, 8 + i * 8), be32(&d, 12 + i * 8)) else { break };
                    x.wipe(off as u64, len as u64);
                }
                c.free(x);
            }
            _ => c.free(x),
        }
    }
    for c in &mut coded {
        c.sample = defaults.iter().find(|d| d.0 == c.track).map_or(0, |d| d.1);
    }
    Ok(coded)
}

/// Возвращает номер дорожки, размер длины блока и признак HEVC.
fn track(src: &Src, b: &Bx, fragments: bool, x: &mut Patches) -> Result<Option<(u32, u64, bool)>> {
    let kids = b.list(src)?;
    let mdia = kids.iter().find(|k| &k.kind == b"mdia").context("файл повреждён")?.list(src)?;
    let hdlr = mdia.iter().find(|k| &k.kind == b"hdlr").context("файл повреждён")?;
    let kind: [u8; 4] = src.bytes(hdlr.data + 8, 4)?.try_into().unwrap();
    let minf = mdia.iter().find(|k| &k.kind == b"minf").context("файл повреждён")?.list(src)?;
    let stbl = minf.iter().find(|k| &k.kind == b"stbl").context("файл повреждён")?.list(src)?;

    // Дорожки с координатами, показаниями датчиков и временем съёмки.
    if [b"meta", b"mdta", b"tmcd", b"camm", b"gpmd", b"data"].contains(&&kind) {
        if fragments {
            bail!("в потоковом видео есть дорожка со сведениями о съёмке");
        }
        for (off, len) in samples(src, &stbl)? {
            x.wipe(off, len);
        }
        b.free(x);
        return Ok(None);
    }
    let mut id = 0;
    for c in &kids {
        match &c.kind {
            b"tkhd" => {
                c.times(src, x)?;
                let d = c.body(src)?;
                id = be32(&d, if d[0] == 1 { 20 } else { 12 })?;
            }
            b"tref" => c.list(src)?.iter().filter(|t| &t.kind == b"tmcd").for_each(|t| t.free(x)),
            b"mdia" | b"edts" | b"load" | b"tapt" | b"clip" | b"matt" | b"kmat" | b"imap" | b"txas" => {}
            _ => c.free(x),
        }
    }
    for c in &mdia {
        match &c.kind {
            b"mdhd" => c.times(src, x)?,
            b"hdlr" => x.wipe(c.data + 12, (c.end - c.data).saturating_sub(12)),
            b"minf" | b"elng" => {}
            _ => c.free(x),
        }
    }
    for c in &minf {
        match &c.kind {
            b"hdlr" => x.wipe(c.data + 12, (c.end - c.data).saturating_sub(12)),
            b"dinf" => {
                for d in c.list(src)?.iter().filter(|d| &d.kind == b"dref") {
                    for r in list(src, d.data + 8, d.end)? {
                        let flags = be32(&src.bytes(r.data, 4)?, 0)?;
                        if r.end - r.data > 4 {
                            if flags & 1 == 0 {
                                bail!("видео ссылается на другой файл");
                            }
                            x.wipe(r.data + 4, r.end - r.data - 4);
                        }
                    }
                }
            }
            b"uuid" | b"udta" | b"meta" => c.free(x),
            _ => {}
        }
    }
    let mut nal = None;
    for c in &stbl {
        if [b"uuid", b"udta", b"meta"].contains(&&c.kind) {
            c.free(x);
        }
        if &c.kind != b"stsd" || ![b"vide", b"soun"].contains(&&kind) {
            continue;
        }
        for e in list(src, c.data + 8, c.end)? {
            if e.end - e.at >= 24 {
                x.wipe(e.at + 20, 4);
            }
            if &kind != b"vide" || e.end - e.at < 86 {
                continue;
            }
            // Название кодировщика.
            x.wipe(e.at + 50, 32);
            let coded = [b"avc1", b"avc3", b"dva1", b"dvav", b"hvc1", b"hev1", b"dvh1", b"dvhe"].contains(&&e.kind);
            let mut p = e.at + 86;
            while p + 8 <= e.end {
                let Ok(k) = one(src, p, e.end) else { break };
                let d = k.body(src)?;
                match &k.kind {
                    b"avcC" if coded => nal = d.get(4).map(|b| ((b & 3) as u64 + 1, false)),
                    b"hvcC" => {
                        if coded {
                            nal = d.get(21).map(|b| ((b & 3) as u64 + 1, true));
                        }
                        x.set(k.data, hvcc(&d).context("файл повреждён")?);
                    }
                    b"colr" => profile(&k, &d, x)?,
                    b"uuid" | b"udta" => k.free(x),
                    _ => {}
                }
                p = k.end;
            }
        }
    }
    if let Some((size, hevc)) = nal {
        for (off, len) in samples(src, &stbl)? {
            frame(src, off, len, size, hevc, x)?;
        }
    }
    Ok(nal.map(|(size, hevc)| (id, size, hevc)))
}

fn profile(b: &Bx, d: &[u8], x: &mut Patches) -> Result<()> {
    if d.starts_with(b"prof") || d.starts_with(b"rICC") {
        x.set(b.data + 4, icc_in_place(&d[4..])?);
    }
    Ok(())
}

/// Где в файле лежит каждый кадр дорожки.
fn samples(src: &Src, stbl: &[Bx]) -> Result<Vec<(u64, u64)>> {
    let get = |k: &[u8; 4]| stbl.iter().find(|b| &b.kind == k).map(|b| b.body(src)).transpose();
    let Some(sz) = get(b"stsz")? else { bail!("файл повреждён") };
    let (same, count) = (be32(&sz, 4)?, be32(&sz, 8)? as usize);
    if count == 0 {
        return Ok(vec![]);
    }
    if same == 0 && sz.len() < 12 + count * 4 {
        bail!("файл повреждён");
    }
    let mut chunks = Vec::new();
    if let Some(b) = get(b"stco")? {
        for i in 0..be32(&b, 4)? as usize {
            chunks.push(be32(&b, 8 + i * 4)? as u64);
        }
    } else {
        let b = get(b"co64")?.context("файл повреждён")?;
        for i in 0..be32(&b, 4)? as usize {
            chunks.push(be64(&b, 8 + i * 8)?);
        }
    }
    let sc = get(b"stsc")?.context("файл повреждён")?;
    let runs = be32(&sc, 4)? as usize;
    let mut out = Vec::new();
    let mut run = 0;
    'all: for (i, off) in chunks.into_iter().enumerate() {
        while run + 1 < runs && be32(&sc, 8 + (run + 1) * 12)? as usize <= i + 1 {
            run += 1;
        }
        let mut at = off;
        for _ in 0..be32(&sc, 8 + run * 12 + 4)? {
            if out.len() == count {
                break 'all;
            }
            let n = if same > 0 { same } else { be32(&sz, 12 + out.len() * 4)? } as u64;
            if at.checked_add(n).is_none_or(|e| e > src.len()) {
                bail!("файл обрезан");
            }
            out.push((at, n));
            at += n;
        }
    }
    Ok(out)
}

/// HEIC и AVIF: сведения лежат рядом с картинкой отдельными элементами.
fn items(src: &Src, b: &Bx, x: &mut Patches) -> Result<()> {
    let plain = src.bytes(b.data + 4, 4)? == b"hdlr";
    let kids = list(src, b.data + if plain { 0 } else { 4 }, b.end)?;
    let hdlr = kids.iter().find(|k| &k.kind == b"hdlr").context("файл повреждён")?;
    if src.bytes(hdlr.data + 8, 4)? != b"pict" {
        b.free(x);
        return Ok(());
    }
    let mut gone: Vec<(u32, [u8; 4])> = Vec::new();
    let mut idat = None;
    for c in &kids {
        match &c.kind {
            b"hdlr" => x.wipe(c.data + 12, (c.end - c.data).saturating_sub(12)),
            b"idat" => idat = Some(c.data),
            b"pitm" | b"iloc" | b"iref" | b"dinf" | b"grpl" | b"ipro" => {}
            b"iinf" => {
                let v = src.bytes(c.data, 1)?[0];
                for e in list(src, c.data + if v == 0 { 6 } else { 8 }, c.end)? {
                    let d = e.body(src)?;
                    let (id, at) = match d.first() {
                        Some(2) => (be16(&d, 4)? as u32, 8),
                        Some(3) => (be32(&d, 4)?, 10),
                        _ => bail!("старая версия HEIF не поддерживается"),
                    };
                    let kind: [u8; 4] = d.get(at..at + 4).context("файл обрезан")?.try_into()?;
                    let name = d[at + 4..].iter().position(|c| *c == 0).unwrap_or(0);
                    x.set(e.data + at as u64 + 4, vec![b' '; name]);
                    if [b"Exif", b"mime", b"uri "].contains(&&kind) {
                        gone.push((id, kind));
                    }
                }
            }
            b"iprp" => {
                for co in c.list(src)?.iter().filter(|k| &k.kind == b"ipco") {
                    for k in co.list(src)? {
                        match &k.kind {
                            b"colr" => profile(&k, &k.body(src)?, x)?,
                            b"hvcC" => x.set(k.data, hvcc(&k.body(src)?).context("файл повреждён")?),
                            b"udes" | b"uuid" | b"crtt" | b"mdft" => k.free(x),
                            _ => {}
                        }
                    }
                }
            }
            _ => c.free(x),
        }
    }
    if gone.is_empty() {
        return Ok(());
    }
    let d = kids.iter().find(|k| &k.kind == b"iloc").context("файл повреждён")?.body(src)?;
    let v = *d.first().context("файл повреждён")?;
    let sizes = be16(&d, 4)?;
    let mut p = 6;
    let mut num = |n: usize| -> Result<u64> {
        let s = d.get(p..p + n).context("файл обрезан")?;
        p += n;
        Ok(s.iter().fold(0, |a, b| a << 8 | *b as u64))
    };
    let nib = |s: u16| (sizes >> s & 15) as usize;
    let wide = if v < 2 { 2 } else { 4 };
    for _ in 0..num(wide)? {
        let id = num(wide)? as u32;
        let way = if v > 0 { num(2)? & 15 } else { 0 };
        num(2)?;
        let base = num(nib(4))?;
        for i in 0..num(2)? {
            if v > 0 {
                num(nib(0))?;
            }
            let (off, len) = (num(nib(12))?, num(nib(8))?);
            let Some((_, kind)) = gone.iter().find(|g| g.0 == id) else { continue };
            let from = match way {
                0 => 0,
                1 => idat.context("файл повреждён")?,
                _ => bail!("файл повреждён"),
            };
            let at = from + base + off;
            let blank: &[u8] = match kind {
                b"Exif" => b"\0\0\0\0MM\0*\0\0\0\x08\0\0\0\0\0\0",
                b"mime" => b"<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"/>",
                _ => b"",
            };
            // Нулевая длина значит «до конца файла».
            let len = if len == 0 { src.len() - at.min(src.len()) } else { len };
            if i == 0 && len as usize >= blank.len() && len < 256 << 20 {
                let mut new = blank.to_vec();
                new.resize(len as usize, if kind == b"mime" { b' ' } else { 0 });
                x.set(at, new);
            } else {
                x.wipe(at, len);
            }
        }
    }
    Ok(())
}

/// JPEG 2000: те же ящики, что у MP4, вокруг картинки.
pub(super) fn jp2(src: &Src) -> Result<Clean> {
    let mut x = Patches::default();
    if src.head(4)? != [0xFF, 0x4F, 0xFF, 0x51] {
        for b in list(src, 0, src.len())? {
            if ![b"jP  ", b"ftyp", b"jp2h", b"jp2c", b"rreq", b"jpch", b"jplh"].contains(&&b.kind) {
                b.free(&mut x);
            }
        }
    }
    x.build(src.len())
}

/// Картинка для Windows: в шапке бывает название программы и рисунка.
pub(super) fn emf(src: &Src) -> Result<Clean> {
    let h = src.bytes(0, 88)?;
    let mut x = Patches::default();
    x.wipe(le32(&h, 64)? as u64, le32(&h, 60)? as u64 * 2);
    x.build(src.len())
}

// ---------------------------------------------------------------- MKV и WebM

struct El {
    id: u32,
    at: u64,
    data: u64,
    end: u64,
    open: bool,
}

fn vint(b: &[u8], keep: bool) -> Result<(u64, usize, bool)> {
    let first = *b.first().context("файл обрезан")?;
    let n = first.leading_zeros() as usize + 1;
    if n > 8 {
        bail!("файл повреждён");
    }
    let raw = b.get(..n).context("файл обрезан")?;
    let v = raw.iter().fold(0u64, |a, b| a << 8 | *b as u64);
    let mask = (1u64 << (7 * n)) - 1;
    Ok((if keep { v } else { v & mask }, n, v & mask == mask))
}

fn el(src: &Src, p: u64, end: u64) -> Result<El> {
    let h = src.bytes(p, 12.min(end - p))?;
    let (id, a, _) = vint(&h, true)?;
    if a > 4 {
        bail!("файл повреждён");
    }
    let (len, b, open) = vint(&h[a..], false)?;
    let data = p + (a + b) as u64;
    let stop = if open { end } else { data.checked_add(len).filter(|e| *e <= end).context("файл обрезан")? };
    Ok(El { id: id as u32, at: p, data, end: stop, open })
}

impl El {
    fn kids(&self, src: &Src) -> Result<Vec<El>> {
        let mut out = Vec::new();
        let mut p = self.data;
        while p < self.end {
            let e = el(src, p, self.end)?;
            p = e.end;
            out.push(e);
        }
        Ok(out)
    }
    fn void(&self, x: &mut Patches) {
        let total = self.end - self.at;
        let mut h = vec![0xEC];
        if total >= 9 {
            h.extend(((total - 9) | 1 << 56).to_be_bytes());
        } else {
            h.push(0x80 | (total - 2) as u8);
        }
        let n = h.len() as u64;
        x.set(self.at, h);
        x.wipe(self.at + n, total - n);
    }
    fn body(&self, src: &Src) -> Result<Vec<u8>> {
        if self.end - self.data > 64 << 20 {
            bail!("файл повреждён");
        }
        src.bytes(self.data, self.end - self.data)
    }
}

const CRC: u32 = 0xBF;
const VOID: u32 = 0xEC;
const TOP: [u32; 8] =
    [0x114D9B74, 0x1549A966, 0x1654AE6B, 0x1F43B675, 0x1C53BB6B, 0x1043A770, 0x1941A469, 0x1254C367];

pub(super) fn matroska(src: &Src) -> Result<Clean> {
    let mut x = Patches::default();
    let mut p = 0;
    let mut seen = false;
    while p < src.len() {
        let e = match el(src, p, src.len()) {
            Ok(e) => e,
            Err(_) if seen => break,
            Err(e) => return Err(e),
        };
        p = e.end;
        match e.id {
            0x1A45DFA3 => {}
            0x18538067 => {
                segment(src, &e, &mut x)?;
                seen = true;
            }
            _ => e.void(&mut x),
        }
    }
    if !seen {
        bail!("файл обрезан");
    }
    x.build(p)
}

fn segment(src: &Src, s: &El, x: &mut Patches) -> Result<()> {
    // Номер дорожки, размер длины блока и признак HEVC.
    let mut coded: Vec<(u64, u64, bool)> = Vec::new();
    let mut p = s.data;
    while p < s.end {
        let e = el(src, p, s.end)?;
        p = e.end;
        match e.id {
            0x114D9B74 => {
                for k in e.kids(src)? {
                    let dead = k.id == 0x4DBB
                        && k.kids(src)?.iter().any(|i| i.id == 0x53AB && i.body(src).is_ok_and(|b| b == [0x12, 0x54, 0xC3, 0x67]));
                    if dead || k.id == CRC {
                        k.void(x);
                    }
                }
            }
            0x1549A966 => {
                for k in e.kids(src)? {
                    match k.id {
                        // Масштаб времени, длительность, перевод глав.
                        0x2AD7B1 | 0x4489 | 0x6924 | VOID => {}
                        // Названия программ обязательны, но могут быть пустыми.
                        0x4D80 | 0x5741 => x.wipe(k.data, k.end - k.data),
                        _ => k.void(x),
                    }
                }
            }
            0x1654AE6B => {
                for t in e.kids(src)? {
                    if t.id != 0xAE {
                        t.void(x);
                        continue;
                    }
                    let kids = t.kids(src)?;
                    let num = |id| {
                        let k = kids.iter().find(|k| k.id == id)?;
                        Some(k.body(src).ok()?.iter().fold(0u64, |a, b| a << 8 | *b as u64))
                    };
                    if num(0x83) == Some(0x21) {
                        bail!("в видео есть дорожка со сведениями о съёмке");
                    }
                    let codec = kids.iter().find(|k| k.id == 0x86).map(|k| k.body(src)).transpose()?.unwrap_or_default();
                    let (avc, hevc) = (codec == b"V_MPEG4/ISO/AVC", codec == b"V_MPEGH/ISO/HEVC");
                    for k in &kids {
                        match k.id {
                            // Имя дорожки, описание и настройки кодека, ссылки, вложения.
                            0x536E | 0x258688 | 0x3A9697 | 0x3B4040 | 0x26B240 | 0x7446 | CRC => k.void(x),
                            0x63A2 if avc || hevc => {
                                let d = k.body(src)?;
                                if hevc && let Some(new) = hvcc(&d) {
                                    x.set(k.data, new);
                                }
                                let size = d.get(if hevc { 21 } else { 4 }).map(|b| (b & 3) as u64 + 1);
                                if !kids.iter().any(|k| k.id == 0x6D80)
                                    && let (Some(n), Some(size)) = (num(0xD7), size)
                                {
                                    coded.push((n, size, hevc));
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            0x1F43B675 => {
                // У потоковой записи длина неизвестна: кластер идёт до следующего раздела.
                if !e.open && coded.is_empty() {
                    continue;
                }
                let mut q = e.data;
                while q < e.end {
                    let k = el(src, q, e.end)?;
                    if e.open && TOP.contains(&k.id) {
                        break;
                    }
                    q = k.end;
                    match k.id {
                        CRC => k.void(x),
                        0xA3 => block(src, &k, &coded, x)?,
                        0xA0 => {
                            for b in k.kids(src)? {
                                match b.id {
                                    0xA1 => block(src, &b, &coded, x)?,
                                    CRC => b.void(x),
                                    _ => {}
                                }
                            }
                        }
                        _ => {}
                    }
                }
                p = q;
            }
            0x1C53BB6B | 0x1043A770 => {}
            0x1941A469 => {
                // Шрифты нужны субтитрам, остальные вложения убираем.
                for f in e.kids(src)? {
                    let kids = f.kids(src).unwrap_or_default();
                    let mime = kids.iter().find(|k| k.id == 0x4660).map(|k| k.body(src)).transpose()?.unwrap_or_default();
                    let mime = String::from_utf8_lossy(&mime).to_ascii_lowercase();
                    if f.id == 0x61A7 && (mime.contains("font") || mime.contains("opentype")) {
                        kids.iter().filter(|k| [0x467E, CRC].contains(&k.id)).for_each(|k| k.void(x));
                    } else {
                        f.void(x);
                    }
                }
            }
            VOID => x.wipe(e.data, e.end - e.data),
            _ => e.void(x),
        }
    }
    Ok(())
}

fn block(src: &Src, b: &El, coded: &[(u64, u64, bool)], x: &mut Patches) -> Result<()> {
    let h = src.bytes(b.data, 12.min(b.end - b.data))?;
    let (track, n, _) = vint(&h, false)?;
    let Some((_, size, hevc)) = coded.iter().find(|c| c.0 == track) else { return Ok(()) };
    if h.get(n + 2).context("файл обрезан")? & 6 != 0 {
        return Ok(());
    }
    let at = b.data + n as u64 + 3;
    frame(src, at, b.end - at, *size, *hevc, x)
}

// ---------------------------------------------------------------- AVI, WAV, AIFF

pub(super) fn avi(src: &Src) -> Result<Clean> {
    fn walk(src: &Src, mut p: u64, end: u64, x: &mut Patches) -> Result<()> {
        while p + 8 <= end {
            let h = src.bytes(p, 12.min(end - p))?;
            let n = (le32(&h, 4)? as u64).min(end - p - 8);
            let list = &h[..4] == b"LIST" && h.len() == 12;
            match &h[..4] {
                b"LIST" if list && [&b"hdrl"[..], b"strl", b"odml"].contains(&&h[8..12]) => walk(src, p + 12, p + 8 + n, x)?,
                b"LIST" if list && &h[8..12] == b"movi" => {}
                b"avih" | b"strh" | b"strf" | b"idx1" | b"indx" | b"dmlh" | b"vprp" => {}
                _ => {
                    x.set(p, b"JUNK".to_vec());
                    x.wipe(p + 8, n);
                }
            }
            p += 8 + n + (n & 1);
        }
        Ok(())
    }
    let mut x = Patches::default();
    let mut p = 0;
    while p + 12 <= src.len() {
        let h = src.bytes(p, 12)?;
        if &h[..4] != b"RIFF" {
            break;
        }
        let end = (p + 8 + le32(&h, 4)? as u64).min(src.len());
        walk(src, p + 12, end, &mut x)?;
        p = end + (end & 1);
    }
    x.build(p.min(src.len()))
}

pub(super) fn wav(src: &Src, little: bool) -> Result<Clean> {
    let keep: &[&[u8; 4]] =
        if little { &[b"fmt ", b"data", b"fact"] } else { &[b"COMM", b"SSND", b"FVER", b"CHAN"] };
    let num = |v: u64| -> Result<[u8; 4]> {
        let v = u32::try_from(v).context("файл больше четырёх гигабайт")?;
        Ok(if little { v.to_le_bytes() } else { v.to_be_bytes() })
    };
    let mut body = Clean::default();
    let mut p = 12;
    while p + 8 <= src.len() {
        let h = src.bytes(p, 8)?;
        let n = if little { le32(&h, 4)? } else { be32(&h, 4)? } as u64;
        // У потоковой записи длина бывает не проставлена.
        let n = n.min(src.len() - p - 8);
        if keep.iter().any(|k| h[..4] == k[..]) {
            body.put([&h[..4], &num(n)?].concat());
            body.copy(p + 8, n);
            body.zero(n & 1);
        }
        p += 8 + n + (n & 1);
    }
    if body.is_empty() {
        bail!("файл обрезан");
    }
    let mut out = Clean::default();
    out.put([if little { b"RIFF" } else { b"FORM" }, &num(body.len + 4)?, &src.bytes(8, 4)?[..]].concat());
    for part in body.parts {
        out.push(part.len, part.kind);
    }
    Ok(out)
}

// ---------------------------------------------------------------- MP3, FLAC, OGG

/// Отрезает подписи с конца файла: ID3v1, APE, Lyrics3, ID3v2.
fn tail(src: &Src, from: u64) -> Result<u64> {
    let mut end = src.len();
    loop {
        let before = end;
        let has = |back: u64, s: &[u8]| {
            end >= from + back && src.bytes(end - back, s.len() as u64).is_ok_and(|b| b == s)
        };
        if has(128, b"TAG") {
            end -= 128;
            continue;
        }
        if has(227, b"TAG+") {
            end -= 227;
            continue;
        }
        if has(32, b"APETAGEX") {
            let f = src.bytes(end - 32, 32)?;
            let n = le32(&f, 12)? as u64 + if le32(&f, 20)? >> 31 == 1 { 32 } else { 0 };
            end = end.checked_sub(n).filter(|e| *e >= from).context("файл повреждён")?;
        } else if has(9, b"LYRICS200") {
            let f = src.bytes(end - 15, 6)?;
            let n: u64 = std::str::from_utf8(&f)?.trim().parse().context("файл повреждён")?;
            end = end.checked_sub(n + 15).filter(|e| *e >= from).context("файл повреждён")?;
        } else if has(10, b"3DI") {
            let f = src.bytes(end - 10, 10)?;
            end = end.checked_sub(syncsafe(&f[6..]) + 20).filter(|e| *e >= from).context("файл повреждён")?;
        }
        if end == before {
            return Ok(end);
        }
    }
}

fn syncsafe(b: &[u8]) -> u64 {
    b[..4].iter().fold(0, |a, b| a << 7 | (*b & 0x7F) as u64)
}

pub(super) fn mp3(src: &Src) -> Result<Clean> {
    let mut p = 0;
    while src.bytes(p, 10).is_ok_and(|h| h.starts_with(b"ID3")) {
        let h = src.bytes(p, 10)?;
        p += 10 + syncsafe(&h[6..]) + if h[5] & 0x10 != 0 { 10 } else { 0 };
    }
    // Между подписью и звуком бывает набивка нулями.
    let mut skipped = 0;
    while skipped < 1 << 20 && src.bytes(p, 1).is_ok_and(|b| b[0] == 0) {
        p += 1;
        skipped += 1;
    }
    let h = src.bytes(p, 4).context("в файле нет звука")?;
    if h == b"fLaC" {
        return flac(src, p);
    }
    if h[0] != 0xFF || h[1] & 0xE0 != 0xE0 {
        bail!("формат звука не распознан");
    }
    let mut out = Clean::default();
    out.copy(p, tail(src, p)? - p);
    Ok(out)
}

pub(super) fn flac(src: &Src, start: u64) -> Result<Clean> {
    let mut keep = Vec::new();
    let mut p = start + 4;
    loop {
        let h = src.bytes(p, 4)?;
        let n = (be32(&h, 0)? & 0xFF_FFFF) as u64;
        if [0, 3].contains(&(h[0] & 0x7F)) {
            keep.push((h[0] & 0x7F, p + 4, n));
        }
        p += 4 + n;
        if h[0] & 0x80 != 0 {
            break;
        }
    }
    if p > src.len() || keep.first().is_none_or(|k| k.0 != 0) {
        bail!("файл повреждён");
    }
    let mut out = Clean::default();
    out.put(b"fLaC".to_vec());
    let last = keep.len() - 1;
    for (i, (kind, at, n)) in keep.into_iter().enumerate() {
        let head = ((kind as u32) << 24 | n as u32) | if i == last { 1 << 31 } else { 0 };
        out.put(head.to_be_bytes().to_vec());
        out.copy(at, n);
    }
    let end = tail(src, p)?;
    out.copy(p, end - p);
    Ok(out)
}

fn ogg_crc(b: &[u8]) -> u32 {
    b.iter().fold(0, |mut c, x| {
        c ^= (*x as u32) << 24;
        for _ in 0..8 {
            c = if c >> 31 == 1 { c << 1 ^ 0x04C1_1DB7 } else { c << 1 };
        }
        c
    })
}

/// Подпись к песне лежит в одном из первых пакетов. Длину сохраняем, меняем
/// содержимое и контрольные суммы затронутых страниц.
pub(super) fn ogg(src: &Src) -> Result<Clean> {
    #[derive(Clone, Copy, PartialEq)]
    enum Codec {
        Vorbis,
        Opus,
        Theora,
        Speex,
        Flac,
        Skeleton,
    }
    struct Track {
        serial: u32,
        codec: Codec,
        packet: u32,
        /// Сколько байт текущего пакета уже прошло.
        inside: usize,
        blank: Vec<u8>,
        done: bool,
    }
    let mut x = Patches::default();
    let mut tracks: Vec<Track> = Vec::new();
    let mut p = 0;
    while p + 27 <= src.len() {
        let mut page = src.bytes(p, 27)?;
        if &page[..4] != b"OggS" {
            break;
        }
        page.extend(src.bytes(p + 27, page[26] as u64)?);
        let head = page.len();
        let laces: Vec<usize> = page[27..].iter().map(|b| *b as usize).collect();
        let size: usize = laces.iter().sum();
        let serial = le32(&page, 14)?;
        if page[5] & 2 != 0 {
            let b = src.bytes(p + head as u64, size as u64)?;
            let codec = if b.starts_with(b"\x01vorbis") {
                Codec::Vorbis
            } else if b.starts_with(b"OpusHead") {
                Codec::Opus
            } else if b.starts_with(b"\x80theora") {
                Codec::Theora
            } else if b.starts_with(b"Speex   ") {
                Codec::Speex
            } else if b.starts_with(b"\x7FFLAC") {
                Codec::Flac
            } else if b.starts_with(b"fishead\0") {
                Codec::Skeleton
            } else {
                bail!("кодек в этом OGG не поддерживается");
            };
            tracks.retain(|t| t.serial != serial);
            tracks.push(Track { serial, codec, packet: 0, inside: 0, blank: vec![], done: false });
        }
        let t = tracks.iter_mut().find(|t| t.serial == serial).context("файл повреждён")?;
        if t.done {
            p += (head + size) as u64;
            continue;
        }
        page.extend(src.bytes(p + head as u64, size as u64)?);
        let mut at = head;
        let mut dirty = false;
        for n in laces {
            let b = &mut page[at..at + n];
            if t.codec == Codec::Skeleton && t.packet == 0 && t.inside == 0 && b.len() >= 64 {
                b[44..64].fill(0);
                dirty = true;
            } else if t.codec == Codec::Flac && t.packet > 0 && !t.done {
                if t.inside == 0 {
                    match b.first() {
                        Some(0xFF) | None => t.done = true,
                        // Пустой комментарий обязателен, прочее превращаем в набивку.
                        Some(k) => {
                            let kind = k & 0x7F;
                            t.blank = b.get(..4).context("файл повреждён")?.to_vec();
                            if ![0, 3, 4].contains(&kind) {
                                t.blank[0] = k & 0x80 | 1;
                            }
                            if [0, 3].contains(&kind) {
                                t.blank.clear();
                            }
                        }
                    }
                }
                if !t.done && !t.blank.is_empty() {
                    for (i, c) in b.iter_mut().enumerate() {
                        *c = t.blank.get(t.inside + i).copied().unwrap_or(0);
                    }
                    dirty = true;
                }
            } else if t.packet == 1 && [Codec::Vorbis, Codec::Opus, Codec::Theora, Codec::Speex].contains(&t.codec) {
                let blank: &[u8] = match t.codec {
                    Codec::Vorbis => b"\x03vorbis\0\0\0\0\0\0\0\0\x01",
                    Codec::Opus => b"OpusTags",
                    Codec::Theora => b"\x81theora",
                    _ => b"",
                };
                for (i, c) in b.iter_mut().enumerate() {
                    *c = blank.get(t.inside + i).copied().unwrap_or(0);
                }
                dirty = true;
            }
            t.inside += n;
            at += n;
            if n < 255 {
                t.packet += 1;
                t.inside = 0;
                if t.packet > 1 && t.codec != Codec::Flac {
                    t.done = true;
                }
            }
        }
        if dirty {
            page[22..26].fill(0);
            let crc = ogg_crc(&page);
            page[22..26].copy_from_slice(&crc.to_le_bytes());
            x.set(p, page);
        }
        p += (head + size) as u64;
    }
    if tracks.is_empty() {
        bail!("файл повреждён");
    }
    x.build(p)
}
