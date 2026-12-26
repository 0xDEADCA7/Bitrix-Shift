//! Картинки: пиксели остаются теми же байтами, без пересжатия.

use std::io::{Read, Write};

use anyhow::{Context, Result, bail};

use super::{Clean, Patches, be16, be32, le16, le32};

// ---------------------------------------------------------------- EXIF и ICC

/// Поворот снимка: без него фото с телефона легло бы набок.
fn orientation(tiff: &[u8]) -> Option<u8> {
    let big = match tiff.get(..4)? {
        b"MM\0*" => true,
        b"II*\0" => false,
        _ => return None,
    };
    let r16 = |at| if big { be16(tiff, at) } else { le16(tiff, at) }.ok();
    let ifd = if big { be32(tiff, 4) } else { le32(tiff, 4) }.ok()? as usize;
    for i in 0..r16(ifd)? as usize {
        let e = ifd.checked_add(2 + i * 12)?;
        if r16(e)? == 0x0112 {
            return r16(e + 8).map(|v| v as u8).filter(|v| (2..=8).contains(v));
        }
    }
    None
}

/// EXIF, в котором нет ничего, кроме поворота.
fn exif(o: u8) -> Vec<u8> {
    let mut v = b"MM\0*\0\0\0\x08\0\x01\x01\x12\0\x03\0\0\0\x01\0".to_vec();
    v.extend([o, 0, 0, 0, 0, 0, 0]);
    v
}

/// Пересобирает цветовой профиль: сами цвета сохраняются, а дата, название
/// монитора, производитель и прочие подписи — нет.
pub(super) fn icc(b: &[u8]) -> Result<Vec<u8>> {
    const COLOR: [&[u8; 4]; 20] = [
        b"rXYZ", b"gXYZ", b"bXYZ", b"wtpt", b"bkpt", b"rTRC", b"gTRC", b"bTRC", b"kTRC", b"chad", b"cicp", b"A2B0",
        b"A2B1", b"A2B2", b"B2A0", b"B2A1", b"B2A2", b"gamt", b"D2B0", b"B2D0",
    ];
    if b.len() < 132 || &b[36..40] != b"acsp" {
        bail!("цветовой профиль повреждён");
    }
    let mut head = b[..128].to_vec();
    head[4..8].fill(0);
    head[24..36].copy_from_slice(&[7, 208, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0]);
    head[40..44].fill(0);
    head[48..56].fill(0);
    head[80..128].fill(0);
    let old = b[8] < 4;
    let desc = if old {
        let mut d = b"desc\0\0\0\0\0\0\0\x04RGB\0".to_vec();
        d.resize(d.len() + 4 + 4 + 2 + 1 + 67, 0);
        d
    } else {
        b"mluc\0\0\0\0\0\0\0\x01\0\0\0\x0cenUS\0\0\0\x06\0\0\0\x1c\0R\0G\0B".to_vec()
    };
    let cprt = if old {
        b"text\0\0\0\0-\0".to_vec()
    } else {
        b"mluc\0\0\0\0\0\0\0\x01\0\0\0\x0cenUS\0\0\0\x02\0\0\0\x1c\0-".to_vec()
    };
    let mut tags: Vec<([u8; 4], usize)> = Vec::new();
    let mut blobs: Vec<((usize, usize), Vec<u8>)> = vec![((0, 1), desc), ((0, 2), cprt)];
    tags.push((*b"desc", 0));
    tags.push((*b"cprt", 1));
    for i in 0..be32(b, 128)?.min(100) as usize {
        let e = 132 + i * 12;
        let sig: [u8; 4] = b.get(e..e + 4).context("цветовой профиль повреждён")?.try_into()?;
        if !COLOR.contains(&&sig) || tags.iter().any(|t| t.0 == sig) {
            continue;
        }
        let key = (be32(b, e + 4)? as usize, be32(b, e + 8)? as usize);
        let at = match blobs.iter().position(|x| x.0 == key) {
            Some(at) => at,
            None => {
                let end = key.0.checked_add(key.1).context("цветовой профиль повреждён")?;
                blobs.push((key, b.get(key.0..end).context("цветовой профиль повреждён")?.to_vec()));
                blobs.len() - 1
            }
        };
        tags.push((sig, at));
    }
    let mut off = 128 + 4 + tags.len() * 12;
    let mut body = Vec::new();
    let mut place = Vec::new();
    for (_, d) in &blobs {
        place.push((off + body.len(), d.len()));
        body.extend(d);
        body.resize(body.len().next_multiple_of(4), 0);
    }
    let mut out = head;
    out.extend((tags.len() as u32).to_be_bytes());
    for (sig, at) in tags {
        out.extend(sig);
        out.extend((place[at].0 as u32).to_be_bytes());
        out.extend((place[at].1 as u32).to_be_bytes());
    }
    out.extend(body);
    off = out.len();
    out[..4].copy_from_slice(&(off as u32).to_be_bytes());
    Ok(out)
}

/// Вписывает чистый профиль на место прежнего той же длины.
pub(super) fn icc_in_place(b: &[u8]) -> Result<Vec<u8>> {
    let mut n = icc(b)?;
    if n.len() > b.len() {
        bail!("цветовой профиль не удалось очистить");
    }
    n.resize(b.len(), 0);
    Ok(n)
}

// ---------------------------------------------------------------- JPEG

pub(super) fn jpeg(b: &[u8]) -> Result<Clean> {
    enum Seg {
        Range(usize, usize),
        Data(Vec<u8>),
    }
    fn seg(m: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![0xFF, m];
        v.extend((body.len() as u16 + 2).to_be_bytes());
        v.extend(body);
        v
    }
    let mut jfif = None;
    let mut turn = None;
    let mut profile: Vec<(u8, &[u8])> = Vec::new();
    let mut rest = Vec::new();
    let mut scans = 0;
    let mut p = 2;
    loop {
        if p >= b.len() {
            if scans == 0 {
                bail!("файл обрезан");
            }
            break;
        }
        if b[p] != 0xFF {
            bail!("файл повреждён");
        }
        while b.get(p + 1) == Some(&0xFF) {
            p += 1;
        }
        let m = *b.get(p + 1).context("файл обрезан")?;
        // Всё после конца картинки (вторые снимки, видео, служебные хвосты) отбрасываем.
        if m == 0xD9 {
            break;
        }
        if m == 0x01 || (0xD0..=0xD7).contains(&m) {
            p += 2;
            continue;
        }
        let len = be16(b, p + 2)? as usize;
        let end = p + 2 + len;
        let body = b.get(p + 4..end).context("файл обрезан")?;
        match m {
            0xC0..=0xCF | 0xDB | 0xDC | 0xDD | 0xDE | 0xDF => rest.push(Seg::Range(p, end - p)),
            0xE0 if body.starts_with(b"JFIF\0") && body.len() >= 12 => {
                let mut d = body[..12].to_vec();
                d.extend([0, 0]);
                jfif = Some(seg(0xE0, &d));
            }
            0xE1 if body.starts_with(b"Exif\0\0") => turn = turn.or(orientation(&body[6..])),
            0xE2 if body.starts_with(b"ICC_PROFILE\0") && body.len() > 14 => profile.push((body[12], &body[14..])),
            // Без этой метки CMYK и часть RGB показываются в неверных цветах.
            0xEE if body.starts_with(b"Adobe") && body.len() >= 12 => rest.push(Seg::Data(seg(0xEE, &body[..12]))),
            0xDA => {
                scans += 1;
                let mut q = end;
                loop {
                    match b[q.min(b.len())..].iter().position(|c| *c == 0xFF) {
                        None => {
                            q = b.len();
                            break;
                        }
                        Some(d) => {
                            q += d;
                            match b.get(q + 1) {
                                None => {
                                    q = b.len();
                                    break;
                                }
                                Some(0 | 0xD0..=0xD7) => q += 2,
                                Some(0xFF) => q += 1,
                                Some(_) => break,
                            }
                        }
                    }
                }
                rest.push(Seg::Range(p, q - p));
                p = q;
                continue;
            }
            _ => {}
        }
        p = end;
    }
    let mut out = Clean::default();
    out.put(vec![0xFF, 0xD8]);
    if let Some(j) = jfif {
        out.put(j);
    }
    if let Some(o) = turn {
        out.put(seg(0xE1, &[&b"Exif\0\0"[..], &exif(o)].concat()));
    }
    if !profile.is_empty() {
        profile.sort_by_key(|p| p.0);
        let clean = icc(&profile.iter().flat_map(|p| p.1).copied().collect::<Vec<_>>())?;
        let chunks: Vec<_> = clean.chunks(65_000).collect();
        for (i, c) in chunks.iter().enumerate() {
            out.put(seg(0xE2, &[&b"ICC_PROFILE\0"[..], &[i as u8 + 1, chunks.len() as u8], c].concat()));
        }
    }
    for s in rest {
        match s {
            Seg::Range(a, n) => out.copy(a as u64, n as u64),
            Seg::Data(d) => out.put(d),
        }
    }
    out.put(vec![0xFF, 0xD9]);
    Ok(out)
}

// ---------------------------------------------------------------- PNG

pub(super) fn png(b: &[u8]) -> Result<Clean> {
    fn chunk(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut v = (body.len() as u32).to_be_bytes().to_vec();
        v.extend(kind);
        v.extend(body);
        v.extend(crc32fast::hash(&v[4..]).to_be_bytes());
        v
    }
    const KEEP: [&[u8; 4]; 17] = [
        b"IHDR", b"PLTE", b"IDAT", b"tRNS", b"cHRM", b"gAMA", b"sBIT", b"sRGB", b"cICP", b"mDCV", b"cLLI", b"bKGD",
        b"acTL", b"fcTL", b"fdAT", b"CgBI", b"hIST",
    ];
    let mut out = Clean::default();
    out.copy(0, 8);
    let mut p = 8;
    let mut turn = None;
    let mut started = false;
    // Поворот может быть записан и после картинки, поэтому ищем его заранее.
    let mut q = 8;
    while q + 12 <= b.len() {
        let n = be32(b, q)? as usize;
        if &b[q + 4..q + 8] == b"eXIf" {
            turn = b.get(q + 8..q + 8 + n).and_then(orientation);
        }
        q = q.checked_add(n + 12).context("файл повреждён")?;
    }
    loop {
        let n = be32(b, p)? as usize;
        let kind: [u8; 4] = b.get(p + 4..p + 8).context("файл обрезан")?.try_into()?;
        let end = p.checked_add(n + 12).filter(|e| *e <= b.len()).context("файл обрезан")?;
        let body = &b[p + 8..p + 8 + n];
        if &kind == b"IDAT" && !started {
            started = true;
            if let Some(o) = turn {
                out.put(chunk(b"eXIf", &exif(o)));
            }
        }
        if &kind == b"IEND" {
            out.put(chunk(b"IEND", &[]));
            return Ok(out);
        } else if KEEP.contains(&&kind) {
            out.copy(p as u64, (end - p) as u64);
        } else if &kind == b"iCCP" {
            let z = body.iter().position(|c| *c == 0).context("файл повреждён")?;
            let mut raw = Vec::new();
            flate2::read::ZlibDecoder::new(body.get(z + 2..).context("файл повреждён")?)
                .take(16 << 20)
                .read_to_end(&mut raw)?;
            let mut e = flate2::write::ZlibEncoder::new(b"ICC\0\0".to_vec(), flate2::Compression::default());
            e.write_all(&icc(&raw)?)?;
            out.put(chunk(b"iCCP", &e.finish()?));
        }
        p = end;
    }
}

// ---------------------------------------------------------------- WebP

pub(super) fn webp(b: &[u8]) -> Result<Clean> {
    let end = (le32(b, 4)? as usize).checked_add(8).context("файл повреждён")?.min(b.len());
    let mut turn = None;
    let mut body = Clean::default();
    let mut p = 12;
    let mut chunks = Vec::new();
    while p + 8 <= end {
        let n = le32(b, p + 4)? as usize;
        let stop = p.checked_add(8 + n).filter(|e| *e <= b.len()).context("файл обрезан")?;
        chunks.push((<[u8; 4]>::try_from(&b[p..p + 4])?, p + 8, n));
        p = stop + (n & 1);
    }
    for (k, at, n) in &chunks {
        if k == b"EXIF" {
            let e = &b[*at..at + n];
            turn = orientation(e.strip_prefix(b"Exif\0\0").unwrap_or(e));
        }
    }
    let put = |body: &mut Clean, k: &[u8; 4], d: &[u8]| {
        body.put([&k[..], &(d.len() as u32).to_le_bytes(), d, &vec![0; d.len() & 1]].concat());
    };
    for (k, at, n) in &chunks {
        match k {
            b"VP8X" => {
                let mut d = b[*at..at + n].to_vec();
                *d.first_mut().context("файл повреждён")? &= !0x0C;
                if turn.is_some() {
                    d[0] |= 0x08;
                }
                put(&mut body, k, &d);
            }
            b"ICCP" => put(&mut body, k, &icc(&b[*at..at + n])?),
            b"VP8 " | b"VP8L" | b"ALPH" | b"ANIM" | b"ANMF" => {
                body.copy(*at as u64 - 8, (*n + 8) as u64);
                body.zero((n & 1) as u64);
            }
            _ => {}
        }
    }
    if let Some(o) = turn {
        put(&mut body, b"EXIF", &exif(o));
    }
    let mut out = Clean::default();
    out.put([&b"RIFF"[..], &(body.len as u32 + 4).to_le_bytes(), b"WEBP"].concat());
    for p in body.parts {
        out.push(p.len, p.kind);
    }
    Ok(out)
}

// ---------------------------------------------------------------- GIF

pub(super) fn gif(b: &[u8]) -> Result<Clean> {
    fn blocks(b: &[u8], mut p: usize) -> Result<usize> {
        loop {
            let n = *b.get(p).context("файл обрезан")? as usize;
            p += 1 + n;
            if n == 0 {
                return Ok(p);
            }
        }
    }
    let flags = *b.get(10).context("файл обрезан")?;
    let mut p = 13 + if flags & 0x80 != 0 { 3 << ((flags & 7) + 1) } else { 0 };
    let mut out = Clean::default();
    out.copy(0, p as u64);
    loop {
        match b.get(p) {
            Some(0x21) => {
                let kind = *b.get(p + 1).context("файл обрезан")?;
                let end = blocks(b, p + 2)?;
                let app = b.get(p + 3..p + 14).unwrap_or_default();
                if kind == 0xF9 || (kind == 0xFF && (app == b"NETSCAPE2.0" || app == b"ANIMEXTS1.0")) {
                    out.copy(p as u64, (end - p) as u64);
                }
                p = end;
            }
            Some(0x2C) => {
                let f = *b.get(p + 9).context("файл обрезан")?;
                let data = p + 10 + if f & 0x80 != 0 { 3 << ((f & 7) + 1) } else { 0 } + 1;
                let end = blocks(b, data)?;
                out.copy(p as u64, (end - p) as u64);
                p = end;
            }
            // Конец картинки; дальше бывает только лишнее.
            Some(0x3B) => {
                out.put(vec![0x3B]);
                return Ok(out);
            }
            _ => bail!("файл повреждён"),
        }
    }
}

// ---------------------------------------------------------------- TIFF

/// Правим на месте: в оглавлении остаются только поля, описывающие пиксели.
pub(super) fn tiff(b: &[u8]) -> Result<Clean> {
    const KEEP: [u16; 54] = [
        254, 255, 256, 257, 258, 259, 262, 263, 264, 265, 266, 273, 274, 277, 278, 279, 280, 281, 282, 283, 284, 290,
        291, 292, 293, 296, 297, 301, 317, 318, 319, 320, 321, 322, 323, 324, 325, 330, 332, 334, 338, 339, 340, 341,
        342, 347, 513, 514, 529, 530, 531, 532, 34675, 34676,
    ];
    let big = b[0] == b'M';
    let r16 = |at: usize| if big { be16(b, at) } else { le16(b, at) };
    let r32 = |at: usize| if big { be32(b, at) } else { le32(b, at) };
    let w16 = |v: u16| if big { v.to_be_bytes() } else { v.to_le_bytes() };
    if b.get(8..10) == Some(b"CR") {
        bail!("RAW-снимок, сведения о камере нужны для показа");
    }
    let mut patch = Patches::default();
    let mut todo = vec![(r32(4)? as usize, false)];
    let mut seen = Vec::new();
    // Поля, где лежат смещения вложенных оглавлений.
    let subs = [330u16, 34665, 34853, 40965];
    while let Some((ifd, wipe)) = todo.pop() {
        if ifd == 0 {
            continue;
        }
        if seen.contains(&ifd) || seen.len() > 4096 {
            bail!("файл повреждён");
        }
        seen.push(ifd);
        let n = r16(ifd)? as usize;
        let next_at = ifd + 2 + n * 12;
        let next = r32(next_at)?;
        let mut kept: Vec<u8> = Vec::new();
        for i in 0..n {
            let e = ifd + 2 + i * 12;
            let raw = b.get(e..e + 12).context("файл обрезан")?;
            let (tag, kind, count) = (r16(e)?, r16(e + 2)?, r32(e + 4)? as usize);
            let unit = match kind {
                1 | 2 | 6 | 7 => 1,
                3 | 8 => 2,
                4 | 9 | 11 | 13 => 4,
                5 | 10 | 12 => 8,
                _ => bail!("файл повреждён"),
            };
            let size = unit * count;
            let at = if size > 4 { r32(e + 8)? as usize } else { e + 8 };
            let data = b.get(at..at.checked_add(size).context("файл повреждён")?).context("файл обрезан")?;
            if tag == 50706 || (tag == 262 && [32803, 34892].contains(&r16(at)?)) {
                bail!("RAW-снимок, сведения о камере нужны для показа");
            }
            let keep = !wipe && KEEP.contains(&tag);
            if subs.contains(&tag) && unit == 4 {
                for k in 0..count {
                    todo.push((r32(at + k * 4)? as usize, !keep));
                }
            }
            if keep {
                kept.extend(raw);
                if tag == 34675 {
                    patch.set(at as u64, icc_in_place(data)?);
                }
            } else {
                patch.wipe(at as u64, size as u64);
            }
        }
        // Уменьшаем оглавление, освободившееся место зануляем.
        let count = kept.len() / 12;
        if !wipe && count == 0 {
            bail!("файл повреждён");
        }
        let mut dir = w16(count as u16).to_vec();
        dir.extend(kept);
        dir.extend(if wipe { [0; 4] } else if big { next.to_be_bytes() } else { next.to_le_bytes() });
        dir.resize(2 + n * 12 + 4, 0);
        patch.set(ifd as u64, dir);
        if next != 0 {
            todo.push((next as usize, wipe));
        }
    }
    // Оглавление важнее стирания значений, лежащих внутри него.
    patch.0.sort_by_key(|p| (p.0, p.2.is_none()));
    patch.build(b.len() as u64)
}
