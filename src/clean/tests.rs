//! Образцы лежат в tests/samples: в каждый заранее вписаны имя, координаты,
//! пути и даты. Проверяем, что после очистки их нет нигде, даже под сжатием.

use std::{io::Read, path::PathBuf};

use super::*;

const SECRETS: [&str; 6] = ["SECRET", "2024:05:06", "2024-05-06", "20240506", "x264 - core", "37.6175"];

fn samples() -> Vec<(String, Vec<u8>)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/samples");
    let mut v: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap())
        .map(|e| (e.file_name().into_string().unwrap(), std::fs::read(e.path()).unwrap()))
        .collect();
    v.sort();
    assert!(v.len() > 40);
    v
}

fn run(name: &str, b: &[u8]) -> Result<Vec<u8>> {
    let src = Src::Mem(b);
    match scan(&src, name, 0)? {
        Some(c) => c.render(&src),
        None => Ok(b.to_vec()),
    }
}

/// Файл и всё, что внутри него упаковано.
fn layers(b: &[u8], out: &mut Vec<Vec<u8>>) {
    out.push(b.to_vec());
    if b.starts_with(b"PK") {
        let mut p = 0;
        while b.get(p..p + 4) == Some(b"PK\x03\x04") {
            let (method, n, name) = (le16(b, p + 8).unwrap(), le32(b, p + 18).unwrap() as usize, le16(b, p + 26).unwrap() as usize);
            let at = p + 30 + name;
            let mut raw = b[at..at + n].to_vec();
            if method == 8 {
                let mut v = Vec::new();
                flate2::read::DeflateDecoder::new(&raw[..]).read_to_end(&mut v).unwrap();
                raw = v;
            }
            layers(&raw, out);
            p = at + n;
        }
    }
    for w in 0..b.len().saturating_sub(2) {
        if b[w] == 0x78 && [0x01, 0x5E, 0x9C, 0xDA].contains(&b[w + 1]) {
            let mut v = Vec::new();
            let _ = flate2::read::ZlibDecoder::new(&b[w..]).take(1 << 20).read_to_end(&mut v);
            if v.len() > 8 {
                out.push(v);
            }
        }
    }
}

fn leaks(b: &[u8]) -> Vec<&'static str> {
    let mut all = Vec::new();
    layers(b, &mut all);
    let wide = |s: &str| s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>();
    SECRETS
        .into_iter()
        .filter(|s| {
            all.iter().any(|l| {
                l.windows(s.len()).any(|w| w == s.as_bytes()) || l.windows(s.len() * 2).any(|w| w == wide(s))
            })
        })
        .collect()
}

#[test]
fn secrets_are_gone_from_every_format() {
    let clean_already = ["a.bmp", "a.txt"];
    for (name, raw) in samples() {
        if !clean_already.contains(&&*name) {
            assert!(!leaks(&raw).is_empty(), "{name}: в образце нет секрета, проверка пустая");
        }
        let out = run(&name, &raw).unwrap_or_else(|e| panic!("{name}: {e:#}"));
        assert_eq!(leaks(&out), Vec::<&str>::new(), "{name}");
        // Повторная очистка чистого файла ничего не ломает.
        assert!(run(&name, &out).is_ok(), "{name}: чистый файл не читается");
    }
}

#[test]
fn review_clean_preserves_original_if_paths_coincide() -> Result<()> {
    let tmp = crate::Work::new("review")?;
    let path = tmp.dir.join("image.jpg");
    let original = include_bytes!("../../tests/samples/a.jpg");
    std::fs::write(&path, original)?;
    let plan = clean(&path)?.unwrap();
    assert!(plan.save(&path, &path).is_err());
    assert_eq!(std::fs::read(&path)?, original.as_slice());
    Ok(())
}

#[test]
fn pictures_keep_every_pixel() {
    let mut n = 0;
    for (name, raw) in samples() {
        if !["jpg", "png", "webp"].contains(&&*extension(&name)) {
            continue;
        }
        let out = run(&name, &raw).unwrap();
        let (a, b) = (::image::load_from_memory(&raw).unwrap(), ::image::load_from_memory(&out).unwrap());
        assert_eq!(a.to_rgba8(), b.to_rgba8(), "{name}");
        n += 1;
    }
    assert!(n >= 7);
}

/// Чужие и битые файлы не роняют приложение и не выдаются за чистые молча.
#[test]
fn broken_files_never_panic() {
    let mut seed = 7u32;
    let mut next = |n: usize| {
        seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (seed >> 8) as usize % n
    };
    for (name, raw) in samples() {
        for i in 0..60 {
            let mut b = raw.clone();
            if i % 3 == 0 {
                b.truncate(next(b.len()));
            }
            for _ in 0..1 + next(6) {
                if !b.is_empty() {
                    let at = if i % 2 == 0 { next(b.len().min(400)) } else { next(b.len()) };
                    b[at] = next(256) as u8;
                }
            }
            let done = std::panic::catch_unwind(|| run(&name, &b).map(|_| ()));
            assert!(done.is_ok(), "{name}, вариант {i}");
        }
    }
}

/// Про программы не спрашиваем и не трогаем в них ни байта, в архиве тоже.
#[test]
fn programs_go_untouched() {
    let msi = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1";
    for (name, b) in [
        ("a.exe", &b"MZ\x90\0\x03\0\0\0"[..]),
        ("lib.dll", b"MZ\x90\0\x03\0\0\0"),
        ("a", b"\x7FELF\x02\x01\x01\0"),
        ("mac", &[0xCF, 0xFA, 0xED, 0xFE, 7, 0, 0, 1]),
        ("setup.msi", msi),
    ] {
        assert_eq!(run(name, b).unwrap(), b, "{name}");
    }
    assert!(run("old.doc", msi).is_err());
    // Архив без сжатия: этого хватает, чтобы проверить содержимое.
    let pack = |list: &[(&str, &[u8])]| {
        let (mut out, mut dir) = (vec![], vec![]);
        for (n, b) in list {
            let size = (b.len() as u32).to_le_bytes();
            let common = [&[20, 0, 0, 0, 0, 0, 0, 0, 0x21, 0][..], &crc32fast::hash(b).to_le_bytes(), &size, &size, &(n.len() as u16).to_le_bytes(), &[0, 0]].concat();
            dir.extend([b"PK\x01\x02\x14\0", &common[..], &[0; 10], &(out.len() as u32).to_le_bytes(), n.as_bytes()].concat());
            out.extend([b"PK\x03\x04", &common[..], n.as_bytes(), b].concat());
        }
        let (n, at) = ((list.len() as u16).to_le_bytes(), (out.len() as u32).to_le_bytes());
        [&out[..], &dir, b"PK\x05\x06\0\0\0\0", &n, &n, &(dir.len() as u32).to_le_bytes(), &at, &[0, 0]].concat()
    };
    let apk = pack(&[("AndroidManifest.xml", b"\x03\0\x08\0"), ("classes.dex", b"dex\n035\0")]);
    assert_eq!(run("a.apk", &apk).unwrap(), apk);
    assert!(run("a.zip", &pack(&[("app.exe", b"MZ\x90\0\x03\0\0\0")])).is_ok());
    assert!(run("b.zip", &pack(&[("old.doc", &msi[..])])).is_err());
}

#[test]
fn unknown_formats_are_refused_not_passed_silently() {
    for (name, b) in [
        ("a.doc", &b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"[..]),
        ("a.rar", b"Rar!\x1A\x07\x01\0"),
        ("a.bin", &[7, 0, 9, 200, 1, 0]),
        ("a.eml", b"From: a@b\r\n\r\n"),
        ("a.pdf", &[7; 5000]),
        ("a.mp4", &[0; 5000]),
        ("utf16.bin", b"\xFF\xFE\x01\0\x02\0\0\xD8"),
        ("locked.zip", b"PK\x03\x04\x14\0\x01\0"),
    ] {
        assert!(run(name, b).is_err(), "{name} выдан за чистый");
    }
    assert_eq!(run("a.txt", "привет".as_bytes()).unwrap(), "привет".as_bytes());
    assert_eq!(run("a.txt", b"\xFF\xFE\x3F\x04\r\0\n\0").unwrap(), b"\xFF\xFE\x3F\x04\r\0\n\0");
    assert_eq!(run("a.csv", b"\xCF\xF0\xE8;1\r\n").unwrap(), b"\xCF\xF0\xE8;1\r\n");
}