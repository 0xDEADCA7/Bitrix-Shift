//! PDF, RTF, SVG и HTML.

use std::{collections::BTreeSet, io::Read};

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use lopdf::{Dictionary, Document, Object, ObjectId};

use super::{
    Clean, IN_MEMORY, Src, image, media, nested,
    xml::{self, Act, Rules, bare_path, find, local},
};

// ---------------------------------------------------------------- PDF

#[derive(Default)]
struct Found {
    profiles: BTreeSet<ObjectId>,
    attached: Vec<(ObjectId, String)>,
}

fn name<'a>(d: &'a Dictionary, key: &[u8]) -> &'a [u8] {
    d.get(key).and_then(Object::as_name).unwrap_or_default()
}

fn wash(o: &mut Object, found: &mut Found) {
    match o {
        Object::Array(a) => {
            if let [Object::Name(n), Object::Reference(id)] = &a[..]
                && n == b"ICCBased"
            {
                found.profiles.insert(*id);
            }
            a.iter_mut().for_each(|o| wash(o, found));
        }
        Object::Dictionary(d) => wash_dict(d, found),
        Object::Stream(s) => wash_dict(&mut s.dict, found),
        _ => {}
    }
}

fn wash_dict(d: &mut Dictionary, found: &mut Found) {
    // Подпись содержит имя владельца сертификата и после правок всё равно недействительна.
    if [&b"Sig"[..], b"DocTimeStamp"].contains(&name(d, b"Type")) || (d.has(b"ByteRange") && d.has(b"Contents")) {
        *d = Dictionary::new();
        return;
    }
    // Последние три ключа пишет pdfTeX: там путь к вставленному рисунку.
    for k in [&b"Metadata"[..], b"PieceInfo", b"LastModified", b"Thumb", b"SpiderInfo", b"CreatorInfo", b"Perms",
        b"PTEX.FileName", b"PTEX.InfoDict", b"PTEX.Fullbanner"]
    {
        d.remove(k);
    }
    if d.has(b"Subtype") && d.has(b"Rect") {
        d.remove(b"M");
        // У полей формы T — это имя поля, а у пометок — имя автора.
        if name(d, b"Subtype") != b"Widget" {
            for k in [&b"T"[..], b"CreationDate", b"NM"] {
                d.remove(k);
            }
        }
    }
    if name(d, b"FT") == b"Sig" {
        d.remove(b"V");
    }
    if let Ok(Object::Reference(id)) = d.get(b"DestOutputProfile") {
        found.profiles.insert(*id);
    }
    // Ссылки на файлы с чужого диска.
    for k in [&b"URI"[..], b"F", b"UF"] {
        if let Ok(Object::String(s, _)) = d.get_mut(k)
            && let Some(leaf) = bare_path(&String::from_utf8_lossy(s))
        {
            *s = leaf.into_bytes();
        }
    }
    if let Ok(Object::Dictionary(ef)) = d.get(b"EF") {
        let title = [&b"F"[..], b"UF"]
            .iter()
            .find_map(|k| d.get(k).and_then(Object::as_str).ok())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .unwrap_or_default();
        found.attached.extend(ef.iter().filter_map(|(_, v)| Some((v.as_reference().ok()?, title.clone()))));
    }
    d.iter_mut().for_each(|(_, o)| wash(o, found));
}

fn plain_stream(s: &lopdf::Stream) -> Result<Vec<u8>> {
    s.get_plain_content_with_limit(IN_MEMORY as usize / 4).context("PDF повреждён")
}

pub(super) fn pdf(b: &[u8], depth: u8) -> Result<Clean> {
    let mut doc = Document::load_mem(b).map_err(|_| anyhow::anyhow!("PDF не читается или закрыт паролем"))?;
    if doc.is_encrypted() || doc.was_encrypted() || doc.trailer.has(b"Encrypt") {
        bail!("PDF защищён паролем");
    }
    let pages = doc.get_pages().len();
    if pages == 0 {
        bail!("PDF повреждён");
    }
    let mut found = Found::default();
    for o in doc.objects.values_mut() {
        wash(o, &mut found);
    }
    let root = doc.trailer.get(b"Root").cloned().context("PDF повреждён")?;
    doc.trailer = Dictionary::new();
    doc.trailer.set("Root", root);
    // Остаётся только то, что нужно страницам: старые версии и удалённое исчезают.
    doc.prune_objects();

    for (id, title) in found.attached {
        let Ok(Object::Stream(s)) = doc.get_object_mut(id) else { continue };
        s.dict.remove(b"Params");
        let raw = plain_stream(s)?;
        if let Some(new) = nested(&raw, &title, depth).with_context(|| format!("внутри {title}"))? {
            s.set_plain_content(new);
        }
    }
    for id in found.profiles {
        let Ok(Object::Stream(s)) = doc.get_object_mut(id) else { continue };
        let new = image::icc(&plain_stream(s)?)?;
        s.set_plain_content(new);
        let _ = s.compress();
    }
    for o in doc.objects.values_mut() {
        let Object::Stream(s) = o else { continue };
        let filters: Vec<Vec<u8>> = s.filters().unwrap_or_default().iter().map(|f| f.to_vec()).collect();
        let Some(last) = filters.last().filter(|_| name(&s.dict, b"Subtype") == b"Image") else { continue };
        let jpeg = [&b"DCTDecode"[..], b"DCT"].contains(&&last[..]);
        if !jpeg && last != b"JPXDecode" {
            continue;
        }
        let raw = match filters.len() {
            1 => s.content.clone(),
            2 if [&b"FlateDecode"[..], b"Fl"].contains(&&filters[0][..]) => {
                let mut v = Vec::new();
                flate2::read::ZlibDecoder::new(&s.content[..]).take(IN_MEMORY / 4).read_to_end(&mut v)?;
                v
            }
            _ => bail!("картинка внутри PDF сжата необычным способом"),
        };
        let src = Src::Mem(&raw);
        let new = if jpeg { image::jpeg(&raw)?.render(&src)? } else { media::jp2(&src)?.render(&src)? };
        s.dict.set("Filter", Object::Name(last.clone()));
        if filters.len() > 1 {
            s.dict.remove(b"DecodeParms");
        }
        s.set_content(new);
    }
    if doc.get_pages().len() != pages {
        bail!("PDF повреждён");
    }
    doc.renumber_objects();
    let mut out = Vec::new();
    doc.save_to(&mut out).context("PDF не удалось собрать")?;
    let mut c = Clean::default();
    c.put(out);
    Ok(c)
}

// ---------------------------------------------------------------- RTF

/// Управляющее слово после обратной черты: имя и где оно кончается.
fn word(b: &[u8], at: usize) -> (&[u8], usize, Option<usize>) {
    let mut p = at + 1;
    while b.get(p).is_some_and(u8::is_ascii_alphabetic) {
        p += 1;
    }
    if p == at + 1 {
        return (&[], (at + 2).min(b.len()), None);
    }
    let end = p;
    if b.get(p) == Some(&b'-') {
        p += 1;
    }
    while b.get(p).is_some_and(u8::is_ascii_digit) {
        p += 1;
    }
    let num = std::str::from_utf8(&b[end..p]).ok().and_then(|s| s.parse().ok());
    if b.get(p) == Some(&b' ') {
        p += 1;
    }
    (&b[at + 1..end], p, num)
}

fn group_end(b: &[u8], from: usize) -> Result<usize> {
    let (mut p, mut depth) = (from, 0);
    while p < b.len() {
        match b[p] {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Ok(p + 1);
                }
            }
            b'\\' => {
                let (w, end, num) = word(b, p);
                p = end + if w == b"bin" { num.unwrap_or(0) } else { 0 };
                continue;
            }
            _ => {}
        }
        p += 1;
    }
    bail!("файл повреждён")
}

fn picture(b: &[u8], out: &mut Vec<u8>) -> Result<()> {
    let mut p = 1;
    let mut hex_data = Vec::new();
    let mut coded = false;
    out.push(b'{');
    while p < b.len() - 1 {
        match b[p] {
            // Вложенные группы — свойства рисунка и отпечаток исходного файла.
            b'{' => {
                let end = group_end(b, p)?;
                if !b[p..end].windows(8).any(|w| w == b"\\blipuid") {
                    out.extend(&b[p..end]);
                }
                p = end;
            }
            b'\\' => {
                let (w, end, _) = word(b, p);
                if w == b"bin" {
                    bail!("картинка внутри записана необычным способом");
                }
                coded |= w == b"jpegblip" || w == b"pngblip";
                out.extend(&b[p..end]);
                p = end;
            }
            c => {
                if c.is_ascii_hexdigit() {
                    hex_data.push(c);
                }
                p += 1;
            }
        }
    }
    if coded {
        let raw = hex::decode(&hex_data).context("файл повреждён")?;
        if let Some(new) = nested(&raw, "", 0)? {
            hex_data = hex::encode(new).into_bytes();
        }
    }
    out.push(b'\n');
    out.extend(hex_data);
    out.push(b'}');
    Ok(())
}

pub(super) fn rtf(b: &[u8]) -> Result<Clean> {
    const DROP: [&[u8]; 17] = [
        b"info", b"userprops", b"generator", b"revtbl", b"rsidtbl", b"atnauthor", b"atnid", b"atndate", b"datastore",
        b"template", b"passwordhash", b"xmlnstbl", b"mailmerge", b"docvar", b"filetbl", b"protusertbl", b"writereservhash",
    ];
    let end = group_end(b, 0)?;
    let mut out = Vec::with_capacity(end);
    let mut p = 0;
    while p < end {
        match b[p] {
            b'{' => {
                let mut q = p + 1;
                while b.get(q).is_some_and(u8::is_ascii_whitespace) {
                    q += 1;
                }
                if b[q..].starts_with(b"\\*") {
                    q += 2;
                    while b.get(q).is_some_and(u8::is_ascii_whitespace) {
                        q += 1;
                    }
                }
                let w = if b.get(q) == Some(&b'\\') { word(b, q).0 } else { &[] };
                if DROP.contains(&w) {
                    p = group_end(b, p)?;
                } else if w == b"pict" {
                    let stop = group_end(b, p)?;
                    picture(&b[p..stop], &mut out)?;
                    p = stop;
                } else if w == b"object" || w == b"objdata" {
                    bail!("встроенный объект не поддерживается");
                } else {
                    out.push(b'{');
                    p += 1;
                }
            }
            b'\\' => {
                let (w, stop, num) = word(b, p);
                let stop = stop + if w == b"bin" { num.unwrap_or(0) } else { 0 };
                // Номера сеансов правки связывают документы одного человека.
                if w.windows(4).any(|x| x == b"rsid") {
                    out.push(b'\\');
                    out.extend(w);
                    out.extend(b"0 ");
                } else {
                    out.extend(b.get(p..stop).context("файл повреждён")?);
                }
                p = stop;
            }
            c => {
                out.push(c);
                p += 1;
            }
        }
    }
    let mut c = Clean::default();
    c.put(out);
    Ok(c)
}

// ---------------------------------------------------------------- SVG и HTML

/// Картинки, вшитые прямо в текст.
fn inline(s: String, depth: u8) -> Result<String> {
    if !s.contains(";base64,") {
        return Ok(s);
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = &s[..];
    while let Some(at) = rest.find("data:") {
        let head = &rest[at..];
        let Some(n) = head.find(";base64,").filter(|n| *n < 200 && !head[..*n].contains(['"', '\'', ')', '>'])) else {
            out.push_str(&rest[..at + 5]);
            rest = &rest[at + 5..];
            continue;
        };
        let body = &head[n + 8..];
        let end = body.find(|c: char| !(c.is_ascii_alphanumeric() || "+/=% \r\n\t".contains(c))).unwrap_or(body.len());
        let kind = head[5..n].split([';', '+']).next().unwrap_or("").rsplit('/').next().unwrap_or("");
        let packed: String = body[..end].replace("%2B", "+").replace("%2F", "/").replace("%3D", "=");
        let raw = STANDARD
            .decode(packed.split_whitespace().collect::<String>())
            .context("вшитая картинка не читается")?;
        out.push_str(&rest[..at + n + 8]);
        match nested(&raw, &format!("x.{kind}"), depth).context("внутри вшитой картинки")? {
            Some(new) => out.push_str(&STANDARD.encode(new)),
            None => out.push_str(&body[..end]),
        }
        rest = &body[end..];
    }
    out.push_str(rest);
    Ok(out)
}

fn finish(b: &[u8], depth: u8, r: &Rules) -> Result<Clean> {
    let (s, utf8) = xml::decode(b)?;
    let mut c = Clean::default();
    c.put(xml::encode(inline(xml::rewrite(&s, r)?, depth)?, utf8));
    Ok(c)
}

/// Служебные пространства имён редакторов: пути к файлам, настройки окна.
fn editor(n: &str) -> bool {
    ["inkscape:", "sodipodi:", "i:", "x:", "a:", "graph:", "serif:", "sketch:", "figma:", "bx:", "rdf:", "dc:", "cc:"]
        .iter()
        .any(|p| n.starts_with(p))
}

pub(super) fn svg(b: &[u8], depth: u8) -> Result<Clean> {
    finish(b, depth, &Rules {
        html: false,
        drop: &|el, _| editor(el) || local(el) == "metadata",
        text: &|_| None,
        attr: &|_, k, v| {
            Ok(match k {
                _ if editor(k) => Act::Drop,
                "href" | "xlink:href" => bare_path(v).map_or(Act::Keep, Act::Set),
                _ => Act::Keep,
            })
        },
    })
}

pub(super) fn html(b: &[u8], depth: u8) -> Result<Clean> {
    const NEEDED: [&str; 6] = ["viewport", "theme-color", "color-scheme", "referrer", "robots", "format-detection"];
    finish(b, depth, &Rules {
        html: true,
        drop: &|el, a| match el.to_ascii_lowercase().as_str() {
            "meta" => {
                find(a, "charset").is_none()
                    && find(a, "http-equiv").is_none()
                    && !find(a, "name").is_some_and(|n| NEEDED.contains(&n.to_ascii_lowercase().as_str()))
            }
            "script" => find(a, "type").is_some_and(|t| t.eq_ignore_ascii_case("application/ld+json")),
            "link" => find(a, "rel").is_some_and(|r| ["author", "canonical", "file-list"].contains(&r.to_ascii_lowercase().as_str())),
            "xml" | "metadata" => true,
            _ => false,
        },
        text: &|_| None,
        attr: &|_, k, v| {
            Ok(match k.to_ascii_lowercase().as_str() {
                "href" | "src" | "background" => bare_path(v).map_or(Act::Keep, Act::Set),
                _ if editor(k) => Act::Drop,
                _ => Act::Keep,
            })
        },
    })
}
