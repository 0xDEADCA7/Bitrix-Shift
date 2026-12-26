//! ZIP и всё, что на нём построено: Word, Excel, PowerPoint, LibreOffice, EPUB.
//!
//! Архив собирается заново: без дат, комментариев, системы, на которой его
//! создали, и без посторонних записей. Нетронутые файлы не пережимаются.

use std::io::{Read, Write};

use anyhow::{Context, Result, bail};

use super::{
    Clean, IN_MEMORY, Src, extension, le16, le32, nested,
    xml::{self, Act, Attrs, Rules, bare_path, find, local},
};

struct Item {
    raw: Vec<u8>,
    name: String,
    utf8: bool,
    method: u16,
    crc: u32,
    packed: u64,
    size: u64,
    /// Начало сжатых данных.
    at: u64,
}

enum Do {
    Keep,
    Drop,
    New(Vec<u8>),
}

fn index(src: &Src) -> Result<Vec<Item>> {
    let back = src.len().min(65_557);
    let tail = src.bytes(src.len() - back, back)?;
    let e = tail.windows(4).rposition(|w| w == b"PK\x05\x06").context("архив повреждён")?;
    let (count, size, off) = (le16(&tail, e + 10)?, le32(&tail, e + 12)? as u64, le32(&tail, e + 16)? as u64);
    if count == u16::MAX || off == u32::MAX as u64 {
        bail!("архив слишком большой");
    }
    // У самораспаковывающихся архивов впереди программа: смещения сдвинуты.
    let start = (src.len() - back + e as u64).checked_sub(size).context("архив повреждён")?;
    let shift = start.checked_sub(off).context("архив повреждён")?;
    let dir = src.bytes(start, size)?;
    let mut out = Vec::new();
    let mut p = 0;
    for _ in 0..count {
        if le32(&dir, p)? != 0x0201_4B50 {
            bail!("архив повреждён");
        }
        let flags = le16(&dir, p + 8)?;
        if flags & 1 != 0 {
            bail!("архив закрыт паролем");
        }
        let (n, x, c) = (le16(&dir, p + 28)? as usize, le16(&dir, p + 30)? as usize, le16(&dir, p + 32)? as usize);
        let raw = dir.get(p + 46..p + 46 + n).context("архив повреждён")?.to_vec();
        let local = shift + le32(&dir, p + 42)? as u64;
        let h = src.bytes(local, 30)?;
        if le32(&h, 0)? != 0x0403_4B50 {
            bail!("архив повреждён");
        }
        let (packed, size) = (le32(&dir, p + 20)? as u64, le32(&dir, p + 24)? as u64);
        if packed == u32::MAX as u64 || size == u32::MAX as u64 {
            bail!("архив слишком большой");
        }
        out.push(Item {
            name: String::from_utf8(raw.clone()).unwrap_or_else(|_| raw.iter().map(|b| *b as char).collect()),
            utf8: flags & 0x800 != 0,
            raw,
            method: le16(&dir, p + 10)?,
            crc: le32(&dir, p + 16)?,
            packed,
            size,
            at: local + 30 + le16(&h, 26)? as u64 + le16(&h, 28)? as u64,
        });
        p += 46 + n + x + c;
    }
    Ok(out)
}

fn unpack(src: &Src, i: &Item) -> Result<Vec<u8>> {
    let raw = src.bytes(i.at, i.packed)?;
    match i.method {
        0 => Ok(raw),
        8 => {
            let mut out = Vec::new();
            flate2::read::DeflateDecoder::new(&raw[..]).take(i.size + 1).read_to_end(&mut out)?;
            if out.len() as u64 != i.size {
                bail!("архив повреждён");
            }
            Ok(out)
        }
        _ => bail!("способ сжатия в архиве не поддерживается"),
    }
}

/// Первого января 1980 года, полночь: начало отсчёта в ZIP.
const DATE: u16 = 0x21;

fn build(items: Vec<(Item, Do)>) -> Result<Clean> {
    let mut out = Clean::default();
    let mut dir = Vec::new();
    let mut count = 0u16;
    for (i, act) in items {
        let (method, crc, packed, size, data) = match act {
            Do::Drop => continue,
            Do::Keep => (i.method, i.crc, i.packed, i.size, None),
            Do::New(d) => {
                let (crc, size) = (crc32fast::hash(&d), d.len() as u64);
                // Тип документа обязан лежать без сжатия, как в исходнике.
                let d = if i.method == 0 {
                    d
                } else {
                    let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                    e.write_all(&d)?;
                    e.finish()?
                };
                (i.method, crc, d.len() as u64, size, Some(d))
            }
        };
        let at = u32::try_from(out.len()).context("архив слишком большой")?;
        let mut common = Vec::new();
        common.extend(20u16.to_le_bytes());
        common.extend((if i.utf8 { 0x800u16 } else { 0 }).to_le_bytes());
        common.extend(method.to_le_bytes());
        common.extend(0u16.to_le_bytes());
        common.extend(DATE.to_le_bytes());
        common.extend(crc.to_le_bytes());
        common.extend((packed as u32).to_le_bytes());
        common.extend((size as u32).to_le_bytes());
        common.extend((i.raw.len() as u16).to_le_bytes());
        common.extend(0u16.to_le_bytes());
        out.put([b"PK\x03\x04", &common[..], &i.raw].concat());
        match data {
            Some(d) => out.put(d),
            None => out.copy(i.at, packed),
        }
        dir.extend(b"PK\x01\x02");
        dir.extend(20u16.to_le_bytes());
        dir.extend(&common);
        dir.extend([0; 6]);
        dir.extend((if i.raw.ends_with(b"/") { 0x10u32 } else { 0 }).to_le_bytes());
        dir.extend(at.to_le_bytes());
        dir.extend(&i.raw);
        count += 1;
    }
    let at = u32::try_from(out.len()).context("архив слишком большой")?;
    let size = dir.len() as u32;
    out.put(dir);
    let mut end = b"PK\x05\x06\0\0\0\0".to_vec();
    end.extend(count.to_le_bytes());
    end.extend(count.to_le_bytes());
    end.extend(size.to_le_bytes());
    end.extend(at.to_le_bytes());
    end.extend([0, 0]);
    out.put(end);
    Ok(out)
}

pub(super) fn zip(src: &Src, depth: u8) -> Result<Clean> {
    let items = index(src)?;
    let has = |n: &str| items.iter().any(|i| i.name == n);
    let kind = match items.iter().find(|i| i.name == "mimetype") {
        Some(i) => String::from_utf8_lossy(&unpack(src, i)?).trim().to_owned(),
        None => String::new(),
    };
    if has("AndroidManifest.xml") || has("META-INF/MANIFEST.MF") || has("AppxManifest.xml") {
        // Пакет с программой подписан целиком, поэтому уходит без изменений.
        let mut same = Clean::default();
        same.copy(0, src.len());
        return Ok(same);
    }
    if items.iter().map(|i| i.size).sum::<u64>() > IN_MEMORY {
        bail!("содержимое архива больше гигабайта");
    }
    let family = if has("[Content_Types].xml") {
        office
    } else if kind.starts_with("application/vnd.oasis.opendocument") {
        open_document
    } else if kind == "application/epub+zip" {
        epub
    } else {
        plain
    };
    let mut done = Vec::new();
    for i in items {
        let act = if i.name.ends_with('/') {
            Do::Keep
        } else {
            family(&i.name, &unpack(src, &i)?, depth).map_err(|e| {
                let leaf = i.name.rsplit('/').next().unwrap_or(&i.name).to_owned();
                // Причина из вложенного архива уже называет свой файл.
                if e.to_string().starts_with("внутри") { e } else { anyhow::anyhow!("внутри {leaf}: {e}") }
            })?
        };
        done.push((i, act));
    }
    build(done)
}

fn deep(name: &str, b: &[u8], depth: u8) -> Result<Do> {
    Ok(nested(b, name, depth)?.map_or(Do::Keep, Do::New))
}

fn plain(name: &str, b: &[u8], depth: u8) -> Result<Do> {
    let leaf = name.rsplit('/').next().unwrap_or(name).to_ascii_lowercase();
    if name.starts_with("__MACOSX/") || [".ds_store", "thumbs.db", "desktop.ini"].contains(&leaf.as_str()) {
        return Ok(Do::Drop);
    }
    deep(name, b, depth)
}

fn edit(b: &[u8], r: &Rules) -> Result<Do> {
    let (s, utf8) = xml::decode(b)?;
    let new = xml::rewrite(&s, r)?;
    Ok(if new == s { Do::Keep } else { Do::New(xml::encode(new, utf8)) })
}

const HEAD: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n";

// ---------------------------------------------------------------- Microsoft Office

/// Связи с частями, которых в чистом файле не будет.
fn dead_link(kind: &str) -> bool {
    ["/thumbnail", "/customXml", "/printerSettings", "/classificationlabels", "/digital-signature/origin", "/attachedTemplate"]
        .iter()
        .any(|k| kind.ends_with(k))
}

fn dead_part(name: &str) -> bool {
    let n = name.trim_start_matches('/').to_ascii_lowercase();
    n.starts_with("customxml/")
        || n.starts_with("_xmlsignatures/")
        || n.starts_with("docprops/thumbnail")
        || n.starts_with("docmetadata/")
        || n.contains("/printersettings/")
}


fn office(name: &str, b: &[u8], depth: u8) -> Result<Do> {
    if dead_part(name) {
        return Ok(Do::Drop);
    }
    let low = name.to_ascii_lowercase();
    let fixed = match low.as_str() {
        "docprops/core.xml" => Some(
            "<cp:coreProperties xmlns:cp=\"http://schemas.openxmlformats.org/package/2006/metadata/core-properties\" \
             xmlns:dc=\"http://purl.org/dc/elements/1.1/\"/>",
        ),
        "docprops/app.xml" => {
            Some("<Properties xmlns=\"http://schemas.openxmlformats.org/officeDocument/2006/extended-properties\"/>")
        }
        "docprops/custom.xml" => {
            Some("<Properties xmlns=\"http://schemas.openxmlformats.org/officeDocument/2006/custom-properties\"/>")
        }
        _ => None,
    };
    if let Some(f) = fixed {
        return Ok(Do::New(format!("{HEAD}{f}").into_bytes()));
    }
    let ext = extension(&low);
    if ["odttf", "fntdata"].contains(&ext.as_str()) {
        return Ok(Do::Keep);
    }
    if low.ends_with("vbaproject.bin") {
        bail!("макросы хранят сведения об авторе");
    }
    if ext == "bin" {
        bail!("встроенный объект не поддерживается");
    }
    if !["xml", "rels", "vml"].contains(&ext.as_str()) {
        return deep(name, b, depth);
    }
    let rels = ext == "rels";
    let types = low == "[content_types].xml";
    let people = ["people", "person", "commentauthors", "authors", "usernames"]
        .iter()
        .any(|k| low.rsplit('/').next().unwrap_or("").starts_with(k));
    let excel = low.starts_with("xl/");
    edit(b, &Rules {
        html: false,
        drop: &|el, a| {
            if rels {
                return find(a, "Type").is_some_and(dead_link);
            }
            if types {
                return find(a, "PartName").is_some_and(dead_part);
            }
            let l = local(el);
            ["rsids", "docId", "attachedTemplate", "mailMerge", "printerSettings", "absPath", "revisionPtr", "docVars"]
                .contains(&l)
                || (low.ends_with("word/people.xml") && l == "person")
        },
        text: &|el| (excel && low.contains("comments") && local(el) == "author").then_some("Author"),
        attr: &|el, k, v| {
            let l = local(k);
            Ok(match l {
                "Target" if rels => bare_path(v).map_or(Act::Keep, Act::Set),
                _ if rels || types || k.starts_with("xmlns") => Act::Keep,
                "author" | "userName" | "lastModifiedBy" => Act::Set("Author".into()),
                "initials" => Act::Set("A".into()),
                "displayName" | "name" if people => Act::Set("Author".into()),
                "userId" if people => Act::Set("Author".into()),
                "providerId" if people => Act::Set("None".into()),
                "date" | "dateUtc" if el.starts_with("w") => Act::Drop,
                "dT" | "dt" | "created" | "dateTime" if low.contains("omment") || low.contains("revision") => {
                    Act::Set("2000-01-01T00:00:00".into())
                }
                "connection" | "odcFile" | "sourceFile" => Act::Set(String::new()),
                "id" if local(el) == "pageSetup" => Act::Drop,
                _ if l.starts_with("rsid") => Act::Drop,
                // PowerPoint пишет путь к картинке в её описание, другие поля бывают не лучше.
                _ => bare_path(v).map_or(Act::Keep, Act::Set),
            })
        },
    })
}

// ---------------------------------------------------------------- LibreOffice и OpenOffice

fn open_document(name: &str, b: &[u8], depth: u8) -> Result<Do> {
    let low = name.to_ascii_lowercase();
    if low == "mimetype" || low == "layout-cache" || low.starts_with("configurations2/") {
        return Ok(Do::Keep);
    }
    if low.starts_with("thumbnails/") || low.contains("signatures.xml") {
        return Ok(Do::Drop);
    }
    if low.ends_with("meta.xml") {
        return Ok(Do::New(
            format!(
                "{HEAD}<office:document-meta xmlns:office=\"urn:oasis:names:tc:opendocument:xmlns:office:1.0\" \
                 office:version=\"1.2\"><office:meta/></office:document-meta>"
            )
            .into_bytes(),
        ));
    }
    if low.starts_with("basic/") {
        bail!("макросы хранят сведения об авторе");
    }
    // Запасные картинки LibreOffice в собственном формате.
    if b.starts_with(b"VCLMTF") {
        return Ok(Do::Keep);
    }
    if !low.ends_with(".xml") && !low.ends_with(".rdf") {
        return deep(name, b, depth);
    }
    if low == "meta-inf/manifest.xml" && b.windows(15).any(|w| w == b"encryption-data") {
        bail!("документ закрыт паролем");
    }
    let gone = |v: &str| v.to_ascii_lowercase().starts_with("thumbnails/");
    let private = |v: &str| {
        ["PrinterName", "PrinterSetup", "PrintFaxName", "Rsid", "RsidRoot", "CurrentDatabaseDataSource",
            "CurrentDatabaseCommand", "SaveThumbnail", "PrinterPaperFromSetup"]
            .contains(&v)
    };
    edit(b, &Rules {
        html: false,
        drop: &|el, a: &Attrs| {
            (local(el) == "file-entry" && find(a, "full-path").is_some_and(gone))
                || (local(el) == "config-item" && find(a, "name").is_some_and(private))
        },
        text: &|el| match el {
            "dc:creator" => Some("Author"),
            "dc:date" => Some("2000-01-01T00:00:00"),
            "meta:creator-initials" | "loext:sender-initials" => Some("A"),
            _ => None,
        },
        attr: &|_, k, v| {
            Ok(match local(k) {
                "rsid" | "paragraph-rsid" => Act::Drop,
                _ => bare_path(v).map_or(Act::Keep, Act::Set),
            })
        },
    })
}

// ---------------------------------------------------------------- EPUB

fn epub(name: &str, b: &[u8], depth: u8) -> Result<Do> {
    let low = name.to_ascii_lowercase();
    if low == "mimetype" {
        return Ok(Do::Keep);
    }
    if ["itunesmetadata.plist", "meta-inf/com.apple.ibooks.display-options.xml", "meta-inf/calibre_bookmarks.txt"]
        .contains(&low.as_str())
    {
        return Ok(Do::Drop);
    }
    if low == "meta-inf/rights.xml" {
        bail!("книга защищена DRM");
    }
    if !low.ends_with(".opf") {
        return deep(name, b, depth);
    }
    edit(b, &Rules {
        html: false,
        drop: &|el, a| {
            let extra = ["creator", "contributor", "publisher", "date", "description", "rights", "source", "subject", "relation"];
            (el.starts_with("dc:") && extra.contains(&local(el)))
                || (local(el) == "meta"
                    && !find(a, "name").is_some_and(|n| n == "cover")
                    && !find(a, "property").is_some_and(|p| p.starts_with("rendition:") || p == "dcterms:modified"))
        },
        text: &|_| None,
        attr: &|_, _, _| Ok(Act::Keep),
    })
    .and_then(|d| {
        // Дата изменения обязательна в EPUB 3, поэтому ставим условную.
        let Do::New(b) = d else { return Ok(d) };
        let mut s = String::from_utf8(b).context("файл повреждён")?;
        if let Some(at) = s.find("dcterms:modified").and_then(|p| s[p..].find('>').map(|n| p + n + 1))
            && let Some(n) = s[at..].find('<')
        {
            s.replace_range(at..at + n, "2000-01-01T00:00:00Z");
        }
        Ok(Do::New(s.into_bytes()))
    })
}
