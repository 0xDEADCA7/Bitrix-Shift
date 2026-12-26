//! Небольшой проход по XML и HTML: выбрасывает и заменяет, остальное
//! оставляет байт в байт. Комментарии удаляются всегда.

use std::borrow::Cow;

use anyhow::{Context, Result, bail};

pub enum Act {
    Keep,
    Drop,
    /// Новое значение, уже экранированное.
    Set(String),
}

pub type Attrs<'a> = Vec<(&'a str, &'a str)>;

pub struct Rules<'a> {
    /// Выбросить элемент вместе с содержимым.
    pub drop: &'a dyn Fn(&str, &Attrs) -> bool,
    /// Заменить всё содержимое элемента.
    pub text: &'a dyn Fn(&str) -> Option<&'static str>,
    /// Элемент, атрибут, значение.
    pub attr: &'a dyn Fn(&str, &str, &str) -> Result<Act>,
    pub html: bool,
}

/// Имя без префикса пространства имён.
pub fn local(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

/// Из пути на чужом диске оставляет только имя файла.
pub fn bare_path(v: &str) -> Option<String> {
    let low = v.to_ascii_lowercase();
    let disk = matches!(v.as_bytes(), [d, b':', b'/' | b'\\', ..] if d.is_ascii_alphabetic());
    (low.starts_with("file:") || disk || v.starts_with("\\\\"))
        .then(|| v.rsplit(['/', '\\']).next().unwrap_or_default().to_owned())
}

pub fn find<'a>(attrs: &Attrs<'a>, name: &str) -> Option<&'a str> {
    attrs.iter().find(|a| local(a.0).eq_ignore_ascii_case(name)).map(|a| a.1)
}

/// Если текст не в UTF-8, каждый байт становится одним символом: обратный
/// перевод вернёт те же байты.
pub fn decode(b: &[u8]) -> Result<(Cow<'_, str>, bool)> {
    if b.starts_with(&[0xFF, 0xFE]) || b.starts_with(&[0xFE, 0xFF]) {
        bail!("кодировка UTF-16 не поддерживается");
    }
    Ok(match std::str::from_utf8(b) {
        Ok(s) => (s.into(), true),
        Err(_) => (b.iter().map(|c| *c as char).collect::<String>().into(), false),
    })
}

pub fn encode(s: String, utf8: bool) -> Vec<u8> {
    if utf8 { s.into_bytes() } else { s.chars().map(|c| c as u32 as u8).collect() }
}

const EMPTY: [&str; 14] =
    ["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"];

/// Конец тега с учётом кавычек.
fn tag_end(s: &str, from: usize) -> Result<usize> {
    let mut quote = None;
    for (i, c) in s.as_bytes().iter().enumerate().skip(from) {
        match (quote, c) {
            (Some(q), c) if q == *c => quote = None,
            (None, b'"' | b'\'') => quote = Some(*c),
            (None, b'>') => return Ok(i),
            _ => {}
        }
    }
    bail!("файл повреждён")
}

/// Имя и значение; третьим идёт исходная запись вместе с пробелами.
fn attributes(s: &str) -> Vec<(&str, &str, &str)> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut p = 0;
    let skip = |mut p: usize| {
        while b.get(p).is_some_and(u8::is_ascii_whitespace) {
            p += 1;
        }
        p
    };
    loop {
        let from = p;
        p = skip(p);
        let name = p;
        while b.get(p).is_some_and(|c| !c.is_ascii_whitespace() && *c != b'=') {
            p += 1;
        }
        if p == name {
            if p >= b.len() {
                return out;
            }
            p += 1;
            continue;
        }
        let end = p;
        let q = skip(p);
        let mut value = "";
        if b.get(q) == Some(&b'=') {
            p = skip(q + 1);
            if let Some(c @ (b'"' | b'\'')) = b.get(p) {
                let to = s[p + 1..].find(*c as char).map_or(s.len(), |n| p + 1 + n);
                value = &s[p + 1..to];
                p = (to + 1).min(s.len());
            } else {
                let at = p;
                while b.get(p).is_some_and(|c| !c.is_ascii_whitespace()) {
                    p += 1;
                }
                value = &s[at..p];
            }
        }
        out.push((&s[name..end], value, &s[from..p]));
    }
}

pub fn rewrite(s: &str, r: &Rules) -> Result<String> {
    let mut out = String::with_capacity(s.len());
    // Внутри выброшенного элемента: его имя и глубина.
    let mut skip: Option<(String, u32)> = None;
    let mut p = 0;
    let until = |from: usize, mark: &str| -> Result<usize> {
        s[from..].find(mark).map(|n| from + n + mark.len()).context("файл повреждён")
    };
    while p < s.len() {
        let Some(n) = s[p..].find('<') else {
            if skip.is_none() {
                out.push_str(&s[p..]);
            }
            break;
        };
        let at = p + n;
        if skip.is_none() {
            out.push_str(&s[p..at]);
        }
        let rest = &s[at..];
        let shown = skip.is_none();
        let mut copy = |to: usize| {
            if shown {
                out.push_str(&s[at..to]);
            }
        };
        if rest.starts_with("<!--") {
            p = match until(at + 4, "-->") {
                Ok(e) => e,
                Err(_) if r.html => s.len(),
                Err(e) => return Err(e),
            };
        } else if rest.starts_with("<![CDATA[") {
            p = until(at, "]]>")?;
            copy(p);
        } else if rest.starts_with("<?") {
            p = until(at, if r.html { ">" } else { "?>" })?;
            if ["<?xml ", "<?xml-stylesheet", "<?mso-application"].iter().any(|k| rest.starts_with(k)) {
                copy(p);
            }
        } else if rest.starts_with("<!") {
            let close = tag_end(s, at)?;
            // Внутри DOCTYPE бывают свои объявления в квадратных скобках.
            p = match s[at..close].find('[') {
                Some(_) => until(until(at, "]")? - 1, ">")?,
                None => close + 1,
            };
            copy(p);
        } else if rest.starts_with("</") {
            p = until(at, ">")?;
            let name = s[at + 2..p - 1].trim();
            match &mut skip {
                None => copy(p),
                Some((n, depth)) if same(n, name, r.html) => {
                    *depth -= 1;
                    if *depth == 0 {
                        skip = None;
                    }
                }
                _ => {}
            }
        } else if rest[1..].starts_with(|c: char| c.is_alphabetic() || c == '_') {
            let close = tag_end(s, at)?;
            p = close + 1;
            let inner = &s[at + 1..close];
            let (inner, single) = match inner.strip_suffix('/') {
                Some(i) => (i, true),
                None => (inner, false),
            };
            let cut = inner.find(|c: char| c.is_ascii_whitespace()).unwrap_or(inner.len());
            let name = &inner[..cut];
            let lone = single || (r.html && EMPTY.contains(&name.to_ascii_lowercase().as_str()));
            if let Some((n, depth)) = &mut skip {
                if !lone && same(n, name, r.html) {
                    *depth += 1;
                }
                continue;
            }
            let raw = attributes(&inner[cut..]);
            let attrs: Attrs = raw.iter().map(|a| (a.0, a.1)).collect();
            if (r.drop)(name, &attrs) {
                if !lone {
                    skip = Some((name.to_owned(), 1));
                }
                continue;
            }
            out.push('<');
            out.push_str(name);
            for (k, v, whole) in raw {
                match (r.attr)(name, k, v)? {
                    Act::Keep => out.push_str(whole),
                    Act::Drop => {}
                    Act::Set(v) => {
                        let q = if whole.trim_end().ends_with('\'') { '\'' } else { '"' };
                        out.push_str(&format!(" {k}={q}{v}{q}"));
                    }
                }
            }
            out.push_str(if single { "/>" } else { ">" });
            if lone {
                continue;
            }
            if let Some(t) = (r.text)(name) {
                out.push_str(t);
                // Закрывающий тег нужно оставить: доходим до него сами.
                let mut depth = 1;
                while depth > 0 {
                    let q = p + s[p..].find('<').context("файл повреждён")?;
                    let e = tag_end(s, q)?;
                    let word = |x: &str| x.split(|c: char| c.is_whitespace() || c == '/').next().unwrap_or("").to_owned();
                    if let Some(x) = s[q + 1..e].strip_prefix('/') {
                        depth -= same(name, x.trim(), r.html) as i32;
                    } else if same(name, &word(&s[q + 1..e]), r.html) && !s[..e].ends_with('/') {
                        depth += 1;
                    }
                    p = if depth == 0 { q } else { e + 1 };
                }
            } else if r.html && ["script", "style", "textarea", "title"].contains(&name.to_ascii_lowercase().as_str()) {
                let low = s[p..].to_ascii_lowercase();
                let to = low.find(&format!("</{}", name.to_ascii_lowercase())).map_or(s.len(), |n| p + n);
                out.push_str(&s[p..to]);
                p = to;
            }
        } else {
            copy(at + 1);
            p = at + 1;
        }
    }
    if skip.is_some() && !r.html {
        bail!("файл повреждён");
    }
    Ok(out)
}

fn same(a: &str, b: &str, html: bool) -> bool {
    if html { a.eq_ignore_ascii_case(b) } else { a == b }
}
