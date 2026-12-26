//! Страница для телефона и любого браузера. Работает и без JavaScript.

use crate::i18n::{active, t};
use crate::{human, plural_files, share::{Manifest, random_id}};

const HEAD: &str = r##"<!doctype html><html lang="LANG"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#0A0A0A"><title>Bitrix</title><style>
*{box-sizing:border-box;margin:0}
body{background:#0A0A0A;color:#F4F4F4;font:500 16px/21px Geist,system-ui,"Segoe UI",sans-serif;font-variant-numeric:tabular-nums;-webkit-text-size-adjust:100%}
main{max-width:430px;min-height:100vh;min-height:100dvh;margin:auto;padding:21px 20px 32px;display:flex;flex-direction:column}
h1{font-weight:600;letter-spacing:-.03em}
form{flex:1;display:flex;flex-direction:column}
.mid{flex:1;display:flex;flex-direction:column;justify-content:center;gap:28px}
.mid h1{font-size:34px;line-height:40px}
.pin{position:relative;display:grid;grid-template-columns:repeat(6,1fr);gap:8px}
.pin i{height:54px;border-radius:18px;box-shadow:inset 0 0 0 1.5px #262626;display:flex;align-items:center;justify-content:center;font:600 24px/1 inherit;font-style:normal}
.pin i.on{background:#161616;box-shadow:none}.pin i.at{box-shadow:inset 0 0 0 1.5px #F4F4F4}
.pin input{position:absolute;inset:0;width:100%;height:54px;border:0;outline:0;border-radius:18px;background:#161616;color:#F4F4F4;font:600 24px/54px inherit;font-size:24px;letter-spacing:.6em;text-align:center}
.js .pin input{opacity:0}
.err{color:#FF8A75;min-height:21px}
button{height:56px;border:0;border-radius:20px;background:#F4F4F4;color:#0A0A0A;font:600 16px/1 inherit;font-family:inherit;font-size:16px;font-weight:600}
.sum{margin-top:45px;font-size:56px;line-height:60px;letter-spacing:-.04em}
.cnt{color:#9A9A9A;margin:12px 0 32px}
a{min-height:76px;border-radius:24px;background:#161616;color:inherit;text-decoration:none;display:flex;align-items:center;gap:14px;padding:12px 16px 12px 20px;margin-bottom:12px}
a span{flex:1;min-width:0;overflow-wrap:anywhere}a small{display:block;font-size:14px;font-weight:400;color:#9A9A9A}
a b{width:44px;height:44px;flex:none;border-radius:14px;background:#F4F4F4;display:flex;align-items:center;justify-content:center}
a:focus-visible,button:focus-visible{outline:2px solid #F4F4F4;outline-offset:3px}
</style></head><body><main>
<svg role="img" aria-label="Bitrix" width="22" height="22" viewBox="0 0 22 22"><rect width="22" height="22" rx="7" fill="#F4F4F4"/><rect x="11" y="5" width="6" height="6" rx="2" fill="#0A0A0A"/></svg>
"##;

pub fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;")
}

pub fn percent(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Возвращает HTML и nonce для CSP.
pub fn pin(token: &str, error: Option<&str>) -> (String, String) {
    let open = escape(t("Открыть"));
    let aria = escape(t("PIN-код из шести цифр"));
    let title = escape(t("Введите PIN-код"));
    let head = HEAD.replacen("LANG", active().code(), 1);
    let nonce = random_id();
    let err = escape(error.unwrap_or_default());
    let html = format!(
        r##"{head}<form method="post" action="/s/{token}/pin"><div class="mid"><h1>{title}</h1>
<div class="pin"><i></i><i></i><i></i><i></i><i></i><i></i><input name="pin" aria-label="{aria}" inputmode="numeric" pattern="[0-9]{{6}}" maxlength="6" required autofocus autocomplete="one-time-code"></div>
<p class="err" role="alert">{err}</p></div><button>{open}</button></form></main>
<script nonce="{nonce}">document.documentElement.classList.add('js');const p=document.querySelector('input'),c=[...document.querySelectorAll('.pin i')];
function d(){{p.value=p.value.replace(/\D/g,'').slice(0,6);c.forEach((e,i)=>{{e.textContent=p.value[i]||'';e.className=p.value[i]?'on':i==p.value.length?'at':''}})}}
p.addEventListener('input',()=>{{d();if(p.value.length==6)p.form.submit()}});d()</script></body></html>"##
    );
    (html, nonce)
}

/// Раздачу остановили, а страница ещё открыта.
pub fn closed() -> (String, String) {
    let closed = escape(t("Раздача остановлена"));
    let head = HEAD.replacen("LANG", active().code(), 1);
    (format!(r##"{head}<div class="mid"><h1>{closed}</h1></div></main></body></html>"##), random_id())
}

pub fn files(token: &str, m: &Manifest) -> (String, String) {
    let head = HEAD.replacen("LANG", active().code(), 1);
    let mut rows = String::new();
    for (i, f) in m.files.iter().enumerate() {
        rows += &format!(
            r##"<a href="/s/{token}/f/{i}" download><span>{}<small>{}</small></span><b><svg aria-hidden="true" width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#0A0A0A" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round"><path d="M12 5v13M6 12.5l6 6 6-6"/></svg></b></a>"##,
            escape(&f.name),
            human(f.size)
        );
    }
    let html = format!(
        r##"{head}<h1 class="sum">{}</h1><p class="cnt">{}</p>{rows}</main></body></html>"##,
        human(m.total()),
        plural_files(m.files.len())
    );
    (html, random_id())
}
