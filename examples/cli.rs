//! Проверка каналов из консоли, без окна.
//!
//! cargo run --release --example cli -- send p2p 123456 файл
//! cargo run --release --example cli -- get "<ссылка>" 123456 папка
//! cargo run --release --example cli -- friend <пароль> invite
//! cargo run --release --example cli -- friend <пароль> join "<приглашение>"
//! cargo run --release --example cli -- friend <пароль> send 0 файл
//! cargo run --release --example cli -- friend <пароль> get 0 папка
//! cargo run --release --example cli -- nat
//! cargo run --release --example cli -- clean фото.jpg чистое.jpg

use std::time::Duration;

use bitrix::{
    config,
    engine::{Channel, Engine, Job, NatCheck, Recv, Send},
    nat::NatOptions,
    people::{Book, Meet},
};

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut e = Engine::new(|| {})?;
    // BITRIX_BATCH: все файлы сразу, проверка в конце. BITRIX_STANDARD: обычный алгоритм скорости.
    let set = |name: &str| std::env::var_os(name).is_some();
    let nat = NatOptions { fast: !set("BITRIX_STANDARD"), ..Default::default() };
    match args[..] {
        ["nat"] => {
            e.check_nat(NatOptions::default());
            loop {
                match &e.view().nat {
                    NatCheck::Ready(r) => return Ok(println!("{r:?}")),
                    NatCheck::Failed(m) => anyhow::bail!("{m}"),
                    _ => {}
                }
                nap();
            }
        }
        ["send", ch, pin, ref files @ ..] => {
            let ch = match ch {
                "p2p" => Channel::P2p,
                "lan" => Channel::Lan,
                "torrent" => Channel::Torrent,
                "tor" => Channel::Tor,
                "ngrok" => Channel::Ngrok,
                _ => anyhow::bail!("канал: p2p, lan, torrent, tor, ngrok"),
            };
            let pin = (pin != "-").then(|| pin.to_owned());
            follow_send(&mut e, Job {
                paths: files.iter().map(Into::into).collect(),
                channel: ch,
                pin,
                nat,
                ngrok: config::ngrok_token(),
                privacy: Default::default(),
                dirty: false,
                to: None,
            })
        }
        ["friend", password, ref what @ ..] => {
            e.open_book(password.into());
            loop {
                match &e.view().people.book {
                    Book::Open => break,
                    Book::Locked { error: Some(m), .. } => anyhow::bail!("{m}"),
                    _ => {}
                }
                nap();
            }
            match what {
                ["invite"] => e.invite(),
                ["join", link] => e.join(link),
                ["send" | "get", n, rest @ ..] => {
                    let id = {
                        let v = e.view();
                        let p = v.people.list.get(n.parse::<usize>()?);
                        p.ok_or_else(|| anyhow::anyhow!("нет такого контакта"))?.contact.id.clone()
                    };
                    e.edit(&id, |c| c.p2p = set("BITRIX_DIRECT"));
                    if what[0] == "send" {
                        let to = e.view().people.get(&id).map(|p| p.contact.clone());
                        return follow_send(&mut e, Job {
                            paths: rest.iter().map(Into::into).collect(),
                            channel: Channel::Tor,
                            pin: None,
                            nat,
                            ngrok: String::new(),
                            privacy: Default::default(),
                            dirty: false,
                            to,
                        });
                    }
                    println!("ждём звонка");
                    while !e.view().people.get(&id).is_some_and(|p| p.calls()) {
                        nap();
                    }
                    println!("звонит");
                    e.call(&id, nat, set("BITRIX_HIDE_IP"));
                    return follow_get(&e, "", rest.first().unwrap_or(&"."), set("BITRIX_BATCH"));
                }
                _ => {
                    for (n, p) in e.view().people.list.iter().enumerate() {
                        println!("{n}: {}, {}", p.contact.title(), p.contact.code());
                    }
                    return Ok(());
                }
            }
            let mut last = String::new();
            loop {
                let v = e.view();
                let now = match &v.people.meet {
                    Meet::Starting(s) | Meet::Joining(s) => s.clone(),
                    Meet::Invite(l) => l.clone(),
                    Meet::Failed(m) => anyhow::bail!("{m}"),
                    Meet::Met(id) => {
                        println!("познакомились: {}", v.people.get(id).unwrap().contact.code());
                        return Ok(());
                    }
                    Meet::Idle => String::new(),
                };
                drop(v);
                if now != last {
                    println!("{now}");
                    last = now;
                }
                nap();
            }
        }
        ["get", link, pin, dest] => {
            e.connect(link, nat, set("BITRIX_HIDE_IP"));
            follow_get(&e, pin, dest, set("BITRIX_BATCH"))
        }
        ["clean", from, to] => {
            match bitrix::clean::clean(from.as_ref())? {
                Some(c) => c.save(from.as_ref(), to.as_ref())?,
                None => {
                    let mut source = std::fs::File::open(from)?;
                    let mut dest = std::fs::File::create_new(to)?;
                    std::io::copy(&mut source, &mut dest)?;
                    dest.sync_all()?;
                }
            }
            Ok(())
        }
        _ => anyhow::bail!(
            "clean <файл> <куда> | send <канал> <pin|-> <файлы…> | get <ссылка> <pin> <папка> | friend <пароль> … | nat"
        ),
    }
}

fn nap() {
    std::thread::sleep(Duration::from_millis(200));
}

fn follow_send(e: &mut Engine, mut job: Job) -> anyhow::Result<()> {
    let allow = std::env::var("BITRIX_ALLOW_UNCLEAN").as_deref() == Ok("1");
    e.share(job.clone());
    let mut last = String::new();
    loop {
        let mut approve = false;
        let now = match &e.view().send {
            Send::Starting(s) => s.clone(),
            Send::Live(l) => format!("{}\n{} {:?}", l.link, l.note, l.share.audience()),
            Send::Failed(m) => anyhow::bail!("{m}"),
            Send::Unclean(l) if allow && !job.dirty => {
                eprintln!("Отправляем без очистки: {l:?}");
                approve = true;
                String::new()
            }
            Send::Unclean(l) => anyhow::bail!("не очистились: {l:?}. Разрешить отправку: BITRIX_ALLOW_UNCLEAN=1"),
            Send::Idle => String::new(),
        };
        if approve {
            job.dirty = true;
            e.share(job.clone());
            continue;
        }
        if now != last {
            println!("{now}");
            last = now;
        }
        nap();
    }
}

fn follow_get(e: &Engine, pin: &str, dest: &str, batch: bool) -> anyhow::Result<()> {
    let mut last = String::new();
    loop {
        let mut act = None;
        let now = match &e.view().recv {
            Recv::Connecting(s) => s.clone(),
            Recv::Pin { error: Some(m), .. } => anyhow::bail!("{m}"),
            Recv::Pin { busy, .. } => {
                act = (!busy).then_some(true);
                "PIN".into()
            }
            Recv::Offer { manifest, route } => {
                act = Some(false);
                format!("{route}: {:?}", manifest.files)
            }
            Recv::Loading { progress, .. } => format!("{:?}", progress.done),
            Recv::Done { files, .. } => return Ok(println!("готово, файлов: {}", files.len())),
            Recv::Failed(m) => anyhow::bail!("{m}"),
            Recv::Idle => String::new(),
        };
        match act {
            Some(true) => e.unlock(pin.into()),
            Some(false) => e.download(dest.into(), batch),
            None => {}
        }
        if now != last {
            println!("{now}");
            last = now;
        }
        nap();
    }
}
