//! Знакомство двух Bitrix по одноразовому приглашению.
//!
//! Приглашение — это временный onion-адрес и ключ к нему. По нему стороны обмениваются
//! открытыми ключами X25519 и получают общий секрет, которого в самом приглашении нет:
//! перехваченная позже ссылка ничего не откроет.
//!
//! Тот, кто перехватил ссылку сразу, может встать посередине. Тогда секреты у людей
//! разные, и узоры не совпадут. Подогнать узор нельзя: пригласивший сначала называет
//! отпечаток своего ключа и только потом, увидев чужой, сам ключ.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use axum::{
    Router,
    body::{Body, Bytes},
    http::{Request, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http_body_util::{BodyExt, Limited};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tokio::sync::mpsc;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{
    client::Io,
    contacts::Contact,
    sealed::{self, Key},
    tor,
};

const VERSION: u8 = 1;
const PREFIX: &str = "bitrix://contact/";
/// Каждая попытка — это шанс угадать узор. Больше попыток честному человеку не нужно.
const TRIES: u32 = 5;

#[derive(Clone, PartialEq, Debug)]
pub struct Invite {
    onion: [u8; 32],
    key: Key,
}

impl Invite {
    pub fn is(raw: &str) -> bool {
        raw.trim().starts_with(PREFIX)
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let raw = raw.trim().strip_prefix(PREFIX).context("Это не приглашение в контакты")?;
        let b = URL_SAFE_NO_PAD.decode(raw.trim_end_matches('/')).context("Приглашение повреждено")?;
        if b.first().is_some_and(|v| *v != VERSION) {
            bail!("Приглашение создано другой версией Bitrix");
        }
        if b.len() != 49 {
            bail!("Приглашение обрезано");
        }
        Ok(Self { onion: b[1..33].try_into()?, key: b[33..].try_into()? })
    }

    fn link(&self) -> String {
        format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode([&[VERSION][..], &self.onion, &self.key].concat()))
    }
}

fn commit(public: &PublicKey) -> [u8; 32] {
    blake3::derive_key("bitrix contact commitment 1", public.as_bytes())
}

/// Общий секрет. Зависит от обоих ключей и приглашения.
fn root(mine: &StaticSecret, theirs: &PublicKey, host: &PublicKey, guest: &PublicKey, invite: &Key) -> Result<[u8; 32]> {
    let shared = mine.diffie_hellman(theirs);
    if !shared.was_contributory() {
        bail!("Собеседник прислал негодный ключ");
    }
    let info = [&b"root"[..], host.as_bytes(), guest.as_bytes(), invite].concat();
    let mut out = [0; 32];
    hkdf::Hkdf::<Sha256>::new(Some(b"bitrix-meet-1"), shared.as_bytes()).expand(&info, &mut out).unwrap();
    Ok(out)
}

/// Доказывает, что секрет получился тот же.
fn proof(root: &[u8; 32], who: &str) -> [u8; 32] {
    blake3::keyed_hash(root, who.as_bytes()).into()
}

#[derive(Default)]
struct Table {
    tries: u32,
    mine: Option<StaticSecret>,
    /// Чей ключ пришёл и чем мы ответили: ответ мог потеряться по дороге.
    told: Option<([u8; 32], String)>,
    met: Option<[u8; 32]>,
    done: bool,
}

/// Сторона пригласившего. Три вопроса гостя, по порядку.
fn host(invite: Key, met: mpsc::UnboundedSender<[u8; 32]>) -> Router {
    let table = Arc::new(Mutex::new(Table::default()));
    let gone = || StatusCode::GONE.into_response();
    let (t1, t2, t3) = (table.clone(), table.clone(), table);
    let inner = Router::new()
        .route(
            "/1",
            post(move || async move {
                let mut t = t1.lock().unwrap();
                if t.done || t.tries == TRIES {
                    return gone();
                }
                let mine = StaticSecret::from(rand::random::<[u8; 32]>());
                let said = commit(&PublicKey::from(&mine));
                *t = Table { tries: t.tries + 1, mine: Some(mine), ..Default::default() };
                URL_SAFE_NO_PAD.encode(said).into_response()
            }),
        )
        .route(
            "/2",
            post(move |body: Bytes| async move {
                let mut t = t2.lock().unwrap();
                // Свой ключ называем один раз: второй гость с ним уже не подгонит узор.
                let Some(theirs) = bytes(&body) else { return gone() };
                if let Some((who, said)) = &t.told
                    && *who == theirs
                {
                    return said.clone().into_response();
                }
                let Some(mine) = t.mine.take() else { return gone() };
                let (theirs, ours) = (PublicKey::from(theirs), PublicKey::from(&mine));
                let Ok(r) = root(&mine, &theirs, &ours, &theirs, &invite) else { return gone() };
                let said = URL_SAFE_NO_PAD.encode(ours.as_bytes());
                (t.met, t.told) = (Some(r), Some((theirs.to_bytes(), said.clone())));
                said.into_response()
            }),
        )
        .route(
            "/3",
            post(move |body: Bytes| async move {
                let mut t = t3.lock().unwrap();
                let (Some(said), Some(r)) = (bytes(&body), t.met) else { return gone() };
                if !bool::from(said.ct_eq(&proof(&r, "guest"))) {
                    return gone();
                }
                // Ответ мог потеряться, и тот же гость переспросит.
                if !std::mem::replace(&mut t.done, true) {
                    let _ = met.send(r);
                }
                URL_SAFE_NO_PAD.encode(proof(&r, "host")).into_response()
            }),
        );
    Router::new().route(
        "/x",
        post(move |body: Bytes| {
            let inner = inner.clone();
            async move {
                let r = sealed::serve(&invite, inner, body).await;
                tracing::debug!("ответ гостю: {}", r.status());
                r
            }
        }),
    )
}

fn bytes(raw: &[u8]) -> Option<[u8; 32]> {
    URL_SAFE_NO_PAD.decode(raw).ok()?.try_into().ok()
}

async fn serve(io: Box<dyn Io>, router: Router) {
    let service = hyper_util::service::TowerToHyperService::new(router);
    let conn = hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(Duration::from_secs(60))
        .auto_date_header(false)
        .serve_connection(hyper_util::rt::TokioIo::new(io), service);
    tracing::debug!("гость пришёл");
    let r = tokio::time::timeout(Duration::from_secs(300), conn).await;
    tracing::debug!("гость ушёл: {r:?}");
}

/// Ждёт гостя. Приглашение живёт, пока жив этот вызов, и срабатывает один раз.
pub async fn invite(status: impl Fn(&str), ready: impl Fn(String)) -> Result<Contact> {
    let seed: [u8; 32] = rand::random();
    let ticket = Invite { onion: tor::public(&seed), key: rand::random() };
    let (tx, mut rx) = mpsc::unbounded_channel();
    let router = host(ticket.key, tx);
    let attend = Arc::new(move |io| drop(tokio::spawn(serve(io, router.clone()))));
    let door = tor::Host::open(seed, attend, status).await?;
    ready(ticket.link());
    let root = rx.recv().await.context("Приглашение закрылось")?;
    // Последний ответ идёт по Tor несколько секунд, а потерявшийся гость переспросит.
    crate::CLEANING.spawn(async move {
        tokio::time::sleep(Duration::from_secs(if door.is_real() { 12 } else { 1 })).await;
        door.close().await;
    });
    Ok(Contact::new(root, true))
}

/// Разговор с пригласившим: каждый вопрос зашифрован ключом из приглашения.
struct Guest {
    line: tor::Line,
    host: String,
    key: Key,
}

impl Guest {
    async fn ask(&self, path: &str, body: String) -> Result<[u8; 32]> {
        tracing::debug!("{path}: соединяемся");
        let io = self.line.connect(&self.host, 80).await?;
        tracing::debug!("{path}: спрашиваем");
        let (mut tx, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(io)).await?;
        let _conn = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move { drop(conn.await) }));
        let (parts, body) = Request::post(path).body(body)?.into_parts();
        let (state, msg) = sealed::ask(&self.key, &parts, body)?;
        let r = tx.send_request(Request::post("/x").header("host", &self.host).body(Body::from(msg))?).await?;
        if r.status() != StatusCode::OK {
            return Err(anyhow!(Used));
        }
        tracing::debug!("{path}: отвечает");
        let r: Response = sealed::answer(state, Body::new(r.into_body())).await?;
        if r.status() != StatusCode::OK {
            return Err(anyhow!(Used));
        }
        let raw = Limited::new(r.into_body(), 256).collect().await.map_err(|e| anyhow!("{e}"))?.to_bytes();
        bytes(&raw).context("Непонятный ответ собеседника")
    }

    /// Ответ может потеряться вместе с цепочкой Tor, и на повтор хозяин отвечает то же самое.
    async fn insist(&self, path: &str, body: String) -> Result<[u8; 32]> {
        let mut last = None;
        for n in 0..4 {
            if n > 0 {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            match tokio::time::timeout(Duration::from_secs(45), self.ask(path, body.clone())).await {
                Ok(Ok(r)) => return Ok(r),
                Ok(Err(e)) if e.is::<Used>() => return Err(e),
                Ok(Err(e)) => last = Some(e),
                Err(_) => last = Some(anyhow!("Собеседник не отвечает")),
            }
        }
        Err(last.unwrap())
    }
}

#[derive(Debug)]
struct Used;
impl std::fmt::Display for Used {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("Приглашение уже использовано или закрыто. Попросите новое")
    }
}
impl std::error::Error for Used {}

pub async fn join(i: &Invite, status: impl Fn(&str)) -> Result<Contact> {
    status("Подключаемся к Tor");
    let g = Guest { line: tor::Line::new().await?, host: tor::address(&i.onion)?, key: i.key };
    status("Ищем собеседника");
    let said = g.insist("/1", String::new()).await?;
    status("Обмениваемся ключами");
    let mine = StaticSecret::from(rand::random::<[u8; 32]>());
    let ours = PublicKey::from(&mine);
    let theirs = g.insist("/2", URL_SAFE_NO_PAD.encode(ours.as_bytes())).await?;
    let theirs = PublicKey::from(theirs);
    if !bool::from(commit(&theirs).ct_eq(&said)) {
        bail!("Ключ подменили по дороге. Попросите новое приглашение другим способом");
    }
    let r = root(&mine, &theirs, &theirs, &ours, &i.key)?;
    let answer = g.insist("/3", URL_SAFE_NO_PAD.encode(proof(&r, "guest"))).await?;
    if !bool::from(answer.ct_eq(&proof(&r, "host"))) {
        bail!("Ключ подменили по дороге. Попросите новое приглашение другим способом");
    }
    Ok(Contact::new(r, false))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot;

    async fn open() -> (Invite, tokio::task::JoinHandle<Result<Contact>>) {
        tor::stub::on();
        let (tx, rx) = oneshot::channel();
        let tx = Mutex::new(Some(tx));
        let ready = move |l| drop(tx.lock().unwrap().take().unwrap().send(l));
        let h = tokio::spawn(async move { invite(|_| {}, ready).await });
        (Invite::parse(&rx.await.unwrap()).unwrap(), h)
    }

    #[tokio::test]
    async fn two_people_meet_once() {
        let (i, host) = open().await;
        let b = join(&i, |_| {}).await.unwrap();
        let a = host.await.unwrap().unwrap();
        assert_eq!((a.tiles(), a.code()), (b.tiles(), b.code()));
        assert_eq!(a.address(crate::contacts::Way::Out).unwrap(), b.address(crate::contacts::Way::In).unwrap());
        // Второй раз та же ссылка не работает: ни пока адрес ещё жив, ни потом.
        assert!(join(&i, |_| {}).await.is_err());
        // Два знакомства никак не связаны.
        let (i2, host) = open().await;
        let c = join(&i2, |_| {}).await.unwrap();
        let a2 = host.await.unwrap().unwrap();
        assert_ne!((a.tiles(), a.code()), (a2.tiles(), a2.code()));
        assert_eq!(a2.tiles(), c.tiles());
    }

    #[tokio::test]
    async fn a_stranger_in_the_middle_is_visible() {
        let (i, host_side) = open().await;
        // Чужак знает приглашение и сам притворяется пригласившим.
        let seed: [u8; 32] = rand::random();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let router = host(i.key, tx);
        let attend = Arc::new(move |io| drop(tokio::spawn(serve(io, router.clone()))));
        let _door = tor::Host::open(seed, attend, |_| {}).await.unwrap();
        let fake = Invite { onion: tor::public(&seed), key: i.key };
        let victim = join(&fake, |_| {}).await.unwrap();
        let spy = join(&i, |_| {}).await.unwrap();
        let honest = host_side.await.unwrap().unwrap();
        assert_eq!(spy.tiles(), honest.tiles());
        assert_eq!(Contact::new(rx.recv().await.unwrap(), true).tiles(), victim.tiles());
        assert_ne!(honest.tiles(), victim.tiles(), "подмена незаметна");
        assert_ne!(honest.code(), victim.code());
    }

    #[tokio::test]
    async fn guesses_are_limited() {
        let (i, host) = open().await;
        let g = Guest { line: tor::Line::new().await.unwrap(), host: tor::address(&i.onion).unwrap(), key: i.key };
        let wrong = Guest { line: tor::Line::new().await.unwrap(), host: g.host.clone(), key: [1; 16] };
        assert!(wrong.ask("/1", String::new()).await.unwrap_err().is::<Used>(), "чужой ключ подошёл");
        // Без первого вопроса второй и третий бесполезны.
        let any = URL_SAFE_NO_PAD.encode([9; 32]);
        assert!(g.ask("/2", any.clone()).await.is_err());
        assert!(g.ask("/3", any.clone()).await.is_err());
        for _ in 0..TRIES {
            g.ask("/1", String::new()).await.unwrap();
            let said = g.ask("/2", any.clone()).await.unwrap();
            assert_eq!(g.ask("/2", any.clone()).await.unwrap(), said, "на повтор ответили иначе");
            let other = URL_SAFE_NO_PAD.encode([8; 32]);
            assert!(g.ask("/2", other).await.is_err(), "ключ назвали второму гостю");
            assert!(g.ask("/3", any.clone()).await.is_err(), "приняли неверное доказательство");
        }
        assert!(g.ask("/1", String::new()).await.unwrap_err().is::<Used>());
        assert!(!host.is_finished());
        host.abort();
    }

    #[test]
    fn links() {
        let i = Invite { onion: tor::public(&[3; 32]), key: [7; 16] };
        let l = i.link();
        assert!(Invite::is(&format!(" {l}\n")) && Invite::parse(&l).unwrap() == i);
        for cut in PREFIX.len()..l.len() {
            assert!(Invite::parse(&l[..cut]).is_err());
        }
        // Негодный ключ не роняет и не даёт предсказуемый секрет.
        let mine = StaticSecret::from([4; 32]);
        let zero = PublicKey::from([0; 32]);
        assert!(root(&mine, &zero, &zero, &zero, &[0; 16]).is_err());
    }
}
