//! Сквозное шифрование поверх чужого HTTP: для локальной сети и Ngrok.
//!
//! Каждый запрос — отдельное рукопожатие Noise (NNpsk0) с одноразовыми
//! ключами. Общий ключ лежит в ссылке после `#`: эту часть адреса программы
//! никогда не отправляют по сети, поэтому Ngrok и соседи по Wi-Fi видят только
//! шифртекст. Подмена, повтор и обрезка ответа обнаруживаются.

use anyhow::{Context, Result, anyhow, bail};
use axum::{
    Router,
    body::{Body, Bytes},
    http::{HeaderName, HeaderValue, Request, Response, StatusCode, header, request},
    response::IntoResponse,
};
use futures_util::{StreamExt, TryStreamExt};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use snow::{Builder, HandshakeState};
use tokio::io::AsyncReadExt;
use tokio_util::io::StreamReader;
use tower::ServiceExt;

const PATTERN: &str = "Noise_NNpsk0_25519_ChaChaPoly_BLAKE2s";
const MAX: usize = 65_535;
const CHUNK: usize = MAX - 16;

pub type Key = [u8; 16];

#[derive(Serialize, Deserialize)]
struct Ask {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: String,
}

#[derive(Serialize, Deserialize)]
struct Answer {
    status: u16,
    headers: Vec<(String, String)>,
}

fn psk(key: &Key) -> [u8; 32] {
    let mut out = [0; 32];
    hkdf::Hkdf::<Sha256>::new(Some(b"bitrix-sealed-1"), key).expand(b"psk", &mut out).unwrap();
    out
}

fn pairs(h: &axum::http::HeaderMap) -> Vec<(String, String)> {
    h.iter().filter_map(|(k, v)| Some((k.to_string(), v.to_str().ok()?.to_owned()))).collect()
}

/// Прячет запрос целиком: адрес, заголовки и тело.
pub fn ask(key: &Key, parts: &request::Parts, body: String) -> Result<(HandshakeState, Vec<u8>)> {
    let psk = psk(key);
    let mut state = Builder::new(PATTERN.parse()?).psk(0, &psk)?.build_initiator()?;
    let inner = serde_json::to_vec(&Ask {
        method: parts.method.to_string(),
        path: parts.uri.to_string(),
        headers: pairs(&parts.headers),
        body,
    })?;
    let mut out = vec![0; MAX];
    let n = state.write_message(&inner, &mut out)?;
    out.truncate(n);
    Ok((state, out))
}

/// Расшифровывает ответ по мере поступления.
pub async fn answer(mut state: HandshakeState, body: Body) -> Result<Response<Body>> {
    let mut src = StreamReader::new(body.into_data_stream().map_err(std::io::Error::other).boxed());
    let mut frame = vec![0; MAX];
    let mut plain = vec![0; MAX];
    let n = src.read_u16().await? as usize;
    src.read_exact(&mut frame[..n]).await?;
    let n = state.read_message(&frame[..n], &mut plain).context("Ответ подменён или ключ в ссылке неверный")?;
    let head: Answer = serde_json::from_slice(&plain[..n])?;
    let state = state.into_transport_mode()?;
    let stream = futures_util::stream::try_unfold((src, state), |(mut src, mut state)| async move {
        let n = src.read_u16().await? as usize;
        let mut frame = vec![0; n];
        src.read_exact(&mut frame).await?;
        let mut plain = vec![0; n];
        let n = state.read_message(&frame, &mut plain).map_err(std::io::Error::other)?;
        plain.truncate(n);
        // Пустой кусок — подтверждённый конец ответа.
        Ok::<_, std::io::Error>((n > 0).then(|| (Bytes::from(plain), (src, state))))
    });
    let mut r = Response::builder().status(head.status);
    for (k, v) in head.headers {
        r = r.header(k, v);
    }
    Ok(r.body(Body::from_stream(stream))?)
}

/// Сторона отправителя: расшифровывает запрос, отдаёт его обычному роутеру и
/// шифрует ответ.
pub async fn serve(key: &Key, inner: Router, body: Bytes) -> Response<Body> {
    match open(key, inner, body).await {
        Ok(r) => r,
        // Чужому не объясняем, что именно не так.
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn open(key: &Key, inner: Router, body: Bytes) -> Result<Response<Body>> {
    let psk = psk(key);
    let mut state = Builder::new(PATTERN.parse()?).psk(0, &psk)?.build_responder()?;
    if body.len() > MAX {
        bail!("слишком длинный запрос");
    }
    let mut plain = vec![0; MAX];
    let n = state.read_message(&body, &mut plain)?;
    let ask: Ask = serde_json::from_slice(&plain[..n])?;
    let mut req = Request::builder().method(&*ask.method).uri(ask.path);
    for (k, v) in ask.headers {
        req = req.header(HeaderName::try_from(k)?, HeaderValue::try_from(v)?);
    }
    let r = inner.oneshot(req.body(Body::from(ask.body))?).await.map_err(|e| anyhow!("{e}"))?;
    let (parts, body) = r.into_parts();
    let head = serde_json::to_vec(&Answer { status: parts.status.as_u16(), headers: pairs(&parts.headers) })?;
    let mut first = vec![0; 2 + MAX];
    let n = state.write_message(&head, &mut first[2..])?;
    first[..2].copy_from_slice(&(n as u16).to_be_bytes());
    first.truncate(2 + n);

    let state = state.into_transport_mode()?;
    let frames = futures_util::stream::try_unfold(Some((body.into_data_stream(), state)), |s| async move {
        let Some((mut data, mut state)) = s else { return Ok(None) };
        let next = data.next().await.transpose()?;
        let last = next.is_none();
        let raw = next.unwrap_or_default();
        let mut out = Vec::with_capacity(raw.len() + raw.len() / CHUNK * 18 + 18);
        let mut seal = |piece: &[u8]| -> Result<()> {
            let at = out.len();
            out.resize(at + 2 + piece.len() + 16, 0);
            let n = state.write_message(piece, &mut out[at + 2..])?;
            out[at..at + 2].copy_from_slice(&(n as u16).to_be_bytes());
            Ok(())
        };
        if last {
            seal(&[])?;
        } else {
            raw.chunks(CHUNK).try_for_each(seal)?;
        }
        Ok::<_, anyhow::Error>(Some((Bytes::from(out), (!last).then_some((data, state)))))
    });
    let first = futures_util::stream::once(async { Ok(Bytes::from(first)) });
    Ok((
        [(header::CONTENT_TYPE, "application/octet-stream"), (header::CACHE_CONTROL, "no-store")],
        Body::from_stream(first.chain(frames)),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use http_body_util::BodyExt;

    fn app(len: usize) -> Router {
        Router::new().route("/a", get(move || async move { vec![7u8; len] }))
    }

    fn request() -> request::Parts {
        Request::get("/a").header("x-session", "СЕКРЕТ".len()).body(()).unwrap().into_parts().0
    }

    async fn sealed(key: &Key, len: usize) -> (HandshakeState, Vec<u8>) {
        let (state, msg) = ask(key, &request(), String::new()).unwrap();
        assert!(!msg.windows(2).any(|w| w == b"/a"), "адрес виден снаружи");
        let r = serve(&[1; 16], app(len), msg.into()).await;
        (state, r.into_body().collect().await.unwrap().to_bytes().to_vec())
    }

    async fn read(state: HandshakeState, raw: Vec<u8>) -> Result<Vec<u8>> {
        let r = answer(state, Body::from(raw)).await?;
        anyhow::ensure!(r.status() == StatusCode::OK);
        Ok(r.into_body().collect().await?.to_bytes().to_vec())
    }

    #[tokio::test]
    async fn roundtrip_and_tampering() {
        for len in [1, CHUNK - 1, CHUNK, CHUNK + 1, 300_000] {
            let (s, raw) = sealed(&[1; 16], len).await;
            assert!(!raw.windows(16).any(|w| w == [7; 16]), "содержимое видно снаружи");
            assert_eq!(read(s, raw).await.unwrap(), vec![7u8; len]);
        }
        let (s, mut raw) = sealed(&[1; 16], 300_000).await;
        raw[150_000] ^= 1;
        assert!(read(s, raw).await.is_err(), "подмена не замечена");
        let (s, raw) = sealed(&[1; 16], 300_000).await;
        assert!(read(s, raw[..raw.len() - 18].to_vec()).await.is_err(), "обрезка не замечена");
    }

    #[tokio::test]
    async fn wrong_key_gets_nothing() {
        let (_, msg) = ask(&[2; 16], &request(), String::new()).unwrap();
        assert_eq!(serve(&[1; 16], app(1), msg.into()).await.status(), StatusCode::NOT_FOUND);
    }
}
