//! Запасная доска объявлений на случай, когда DHT закрыта провайдером.
//!
//! Публичные серверы Pkarr хранят подписанную запись по обычному HTTPS. Внутри
//! те же адреса, зашифрованные ключом из ссылки: сервер видит только наш IP и
//! случайный номер. Файлы через него не идут.

use std::time::Duration;

use anyhow::{Result, bail};
use axum::body::{Body, Bytes};
use http_body_util::{BodyExt, Limited};
use hyper::{Method, Request, StatusCode, client::conn::http1::SendRequest, header};
use mainline::{MutableItem, SigningKey};

const HOSTS: [(&str, &str); 3] = [("dns.iroh.link", "/pkarr"), ("pkarr.pubky.app", ""), ("pkarr.pubky.org", "")];
const PATIENCE: Duration = Duration::from_secs(8);
/// Подпись, время, заголовок DNS, имя записи и её поля: дальше идёт наш текст.
const BEFORE: usize = 64 + 8 + 12 + 57 + 10;

fn name(key: &[u8; 32]) -> String {
    const ABC: &[u8] = b"ybndrfg8ejkmcpqxot1uwisza345h769";
    let bit = |i: usize| if i < 256 { key[i / 8] >> (7 - i % 8) & 1 } else { 0 };
    (0..52).map(|n| ABC[(0..5).fold(0, |v, b| v << 1 | bit(n * 5 + b)) as usize] as char).collect()
}

/// Серверы принимают только DNS-пакеты, поэтому запись лежит в поле TXT.
fn packet(key: &[u8; 32], body: &[u8]) -> Vec<u8> {
    let mut p = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    for label in ["_b", &name(key)] {
        p.push(label.len() as u8);
        p.extend(label.as_bytes());
    }
    p.push(0);
    p.extend([0, 16, 0, 1, 0, 0, 0, 30]);
    p.extend((body.len() as u16 + 1).to_be_bytes());
    p.push(body.len() as u8);
    p.extend(body);
    p
}

#[derive(Default)]
pub struct Relay {
    host: usize,
    conn: Option<SendRequest<Body>>,
}

impl Relay {
    async fn ask(&mut self, method: Method, key: &[u8; 32], body: Vec<u8>) -> Result<(StatusCode, Bytes)> {
        let (host, path) = HOSTS[self.host];
        if let Some(c) = &mut self.conn
            && c.ready().await.is_err()
        {
            self.conn = None;
        }
        if self.conn.is_none() {
            let io = hyper_util::rt::TokioIo::new(crate::client::tls(host, 443, false).await?);
            let (tx, conn) = hyper::client::conn::http1::handshake(io).await?;
            tokio::spawn(conn);
            self.conn = Some(tx);
        }
        let req = Request::builder()
            .method(method)
            .uri(format!("{path}/{}", name(key)))
            .header(header::HOST, host)
            .body(Body::from(body))?;
        let r = self.conn.as_mut().unwrap().send_request(req).await?;
        let status = r.status();
        let raw = Limited::new(r.into_body(), 4096).collect().await.map_err(|e| anyhow::anyhow!("{e}"))?;
        Ok((status, raw.to_bytes()))
    }

    async fn try_ask(&mut self, method: Method, key: &[u8; 32], body: Vec<u8>) -> Result<(StatusCode, Bytes)> {
        let r = tokio::time::timeout(PATIENCE, self.ask(method, key, body)).await;
        match r {
            Ok(Ok(r)) => Ok(r),
            Ok(Err(e)) => {
                self.conn = None;
                Err(e)
            }
            Err(_) => {
                self.conn = None;
                bail!("{} не отвечает", HOSTS[self.host].0)
            }
        }
    }

    /// Читает запись. Не ответил один сервер — в следующий раз спросим другой.
    pub async fn get(&mut self, key: &[u8; 32]) -> Result<Option<(i64, Vec<u8>)>> {
        let r = self.try_ask(Method::GET, key, vec![]).await;
        match r {
            Ok((StatusCode::OK, raw)) => Ok(read(&raw)),
            Ok((StatusCode::NOT_FOUND, _)) => Ok(None),
            other => {
                self.host = (self.host + 1) % HOSTS.len();
                self.conn = None;
                match other {
                    Ok((s, _)) => bail!("сервер встреч ответил {s}"),
                    Err(e) => Err(e),
                }
            }
        }
    }
}

fn read(raw: &[u8]) -> Option<(i64, Vec<u8>)> {
    let seq = i64::from_be_bytes(raw.get(64..72)?.try_into().ok()?);
    let len = *raw.get(BEFORE)? as usize;
    Some((seq, raw.get(BEFORE + 1..BEFORE + 1 + len)?.to_vec()))
}

/// Кладёт запись сразу на все серверы. Возвращает, сколько её приняли.
pub async fn put(signer: &SigningKey, seq: i64, body: &[u8]) -> usize {
    let key = signer.verifying_key().to_bytes();
    let value = packet(&key, body);
    let item = MutableItem::new(signer.clone(), &value, seq, None);
    let raw = [&item.signature()[..], &seq.to_be_bytes(), &value].concat();
    let all = (0..HOSTS.len()).map(|host| {
        let raw = raw.clone();
        async move {
            let r = Relay { host, conn: None }.try_ask(Method::PUT, &key, raw).await;
            tracing::debug!("{}: {:?}", HOSTS[host].0, r.as_ref().map(|r| r.0).map_err(|e| e.to_string()));
            r.is_ok_and(|r| r.0.is_success())
        }
    });
    futures_util::future::join_all(all).await.into_iter().filter(|ok| *ok).count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_is_where_we_look_for_it() {
        let key = [9; 32];
        for len in [1, 60, 190] {
            let body = vec![7; len];
            let raw = [&[0; 64][..], &5i64.to_be_bytes(), &packet(&key, &body)].concat();
            assert_eq!(read(&raw), Some((5, body)));
            for cut in 0..raw.len() {
                let _ = read(&raw[..cut]);
            }
        }
        assert_eq!(name(&[0; 32]), "y".repeat(52));
    }

    /// Настоящие серверы: пишем на все, читаем с каждого.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "нужен интернет"]
    async fn real_relays() {
        crate::init();
        let signer = SigningKey::from_bytes(&rand::random());
        let key = signer.verifying_key().to_bytes();
        let seq = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_micros() as i64;
        let t = std::time::Instant::now();
        let n = put(&signer, seq, b"first").await;
        println!("приняли {n} за {:?}", t.elapsed());
        assert!(n > 0);
        println!("новее: {}, старее: {}", put(&signer, seq + 1, b"second").await, put(&signer, seq - 1, b"old").await);
        let mut good = 0;
        for host in 0..HOSTS.len() {
            let t = std::time::Instant::now();
            let r = Relay { host, conn: None }.get(&key).await;
            println!("{}: {r:?} {:?}", HOSTS[host].0, t.elapsed());
            good += r.is_ok_and(|r| r == Some((seq + 1, b"second".to_vec()))) as usize;
        }
        assert!(good > 0);
    }
}