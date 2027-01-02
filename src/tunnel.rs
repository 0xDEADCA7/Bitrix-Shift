//! Публичный адрес через Ngrok. Единственный канал с посредником. Bitrix
//! получает файлы под сквозным шифрованием, а страницу в браузере Ngrok
//! технически видит: он расшифровывает HTTPS у себя.

use std::sync::Arc;

use anyhow::{Result, anyhow, bail};
use futures_util::TryStreamExt;
use ngrok::prelude::*;
use tokio::task::JoinSet;

use crate::share::Share;

/// Токен часто копируют вместе с командой из личного кабинета или в кавычках.
pub fn tidy(raw: &str) -> String {
    let last = raw.split_whitespace().last().unwrap_or_default();
    let last = last.rsplit(['=', ':']).next().unwrap_or_default();
    last.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect()
}

/// Библиотека на любой отказ говорит «authentication failure». Настоящая причина
/// лежит глубже, и токен в ней виноват не всегда.
fn explain<E: ngrok::Error + 'static>(e: &E) -> anyhow::Error {
    let mut deep = e.to_string();
    let mut next = std::error::Error::source(e);
    while let Some(s) = next {
        deep = s.to_string();
        next = s.source();
    }
    tracing::warn!("ngrok: {e}: {deep}");
    anyhow!("{}", reason(e.error_code(), &e.msg(), &deep))
}

fn reason(code: Option<&str>, msg: &str, deep: &str) -> String {
    let Some(code) = code else {
        return format!("Связь с Ngrok оборвалась, токен ни при чём. Его может блокировать провайдер ({deep})");
    };
    match code.trim_start_matches("ERR_NGROK_") {
        "9040" => "Ngrok не обслуживает ваш IP-адрес из-за санкций США. Токен ни при чём. Выберите P2P или Tor".into(),
        "105" => "Это не токен Ngrok. Нужен Authtoken из личного кабинета, а не ключ API".into(),
        "107" => "Токен Ngrok отозван или заменён. Скопируйте новый на dashboard.ngrok.com".into(),
        "108" => "Ngrok уже запущен в другом месте: на вашем тарифе закончились подключения".into(),
        "4018" => "Ngrok не увидел токен. Вставьте его в настройках ещё раз".into(),
        n => format!("Ngrok отказал, код {n}: {}", msg.lines().next().unwrap_or_default()),
    }
}

pub struct Host {
    pub link: String,
    _tasks: JoinSet<()>,
}

impl Host {
    pub async fn start(share: Arc<Share>, token: &str) -> Result<Self> {
        let token = tidy(token);
        if token.is_empty() {
            bail!("Добавьте токен Ngrok в настройках");
        }
        let session = ngrok::Session::builder()
            .authtoken(token)
            .connect()
            .await
            .map_err(|e| explain(&e))?;
        let mut listener = session.http_endpoint().listen().await.map_err(|e| explain(&e))?;
        let link = format!("{}{}", listener.url().trim_end_matches('/'), share.path());
        let router = share.outer(false);
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let _session = session;
            while let Ok(Some(io)) = listener.try_next().await {
                share.attend(io, router.clone());
            }
        });
        Ok(Self { link, _tasks: tasks })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_survives_sloppy_copying() {
        let t = "2abcDEF_4gHiJkLmN-opQ";
        for raw in [
            t.to_owned(),
            format!("  {t}\r\n"),
            format!("\"{t}\""),
            format!("\u{feff}{t}\u{200b}"),
            format!("ngrok config add-authtoken {t}"),
            format!("authtoken: {t}"),
            format!("NGROK_AUTHTOKEN={t}"),
        ] {
            assert_eq!(tidy(&raw), t, "{raw:?}");
        }
        assert_eq!(tidy("  "), "");
    }

    /// Настоящий сервер Ngrok без токена: он обязан отказать, а мы — назвать причину.
    #[tokio::test]
    #[ignore = "нужен интернет"]
    async fn real_refusal_has_a_reason() {
        crate::init();
        let r = tokio::time::timeout(std::time::Duration::from_secs(20), ngrok::Session::builder().connect()).await;
        let e = r.expect("Ngrok не ответил").err().expect("без токена не пускают");
        println!("библиотека: {e} / {:?} / {}", e.error_code(), e.msg());
        println!("человеку:   {}", explain(&e));
    }

    #[test]
    fn blocked_address_is_not_blamed_on_the_token() {
        assert!(reason(Some("ERR_NGROK_9040"), "", "").contains("IP-адрес"));
        assert!(reason(Some("ERR_NGROK_107"), "", "").contains("отозван"));
        assert!(reason(Some("ERR_NGROK_777"), "Something new.\nMore", "").ends_with("код 777: Something new."));
        assert!(reason(None, "", "connection reset").contains("connection reset"));
    }
}