//! Сервер в локальной сети и поиск соседей по mDNS.

use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};

use anyhow::{Context, Result};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use tokio::{net::TcpListener, task::JoinSet};

use crate::{nat::lan_ip, share::Share};

const PORT: u16 = 7878;
const SERVICE: &str = "_bitrix-share._tcp.local.";

pub struct Host {
    pub link: String,
    mdns: Option<(ServiceDaemon, String)>,
    _tasks: JoinSet<()>,
}

impl Host {
    pub async fn start(share: Arc<Share>, visible: bool) -> Result<Self> {
        let ip = lan_ip().context("Нет подключения к локальной сети")?;
        let any = Ipv4Addr::UNSPECIFIED;
        let listener = match TcpListener::bind((any, PORT)).await {
            Ok(l) => l,
            Err(_) => TcpListener::bind((any, 0)).await.context("Не удалось открыть порт")?,
        };
        let port = listener.local_addr()?.port();
        let (router, s) = (share.outer(visible), share.clone());
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((io, _)) => {
                        io.set_nodelay(true).ok();
                        // Браузер о себе не сообщает, поэтому длинная очередь на отправку
                        // завышала бы процент у отправителя.
                        socket2::SockRef::from(&io).set_send_buffer_size(1 << 20).ok();
                        s.attend(io, router.clone());
                    }
                    // Например, кончились дескрипторы: не крутимся вхолостую.
                    Err(_) => tokio::time::sleep(std::time::Duration::from_millis(100)).await,
                }
            }
        });
        // Объявление видят все в сети, поэтому без PIN-кода не объявляемся.
        let mdns = if visible && share.pin.is_some() { announce(&share, ip, port).ok() } else { None };
        Ok(Self { link: format!("http://{ip}:{port}{}", share.path()), mdns, _tasks: tasks })
    }

    pub async fn close(self) {
        if let Some((d, name)) = self.mdns {
            if let Ok(rx) = d.unregister(&name) {
                let _ = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv_async()).await;
            }
            let _ = d.shutdown();
        }
    }
}

/// В объявлении только случайный номер раздачи и порт: ни имени компьютера, ни
/// числа файлов, ни ключа. Ключ получатель узнаёт по PIN-коду.
fn announce(share: &Share, ip: Ipv4Addr, port: u16) -> Result<(ServiceDaemon, String)> {
    let d = ServiceDaemon::new()?;
    let id = &blake3::hash(&share.secret).to_hex()[..8];
    let props: [(&str, &str); 1] = [("v", "2")];
    let info = ServiceInfo::new(SERVICE, id, &format!("{id}.local."), std::net::IpAddr::from(ip), port, &props[..])?;
    let name = info.get_fullname().to_owned();
    d.register(info)?;
    Ok((d, name))
}

#[derive(Clone, Debug)]
pub struct Nearby {
    id: String,
    pub name: String,
    pub link: String,
}

/// Следит за соседями, пока не отменят задачу.
pub async fn watch(on_change: impl Fn(Vec<Nearby>)) -> Result<()> {
    let d = ServiceDaemon::new()?;
    let _stop = StopOnDrop(d.clone());
    let rx = d.browse(SERVICE)?;
    let mut list: Vec<Nearby> = Vec::new();
    while let Ok(ev) = rx.recv_async().await {
        match ev {
            ServiceEvent::ServiceResolved(s) => {
                if s.get_property_val_str("v") != Some("2") {
                    continue;
                }
                let Some(ip) = s.get_addresses_v4().into_iter().next() else { continue };
                let code: String = s.get_fullname().chars().filter(char::is_ascii_hexdigit).take(4).collect();
                let one = Nearby {
                    id: s.get_fullname().to_owned(),
                    name: format!("Отправитель {}", code.to_uppercase()),
                    link: format!("bitrix://near/{}", SocketAddr::from((ip, s.get_port()))),
                };
                list.retain(|n| n.id != one.id);
                if list.len() < 32 {
                    list.push(one);
                }
            }
            ServiceEvent::ServiceRemoved(_, name) => list.retain(|n| n.id != name),
            _ => continue,
        }
        on_change(list.clone());
    }
    Ok(())
}

struct StopOnDrop(ServiceDaemon);
impl Drop for StopOnDrop {
    fn drop(&mut self) {
        let _ = self.0.shutdown();
    }
}