//! Контакты в движке: открыть список, познакомиться, заметить, что контакт что-то передаёт.

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::Result;
use tokio::sync::{Notify, Semaphore};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::{
    client::Client,
    contacts::{self, Contact, Vault},
    engine::{Engine, Recv, View},
    meet::{self, Invite},
    tor,
};

/// Список на диске.
#[derive(Debug, PartialEq)]
pub enum Book {
    Absent,
    Locked { error: Option<String>, busy: bool },
    Open,
}

#[derive(Debug, PartialEq)]
pub enum Meet {
    Idle,
    Starting(String),
    /// Приглашение готово и ждёт гостя.
    Invite(String),
    Joining(String),
    /// Познакомились: номер нового контакта.
    Met(String),
    Failed(String),
}

pub struct Person {
    pub contact: Contact,
    /// Раздача, которую он держит для нас.
    pub offer: Option<String>,
    /// Последняя, которую мы уже забрали.
    taken: Option<String>,
}

impl Person {
    fn new(contact: Contact) -> Self {
        Self { contact, offer: None, taken: None }
    }

    /// Передаёт нам что-то новое.
    pub fn calls(&self) -> bool {
        self.offer.is_some() && self.offer != self.taken
    }
}

pub struct People {
    pub book: Book,
    pub list: Vec<Person>,
    pub meet: Meet,
    /// Что мешает контактам работать.
    pub trouble: Option<String>,
    meet_gen: u64,
}

impl People {
    pub fn get(&self, id: &str) -> Option<&Person> {
        self.list.iter().find(|p| p.contact.id == id)
    }

    fn at(&mut self, id: &str) -> Option<&mut Person> {
        self.list.iter_mut().find(|p| p.contact.id == id)
    }

    pub(crate) fn took(&mut self, id: &str, token: String) {
        if let Some(p) = self.at(id) {
            p.taken = Some(token);
        }
    }
}

/// То, что движок держит при себе и не показывает интерфейсу.
pub(crate) struct Desk {
    path: PathBuf,
    vault: Arc<Mutex<Option<Vault>>>,
    watch: Option<CancellationToken>,
    meeting: Option<CancellationToken>,
    hurry: Arc<Notify>,
}

impl Desk {
    pub fn new(path: PathBuf) -> (Self, People) {
        let book = if path.exists() { Book::Locked { error: None, busy: false } } else { Book::Absent };
        let people = People { book, list: vec![], meet: Meet::Idle, trouble: None, meet_gen: 0 };
        let me = Self { path, vault: Default::default(), watch: None, meeting: None, hurry: Default::default() };
        (me, people)
    }
}

fn store(vault: &Mutex<Option<Vault>>, p: &mut People) {
    let list: Vec<_> = p.list.iter().map(|p| p.contact.clone()).collect();
    let saved = match &*vault.lock().unwrap() {
        Some(v) => v.save(&list),
        None => return,
    };
    p.trouble = saved.err().map(|e| format!("Список не сохранился: {e:#}"));
}

impl Engine {
    // -------------------------------------------------------------- список

    /// Создаёт список с этим паролем или открывает готовый.
    pub fn open_book(&mut self, password: String) {
        let password = Zeroizing::new(password);
        let new = match &mut self.view().people.book {
            Book::Open | Book::Locked { busy: true, .. } => return,
            b => {
                let new = *b == Book::Absent;
                *b = Book::Locked { error: None, busy: true };
                new
            }
        };
        let stop = CancellationToken::new();
        let (view, repaint) = (self.handle(), self.repaint.clone());
        let (path, vault) = (self.desk.path.clone(), self.desk.vault.clone());
        let watch = lookout(self.handle(), self.repaint.clone(), self.desk.hurry.clone());
        let token = stop.clone();
        self.rt().spawn(async move {
            let opened = tokio::task::spawn_blocking(move || {
                if new { Vault::create(&path, &password).map(|v| Some((v, vec![]))) } else { Vault::open(&path, &password) }
            })
            .await;
            let ok = {
                let mut v = view.lock().unwrap();
                let p = &mut v.people;
                if token.is_cancelled() {
                    return;
                }
                let error = match opened.map_err(anyhow::Error::from).and_then(|r| r) {
                    Ok(Some((opened, list))) => {
                        *vault.lock().unwrap() = Some(opened);
                        p.list = list.into_iter().map(Person::new).collect();
                        p.book = Book::Open;
                        None
                    }
                    Ok(None) => Some("Неверный пароль".to_owned()),
                    Err(e) => Some(format!("{e:#}")),
                };
                let ok = error.is_none();
                match error {
                    // Файла нет, значит, и открывать нечего.
                    Some(e) if new => (p.book, p.trouble) = (Book::Absent, Some(e)),
                    Some(e) => p.book = Book::Locked { error: Some(e), busy: false },
                    None => p.trouble = None,
                }
                ok
            };
            repaint();
            if ok {
                tokio::select! {
                    _ = token.cancelled() => {}
                    _ = watch => {}
                }
            }
        });
        if let Some(old) = self.desk.watch.replace(stop) {
            old.cancel();
        }
    }

    /// Перестаёт искать контакты, но список оставляет открытым.
    pub fn stop_looking(&mut self) {
        if let Some(w) = self.desk.watch.take() {
            w.cancel();
        }
    }

    /// Запирает список: ключи уходят из памяти, искать контакты больше не будем.
    pub fn close_book(&mut self) {
        self.end_meet();
        self.stop_looking();
        let mut v = self.view();
        self.desk.vault.lock().unwrap().take();
        v.people.list.clear();
        v.people.trouble = None;
        if v.people.book == Book::Open {
            v.people.book = Book::Locked { error: None, busy: false };
        }
    }

    /// Удаляет список вместе с ключами. Пароль не нужен: это выход для тех, кто его забыл.
    pub fn erase_book(&mut self) {
        self.close_book();
        let r = contacts::erase(&self.desk.path);
        let mut v = self.view();
        match r {
            Ok(()) => v.people.book = Book::Absent,
            Err(e) => v.people.book = Book::Locked { error: Some(format!("{e:#}")), busy: false },
        }
    }

    /// Меняет контакт и сразу сохраняет список.
    pub fn edit(&self, id: &str, f: impl FnOnce(&mut Contact)) {
        let mut v = self.view();
        if let Some(p) = v.people.at(id) {
            f(&mut p.contact);
            store(&self.desk.vault, &mut v.people);
        }
    }

    pub fn forget(&self, id: &str) {
        let mut v = self.view();
        v.people.list.retain(|p| p.contact.id != id);
        store(&self.desk.vault, &mut v.people);
    }

    /// Человек открыл контакты: проверяем их сейчас, а не по расписанию.
    pub fn hurry(&self) {
        self.desk.hurry.notify_one();
    }

    // ----------------------------------------------------------- знакомство

    pub fn invite(&mut self) {
        self.meet(None);
    }

    pub fn join(&mut self, link: &str) {
        let i = match Invite::parse(link) {
            Ok(i) => i,
            Err(e) => {
                self.end_meet();
                self.view().people.meet = Meet::Failed(format!("{e:#}"));
                return;
            }
        };
        if matches!(&self.view().people.meet, Meet::Invite(l) if Invite::parse(l).is_ok_and(|mine| mine == i)) {
            self.end_meet();
            self.view().people.meet = Meet::Failed("Это ваше приглашение. Отправьте его другому человеку".into());
            return;
        }
        self.meet(Some(i));
    }

    fn meet(&mut self, guest: Option<Invite>) {
        self.end_meet();
        let gen_id = {
            let p = &mut self.view().people;
            if p.book != Book::Open {
                return;
            }
            p.meet = if guest.is_some() { Meet::Joining } else { Meet::Starting }("Подключаемся к Tor".into());
            p.meet_gen
        };
        let (view, repaint, vault) = (self.handle(), self.repaint.clone(), self.desk.vault.clone());
        let set = move |m: Meet| {
            let mut v = view.lock().unwrap();
            if v.people.meet_gen == gen_id {
                v.people.meet = m;
            }
            drop(v);
            repaint();
        };
        let view = self.handle();
        let stop = CancellationToken::new();
        let token = stop.clone();
        self.rt().spawn(self.tasks.track_future(async move {
            let work = async {
                match guest {
                    Some(i) => meet::join(&i, |s| set(Meet::Joining(s.into()))).await,
                    None => meet::invite(|s| set(Meet::Starting(s.into())), |l| set(Meet::Invite(l))).await,
                }
            };
            let r = tokio::select! {
                biased;
                _ = token.cancelled() => return crate::settle().await,
                r = work => r,
            };
            match r {
                Ok(c) => {
                    let id = c.id.clone();
                    {
                        let mut v = view.lock().unwrap();
                        if v.people.meet_gen != gen_id {
                            return;
                        }
                        v.people.list.push(Person::new(c));
                        store(&vault, &mut v.people);
                    }
                    set(Meet::Met(id));
                }
                Err(e) => set(Meet::Failed(format!("{e:#}"))),
            }
            crate::settle().await;
        }));
        self.desk.meeting = Some(stop);
    }

    /// Закрывает приглашение или уходит с экрана знакомства.
    pub fn end_meet(&mut self) {
        if let Some(m) = self.desk.meeting.take() {
            m.cancel();
        }
        let p = &mut self.view().people;
        p.meet_gen += 1;
        p.meet = Meet::Idle;
    }
}

/// Проверяем контакт чаще, пока человек только что открыл список, потом реже.
const EAGER: Duration = Duration::from_secs(15);
const CALM: Duration = Duration::from_secs(45);
const EAGER_FOR: Duration = Duration::from_secs(600);

/// Стучится ко всем контактам по очереди. Наружу об этом ничего не сообщается: запрос
/// идёт через Tor на адрес, которого не знает никто, кроме нас двоих.
async fn lookout(view: Arc<Mutex<View>>, repaint: Arc<dyn Fn() + Send + Sync>, hurry: Arc<Notify>) {
    let mut lines: HashMap<String, tor::Line> = HashMap::new();
    // Сколько раз подряд контакт не ответил вовремя.
    let mut slow: HashMap<String, u32> = HashMap::new();
    let gate = Semaphore::new(4);
    let mut since = Instant::now();
    loop {
        let list: Vec<Contact> = {
            let v = view.lock().unwrap();
            // Пока идёт приём, канал нужнее ему.
            let free = matches!(v.recv, Recv::Idle | Recv::Done { .. } | Recv::Failed(_));
            if free { v.people.list.iter().map(|p| p.contact.clone()).collect() } else { vec![] }
        };
        let (mut trouble, mut again) = (None, false);
        if !list.is_empty() {
            if let Err(e) = tor::Line::new().await {
                trouble = Some(format!("{e:#}"));
            }
            set_trouble(&view, &repaint, trouble.clone());
        }
        if trouble.is_none() {
            lines.retain(|id, _| list.iter().any(|c| c.id == *id));
            slow.retain(|id, _| list.iter().any(|c| c.id == *id));
            let known = Mutex::new((&mut lines, &mut slow));
            futures_util::future::join_all(list.iter().map(|c| async {
                let _turn = gate.acquire().await;
                let (line, late) = {
                    let k = known.lock().unwrap();
                    (k.0.get(&c.id).cloned(), k.1.get(&c.id).copied().unwrap_or(0))
                };
                // Молчание чаще всего значит, что нашёлся прошлый адрес, поэтому ждём недолго.
                // Но у человека может быть и просто медленная сеть: с каждым разом терпим дольше.
                let patience = Duration::from_secs(20) * (late.min(2) + 1);
                let r = tokio::time::timeout(patience, look(c, line)).await;
                let offer = {
                    let (lines, slow) = &mut *known.lock().unwrap();
                    match r {
                        Ok(Ok((line, token))) => {
                            lines.insert(c.id.clone(), line);
                            slow.remove(&c.id);
                            Some(token)
                        }
                        // После неудачи начинаем с чистой линии.
                        Ok(Err(_)) => {
                            lines.remove(&c.id);
                            None
                        }
                        Err(_) => {
                            lines.remove(&c.id);
                            slow.insert(c.id.clone(), late + 1);
                            None
                        }
                    }
                };
                let mut v = view.lock().unwrap();
                let Some(p) = v.people.at(&c.id) else { return };
                if p.offer != offer {
                    p.offer = offer;
                    drop(v);
                    repaint();
                }
            }))
            .await;
            again = slow.values().any(|n| *n < 3);
        }
        let pause = if again { Duration::from_secs(2) } else if since.elapsed() < EAGER_FOR { EAGER } else { CALM };
        // Случайная добавка: по ровному шагу запросы разных контактов можно было бы связать.
        let pause = pause.mul_f32(0.8 + rand::random::<f32>() * 0.4);
        tokio::select! {
            _ = tokio::time::sleep(if tor_is_stub() { pause / 50 } else { pause }) => {}
            _ = hurry.notified() => since = Instant::now(),
        }
    }
}

fn tor_is_stub() -> bool {
    #[cfg(test)]
    return tor::stub::is_on();
    #[cfg(not(test))]
    false
}

fn set_trouble(view: &Mutex<View>, repaint: &Arc<dyn Fn() + Send + Sync>, t: Option<String>) {
    let mut v = view.lock().unwrap();
    if v.people.trouble != t {
        v.people.trouble = t;
        drop(v);
        repaint();
    }
}

async fn look(c: &Contact, line: Option<tor::Line>) -> Result<(tor::Line, String)> {
    let line = match line {
        Some(l) => l,
        None => tor::Line::new().await?,
    };
    let (_, hello) = Client::knock(c, line.clone()).await?;
    Ok((line, hello.token))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        contacts::Way,
        engine::{Channel, Job, Send},
        share::Audience,
    };

    struct Side {
        e: Engine,
        dir: PathBuf,
    }

    fn until<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
        let end = Instant::now() + Duration::from_secs(25);
        loop {
            if let Some(v) = f() {
                return v;
            }
            assert!(Instant::now() < end, "не дождались: {what}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    impl Side {
        fn new(name: &str) -> Self {
            tor::stub::on();
            let dir = std::env::temp_dir().join(format!("bitrix-people-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let mut me = Self { e: Engine::with_book(|| {}, dir.join("contacts.bin")).unwrap(), dir };
            me.unlock();
            me
        }

        fn unlock(&mut self) {
            self.e.open_book("длинный пароль".into());
            until("список", || (self.e.view().people.book == Book::Open).then_some(()));
        }

        fn only(&self) -> Contact {
            let v = self.e.view();
            assert_eq!(v.people.list.len(), 1);
            v.people.list[0].contact.clone()
        }

        fn send(&mut self, to: &Contact, files: &[(&str, usize)]) {
            let paths = files.iter().map(|(n, size)| {
                let p = self.dir.join(n);
                std::fs::write(&p, vec![7u8; *size]).unwrap();
                p
            });
            let job = Job {
                paths: paths.collect(),
                channel: Channel::Tor,
                pin: None,
                nat: Default::default(),
                ngrok: String::new(),
                privacy: crate::config::Privacy { clean: false, ..Default::default() },
                dirty: true,
                to: Some(to.clone()),
            };
            self.e.share(job);
            until("раздача", || matches!(self.e.view().send, Send::Live(_)).then_some(()));
        }

        fn calls(&self) -> bool {
            self.e.view().people.list.iter().any(Person::calls)
        }

        fn audience(&self) -> Audience {
            match &self.e.view().send {
                Send::Live(l) => l.share.audience(),
                _ => panic!("раздачи нет"),
            }
        }

        /// Принимает и возвращает, каким путём пришло.
        fn take(&mut self, from: &Contact) -> (String, Vec<PathBuf>) {
            self.e.call(&from.id, Default::default(), false);
            let route = until("предложение", || match &self.e.view().recv {
                Recv::Offer { route, .. } => Some(route.clone()),
                Recv::Failed(e) => panic!("{e}"),
                _ => None,
            });
            self.e.download(self.dir.join("получено"), false);
            let files = until("файлы", || match &self.e.view().recv {
                Recv::Done { files, .. } => Some(files.clone()),
                Recv::Failed(e) => panic!("{e}"),
                _ => None,
            });
            (route, files)
        }
    }

    impl Drop for Side {
        fn drop(&mut self) {
            self.e.close_book();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn friends(name: &str) -> (Side, Side) {
        let (mut a, mut b) = (Side::new(&format!("{name}-a")), Side::new(&format!("{name}-b")));
        introduce(&mut a, &mut b);
        (a, b)
    }

    fn introduce(a: &mut Side, b: &mut Side) {
        a.e.invite();
        let link = until("приглашение", || match &a.e.view().people.meet {
            Meet::Invite(l) => Some(l.clone()),
            _ => None,
        });
        b.e.join(&link);
        for s in [&a, &b] {
            until("знакомство", || match &s.e.view().people.meet {
                Meet::Met(_) => Some(()),
                Meet::Failed(e) => panic!("{e}"),
                _ => None,
            });
        }
    }

    #[test]
    fn meet_send_and_receive() {
        let (mut a, mut b) = friends("whole");
        let (ca, cb) = (a.only(), b.only());
        assert_eq!((ca.tiles(), ca.code()), (cb.tiles(), cb.code()));
        assert!(!b.calls());
        assert!(!tor::stub::doors().contains(&ca.address(Way::Out).unwrap()), "адрес поднят без раздачи");

        a.send(&ca, &[("фото.jpg", 300_000), ("пусто.txt", 0)]);
        until("звонок", || b.calls().then_some(()));
        assert_eq!(a.audience(), Audience::Nobody, "проверка не должна выглядеть как получатель");
        let (route, files) = b.take(&cb);
        assert_eq!((route.as_str(), files.len()), ("Без имени, через Tor", 2));
        assert_eq!(std::fs::read(&files[0]).unwrap(), vec![7u8; 300_000]);
        until("успех у отправителя", || (a.audience() == Audience::Finished).then_some(()));
        std::thread::sleep(Duration::from_millis(1500));
        assert!(!b.calls(), "уже забрали, а приложение зовёт снова");
        a.e.stop();
        until("адрес снят", || (!tor::stub::doors().contains(&ca.address(Way::Out).unwrap())).then_some(()));

        // Навстречу одновременно: направления не путаются.
        a.send(&ca, &[("от-а.txt", 10)]);
        b.send(&cb, &[("от-б.txt", 20)]);
        until("оба зовут", || (a.calls() && b.calls()).then_some(()));
        assert!(a.take(&ca).1[0].ends_with("от-б.txt"));
        assert!(b.take(&cb).1[0].ends_with("от-а.txt"));
        b.e.stop();
        until("звонок снят", || (!a.calls()).then_some(()));
    }

    #[test]
    fn direct_road_needs_both() {
        let (mut a, mut b) = friends("road");
        let (ca, cb) = (a.only(), b.only());
        for (one, two, direct) in [(true, false, false), (false, true, false), (true, true, true)] {
            a.e.edit(&ca.id, |c| c.p2p = one);
            b.e.edit(&cb.id, |c| c.p2p = two);
            let to = a.only();
            a.send(&to, &[("файл.bin", 100_000)]);
            let (route, _) = b.take(&cb);
            assert_eq!(!route.ends_with("через Tor"), direct, "{one} {two}: {route}");
            a.e.stop();
        }
        // «Скрывать IP» сильнее, чем разрешение контакту.
        let to = a.only();
        a.send(&to, &[("файл.bin", 100_000)]);
        b.e.call(&cb.id, Default::default(), true);
        until("предложение", || match &b.e.view().recv {
            Recv::Offer { route, .. } => Some(assert!(route.ends_with("через Tor"), "{route}")),
            _ => None,
        });
    }

    #[test]
    fn strangers_and_former_friends_get_nothing() {
        let (mut a, mut b) = friends("gone");
        let mut c = Side::new("gone-c");
        a.e.end_meet();
        // Другой контакт того же человека не видит чужую раздачу.
        a.e.invite();
        let link = until("приглашение", || match &a.e.view().people.meet {
            Meet::Invite(l) => Some(l.clone()),
            _ => None,
        });
        a.e.join(&link);
        assert!(matches!(&a.e.view().people.meet, Meet::Failed(e) if e.contains("ваше")), "познакомился сам с собой");
        introduce(&mut a, &mut c);
        assert_eq!(a.e.view().people.list.len(), 2);
        let for_b = a.e.view().people.list[0].contact.clone();
        a.send(&for_b, &[("тайна.txt", 10)]);
        until("звонок", || b.calls().then_some(()));
        std::thread::sleep(Duration::from_millis(1000));
        assert!(!c.calls(), "раздачу для одного видит другой");
        // Стёрли контакт: связаться по нему больше нельзя, и на диске его нет.
        let cb = b.only();
        b.e.forget(&cb.id);
        assert!(!b.calls());
        b.e.close_book();
        b.unlock();
        assert!(b.e.view().people.list.is_empty());
        // Запертый список ничего не помнит и не ищет.
        a.e.close_book();
        assert!(a.e.view().people.list.is_empty());
        a.e.open_book("не тот пароль".into());
        until("отказ", || match &a.e.view().people.book {
            Book::Locked { error: Some(e), busy: false } => Some(assert_eq!(e, "Неверный пароль")),
            _ => None,
        });
        a.e.erase_book();
        assert_eq!(a.e.view().people.book, Book::Absent);
        assert!(!a.dir.join("contacts.bin").exists());
    }

    #[test]
    fn changes_survive_and_invites_close() {
        let (mut a, b) = friends("keep");
        let id = a.only().id.clone();
        a.e.edit(&id, |c| {
            c.rename("Маша");
            c.checked = true;
        });
        a.e.close_book();
        a.unlock();
        let c = a.only();
        assert!(c.name == "Маша" && c.checked && !c.p2p);
        assert!(b.only().name.is_empty(), "имя ушло собеседнику");
        let before = tor::stub::doors().len();
        a.e.invite();
        until("приглашение", || matches!(&a.e.view().people.meet, Meet::Invite(_)).then_some(()));
        a.e.end_meet();
        until("адрес приглашения снят", || (tor::stub::doors().len() <= before).then_some(()));
        assert_eq!(a.e.view().people.list.len(), 1);
    }
}
