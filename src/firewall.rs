//! Исключение для Bitrix в брандмауэре Windows.
//!
//! Менять правила может только администратор, а спрашивать его при каждой передаче
//! нельзя. Поэтому Windows спрашивает один раз: копия программы с правами
//! администратора заводит два выключенных правила и два задания, «включить» и
//! «выключить». Запускать задания можно и без этих прав, а команда в них зашита
//! целиком и умеет только переключать правила Bitrix.

use std::sync::{
    Mutex, MutexGuard,
    atomic::{AtomicBool, Ordering},
};

use serde::{Deserialize, Serialize};

/// Когда Bitrix открыт для входящих подключений.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Access {
    #[default]
    Transfer,
    Always,
    Off,
}

struct State {
    /// Систему трогает только настоящее окно: проверки и примеры её не меняют.
    live: bool,
    access: Access,
    passes: usize,
}

static STATE: Mutex<State> = Mutex::new(State { live: false, access: Access::Transfer, passes: 0 });
/// Правила меняем по очереди.
static GATE: Mutex<()> = Mutex::new(());
static DENIED: AtomicBool = AtomicBool::new(false);

fn state() -> MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|e| e.into_inner())
}

fn gate() -> MutexGuard<'static, ()> {
    GATE.lock().unwrap_or_else(|e| e.into_inner())
}

fn wanted(access: Access, passes: usize, others: bool) -> bool {
    match access {
        Access::Always => true,
        Access::Transfer => passes > 0 || others,
        Access::Off => false,
    }
}

/// Приводит правила к тому, что сейчас нужно. Если прошлый запуск оборвался,
/// забытое правило выключится здесь же.
fn adjust(_: &MutexGuard<()>) {
    let (access, passes) = {
        let s = state();
        if !s.live {
            return;
        }
        (s.access, s.passes)
    };
    let others = sys::others(passes > 0);
    let want = wanted(access, passes, others);
    if sys::enabled().is_some_and(|on| on != want) {
        sys::switch(want);
    }
}

/// Заводит правила, если их ещё нет. Windows покажет запрос.
fn install(_: &MutexGuard<()>) {
    if sys::installed() {
        return;
    }
    let done = sys::elevate("install").unwrap_or_else(|e| {
        tracing::warn!("исключение в брандмауэре не добавилось: {e:#}");
        false
    });
    // Отказ или запрет в системе: переспрашивать при каждой передаче не будем.
    if !done {
        state().access = Access::Off;
        DENIED.store(true, Ordering::Relaxed);
    }
}

/// Вызывается один раз при запуске окна.
pub fn start(access: Access) {
    {
        let mut s = state();
        s.live = true;
        s.access = access;
    }
    std::thread::spawn(|| adjust(&gate()));
}

/// Человек выбрал другой режим.
pub fn choose(access: Access) {
    let live = {
        let mut s = state();
        s.access = access;
        s.live
    };
    DENIED.store(false, Ordering::Relaxed);
    if !live {
        return;
    }
    std::thread::spawn(move || {
        let g = gate();
        match access {
            Access::Always => install(&g),
            // Не разрешили убрать — правила хотя бы выключатся.
            Access::Off if sys::enabled().is_some() => {
                if let Err(e) = sys::elevate("remove") {
                    tracing::warn!("исключение в брандмауэре не убралось: {e:#}");
                }
            }
            _ => {}
        }
        adjust(&g);
    });
}

/// Windows ответила отказом: режим уже переключён на «Отключить».
pub fn denied() -> bool {
    DENIED.load(Ordering::Relaxed)
}

/// Пока жив, входящие подключения разрешены.
pub struct Pass(());

impl Pass {
    fn new() -> Self {
        state().passes += 1;
        Self(())
    }
}

impl Drop for Pass {
    fn drop(&mut self) {
        let last = {
            let mut s = state();
            s.passes -= 1;
            s.passes == 0 && s.live
        };
        if last {
            // Следующая передача часто начинается сразу: незачем дёргать правило.
            std::thread::spawn(|| {
                std::thread::sleep(std::time::Duration::from_secs(2));
                adjust(&gate());
            });
        }
    }
}

/// Открывает доступ на время передачи. `ask` вызывается перед запросом Windows;
/// без него доступ откроется, только если его уже разрешили.
pub async fn pass(ask: Option<&(dyn Fn() + Sync)>) -> Pass {
    let pass = Pass::new();
    let on = {
        let s = state();
        s.live && s.access != Access::Off
    };
    if on {
        let missing = tokio::task::spawn_blocking(|| !sys::installed()).await.unwrap_or(false);
        let install_now = missing && ask.is_some();
        if let (true, Some(f)) = (missing, ask) {
            f();
        }
        let _ = tokio::task::spawn_blocking(move || {
            let g = gate();
            if install_now && state().access != Access::Off {
                install(&g);
            }
            adjust(&g);
        })
        .await;
    }
    pass
}

/// Окно закрывается: ждать нечего, выключаем сразу.
pub fn finish() {
    adjust(&gate());
}

/// Копия с правами администратора: сделала дело и вышла. `None` — обычный запуск.
pub fn helper() -> Option<i32> {
    let mut args = std::env::args().skip(1);
    if args.next()? != sys::FLAG {
        return None;
    }
    let done = match args.next().as_deref() {
        Some("install") => sys::install(&args.next().unwrap_or_default()),
        Some("remove") => sys::remove(),
        _ => return Some(2),
    };
    Some(if done.is_ok() { 0 } else { 1 })
}

mod sys {
    use std::time::{Duration, Instant};

    use anyhow::{Context, Result, ensure};
    use windows::{
        Win32::{
            Foundation::{CloseHandle, ERROR_CANCELLED, HANDLE, HLOCAL, LocalFree},
            NetworkManagement::WindowsFirewall::{
                INetFwPolicy2, INetFwRule, NET_FW_ACTION_ALLOW, NET_FW_PROFILE2_ALL, NET_FW_RULE_DIR_IN, NetFwPolicy2,
                NetFwRule,
            },
            Security::{Authorization::ConvertSidToStringSidW, GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser},
            System::{
                Com::{CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize},
                SystemInformation::GetSystemDirectoryW,
                TaskScheduler::{
                    IRegisteredTask, ITaskService, TASK_CREATE_OR_UPDATE, TASK_LOGON_SERVICE_ACCOUNT, TaskScheduler,
                },
                Threading::{
                    CreateEventW, GetCurrentProcess, GetExitCodeProcess, OpenEventW, OpenProcessToken,
                    PROCESS_NAME_WIN32, QueryFullProcessImageNameW, SYNCHRONIZATION_SYNCHRONIZE, WaitForSingleObject,
                },
                Variant::VARIANT,
            },
            UI::{
                Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW},
                WindowsAndMessaging::SW_HIDE,
            },
        },
        core::{BSTR, HSTRING, PWSTR, w},
    };

    pub const FLAG: &str = "--firewall";
    const GROUP: &str = "Bitrix";
    /// Телефон и соседи приходят по TCP, собеседник по P2P — по UDP откуда угодно.
    const RULES: [(&str, i32, &str, &str); 2] = [
        ("Bitrix (LAN)", 6, "LocalSubnet", "Файлы для устройств в своей сети"),
        ("Bitrix (P2P)", 17, "*", "Прямая передача и поиск соседей"),
    ];
    const TASKS: [(&str, &str); 2] = [("Close", "no"), ("Open", "yes")];

    struct Com;
    impl Com {
        fn new() -> Self {
            // Чужой режим потока тоже подходит.
            let _ = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            Self
        }
    }
    impl Drop for Com {
        fn drop(&mut self) {
            unsafe { CoUninitialize() };
        }
    }

    fn policy() -> Result<INetFwPolicy2> {
        Ok(unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)? })
    }

    fn scheduler() -> Result<ITaskService> {
        let none = VARIANT::default();
        unsafe {
            let s: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
            s.Connect(&none, &none, &none, &none)?;
            Ok(s)
        }
    }

    fn task(name: &str) -> Result<IRegisteredTask> {
        unsafe { Ok(scheduler()?.GetFolder(&BSTR::from("\\Bitrix"))?.GetTask(&BSTR::from(name))?) }
    }

    /// Путь, под которым программу видит брандмауэр.
    fn exe() -> Result<String> {
        let mut buf = vec![0u16; 32768];
        let mut n = buf.len() as u32;
        unsafe { QueryFullProcessImageNameW(GetCurrentProcess(), PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut n)? };
        Ok(String::from_utf16(&buf[..n as usize])?)
    }

    /// Включены ли правила. `None` — их нет или они для другой копии программы.
    pub fn enabled() -> Option<bool> {
        let _com = Com::new();
        let exe = exe().ok()?;
        let rules = unsafe { policy().ok()?.Rules().ok()? };
        let mut on = true;
        for (name, ..) in RULES {
            let r = unsafe { rules.Item(&BSTR::from(name)).ok()? };
            if !unsafe { r.ApplicationName().ok()? }.to_string().eq_ignore_ascii_case(&exe) {
                return None;
            }
            on &= unsafe { r.Enabled().ok()? }.as_bool();
        }
        Some(on)
    }

    pub fn installed() -> bool {
        let _com = Com::new();
        enabled().is_some() && TASKS.iter().all(|(name, _)| task(name).is_ok())
    }

    /// Просит систему включить или выключить правила и ждёт, пока это случится.
    pub fn switch(on: bool) {
        let _com = Com::new();
        let run = || -> Result<()> {
            unsafe { task(TASKS[on as usize].0)?.Run(&VARIANT::default())? };
            Ok(())
        };
        if let Err(e) = run() {
            tracing::warn!("брандмауэр не переключился: {e:#}");
            return;
        }
        let end = Instant::now() + Duration::from_secs(5);
        while enabled() != Some(on) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Идёт ли передача в другом окне Bitrix. Заодно сообщает другим о своей.
    pub fn others(busy: bool) -> bool {
        static MINE: std::sync::Mutex<Option<usize>> = std::sync::Mutex::new(None);
        let name = w!("Local\\Bitrix-transfer");
        let mut mine = MINE.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            if busy {
                if mine.is_none() {
                    *mine = CreateEventW(None, true, false, name).ok().map(|h| h.0 as usize);
                }
                return false;
            }
            if let Some(h) = mine.take() {
                let _ = CloseHandle(HANDLE(h as *mut _));
            }
            match OpenEventW(SYNCHRONIZATION_SYNCHRONIZE, false, name) {
                Ok(h) => CloseHandle(h).is_ok(),
                Err(_) => false,
            }
        }
    }

    /// Кто сейчас за компьютером. Права администратора может дать и другой человек.
    fn user() -> Result<String> {
        unsafe {
            let mut token = HANDLE::default();
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)?;
            let mut buf = [0u64; 32];
            let mut n = 0;
            let r = GetTokenInformation(token, TokenUser, Some(buf.as_mut_ptr().cast()), size_of_val(&buf) as u32, &mut n);
            let _ = CloseHandle(token);
            r?;
            let mut text = PWSTR::null();
            ConvertSidToStringSidW((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid, &mut text)?;
            let sid = text.to_string();
            LocalFree(Some(HLOCAL(text.0.cast())));
            Ok(sid?)
        }
    }

    /// Запускает себя с правами администратора. `false` — человек отказал.
    pub fn elevate(what: &str) -> Result<bool> {
        let _com = Com::new();
        let file = HSTRING::from(exe()?);
        let args = HSTRING::from(format!("{FLAG} {what} {}", user()?));
        let mut info = SHELLEXECUTEINFOW {
            cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
            fMask: SEE_MASK_NOCLOSEPROCESS,
            lpVerb: w!("runas"),
            lpFile: windows::core::PCWSTR(file.as_ptr()),
            lpParameters: windows::core::PCWSTR(args.as_ptr()),
            nShow: SW_HIDE.0,
            ..Default::default()
        };
        unsafe {
            if let Err(e) = ShellExecuteExW(&mut info) {
                return if e.code() == ERROR_CANCELLED.to_hresult() { Ok(false) } else { Err(e.into()) };
            }
            let mut code = 1;
            WaitForSingleObject(info.hProcess, 60_000);
            let r = GetExitCodeProcess(info.hProcess, &mut code);
            let _ = CloseHandle(info.hProcess);
            r?;
            ensure!(code == 0, "код {code}");
        }
        Ok(true)
    }

    // ------------------------------------------ дальше с правами администратора

    pub fn install(sid: &str) -> Result<()> {
        ensure!(sid.starts_with("S-1-") && sid[4..].chars().all(|c| c.is_ascii_digit() || c == '-'), "чужой ключ");
        let _com = Com::new();
        remove()?;
        let exe = BSTR::from(exe()?);
        unsafe {
            let rules = policy()?.Rules()?;
            for one in RULES {
                rules.Add(&rule(one, &exe)?)?;
            }
            let root = scheduler()?.GetFolder(&BSTR::from("\\"))?;
            let rights = rights(sid);
            for (name, on) in TASKS {
                root.RegisterTask(
                    &BSTR::from(format!("\\Bitrix\\{name}")),
                    &BSTR::from(recipe(on)?),
                    TASK_CREATE_OR_UPDATE.0,
                    &VARIANT::from(BSTR::from("S-1-5-18")),
                    &VARIANT::default(),
                    TASK_LOGON_SERVICE_ACCOUNT,
                    &rights,
                )?;
            }
        }
        Ok(())
    }

    fn rule((name, protocol, from, about): (&str, i32, &str, &str), exe: &BSTR) -> Result<INetFwRule> {
        unsafe {
            let r: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)?;
            r.SetName(&BSTR::from(name))?;
            r.SetDescription(&BSTR::from(about))?;
            r.SetGrouping(&BSTR::from(GROUP))?;
            r.SetApplicationName(exe)?;
            r.SetProtocol(protocol)?;
            r.SetRemoteAddresses(&BSTR::from(from))?;
            r.SetDirection(NET_FW_RULE_DIR_IN)?;
            r.SetProfiles(NET_FW_PROFILE2_ALL.0)?;
            r.SetAction(NET_FW_ACTION_ALLOW)?;
            r.SetEnabled(false.into())?;
            Ok(r)
        }
    }

    /// Человек может только запустить задание, но не переписать его.
    fn rights(sid: &str) -> VARIANT {
        VARIANT::from(BSTR::from(format!("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;{sid})")))
    }

    fn recipe(on: &str) -> Result<String> {
        let mut buf = [0u16; 260];
        let n = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
        let system = String::from_utf16(buf.get(..n).context("путь к системе")?)?;
        Ok(format!(
            r#"<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
<RegistrationInfo><Description>Bitrix: правила брандмауэра на время передачи</Description></RegistrationInfo>
<Principals><Principal id="A"><UserId>S-1-5-18</UserId></Principal></Principals>
<Settings>
<MultipleInstancesPolicy>Queue</MultipleInstancesPolicy>
<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
<ExecutionTimeLimit>PT1M</ExecutionTimeLimit>
<Priority>4</Priority>
</Settings>
<Actions Context="A"><Exec>
<Command>{system}\netsh.exe</Command>
<Arguments>advfirewall firewall set rule group="{GROUP}" new enable={on}</Arguments>
</Exec></Actions>
</Task>"#
        ))
    }

    pub fn remove() -> Result<()> {
        let _com = Com::new();
        unsafe {
            let rules = policy()?.Rules()?;
            for (name, ..) in RULES {
                while rules.Item(&BSTR::from(name)).is_ok() {
                    rules.Remove(&BSTR::from(name))?;
                }
            }
            let root = scheduler()?.GetFolder(&BSTR::from("\\"))?;
            if let Ok(f) = root.GetFolder(&BSTR::from("Bitrix")) {
                for (name, _) in TASKS {
                    let _ = f.DeleteTask(&BSTR::from(name), 0);
                }
                drop(f);
                root.DeleteFolder(&BSTR::from("Bitrix"), 0)?;
            }
        }
        Ok(())
    }

    /// Windows проверяет правила и задания, но ничего не добавляет.
    #[cfg(test)]
    pub fn rehearse() -> Result<()> {
        use windows::Win32::System::TaskScheduler::TASK_VALIDATE_ONLY;
        let _com = Com::new();
        let exe = BSTR::from(exe()?);
        for one in RULES {
            let r = rule(one, &exe)?;
            unsafe { ensure!(r.RemoteAddresses()? == one.2 && !r.Enabled()?.as_bool(), "правило {}", one.0) };
        }
        let sid = user()?;
        ensure!(sid.starts_with("S-1-5-21-"), "{sid}");
        let none = VARIANT::default();
        let root = unsafe { scheduler()?.GetFolder(&BSTR::from("\\"))? };
        let fits = |xml: String, rights: &VARIANT| {
            let (path, xml) = (BSTR::from("\\Bitrix\\Try"), BSTR::from(xml));
            let r = unsafe { root.RegisterTask(&path, &xml, TASK_VALIDATE_ONLY.0, &none, &none, TASK_LOGON_SERVICE_ACCOUNT, rights) };
            // Проверенное, но не созданное задание не возвращается: это не ошибка.
            r.map_or_else(|e| e.code().is_ok(), |_| true)
        };
        for (name, on) in TASKS {
            ensure!(fits(recipe(on)?, &rights(&sid)), "задание {name}");
            ensure!(!fits(recipe(on)?.replace("Exec>", "Exek>"), &rights(&sid)), "ошибку в {name} не заметили");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_only_when_needed() {
        assert!(!wanted(Access::Transfer, 0, false));
        assert!(wanted(Access::Transfer, 1, false));
        // Соседнее окно ещё передаёт: закрывать рано.
        assert!(wanted(Access::Transfer, 0, true));
        assert!(wanted(Access::Always, 0, false));
        assert!(!wanted(Access::Off, 3, true));
    }

    #[test]
    fn windows_accepts_rules_and_tasks() {
        sys::rehearse().unwrap();
        assert!(!sys::installed(), "проверка не должна ничего добавлять");
    }

    #[test]
    fn default_is_transfer() {
        assert_eq!(Access::default(), Access::Transfer);
        assert_eq!(serde_json::to_string(&Access::Always).unwrap(), "\"always\"");
    }

    /// Проверкам нельзя трогать настоящий брандмауэр.
    #[tokio::test]
    async fn quiet_without_a_window() {
        let asked = AtomicBool::new(false);
        let p = pass(Some(&|| asked.store(true, Ordering::Relaxed))).await;
        choose(Access::Always);
        drop(p);
        assert!(!asked.load(Ordering::Relaxed) && !denied());
        choose(Access::Transfer);
    }

    #[test]
    fn helper_takes_only_a_sid() {
        for bad in ["", "S-1-5-21)(A;;FA;;;WD", "WD", "S-1-5-21 /x"] {
            assert!(sys::install(bad).is_err());
        }
    }
}
