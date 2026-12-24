//! Удалённый сеанс (плагин «Claude», RDS 1.0.34): пользователь ПК подтверждает запрос в окне (по умолчанию «Нет»,
//! 60 с без ответа — отказ, нет вошедшего пользователя — отказ), в открытом сеансе агент раз в секунду забирает
//! команды из панели, выполняет и возвращает код и вывод. Окно «сеанс открыт» с кнопкой «Отмена» прерывает сеанс.
use crate::api::Api;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::Arc;
use std::time::Duration;

static ACTIVE: AtomicU64 = AtomicU64::new(0);   // sid сеанса, который сейчас обслуживает агент
static ASKED: AtomicU64 = AtomicU64::new(0);    // sid, для которого уже показано окно запроса
const OUT_MAX: usize = 200_000;

pub async fn on_poll(api: &Arc<Api>, r: &Value) {
    let Some(m) = r.get("remote") else { return };
    let s = |k: &str| m.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let sid: u64 = s("sid").parse().unwrap_or(0);
    if sid == 0 { return; }
    match s("state").as_str() {
        "pending" if ASKED.swap(sid, SeqCst) != sid => {
            let (who, reason, mins) = (s("who"), s("reason"), s("minutes"));
            let api = api.clone();
            tokio::spawn(async move {
                let m2 = mins.clone();
                let ans = tokio::task::spawn_blocking(move || ask(&who, &reason, &m2)).await.unwrap_or_else(|_| Err("ошибка окна".into()));
                let (ok, why) = match ans { Ok(true) => (true, String::new()), Ok(false) => (false, "отказ пользователя".to_string()), Err(e) => (false, e) };
                crate::alog!("удалённый сеанс {sid}: {}", if ok { "разрешён" } else { why.as_str() });
                let _ = api.post("/api/rds/remote/decide", json!({"sid": sid.to_string(), "ok": ok, "why": why})).await;
                if ok { start(api, sid, mins.parse::<u64>().unwrap_or(60) * 60); }
            });
        }
        "active" => start(api.clone(), sid, s("left").parse().unwrap_or(3600)),
        _ => {}
    }
}

fn start(api: Arc<Api>, sid: u64, left: u64) {
    if ACTIVE.swap(sid, SeqCst) == sid { return; }
    tokio::spawn(session(api, sid, left));
}

async fn session(api: Arc<Api>, sid: u64, left: u64) {
    crate::alog!("удалённый сеанс {sid}: открыт");
    let a2 = api.clone();
    tokio::spawn(async move {   // окно «сеанс открыт»: «Отмена» — прервать
        let cancel = tokio::task::spawn_blocking(move || active_box(left)).await.unwrap_or(false);
        if cancel && ACTIVE.load(SeqCst) == sid {
            crate::alog!("удалённый сеанс {sid}: прерван пользователем");
            let _ = a2.post("/api/rds/remote/decide", json!({"sid": sid.to_string(), "ok": false, "why": "прерван пользователем ПК"})).await;
            let _ = ACTIVE.compare_exchange(sid, 0, SeqCst, SeqCst);
        }
    });
    let mut miss = 0;
    loop {
        if crate::agent::STOP.load(SeqCst) || ACTIVE.load(SeqCst) != sid { break; }
        match api.post("/api/rds/remote/next", json!({"sid": sid.to_string()})).await {
            Some(v) if v.get("end").is_some() => break,
            Some(v) => { miss = 0; if let Some(c) = v.get("cmd") { exec(&api, c).await; continue; } }
            None => { miss += 1; if miss > 300 { break; } }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let _ = ACTIVE.compare_exchange(sid, 0, SeqCst, SeqCst);
    crate::alog!("удалённый сеанс {sid}: закрыт");
}

async fn exec(api: &Arc<Api>, c: &Value) {
    let g = |k: &str| c.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let (cid, shell, cmd) = (g("cid"), g("shell"), g("cmd"));
    let tmo: u64 = g("tmo").parse().unwrap_or(120).clamp(5, 1800);
    let (code, out) = match build(&shell, &cmd) {
        Err(e) => (-1, e),
        Ok(std) => {
            let mut p = tokio::process::Command::from(std);
            p.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).kill_on_drop(true);
            match p.spawn() {
                Err(e) => (-1, format!("не запустилось: {e}")),
                Ok(ch) => match tokio::time::timeout(Duration::from_secs(tmo), ch.wait_with_output()).await {
                    Err(_) => (-2, format!("тайм-аут {tmo} с — процесс остановлен")),
                    Ok(Err(e)) => (-1, e.to_string()),
                    Ok(Ok(o)) => {
                        let mut s = crate::run::decode(&o.stdout);
                        let e = crate::run::decode(&o.stderr);
                        if !e.trim().is_empty() { s.push_str("\n[stderr]\n"); s.push_str(&e); }
                        (o.status.code().unwrap_or(-1) as i64, s)
                    }
                },
            }
        }
    };
    let out = if out.len() > OUT_MAX { let mut k = OUT_MAX; while !out.is_char_boundary(k) { k -= 1; } format!("{}\n…(обрезано)", &out[..k]) } else { out };
    crate::alog!("удалённая команда {cid}: код {code}");
    let _ = api.post("/api/rds/remote/result", json!({"cid": cid, "code": code, "out": out})).await;
}

fn build(shell: &str, cmd: &str) -> Result<std::process::Command, String> {
    match shell {
        #[cfg(windows)]
        "ps" => { let mut c = crate::run::hidden("powershell.exe");
            c.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
                    &format!("[Console]::OutputEncoding=[Text.Encoding]::UTF8; $ProgressPreference='SilentlyContinue'; {cmd}")]); Ok(c) }
        #[cfg(windows)]
        "cmd" => { use std::os::windows::process::CommandExt; let mut c = crate::run::hidden("cmd.exe"); c.raw_arg(format!("/d /s /c \"{cmd}\"")); Ok(c) }
        #[cfg(unix)]
        "sh" => { let mut c = crate::run::hidden("/bin/sh"); c.args(["-c", cmd]); Ok(c) }
        _ => Err(format!("оболочка «{shell}» на этой ОС не поддерживается")),
    }
}

#[cfg(windows)]
mod w {
    use std::ffi::c_void;
    #[link(name = "wtsapi32")]
    extern "system" {
        fn WTSSendMessageW(h: isize, sid: u32, t: *const u16, tl: u32, m: *const u16, ml: u32, style: u32, tmo: u32, resp: *mut u32, wait: i32) -> i32;
        fn WTSQuerySessionInformationW(h: isize, sid: u32, cls: u32, buf: *mut *mut u16, bytes: *mut u32) -> i32;
        fn WTSFreeMemory(p: *mut c_void);
    }
    #[link(name = "kernel32")]
    extern "system" { fn WTSGetActiveConsoleSessionId() -> u32; }
    /// Сеанс консоли с вошедшим пользователем → (id, имя)
    pub fn console() -> Option<(u32, String)> {
        let sid = unsafe { WTSGetActiveConsoleSessionId() };
        if sid == 0xFFFF_FFFF { return None; }
        let mut p: *mut u16 = std::ptr::null_mut(); let mut n = 0u32;
        if unsafe { WTSQuerySessionInformationW(0, sid, 5, &mut p, &mut n) } == 0 || p.is_null() { return None; }   // 5 = WTSUserName
        let len = (n as usize / 2).saturating_sub(1);
        let name = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, len) }).trim_end_matches('\0').to_string();
        unsafe { WTSFreeMemory(p as *mut c_void) };
        (!name.is_empty()).then_some((sid, name))
    }
    pub fn msg(sid: u32, title: &str, text: &str, style: u32, tmo: u32) -> Option<u32> {
        let t: Vec<u16> = title.encode_utf16().collect(); let m: Vec<u16> = text.encode_utf16().collect(); let mut r = 0u32;
        let ok = unsafe { WTSSendMessageW(0, sid, t.as_ptr(), (t.len() * 2) as u32, m.as_ptr(), (m.len() * 2) as u32, style, tmo, &mut r, 1) };
        (ok != 0).then_some(r)
    }
    pub const TOP: u32 = 0x40000 | 0x10000 | 0x1000;   // MB_TOPMOST | MB_SETFOREGROUND | MB_SYSTEMMODAL
}

#[cfg(windows)]
fn ask(who: &str, reason: &str, mins: &str) -> Result<bool, String> {
    let Some((sid, user)) = w::console() else { return Err("нет вошедшего пользователя — подтвердить некому".into()) };
    let text = format!("Claude (ИИ-помощник администратора «{who}») просит доступ к этому компьютеру на {mins} мин.\n\nЗачем: {reason}\n\n\
        Команды будут выполняться с правами администратора и записываться в журнал панели RDS. \
        Сеанс можно прервать в любой момент.\n\nРазрешить, {user}?");
    match w::msg(sid, "RDS: запрос доступа", &text, 4 | 0x20 | 0x100 | w::TOP, 60) {   // MB_YESNO | ICONQUESTION | DEFBUTTON2
        Some(6) => Ok(true),                    // IDYES
        Some(32000) => Err("нет ответа за 60 с".into()),
        Some(_) => Ok(false),
        None => Err("окно не показалось".into()),
    }
}
#[cfg(windows)]
fn active_box(left: u64) -> bool {
    let Some((sid, _)) = w::console() else { return false };
    let text = format!("Открыт сеанс удалённых команд Claude (до {} мин).\n\n«Отмена» — прервать сеанс сейчас.\n«ОК» — скрыть это окно, сеанс продолжится.", left / 60);
    matches!(w::msg(sid, "RDS: сеанс Claude открыт", &text, 1 | 0x40 | w::TOP, left.min(u32::MAX as u64) as u32), Some(2))   // MB_OKCANCEL | ICONINFORMATION; IDCANCEL
}
#[cfg(not(windows))]
fn ask(_who: &str, _reason: &str, _mins: &str) -> Result<bool, String> { Err("подтверждение на этой ОС пока не поддерживается".into()) }
#[cfg(not(windows))]
fn active_box(_left: u64) -> bool { false }
