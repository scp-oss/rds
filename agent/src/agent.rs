//! Цикл агента: опрос панели каждые 30 с (задания, команды), запуск hw.ps1/hw.sh для сбора данных, самообновление.
use crate::run::hidden;
use serde_json::{json, Value};
use sha2::Digest;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn rd_exe() -> Option<std::path::PathBuf> {
    #[cfg(windows)]
    { for v in ["ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"] { if let Ok(p) = std::env::var(v) { let x = std::path::Path::new(&p).join(r"RustDesk\rustdesk.exe"); if x.is_file() { return Some(x); } } } None }
    #[cfg(target_os = "macos")]
    { let x = std::path::PathBuf::from("/Applications/RustDesk.app/Contents/MacOS/RustDesk"); x.is_file().then_some(x) }
    #[cfg(all(unix, not(target_os = "macos")))]
    { ["/usr/bin/rustdesk", "/usr/local/bin/rustdesk"].iter().map(std::path::PathBuf::from).find(|p| p.is_file()) }
}
fn rd_out(arg: &str) -> String {
    let Some(e) = rd_exe() else { return String::new() };
    let mut c = hidden(&e.to_string_lossy()); c.arg(arg);
    #[cfg(target_os = "macos")]
    c.env("HOME", "/var/root");
    c.output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default()
}
fn rd_id() -> String {
    if let Ok(v) = std::env::var("RDS_AGENT_ID") { if !v.is_empty() && v.chars().all(|c| c.is_ascii_digit()) { return v; } }   // проверка на стенде без RustDesk
    let id: String = rd_out("--get-id").chars().filter(|c| c.is_ascii_digit()).collect();
    if !id.is_empty() { return id; }
    #[cfg(windows)]
    for f in [r"C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config\RustDesk.toml"] {
        if let Ok(s) = std::fs::read_to_string(f) { if let Some(c) = regex::Regex::new(r"(?m)^id\s*=\s*'(\d+)'").unwrap().captures(&s) { return c[1].to_string(); } }
    }
    String::new()
}

/// hw.ps1 / hw.sh: «task» — сбор данных (в фоне, один запуск за раз), «do» — команда панели (update/remove/hw, на Unix ещё shutdown/reboot):
/// Windows — `-Do <cmd>`, Linux/macOS — весь ответ панели в RD_DO_R (там же задержка и текст для выключения).
static HW_BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
fn hw_cmd(mode: &str, what: &str, resp: &str) -> Option<std::process::Command> {
    let p = crate::cfg::hw_script();
    if !p.is_file() { crate::alog!("нет {}", p.display()); return None; }
    let _ = resp;
    #[cfg(windows)]
    let c = { let mut c = hidden("powershell.exe"); c.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden", "-File"]).arg(&p);
        if mode == "do" { c.args(["-Do", what]); } else { c.arg("-Task"); } c };
    #[cfg(unix)]
    let c = { let mut c = hidden("/bin/sh"); c.arg(&p).env("RD_HW_TASK", "1"); if mode == "do" { c.env("RD_DO_R", resp); } c };
    crate::alog!("hw {mode} {what}");
    Some(c)
}
fn hw(mode: &str, what: &str, resp: &str) {
    let Some(mut c) = hw_cmd(mode, what, resp) else { return };
    if mode == "do" { let _ = c.status(); return; }
    if HW_BUSY.swap(true, std::sync::atomic::Ordering::SeqCst) { return; }
    std::thread::spawn(move || { let _ = c.status(); HW_BUSY.store(false, std::sync::atomic::Ordering::SeqCst); });
}

fn self_sha() -> String {
    std::env::current_exe().ok().and_then(|p| std::fs::read(p).ok()).map(|b| hex(&sha2::Sha256::digest(&b))).unwrap_or_default()
}
fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

/// Новая сборка агента с панели: скачать, сверить sha256, подменить exe и выйти (служба перезапустит)
async fn self_update(api: &crate::api::Api, want: &str) -> bool {
    let name = if cfg!(windows) { "rds-agent.exe" } else if cfg!(target_os = "macos") { "rds-agent-mac" } else { "rds-agent-linux" };
    let url = format!("{}/{name}", api.c.base.trim_end_matches('/'));
    let Ok(r) = api.client().get(&url).timeout(Duration::from_secs(300)).send().await else { return false };
    if !r.status().is_success() { crate::alog!("самообновление: {} {}", url, r.status()); return false; }
    let Ok(b) = r.bytes().await else { return false };
    if hex(&sha2::Sha256::digest(&b)) != want { crate::alog!("самообновление: sha256 не совпал"); return false; }
    let Ok(me) = std::env::current_exe() else { return false };
    let new = me.with_extension("new"); let old = me.with_extension("old");
    if std::fs::write(&new, &b).is_err() { return false; }
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; let _ = std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755)); }
    let _ = std::fs::remove_file(&old);
    if std::fs::rename(&me, &old).is_err() || std::fs::rename(&new, &me).is_err() { let _ = std::fs::rename(&old, &me); return false; }
    crate::alog!("самообновление до {want}: перезапуск");
    true
}

pub async fn run(once: bool) {
    let cfg = match crate::cfg::load() { Ok(c) => c, Err(e) => { crate::alog!("нет настроек: {e}"); eprintln!("{e}"); std::process::exit(3) } };
    let api = Arc::new(crate::api::Api::new(cfg));
    let me = self_sha();
    crate::alog!("старт rds-agent {} ({})", crate::VERSION, &me[..me.len().min(12)]);
    let mut last_rdv = Instant::now() - Duration::from_secs(7200); let mut rdv = String::new();
    let mut hwv_tried: (String, Instant) = (String::new(), Instant::now() - Duration::from_secs(3600));
    let hwv_key = if cfg!(windows) { "hwv_win" } else { "hwv_unix" };
    let agv_key = if cfg!(windows) { "agv_win" } else if cfg!(target_os = "macos") { "agv_mac" } else { "agv_linux" };
    loop {
        let _ = std::fs::write(crate::cfg::dir().join("agent.alive"), crate::run::unix_now().to_string());   // hw.ps1 -Poll видит, что агент жив, и не берёт задания
        if api.id.lock().unwrap().is_empty() { let id = rd_id(); *api.id.lock().unwrap() = id; }
        if last_rdv.elapsed() > Duration::from_secs(3600) { rdv = rd_out("--version").trim().chars().filter(|c| c.is_ascii_digit() || *c == '.').collect(); last_rdv = Instant::now(); }
        if !api.id.lock().unwrap().is_empty() {
            if let Some(r) = api.post("/api/rds/poll", json!({"rdv": rdv, "agv": me, "agent": crate::VERSION})).await { handle(&api, &r, &me, agv_key, hwv_key, &mut hwv_tried).await; }
        } else { crate::alog!("нет ID RustDesk"); }
        if once || STOP.load(std::sync::atomic::Ordering::Relaxed) { break; }
        for _ in 0..30 { tokio::time::sleep(Duration::from_secs(1)).await; if STOP.load(std::sync::atomic::Ordering::Relaxed) { return; } }
    }
}

async fn handle(api: &Arc<crate::api::Api>, r: &Value, me: &str, agv_key: &str, hwv_key: &str, hwv_tried: &mut (String, Instant)) {
    crate::remote::on_poll(api, r).await;   // 1.0.34: запрос на удалённый сеанс / открытый сеанс (плагин «Claude»)
    let cmd = r.get("cmd").and_then(|x| x.as_str()).unwrap_or("");
    match cmd {
        #[cfg(windows)]
        "shutdown" | "reboot" => {
            let _ = api.post("/api/rds/cmdresult", json!({"ok": true, "action": cmd, "msg": ""})).await;
            let dl: u64 = r.get("delay").and_then(|x| x.as_str()).and_then(|x| x.parse().ok()).unwrap_or(60);
            let msg = r.get("msg_b64").and_then(|x| x.as_str()).and_then(|b| { use base64::Engine as _; base64::engine::general_purpose::STANDARD.decode(b).ok() })
                .map(|b| String::from_utf8_lossy(&b).replace('"', "'")).filter(|s| !s.is_empty()).unwrap_or_else(|| "The administrator has requested this action from the RDS panel (RustDesk).".into());
            let msg: String = msg.chars().take(500).collect();
            let _ = hidden("shutdown.exe").args([if cmd == "reboot" { "/r" } else { "/s" }, "/f", "/t", &dl.to_string(), "/c", &msg]).status();
            return;
        }
        "shutdown" | "reboot" | "remove" | "update" | "hw" => {
            let (c, rs) = (cmd.to_string(), r.to_string());
            let _ = tokio::task::spawn_blocking(move || hw("do", &c, &rs)).await;
            return;
        }
        _ => {}
    }
    if let Some(j) = r.get("job").filter(|j| j.is_object()) { crate::jobs::run(api.clone(), j.clone()).await; hw("task", "", ""); return; }
    if let Some(want) = r.get(agv_key).and_then(|x| x.as_str()) {
        if want.len() == 64 && want != me && self_update(api, want).await { std::process::exit(75); }
    }
    if let Some(v) = r.get(hwv_key).and_then(|x| x.as_str()) {
        let seen = std::fs::read_to_string(crate::cfg::dir().join("hwv.seen")).unwrap_or_default();
        if v != seen.trim() && !(hwv_tried.0 == v && hwv_tried.1.elapsed() < Duration::from_secs(1800)) {
            *hwv_tried = (v.to_string(), Instant::now());
            hw("task", "", "");   // -Task сам обновляет hw.ps1 и собирает данные
            let _ = std::fs::write(crate::cfg::dir().join("hwv.seen"), v);
        }
    }
}
