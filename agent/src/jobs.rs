//! Задания ПО из панели (поля как у hw.ps1/hw.sh: значения в *_b64). Результат — /api/rds/jobresult с логом.
use crate::run::{hidden, watch, Ctx};
use base64::Engine as _;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

fn f(j: &Value, k: &str) -> String { j.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string() }
fn d64(j: &Value, k: &str) -> String {
    base64::engine::general_purpose::STANDARD.decode(f(j, &format!("{k}_b64"))).ok().map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default()
}

pub async fn run(api: Arc<crate::api::Api>, j: Value) {
    let jid = f(&j, "id"); let act = f(&j, "act"); let kind = f(&j, "kind");
    let mins = f(&j, "tmo").parse::<u64>().ok().filter(|m| (5..=999).contains(m)).unwrap_or(30);
    let ctx = Ctx::new(&jid, mins);
    crate::alog!("задание {jid}: {act} {kind}");
    // каждые 10 с: этап в панель (свой или из файла скрипта) + не отменили ли задание
    let (a2, c2) = (api.clone(), ctx.clone());
    let ticker = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(10)).await;
            let pf = c2.prog_file.lock().unwrap().clone();
            if let Some(p) = pf { if let Ok(s) = std::fs::read(&p) { let s = crate::run::decode(&s); if !s.trim().is_empty() { *c2.prog.lock().unwrap() = s.trim().to_string(); } } }
            let prog = c2.prog.lock().unwrap().clone();
            if let Some(r) = a2.post("/api/rds/jobstate", json!({"job": c2.jid, "prog": prog})).await {
                if r.get("cancel").and_then(|x| x.as_bool()) == Some(true) { c2.cancel.store(true, Ordering::Relaxed); }
            }
        }
    });
    let mut note = String::new();
    let res = do_job(&ctx, &j, &act, &kind, &mut note).await;
    ticker.abort();
    let (mut ok, mut code, mut msg) = match res { Ok(c) => (c == 0 || c == 3010 || c == 1641, c.to_string(), note.clone()), Err(e) => { ctx.logln(&format!("ERROR: {e}")); (false, "-1".to_string(), e.to_string()) } };
    if ctx.cancel.load(Ordering::Relaxed) { ok = false; code = "canceled".into(); msg = "canceled in the panel".into(); }
    else if ctx.timed_out.load(Ordering::Relaxed) { ok = false; code = "timeout".into(); msg = format!("installer did not finish in {mins} min"); }
    // настройка после установки: скрипт программы каталога
    let post = d64(&j, "post");
    if ok && act != "uninstall" && !post.trim().is_empty() {
        ctx.logln("--- скрипт после установки");
        match script(&ctx, &post, "p").await { Ok(0) => {}, Ok(c) => { ok = false; code = c.to_string(); msg = "post-install script failed".into(); } Err(e) => { ok = false; msg = e.to_string(); } }
    }
    let log = ctx.log.lock().unwrap().clone();
    let lb = if log.trim().is_empty() { String::new() } else { base64::engine::general_purpose::STANDARD.encode(log.as_bytes()) };
    let body = json!({"job": jid, "ok": ok, "code": code, "msg": msg, "mins": mins.to_string(), "log_b64": lb, "agent": crate::VERSION});
    if api.post("/api/rds/jobresult", body.clone()).await.is_none() { tokio::time::sleep(Duration::from_secs(20)).await; let _ = api.post("/api/rds/jobresult", body).await; }
    crate::alog!("задание {jid}: {} код {code}", if ok { "готово" } else { "ошибка" });
}

async fn do_job(ctx: &Arc<Ctx>, j: &Value, act: &str, kind: &str, note: &mut String) -> anyhow::Result<i64> {
    let src = d64(j, "src"); let ia = d64(j, "args"); let uk = d64(j, "ukind"); let ua = d64(j, "uargs"); let nm = d64(j, "name");
    let url = d64(j, "url"); let sha = f(j, "sha"); let fname = f(j, "fname");
    let _ = (&uk, &nm, &url, &sha, &fname, &note);
    #[cfg(windows)]
    {
        if kind == "winget" {
            let wg = winget()?; let base = format!(" --id \"{src}\" -e --silent --accept-source-agreements --disable-interactivity");
            let line = match act { "uninstall" => format!("uninstall{base} {ua}"), "upgrade" => format!("upgrade{base} --accept-package-agreements {ia}"), _ => format!("install{base} --accept-package-agreements --scope machine {ia}") };
            ctx.set_prog("install", -1, 300, crate::run::unix_now(), &format!("winget {src}"));
            let c = shell(ctx, &format!("\"{wg}\" {line}")).await?;
            if c == -1978335189 { *note = "winget: already the latest version".into(); return Ok(0); }
            if c == -1978335135 { *note = "winget: already installed".into(); return Ok(0); }
            return Ok(c);
        }
        if act == "uninstall" {
            ctx.set_prog("remove", -1, 300, crate::run::unix_now(), &nm);
            if uk == "cmd" && !ua.is_empty() { return shell(ctx, &ua).await; }
            if uk == "script" && !ua.is_empty() { return script(ctx, &ua, "").await; }
            let (cmd, e) = crate::uninst::command_for(&nm, &ua)?;
            ctx.logln(&format!("удаление: {cmd}"));
            let c = shell(ctx, &cmd).await?;
            if c == 0 || c == 3010 { let cx = ctx.clone(); crate::uninst::leftovers(&e, &move |s| cx.logln(s)); }
            return Ok(c);
        }
        if kind == "ps1" { return script(ctx, &src, "").await; }
        if kind == "msi" || kind == "exe" {
            anyhow::ensure!(!url.is_empty(), "no installer file or URL");
            let fname = if fname.is_empty() { url.rsplit('/').next().unwrap_or("installer.bin").split('?').next().unwrap_or("installer.bin").to_string() } else { fname };
            let file = crate::dl::fetch(ctx, &url, &crate::cfg::dir().join("pkgs"), &fname, &sha).await?;
            let r = install_file(ctx, kind, &file, &ia, note).await;
            let _ = std::fs::remove_file(&file);
            return r;
        }
        anyhow::bail!("unsupported job type: {kind}");
    }
    #[cfg(unix)]
    {
        let pm = ["apt-get", "dnf", "yum", "zypper", "pacman"].into_iter().find(|p| which(p)).unwrap_or("");
        let pkg = |a: &str, pk: &str, ex: &str| -> String {
            match (pm, a) {
                ("apt-get", "install") => format!("export DEBIAN_FRONTEND=noninteractive; apt-get update -q && apt-get install -y -q {ex} {pk}"),
                ("apt-get", "upgrade") => format!("export DEBIAN_FRONTEND=noninteractive; apt-get update -q && apt-get install -y -q --only-upgrade {ex} {pk}"),
                ("apt-get", _) => format!("export DEBIAN_FRONTEND=noninteractive; apt-get remove -y -q {ex} {pk}"),
                ("dnf" | "yum", "install") => format!("{pm} install -y {ex} {pk}"), ("dnf" | "yum", "upgrade") => format!("{pm} upgrade -y {ex} {pk}"), ("dnf" | "yum", _) => format!("{pm} remove -y {ex} {pk}"),
                ("zypper", "install") => format!("zypper -n install {ex} {pk}"), ("zypper", "upgrade") => format!("zypper -n update {ex} {pk}"), ("zypper", _) => format!("zypper -n remove {ex} {pk}"),
                ("pacman", "uninstall") => format!("pacman -R --noconfirm {ex} {pk}"), ("pacman", _) => format!("pacman -S --noconfirm {ex} {pk}"),
                _ => "echo 'no package manager found'; exit 127".into(),
            }
        };
        let t0 = crate::run::unix_now();
        match kind {
            "pkg" => {
                if act == "uninstall" { ctx.set_prog("remove", -1, 120, t0, &src); return sh(ctx, &pkg("uninstall", &src, &ua)).await; }
                let cfg = d64(j, "cfg");
                if !cfg.trim().is_empty() && pm == "apt-get" && which("debconf-set-selections") {
                    let c = sh(ctx, &format!("printf '%s\\n' {} | debconf-set-selections", shq(&cfg))).await?; if c != 0 { return Ok(c); }
                }
                ctx.set_prog("install", -1, 300, t0, &src);
                sh(ctx, &pkg(act, &src, &ia)).await
            }
            "script" => {
                if act == "uninstall" { anyhow::ensure!(!ua.is_empty(), "no uninstall script"); return script(ctx, &ua, "").await; }
                script(ctx, &src, &ia).await
            }
            "macpkg" => {
                if act == "uninstall" { if !ua.is_empty() { return script(ctx, &ua, "").await; } return sh(ctx, &format!("rm -rf {}", shq(&format!("/Applications/{nm}.app")))).await; }
                anyhow::ensure!(!url.is_empty(), "no installer file or URL");
                let file = crate::dl::fetch(ctx, &url, std::path::Path::new("/tmp"), if fname.is_empty() { "installer.pkg" } else { &fname }, &sha).await?;
                ctx.set_prog("install", -1, 300, crate::run::unix_now(), &nm);
                let r = sh(ctx, &format!("installer -pkg {} -target /", shq(&file.to_string_lossy()))).await;
                let _ = std::fs::remove_file(&file); r
            }
            "byname" => if cfg!(target_os = "macos") { sh(ctx, &format!("rm -rf {}", shq(&format!("/Applications/{nm}.app")))).await } else { sh(ctx, &pkg("uninstall", &nm, &ua)).await },
            _ => anyhow::bail!("unsupported job type: {kind}"),
        }
    }
}

#[cfg(windows)]
async fn install_file(ctx: &Arc<Ctx>, kind: &str, file: &std::path::Path, ia: &str, note: &mut String) -> anyhow::Result<i64> {
    let t0 = crate::run::unix_now();
    let fp = file.to_string_lossy().to_string();
    if kind == "msi" {
        if let Some(pc) = msi_code(file) {
            if msi_installed(&pc) {
                ctx.set_prog("remove", -1, 180, t0, "прежняя установка той же программы");
                let xc = shell(ctx, &format!("msiexec.exe /x {pc} /qn /norestart")).await?;
                if xc != 0 && xc != 1605 && xc != 3010 && !ctx.stop() { anyhow::bail!("не удалось удалить прежнюю установку перед переустановкой (msiexec /x {pc}, код {xc})"); }
                *note = "reinstall".into();
            }
        }
        if ctx.stop() { return Ok(-1); }
        ctx.set_prog("install", -1, 300, crate::run::unix_now(), file.file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_default().as_str());
        return shell(ctx, &format!("msiexec.exe /i \"{fp}\" /qn /norestart {ia}")).await;
    }
    ctx.set_prog("install", -1, 300, t0, file.file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_default().as_str());
    let mut c = hidden(&fp);
    { use std::os::windows::process::CommandExt; if !ia.trim().is_empty() { c.raw_arg(ia); } }
    watch(ctx, c, true).await
}

/// Командная строка как есть (cmd /c), вывод — в лог
#[cfg(windows)]
async fn shell(ctx: &Arc<Ctx>, line: &str) -> anyhow::Result<i64> {
    use std::os::windows::process::CommandExt;
    let mut c = hidden("cmd.exe"); c.raw_arg(format!("/d /s /c \"{line}\""));
    watch(ctx, c, true).await
}
#[cfg(unix)]
async fn sh(ctx: &Arc<Ctx>, line: &str) -> anyhow::Result<i64> { let mut c = hidden("/bin/sh"); c.arg("-c").arg(line); watch(ctx, c, true).await }
#[cfg(unix)]
fn shq(s: &str) -> String { format!("'{}'", s.replace('\'', "'\\''")) }
#[cfg(unix)]
fn which(p: &str) -> bool { std::env::var("PATH").unwrap_or_default().split(':').any(|d| std::path::Path::new(d).join(p).is_file()) }

/// Скрипт задания: PowerShell (Windows) или sh/bash; вывод — в лог; этап скрипт пишет в $env:RDS_PROGRESS
async fn script(ctx: &Arc<Ctx>, text: &str, sfx: &str) -> anyhow::Result<i64> {
    let tmp = std::env::temp_dir();
    let base = tmp.join(format!("rds-job-{}{sfx}", ctx.jid));
    let prog = base.with_extension("prog");
    let _ = std::fs::remove_file(&prog);
    *ctx.prog_file.lock().unwrap() = Some(prog.clone());
    #[cfg(windows)]
    let (file, mut c) = {
        let f = base.with_extension("ps1");
        let mut b = vec![0xEF, 0xBB, 0xBF]; b.extend_from_slice(b"[Console]::OutputEncoding = [Text.Encoding]::UTF8\r\n"); b.extend_from_slice(text.as_bytes());
        std::fs::write(&f, b)?;
        let mut c = hidden("powershell.exe"); c.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"]).arg(&f);
        (f, c)
    };
    #[cfg(unix)]
    let (file, mut c) = {
        let f = base.with_extension("sh"); std::fs::write(&f, text)?;
        { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o700))?; }
        let mut c = hidden(if which("bash") { "bash" } else { "sh" }); c.arg(&f);
        (f, c)
    };
    c.env("RDS_PROGRESS", &prog);
    let _ = &mut c;
    let r = watch(ctx, c, true).await;
    let _ = std::fs::remove_file(&file); let _ = std::fs::remove_file(&prog);
    *ctx.prog_file.lock().unwrap() = None;
    r
}

#[cfg(windows)]
fn winget() -> anyhow::Result<String> {
    if let Ok(p) = std::env::var("PATH") { for d in p.split(';') { let x = std::path::Path::new(d).join("winget.exe"); if x.is_file() { return Ok(x.to_string_lossy().into()); } } }
    let mut v: Vec<_> = std::fs::read_dir(r"C:\Program Files\WindowsApps").map(|r| r.flatten().map(|e| e.path()).filter(|p| p.file_name().map(|n| n.to_string_lossy().starts_with("Microsoft.DesktopAppInstaller_") && n.to_string_lossy().ends_with("_x64__8wekyb3d8bbwe")).unwrap_or(false)).map(|p| p.join("winget.exe")).filter(|p| p.is_file()).collect()).unwrap_or_default();
    v.sort(); v.pop().map(|p| p.to_string_lossy().into()).ok_or_else(|| anyhow::anyhow!("winget is not installed on this PC"))
}
/// ProductCode из MSI-файла (чтобы переустановить ту же программу с новыми параметрами)
#[cfg(windows)]
fn msi_code(p: &std::path::Path) -> Option<String> {
    let mut pk = msi::open(p).ok()?;
    let q = msi::Select::table("Property").columns(&["Property", "Value"]);
    for row in pk.select_rows(q).ok()? { if row[0].as_str() == Some("ProductCode") { let v = row[1].as_str()?.to_string(); if v.len() == 38 { return Some(v); } } }
    None
}
#[cfg(windows)]
fn msi_installed(pc: &str) -> bool {
    use winreg::enums::*;
    [r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\"].iter()
        .any(|k| winreg::RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(format!("{k}{pc}"), KEY_READ).is_ok())
}
