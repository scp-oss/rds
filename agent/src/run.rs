//! Запуск процессов: без окна (Windows), с тайм-аутом и отменой из панели, вывод — в лог задания.
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;

pub fn hidden(exe: &str) -> std::process::Command {
    #[allow(unused_mut)]
    let mut c = std::process::Command::new(exe);
    #[cfg(windows)]
    { use std::os::windows::process::CommandExt; c.creation_flags(0x0800_0000); } // CREATE_NO_WINDOW
    c
}

/// Состояние выполняющегося задания (общее для процесса, скачивания и опроса панели).
pub struct Ctx {
    pub jid: String,
    pub deadline: Instant,
    pub cancel: AtomicBool,
    pub timed_out: AtomicBool,
    pub prog: Mutex<String>,            // этап|процент|осталось с|начало этапа|текст
    pub prog_file: Mutex<Option<std::path::PathBuf>>, // скрипт пишет свой этап сюда ($env:RDS_PROGRESS)
    pub log: Mutex<String>,
}
impl Ctx {
    pub fn new(jid: &str, mins: u64) -> Arc<Self> {
        Arc::new(Ctx { jid: jid.into(), deadline: Instant::now() + Duration::from_secs(mins * 60), cancel: AtomicBool::new(false),
            timed_out: AtomicBool::new(false), prog: Mutex::new(String::new()), prog_file: Mutex::new(None), log: Mutex::new(String::new()) })
    }
    pub fn stop(&self) -> bool { self.cancel.load(Ordering::Relaxed) || self.timed_out.load(Ordering::Relaxed) }
    pub fn logln(&self, s: &str) {
        let s = last_cr(s); let s = s.trim_end(); if s.is_empty() { return; }
        let mut l = self.log.lock().unwrap(); l.push_str(s); l.push('\n');
        if l.len() > 60_000 { let cut = l.len() - 30_000; let cut = (cut..l.len()).find(|i| l.is_char_boundary(*i)).unwrap_or(cut); l.drain(..cut); l.insert_str(0, "...\n"); }
    }
    pub fn set_prog(&self, stage: &str, pct: i64, eta: i64, t0: u64, text: &str) {
        *self.prog.lock().unwrap() = format!("{stage}|{pct}|{eta}|{t0}|{text}");
    }
}
/// Строка с \r внутри (прогресс dpkg/curl/winget перерисовывает себя) — как в терминале: остаётся последний непустой кусок.
pub fn last_cr(s: &str) -> &str {
    if !s.contains('\r') { return s; }
    s.split('\r').rev().find(|x| !x.trim().is_empty()).unwrap_or("")
}
#[cfg(test)]
mod cr_tests {
    use super::last_cr;
    #[test] fn cr() {
        assert_eq!(last_cr("plain"), "plain");
        assert_eq!(last_cr("Чтение базы данных … 5%\rЧтение базы данных … 100%\rЧтение базы данных … 312 файлов"), "Чтение базы данных … 312 файлов");
        assert_eq!(last_cr("10%\r50%\r100%\r"), "100%");
        assert_eq!(last_cr("\r\r"), "");
    }
}
pub fn unix_now() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) }

fn kill_tree(pid: u32) {
    #[cfg(windows)]
    { let _ = hidden("taskkill.exe").args(["/PID", &pid.to_string(), "/T", "/F"]).output(); }
    #[cfg(unix)]
    { let _ = std::process::Command::new("kill").args(["-KILL", &format!("-{pid}")]).output(); let _ = std::process::Command::new("kill").args(["-KILL", &pid.to_string()]).output(); }
}

/// Запустить и дождаться; вывод (если capture) — в лог задания. -1 — остановлен (тайм-аут или отмена).
pub async fn watch(ctx: &Arc<Ctx>, mut cmd: std::process::Command, capture: bool) -> anyhow::Result<i64> {
    cmd.stdin(Stdio::null());
    #[cfg(unix)]
    { use std::os::unix::process::CommandExt; cmd.process_group(0); }   // своя группа — отмена убивает и дочерние процессы скрипта
    if capture { cmd.stdout(Stdio::piped()).stderr(Stdio::piped()); } else { cmd.stdout(Stdio::null()).stderr(Stdio::null()); }
    #[cfg(unix)]
    { use std::os::unix::process::CommandExt; cmd.process_group(0); }
    let mut c = tokio::process::Command::from(cmd);
    c.kill_on_drop(true);
    let mut ch = c.spawn()?;
    let pid = ch.id().unwrap_or(0);
    let mut readers = vec![];
    if capture {
        for r in [ch.stdout.take().map(|x| Box::new(x) as Box<dyn tokio::io::AsyncRead + Unpin + Send>), ch.stderr.take().map(|x| Box::new(x) as _)].into_iter().flatten() {
            let cx = ctx.clone();
            readers.push(tokio::spawn(async move {
                let mut r = r; let mut buf = vec![0u8; 8192]; let mut acc: Vec<u8> = vec![];
                loop {
                    match r.read(&mut buf).await { Ok(0) | Err(_) => break, Ok(n) => {
                        acc.extend_from_slice(&buf[..n]);
                        while let Some(i) = acc.iter().position(|b| *b == b'\n') { let l: Vec<u8> = acc.drain(..=i).collect(); cx.logln(&decode(&l)); }
                    } }
                }
                if !acc.is_empty() { cx.logln(&decode(&acc)); }
            }));
        }
    }
    let code = loop {
        tokio::select! {
            r = ch.wait() => break r?.code().map(|c| c as i64).unwrap_or(-1),
            _ = tokio::time::sleep(Duration::from_secs(1)) => {
                if Instant::now() >= ctx.deadline { ctx.timed_out.store(true, Ordering::Relaxed); }
                if ctx.stop() { kill_tree(pid); let _ = ch.kill().await; break -1; }
            }
        }
    };
    for r in readers { let _ = tokio::time::timeout(Duration::from_secs(5), r).await; }
    Ok(code)
}

/// Вывод программ: UTF-8, иначе (старые консольные программы Windows) — OEM 866, иначе 1251.
pub fn decode(b: &[u8]) -> String {
    let b = if b.starts_with(&[0xEF, 0xBB, 0xBF]) { &b[3..] } else { b };
    match std::str::from_utf8(b) { Ok(s) => s.trim_end_matches(['\r', '\n']).to_string(), Err(_) => b.iter().map(|&c| cp866(c)).collect::<String>().trim_end_matches(['\r', '\n']).to_string() }
}
fn cp866(c: u8) -> char {
    match c {
        0..=0x7F => c as char,
        0x80..=0xAF => char::from_u32(0x0410 + (c as u32 - 0x80)).unwrap_or('?'),
        0xE0..=0xEF => char::from_u32(0x0440 + (c as u32 - 0xE0)).unwrap_or('?'),
        0xF0 => 'Ё', 0xF1 => 'ё',
        _ => '?',
    }
}
