//! Свой журнал агента: <каталог агента>/agent.log, не больше ~1 МБ (старый — agent.log.1).
use std::io::Write;
pub fn line(msg: &str) {
    let d = crate::cfg::dir(); let p = d.join("agent.log");
    if let Ok(m) = std::fs::metadata(&p) { if m.len() > 1 << 20 { let _ = std::fs::rename(&p, d.join("agent.log.1")); } }
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|x| x.as_secs()).unwrap_or(0);
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&p) { let _ = writeln!(f, "{t} {msg}"); }
    if std::env::var_os("RDS_AGENT_STDERR").is_some() { eprintln!("{msg}"); }
}
#[macro_export]
macro_rules! alog { ($($a:tt)*) => { $crate::log::line(&format!($($a)*)) } }
