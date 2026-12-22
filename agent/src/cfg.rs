//! Настройки: agent.json (api, base, token) пишет hw.ps1 / hw.sh при установке; agent.key — ключ ПК от панели.
use serde::Deserialize;
use std::path::PathBuf;

#[derive(Deserialize, Clone, Default)]
pub struct Cfg { pub api: String, pub base: String, pub token: String }

pub fn dir() -> PathBuf {
    if let Ok(d) = std::env::var("RDS_AGENT_DIR") { if !d.is_empty() { return PathBuf::from(d); } }   // стенд/тест
    #[cfg(windows)]
    { PathBuf::from(std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into())).join("RustDeskNETH") }
    #[cfg(target_os = "macos")]
    { PathBuf::from("/Library/Application Support/RustDeskNETH") }
    #[cfg(all(unix, not(target_os = "macos")))]
    { PathBuf::from("/usr/local/lib/rustdesk-neth") }
}
pub fn hw_script() -> PathBuf { dir().join(if cfg!(windows) { "hw.ps1" } else { "hw.sh" }) }

pub fn load() -> anyhow::Result<Cfg> {
    let p = dir().join("agent.json");
    let c: Cfg = serde_json::from_slice(&std::fs::read(&p).map_err(|e| anyhow::anyhow!("{}: {e}", p.display()))?)?;
    anyhow::ensure!(c.api.starts_with("http") && !c.token.is_empty(), "agent.json: нет api/token");
    Ok(c)
}
pub fn akey() -> String {
    std::fs::read_to_string(dir().join("agent.key")).unwrap_or_default().chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').take(100).collect()
}
pub fn save_akey(k: &str) {
    if k.len() < 20 || k.len() > 100 || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') { return; }
    let p = dir().join("agent.key");
    if std::fs::write(&p, k).is_ok() {
        #[cfg(windows)]
        { let _ = crate::run::hidden("icacls.exe").arg(&p).args(["/inheritance:r", "/grant:r", "*S-1-5-18:F", "*S-1-5-32-544:F"]).output(); }
        #[cfg(unix)]
        { use std::os::unix::fs::PermissionsExt; let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)); }
    }
}
