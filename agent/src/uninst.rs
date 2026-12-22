//! Удаление программы по имени из «Установленные программы» Windows.
//! Определение типа деинсталлятора и тихие ключи — по мотивам Bulk Crap Uninstaller
//! (Copyright (c) 2017 Marcin Szeniak, Apache License 2.0, github.com/BCUninstaller/Bulk-Crap-Uninstaller):
//! UninstallerTypeAdder, InnoSetupQuietUninstallStringGenerator, MsiUninstallStringGenerator.
#![allow(dead_code)]

#[derive(Debug, PartialEq)]
pub enum Kind { Msi, Inno, Nsis, InstallShield, PowerShell, Unknown }

/// Тип по строке удаления (BCU: GetUninstallerType)
pub fn kind_of(us: &str) -> Kind {
    let l = us.to_lowercase();
    if l.contains("msiexec") || (l.contains(r"\package cache\{") && l.contains(r"}\") && l.contains(".exe")) { return Kind::Msi; }
    if l.contains(r"installshield installation information\{") { return Kind::InstallShield; }
    if l.contains("powershell.exe") || l.contains(".ps1") { return Kind::PowerShell; }
    if let Some(exe) = exe_of(us) {
        let p = std::path::Path::new(&exe);
        let stem = p.file_stem().map(|s| s.to_string_lossy().to_lowercase()).unwrap_or_default();
        if regex::Regex::new(r"^unins\d\d\d$").unwrap().is_match(&stem) && p.with_extension("dat").exists() { return Kind::Inno; }
        if let Ok(b) = std::fs::read(p) { if b.windows(8).any(|w| w == b"Nullsoft") { return Kind::Nsis; } }
    }
    Kind::Unknown
}
/// Путь к exe из строки команды: «"C:\a b\x.exe" /arg» или «C:\x.exe /arg»
pub fn exe_of(us: &str) -> Option<String> {
    let s = us.trim();
    if let Some(r) = s.strip_prefix('"') { return r.split('"').next().map(|x| x.to_string()); }
    let low = s.to_lowercase();
    low.find(".exe").map(|i| s[..i + 4].to_string())
}
/// Тихая команда удаления для типа (BCU): MSI → /X … /qn, Inno → /VERYSILENT…, NSIS → /S
pub fn quiet(us: &str, extra: &str) -> String {
    let e = if extra.trim().is_empty() { String::new() } else { format!(" {}", extra.trim()) };
    match kind_of(us) {
        Kind::Msi => {
            let re = regex::Regex::new(r"(?i)\{[0-9a-f-]{36}\}").unwrap();
            match re.find(us) { Some(g) if us.to_lowercase().contains("msiexec") => format!("msiexec.exe /X{} /qn /norestart{e}", g.as_str()), _ => format!("{us} /qn /norestart{e}") }
        }
        Kind::Inno => format!("\"{}\" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART{e}", exe_of(us).unwrap_or_default()),
        Kind::Nsis => format!("\"{}\" /S{e}", exe_of(us).unwrap_or_default()),
        _ => format!("{us}{e}"),
    }
}

#[cfg(windows)]
pub struct Entry { pub key: String, pub hive: String, pub name: String, pub uninstall: String, pub quiet: String, pub msi: bool, pub location: String }

#[cfg(windows)]
pub fn entries() -> Vec<Entry> {
    use winreg::enums::*;
    let mut v = vec![];
    for path in [r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"] {
        let Ok(root) = winreg::RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(path, KEY_READ) else { continue };
        for k in root.enum_keys().flatten() {
            let Ok(s) = root.open_subkey_with_flags(&k, KEY_READ) else { continue };
            let g = |n: &str| s.get_value::<String, _>(n).unwrap_or_default();
            let name = g("DisplayName"); if name.trim().is_empty() { continue; }
            let msi = s.get_value::<u32, _>("WindowsInstaller").unwrap_or(0) == 1;
            v.push(Entry { key: k.clone(), hive: path.into(), name, uninstall: g("UninstallString"), quiet: g("QuietUninstallString"), msi, location: g("InstallLocation") });
        }
    }
    v
}

/// Команда тихого удаления по имени (точное совпадение, иначе начало имени)
#[cfg(windows)]
pub fn command_for(name: &str, extra: &str) -> anyhow::Result<(String, Entry)> {
    let n = name.trim(); let all = entries();
    let pick = all.iter().position(|e| e.name.trim() == n).or_else(|| all.iter().position(|e| e.name.starts_with(n)));
    let Some(i) = pick else { anyhow::bail!("program not found: {n}") };
    let e = all.into_iter().nth(i).unwrap();
    let guid = regex::Regex::new(r"^\{[0-9A-Fa-f-]{36}\}$").unwrap().is_match(&e.key);
    let ex = if extra.trim().is_empty() { String::new() } else { format!(" {}", extra.trim()) };
    let cmd = if guid && e.msi { format!("msiexec.exe /x {} /qn /norestart{ex}", e.key) }
        else if !e.quiet.trim().is_empty() { format!("{}{ex}", e.quiet) }
        else if !e.uninstall.trim().is_empty() { quiet(&e.uninstall, extra) }
        else { anyhow::bail!("no uninstall command in the registry") };
    Ok((cmd, e))
}

/// После удаления (BCU, только высокая уверенность): запись в «Установленных» осталась, а деинсталлятора уже нет —
/// убрать запись; пустая папка установки — удалить.
#[cfg(windows)]
pub fn leftovers(e: &Entry, log: &dyn Fn(&str)) {
    use winreg::enums::*;
    let exe = exe_of(if e.uninstall.is_empty() { &e.quiet } else { &e.uninstall });
    let still = entries().into_iter().any(|x| x.key == e.key && x.hive == e.hive);
    if still && exe.as_deref().map(|p| !std::path::Path::new(p).exists()).unwrap_or(false) {
        if let Ok(root) = winreg::RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(&e.hive, KEY_ALL_ACCESS) {
            if root.delete_subkey_all(&e.key).is_ok() { log(&format!("убрана запись «{}» из установленных программ (деинсталлятора уже нет)", e.name)); }
        }
    }
    let loc = e.location.trim().trim_matches('"');
    if loc.len() > 3 {
        let p = std::path::Path::new(loc);
        fn only_dirs(p: &std::path::Path) -> bool { std::fs::read_dir(p).map(|r| r.flatten().all(|d| d.path().is_dir() && only_dirs(&d.path()))).unwrap_or(false) }
        if p.is_dir() && only_dirs(p) && std::fs::remove_dir_all(p).is_ok() { log(&format!("удалена пустая папка {loc}")); }
    }
}

#[cfg(test)]
mod t {
    use super::*;
    #[test] fn msi() { assert_eq!(quiet("MsiExec.exe /I{12345678-1234-1234-1234-123456789012}", ""), "msiexec.exe /X{12345678-1234-1234-1234-123456789012} /qn /norestart"); }
    #[test] fn exe() { assert_eq!(exe_of(r#""C:\Program Files\A\unins000.exe" /x"#).unwrap(), r"C:\Program Files\A\unins000.exe"); assert_eq!(exe_of(r"C:\A\u.exe /S").unwrap(), r"C:\A\u.exe"); }
}
