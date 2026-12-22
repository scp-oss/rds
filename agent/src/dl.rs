//! Скачивание установщиков движком prism-engine (MIT, github.com/FortoGraphy/prism-download-manager):
//! до 16 соединений с докачкой кусков, проверка sha256; этап и оставшееся время — в панель.
use prism_engine::{ChecksumAlgo, ConflictPolicy, DownloadRequest, Engine, EngineConfig, ExpectedChecksum, Url};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub const CONNS: u8 = 16;

pub async fn fetch(ctx: &Arc<crate::run::Ctx>, url: &str, dir: &Path, fname: &str, sha: &str) -> anyhow::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let safe: String = fname.chars().map(|c| if c.is_alphanumeric() || ".-_".contains(c) { c } else { '_' }).collect();
    let safe = if safe.trim_matches('_').is_empty() { "installer.bin".to_string() } else { safe };
    let name = format!("{}-{}", ctx.jid, safe);
    let _ = std::fs::remove_file(dir.join(&name));
    let engine = Engine::new(EngineConfig::default());
    let mut req = DownloadRequest::new(Url::parse(url)?, dir);
    req.destination.file_name = Some(name.clone());
    req.destination.conflict = ConflictPolicy::Overwrite;
    req.connections = CONNS;
    if sha.len() == 64 { req.checksum = Some(ExpectedChecksum { algo: ChecksumAlgo::Sha256, hex: sha.to_lowercase() }); }
    let h = engine.start(req, None, vec![]);
    let t0 = crate::run::unix_now();
    let hw = h.clone(); let cx = ctx.clone();
    let tick = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(2)).await;
            if cx.stop() { hw.cancel(true); break; }
            let s = hw.snapshot();
            let pct = s.total.filter(|t| *t > 0).map(|t| (s.downloaded * 100 / t) as i64).unwrap_or(-1);
            let eta = s.eta.map(|e| e.as_secs() as i64).unwrap_or(-1);
            let mb = |b: u64| format!("{:.2}", b as f64 / 1073741824.0).replace('.', ",");
            let txt = match s.total { Some(t) => format!("{} из {} ГБ, {:.1} МБ/с, потоков {}", mb(s.downloaded), mb(t), s.speed as f64 / 1048576.0, s.active_connections),
                None => format!("{} ГБ, {:.1} МБ/с", mb(s.downloaded), s.speed as f64 / 1048576.0) };
            cx.set_prog("download", pct, eta, t0, &txt.replace("МБ/с", "МБ/с").replace('.', ","));
        }
    });
    let r = h.wait().await;
    tick.abort();
    if ctx.stop() { anyhow::bail!("canceled"); }
    let done = r.map_err(|e| anyhow::anyhow!("скачивание: {e} — {}", e.user_message()))?;
    if done.checksum_ok == Some(false) { let _ = std::fs::remove_file(&done.path); anyhow::bail!("checksum mismatch"); }
    ctx.logln(&format!("скачано {} ({:.1} МБ)", done.path.display(), done.size as f64 / 1048576.0));
    Ok(done.path)
}
