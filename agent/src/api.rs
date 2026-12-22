//! Запросы к панели: сначала адрес API, при неудаче — основной адрес (как в hw.ps1).
use serde_json::{json, Map, Value};
use std::sync::Mutex;
use std::time::Duration;

pub struct Api { cli: reqwest::Client, pub c: crate::cfg::Cfg, akey: Mutex<String>, pub id: Mutex<String> }

impl Api {
    pub fn new(c: crate::cfg::Cfg) -> Self {
        let cli = reqwest::Client::builder().timeout(Duration::from_secs(25)).connect_timeout(Duration::from_secs(10))
            .user_agent(concat!("rds-agent/", env!("CARGO_PKG_VERSION"))).build().expect("http");
        Api { cli, c, akey: Mutex::new(crate::cfg::akey()), id: Mutex::new(String::new()) }
    }
    pub fn client(&self) -> &reqwest::Client { &self.cli }
    /// token, akey, ak, id + поля запроса
    pub fn body(&self, extra: Value) -> Value {
        let mut m = Map::new();
        m.insert("token".into(), json!(self.c.token));
        m.insert("akey".into(), json!(*self.akey.lock().unwrap()));
        m.insert("ak".into(), json!(true));
        m.insert("id".into(), json!(*self.id.lock().unwrap()));
        if let Value::Object(e) = extra { m.extend(e); }
        Value::Object(m)
    }
    pub async fn post(&self, path: &str, extra: Value) -> Option<Value> {
        let b = self.body(extra);
        for base in [&self.c.api, &self.c.base] {
            if base.is_empty() { continue; }
            match self.cli.post(format!("{}{}", base.trim_end_matches('/'), path)).json(&b).send().await {
                Ok(r) if r.status().is_success() => {
                    let v: Value = r.json().await.unwrap_or(Value::Null);
                    if let Some(k) = v.get("akey_new").and_then(|x| x.as_str()) {
                        crate::cfg::save_akey(k); *self.akey.lock().unwrap() = k.to_string(); crate::alog!("получен ключ агента");
                    }
                    return Some(v);
                }
                Ok(r) => crate::alog!("{path}: HTTP {}", r.status()),
                Err(e) => crate::alog!("{path}: {e}"),
            }
        }
        None
    }
}
