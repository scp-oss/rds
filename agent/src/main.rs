//! rds-agent — агент RDS-панели: задания ПО (скачивание в несколько потоков, установка, удаление) с прогрессом,
//! команды панели. Сбор данных о железе остаётся в hw.ps1 / hw.sh — агент только запускает их.
mod api;
mod cfg;
mod dl;
mod jobs;
mod log;
mod run;
mod uninst;
mod agent;
mod remote;
#[cfg(windows)]
mod winsvc;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().expect("tokio")
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(|s| s.as_str()) {
        Some("version") | Some("--version") => println!("rds-agent {VERSION}"),
        Some("once") => rt().block_on(agent::run(true)),
        #[cfg(windows)]
        Some("service") => winsvc::start(),
        Some("run") | None => rt().block_on(agent::run(false)),
        Some(x) => { eprintln!("usage: rds-agent [run|once|service|version] (unknown: {x})"); std::process::exit(2) }
    }
}
