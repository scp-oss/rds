//! Служба Windows «RustDeskNETH-agent» (ставит hw.ps1: sc create … binPath= "rds-agent.exe service").
use std::sync::atomic::Ordering;
use std::time::Duration;
use windows_service::{define_windows_service, service::*, service_control_handler::{self, ServiceControlHandlerResult}, service_dispatcher};

pub const NAME: &str = "RustDeskNETH-agent";
define_windows_service!(ffi_main, svc_main);

pub fn start() { if service_dispatcher::start(NAME, ffi_main).is_err() { crate::alog!("не служба — запуск в окне"); crate::rt().block_on(crate::agent::run(false)); } }

fn svc_main(_a: Vec<std::ffi::OsString>) {
    let h = match service_control_handler::register(NAME, |ev| match ev {
        ServiceControl::Stop | ServiceControl::Shutdown => { crate::agent::STOP.store(true, Ordering::Relaxed); ServiceControlHandlerResult::NoError }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    }) { Ok(h) => h, Err(_) => return };
    let st = |s: ServiceState, code: u32| ServiceStatus { service_type: ServiceType::OWN_PROCESS, current_state: s,
        controls_accepted: if s == ServiceState::Running { ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN } else { ServiceControlAccept::empty() },
        exit_code: ServiceExitCode::Win32(code), checkpoint: 0, wait_hint: Duration::from_secs(10), process_id: None };
    let _ = h.set_service_status(st(ServiceState::Running, 0));
    crate::rt().block_on(crate::agent::run(false));
    let _ = h.set_service_status(st(ServiceState::Stopped, 0));
}
