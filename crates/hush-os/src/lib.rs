//! `hush-os`: safe Win32 FFI boundary for Hush v2.1.
//!
//! This is the ONLY crate in the workspace allowed to contain `unsafe` code.
//! On non-Windows hosts (such as Linux CI), it exposes an honest `UnsupportedOsApi`
//! stub so `hush-core`, `hush-testkit`, and CLI tests compile and run cleanly.

pub mod audio;
pub mod dll_hardening;
pub mod handle;
pub mod install;
pub mod instance;
pub mod process;
pub mod sampler;
pub mod snapshot;
pub mod window;

pub use dll_hardening::harden_dll_search_order;
pub use instance::session_object_name;

#[cfg(windows)]
pub use audio::{probe_active_audio_pids_com, Win32AudioProbe};
#[cfg(windows)]
pub use install::{install_hkcu_run, uninstall_hkcu_run};
#[cfg(windows)]
pub use instance::{MappedLedgerRegion, MappedStatusRegion, NamedEvent, SingleInstanceGuard};
#[cfg(windows)]
pub use process::{
    spawn_self_role, wait_for_process_exit, wait_for_process_exit_timeout, Win32OsApi,
};
#[cfg(windows)]
pub use sampler::{
    is_rdp_session, logical_cpu_count, query_system_cpu_counters, query_user_idle_ms,
    snapshot_process_cpu_times,
};
#[cfg(windows)]
pub use snapshot::{
    current_session_id, inspect_process_structural, query_system_stand_down, take_process_snapshot,
};
#[cfg(windows)]
pub use window::{run_agent_message_loop, EventHandler};

/// Non-Windows platform stub so workspace builds and unit tests run cleanly on Linux CI.
#[cfg(not(windows))]
#[derive(Debug, Default, Clone, Copy)]
pub struct UnsupportedOsApi;

#[cfg(not(windows))]
impl hush_core::os_api::OsApi for UnsupportedOsApi {
    fn current_pid(&self) -> hush_core::types::Pid {
        hush_core::types::Pid(std::process::id())
    }

    fn monotonic_ms(&self) -> u64 {
        use std::sync::OnceLock;
        use std::time::Instant;
        static START: OnceLock<Instant> = OnceLock::new();
        let elapsed = START.get_or_init(Instant::now).elapsed().as_millis();
        u64::try_from(elapsed).unwrap_or(u64::MAX)
    }

    fn current_memory_stats(
        &self,
    ) -> Result<hush_core::types::MemoryStats, hush_core::os_api::OsError> {
        Err(hush_core::os_api::OsError::Unsupported(
            "Windows memory counters require Windows 10/11",
        ))
    }

    fn trim_own_working_set_once(&self) -> Result<(), hush_core::os_api::OsError> {
        Err(hush_core::os_api::OsError::Unsupported(
            "SetProcessWorkingSetSize requires Windows 10/11",
        ))
    }

    fn foreground_pid(&self) -> Option<hush_core::types::Pid> {
        None
    }

    fn process_identity(
        &self,
        _pid: hush_core::types::Pid,
    ) -> Result<hush_core::types::ProcessIdentity, hush_core::os_api::OsError> {
        Err(hush_core::os_api::OsError::Unsupported(
            "Win32 process APIs require Windows 10/11",
        ))
    }

    fn process_image_name(
        &self,
        _pid: hush_core::types::Pid,
    ) -> Result<String, hush_core::os_api::OsError> {
        Err(hush_core::os_api::OsError::Unsupported(
            "Win32 process APIs require Windows 10/11",
        ))
    }

    fn capture_attributes(
        &self,
        _identity: hush_core::types::ProcessIdentity,
    ) -> Result<hush_core::types::ProcessAttributes, hush_core::os_api::OsError> {
        Err(hush_core::os_api::OsError::Unsupported(
            "Win32 process APIs require Windows 10/11",
        ))
    }

    fn set_qos(
        &self,
        _identity: hush_core::types::ProcessIdentity,
        _qos: hush_core::types::QosState,
    ) -> Result<(), hush_core::os_api::OsError> {
        Err(hush_core::os_api::OsError::Unsupported(
            "Win32 EcoQoS requires Windows 10/11",
        ))
    }

    fn set_memory_priority(
        &self,
        _identity: hush_core::types::ProcessIdentity,
        _memory_priority: hush_core::types::MemoryPriority,
    ) -> Result<(), hush_core::os_api::OsError> {
        Err(hush_core::os_api::OsError::Unsupported(
            "Win32 MemoryPriority requires Windows 10/11",
        ))
    }

    fn set_priority_class(
        &self,
        _identity: hush_core::types::ProcessIdentity,
        _priority: hush_core::types::PriorityClass,
    ) -> Result<(), hush_core::os_api::OsError> {
        Err(hush_core::os_api::OsError::Unsupported(
            "Win32 PriorityClass requires Windows 10/11",
        ))
    }

    fn set_io_priority(
        &self,
        _identity: hush_core::types::ProcessIdentity,
        _io_priority: hush_core::types::IoPriority,
    ) -> Result<(), hush_core::os_api::OsError> {
        Err(hush_core::os_api::OsError::Unsupported(
            "Win32 ProcessIoPriority requires Windows 10/11",
        ))
    }

    fn self_test_own_qos_roundtrip(&self) -> Result<(), hush_core::os_api::OsError> {
        Err(hush_core::os_api::OsError::Unsupported(
            "Win32 QoS self-test requires Windows 10/11",
        ))
    }
}
