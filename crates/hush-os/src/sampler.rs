//! Win32 FFI for the §4.5 tiered CPU sampler (`GetSystemTimes`, `GetLastInputInfo`,
//! `SM_REMOTESESSION`, `GetSystemInfo`, and INV-3 verified `GetProcessTimes`).

#[cfg(windows)]
mod win {
    use core::mem::{size_of, zeroed};
    use core::ptr;

    use hush_core::os_api::OsError;
    use hush_core::process_tree::ProcessSnapshotEntry;
    use hush_core::sampler::{ProcessCpuSample, SystemCpuCounters};
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, FILETIME, HANDLE};
    use windows_sys::Win32::System::SystemInformation::{
        GetSystemInfo, GetTickCount64, SYSTEM_INFO,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessIoCounters, GetProcessTimes, GetSystemTimes, OpenProcess, IO_COUNTERS,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_REMOTESESSION};

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was opened by `OpenProcess` and is closed once.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    const fn filetime_to_u64(ft: FILETIME) -> u64 {
        ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
    }

    /// Reads cumulative `(idle, kernel, user)` 100-ns counters via `GetSystemTimes()`.
    pub fn query_system_cpu_counters() -> Result<SystemCpuCounters, OsError> {
        let mut idle: FILETIME = unsafe { zeroed() };
        let mut kernel: FILETIME = unsafe { zeroed() };
        let mut user: FILETIME = unsafe { zeroed() };

        // SAFETY: All three pointers point to valid writable `FILETIME` structs on the stack.
        let ok = unsafe { GetSystemTimes(&raw mut idle, &raw mut kernel, &raw mut user) };
        if ok == 0 {
            // SAFETY: Read error code immediately.
            let err = unsafe { GetLastError() };
            return Err(OsError::System {
                code: err,
                context: "GetSystemTimes",
            });
        }

        Ok(SystemCpuCounters {
            idle_100ns: filetime_to_u64(idle),
            kernel_100ns: filetime_to_u64(kernel),
            user_100ns: filetime_to_u64(user),
        })
    }

    /// Returns milliseconds since the last user keyboard/mouse input (`GetLastInputInfo`).
    pub fn query_user_idle_ms() -> u64 {
        let mut info: LASTINPUTINFO = unsafe { zeroed() };
        info.cbSize = u32::try_from(size_of::<LASTINPUTINFO>()).unwrap_or(8);

        // SAFETY: `info` has `cbSize` initialized to `size_of::<LASTINPUTINFO>()`.
        let ok = unsafe { GetLastInputInfo(&raw mut info) };
        if ok == 0 {
            return 0;
        }
        // `dwTime` is a 32-bit tick count; `wrapping_sub` handles the 49.7-day wraparound.
        // SAFETY: `GetTickCount64` has no preconditions.
        let now_ticks64 = unsafe { GetTickCount64() };
        let now_ticks32 = u32::try_from(now_ticks64 & 0xFFFF_FFFF).unwrap_or(0);
        u64::from(now_ticks32.wrapping_sub(info.dwTime))
    }

    /// Returns `true` when the current session is a Remote Desktop session (`SM_REMOTESESSION`).
    pub fn is_rdp_session() -> bool {
        // SAFETY: `GetSystemMetrics` has no preconditions.
        unsafe { GetSystemMetrics(SM_REMOTESESSION) != 0 }
    }

    /// Returns the number of logical CPUs on this host (always >= 1).
    pub fn logical_cpu_count() -> u32 {
        let mut sys_info: SYSTEM_INFO = unsafe { zeroed() };
        // SAFETY: `sys_info` is a valid writable `SYSTEM_INFO`.
        unsafe {
            GetSystemInfo(&raw mut sys_info);
        }
        sys_info.dwNumberOfProcessors.max(1)
    }

    /// Captures per-process `(kernel + user)` 100-ns CPU times using `GetProcessTimes`
    /// with INV-3 creation-time verification on every handle.
    pub fn snapshot_process_cpu_times(entries: &[ProcessSnapshotEntry]) -> Vec<ProcessCpuSample> {
        let mut samples = Vec::with_capacity(entries.len().min(512));

        for entry in entries {
            if entry.identity.pid.as_u32() == 0 || entry.session_id == 0 {
                continue;
            }
            // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` is read-only.
            let raw = unsafe {
                OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION,
                    0,
                    entry.identity.pid.as_u32(),
                )
            };
            if raw.is_null() {
                continue;
            }
            let handle = OwnedHandle(raw);

            let mut ctime: FILETIME = unsafe { zeroed() };
            let mut etime: FILETIME = unsafe { zeroed() };
            let mut ktime: FILETIME = unsafe { zeroed() };
            let mut utime: FILETIME = unsafe { zeroed() };

            // SAFETY: `handle` is valid and all four `FILETIME` pointers are writable.
            let ok = unsafe {
                GetProcessTimes(
                    handle.0,
                    &raw mut ctime,
                    &raw mut etime,
                    &raw mut ktime,
                    &raw mut utime,
                )
            };
            if ok == 0 {
                continue;
            }

            // INV-3: Verify creation time matches before trusting CPU counters.
            if filetime_to_u64(ctime) != entry.identity.ctime.as_u64() {
                continue;
            }

            let mut io_counters: IO_COUNTERS = unsafe { zeroed() };
            // SAFETY: `handle` is valid and `io_counters` is a writable `IO_COUNTERS`.
            let io_ops_total =
                if unsafe { GetProcessIoCounters(handle.0, &raw mut io_counters) } != 0 {
                    io_counters
                        .ReadOperationCount
                        .saturating_add(io_counters.WriteOperationCount)
                        .saturating_add(io_counters.OtherOperationCount)
                } else {
                    0
                };

            let total_100ns = filetime_to_u64(ktime).saturating_add(filetime_to_u64(utime));
            samples.push(ProcessCpuSample {
                identity: entry.identity,
                cpu_time_100ns: total_100ns,
                io_ops_total,
            });
            let _ = ptr::NonNull::new(raw);
        }

        samples
    }
}

#[cfg(windows)]
pub use win::{
    is_rdp_session, logical_cpu_count, query_system_cpu_counters, query_user_idle_ms,
    snapshot_process_cpu_times,
};
