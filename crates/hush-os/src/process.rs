//! Win32 process inspection, attribute capture/set, identity verification, and memory measurement.
//!
//! Every actuator call re-verifies `creation_time` on the open handle before writing (INV-3),
//! preventing PID reuse from ever modifying the wrong process.

#[cfg(windows)]
mod win {
    use core::ffi::c_void;
    use core::mem::{size_of, zeroed};

    use hush_core::os_api::{OsApi, OsError};
    use hush_core::types::{
        CreationTime, IoPriority, MemoryPriority, MemoryStats, Pid, PriorityClass,
        ProcessAttributes, ProcessIdentity, QosState, POWER_THROTTLING_CURRENT_VERSION,
        POWER_THROTTLING_EXECUTION_SPEED,
    };
    use windows_sys::Win32::Foundation::{
        GetLastError, ERROR_ACCESS_DENIED, FILETIME, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress};
    use windows_sys::Win32::System::ProcessStatus::{
        GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS_EX, PROCESS_MEMORY_COUNTERS_EX2,
    };
    use windows_sys::Win32::System::SystemInformation::GetTickCount64;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentProcessId, GetPriorityClass, GetProcessInformation,
        GetProcessTimes, OpenProcess, ProcessMemoryPriority, ProcessPowerThrottling,
        QueryFullProcessImageNameW, SetPriorityClass, SetProcessInformation,
        SetProcessWorkingSetSize, WaitForSingleObject, INFINITE, MEMORY_PRIORITY_INFORMATION,
        PROCESS_NAME_WIN32, PROCESS_POWER_THROTTLING_STATE, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SET_INFORMATION,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetForegroundWindow, GetWindowThreadProcessId,
    };

    use crate::handle::OwnedHandle;

    /// Production Win32 implementation of `hush_core::os_api::OsApi`.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct Win32OsApi;

    impl Win32OsApi {
        /// Opens a process with `access` rights and maps common Win32 errors cleanly.
        fn open_process(pid: Pid, access: u32) -> Result<OwnedHandle, OsError> {
            // SAFETY: `OpenProcess` takes integer flags and a PID; returns null on failure.
            let raw = unsafe { OpenProcess(access, 0, pid.as_u32()) };
            if let Some(handle) = OwnedHandle::from_raw(raw) {
                return Ok(handle);
            }
            // SAFETY: Read error code immediately after failed `OpenProcess`.
            let err = unsafe { GetLastError() };
            Err(map_process_error(err, "OpenProcess"))
        }

        /// Reads the 64-bit `FILETIME` creation timestamp from an already-open process handle.
        fn creation_time_for_handle(handle: &OwnedHandle) -> Result<CreationTime, OsError> {
            let mut creation: FILETIME = unsafe { zeroed() };
            let mut exit: FILETIME = unsafe { zeroed() };
            let mut kernel: FILETIME = unsafe { zeroed() };
            let mut user: FILETIME = unsafe { zeroed() };

            // SAFETY: `handle` is valid and all four `FILETIME` out-pointers are valid writable stack structs.
            let ok = unsafe {
                GetProcessTimes(
                    handle.as_raw(),
                    &raw mut creation,
                    &raw mut exit,
                    &raw mut kernel,
                    &raw mut user,
                )
            };
            if ok == 0 {
                // SAFETY: Read error code immediately.
                let err = unsafe { GetLastError() };
                return Err(map_process_error(err, "GetProcessTimes"));
            }

            let ctime =
                (u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime);
            Ok(CreationTime(ctime))
        }

        /// Opens a process and verifies its creation time matches `identity` before returning the handle (INV-3).
        fn open_verified(identity: ProcessIdentity, access: u32) -> Result<OwnedHandle, OsError> {
            let handle = Self::open_process(identity.pid, access)?;
            let actual_ctime = Self::creation_time_for_handle(&handle)?;
            if actual_ctime != identity.ctime {
                return Err(OsError::ProcessExited);
            }
            Ok(handle)
        }

        fn read_io_priority_for_handle(handle: &OwnedHandle) -> IoPriority {
            type NtQueryFn =
                unsafe extern "system" fn(*mut c_void, u32, *mut c_void, u32, *mut u32) -> i32;
            const PROCESS_IO_PRIORITY: u32 = 33;

            // SAFETY: Static null-terminated ASCII module/export names in `ntdll.dll`.
            let ntdll = unsafe { GetModuleHandleA(c"ntdll.dll".as_ptr().cast::<u8>()) };
            if ntdll.is_null() {
                return IoPriority::Normal;
            }
            // SAFETY: `ntdll` is a loaded system module handle.
            let Some(proc_ptr) = (unsafe {
                GetProcAddress(ntdll, c"NtQueryInformationProcess".as_ptr().cast::<u8>())
            }) else {
                return IoPriority::Normal;
            };
            // SAFETY: Signature matches `NtQueryInformationProcess` in `ntdll.dll`.
            let query_fn: NtQueryFn = unsafe { core::mem::transmute(proc_ptr) };
            let mut io_prio: u32 = IoPriority::Normal.to_raw();
            let mut ret_len: u32 = 0;
            // SAFETY: `handle` is valid with `PROCESS_QUERY_LIMITED_INFORMATION` and out-buf is `u32`.
            let status = unsafe {
                query_fn(
                    handle.as_raw(),
                    PROCESS_IO_PRIORITY,
                    (&raw mut io_prio).cast::<c_void>(),
                    u32::try_from(size_of::<u32>()).unwrap_or(4),
                    &raw mut ret_len,
                )
            };
            if status >= 0 {
                IoPriority::from_raw(io_prio).unwrap_or(IoPriority::Normal)
            } else {
                IoPriority::Normal
            }
        }

        fn write_io_priority_for_handle(
            handle: &OwnedHandle,
            io_priority: IoPriority,
        ) -> Result<(), OsError> {
            type NtSetFn = unsafe extern "system" fn(*mut c_void, u32, *const c_void, u32) -> i32;
            const PROCESS_IO_PRIORITY: u32 = 33;

            // SAFETY: Static null-terminated ASCII module/export names in `ntdll.dll`.
            let ntdll = unsafe { GetModuleHandleA(c"ntdll.dll".as_ptr().cast::<u8>()) };
            if ntdll.is_null() {
                return Err(OsError::Unsupported("ntdll.dll unavailable"));
            }
            // SAFETY: `ntdll` is a loaded system module handle.
            let Some(proc_ptr) = (unsafe {
                GetProcAddress(ntdll, c"NtSetInformationProcess".as_ptr().cast::<u8>())
            }) else {
                return Err(OsError::Unsupported("NtSetInformationProcess unavailable"));
            };
            // SAFETY: Signature matches `NtSetInformationProcess` in `ntdll.dll`.
            let set_fn: NtSetFn = unsafe { core::mem::transmute(proc_ptr) };
            let raw = io_priority.to_raw();
            // SAFETY: `handle` is verified and `raw` is a closed-set `IO_PRIORITY_HINT` `u32`.
            let status = unsafe {
                set_fn(
                    handle.as_raw(),
                    PROCESS_IO_PRIORITY,
                    (&raw const raw).cast::<c_void>(),
                    u32::try_from(size_of::<u32>()).unwrap_or(4),
                )
            };
            if status >= 0 {
                Ok(())
            } else if status == -1_073_741_790 {
                // STATUS_ACCESS_DENIED (0xC000_0022)
                Err(OsError::AccessDenied)
            } else {
                Err(OsError::Unsupported("ProcessIoPriority rejected by kernel"))
            }
        }

        fn read_qos_for_handle(handle: &OwnedHandle) -> Result<QosState, OsError> {
            let mut pt = PROCESS_POWER_THROTTLING_STATE {
                Version: POWER_THROTTLING_CURRENT_VERSION,
                ControlMask: 0,
                StateMask: 0,
            };
            let size = u32::try_from(size_of::<PROCESS_POWER_THROTTLING_STATE>()).unwrap_or(0);
            // SAFETY: `pt` is properly initialized with `Version = 1` and valid size.
            let ok = unsafe {
                GetProcessInformation(
                    handle.as_raw(),
                    ProcessPowerThrottling,
                    (&raw mut pt).cast::<c_void>(),
                    size,
                )
            };
            if ok == 0 {
                // SAFETY: Read error code immediately.
                let err = unsafe { GetLastError() };
                return Err(map_process_error(
                    err,
                    "GetProcessInformation(PowerThrottling)",
                ));
            }
            Ok(QosState {
                control_mask: pt.ControlMask,
                state_mask: pt.StateMask,
            })
        }

        fn write_qos_for_handle(handle: &OwnedHandle, qos: QosState) -> Result<(), OsError> {
            let normalized = qos.normalized_execution_speed();
            let mut pt = PROCESS_POWER_THROTTLING_STATE {
                Version: POWER_THROTTLING_CURRENT_VERSION,
                ControlMask: normalized.control_mask,
                StateMask: normalized.state_mask,
            };
            let size = u32::try_from(size_of::<PROCESS_POWER_THROTTLING_STATE>()).unwrap_or(0);
            // SAFETY: `pt` is a valid `PROCESS_POWER_THROTTLING_STATE` with exact byte size.
            let ok = unsafe {
                SetProcessInformation(
                    handle.as_raw(),
                    ProcessPowerThrottling,
                    (&raw mut pt).cast::<c_void>(),
                    size,
                )
            };
            if ok == 0 {
                // SAFETY: Read error code immediately.
                let err = unsafe { GetLastError() };
                return Err(map_process_error(
                    err,
                    "SetProcessInformation(PowerThrottling)",
                ));
            }
            Ok(())
        }
    }

    impl OsApi for Win32OsApi {
        fn current_pid(&self) -> Pid {
            // SAFETY: `GetCurrentProcessId` has no preconditions.
            Pid(unsafe { GetCurrentProcessId() })
        }

        fn monotonic_ms(&self) -> u64 {
            // SAFETY: `GetTickCount64` returns monotonic ms since boot without wrapping.
            unsafe { GetTickCount64() }
        }

        fn current_memory_stats(&self) -> Result<MemoryStats, OsError> {
            // SAFETY: `GetCurrentProcess` returns a pseudo-handle that does not need closing.
            let self_handle = unsafe { GetCurrentProcess() };

            // Preferred path (Windows 10 22H2+ / Windows 11): `PROCESS_MEMORY_COUNTERS_EX2`
            // directly reports exact `PrivateUsage` and `PrivateWorkingSetSize` without loading pdh.dll.
            let mut counters_ex2: PROCESS_MEMORY_COUNTERS_EX2 = unsafe { zeroed() };
            let cb_ex2 = u32::try_from(size_of::<PROCESS_MEMORY_COUNTERS_EX2>()).unwrap_or(0);
            counters_ex2.cb = cb_ex2;

            // SAFETY: `counters_ex2` is zeroed with `cb` set to exact struct size.
            let ok_ex2 = unsafe {
                GetProcessMemoryInfo(self_handle, (&raw mut counters_ex2).cast(), cb_ex2)
            };
            if ok_ex2 != 0 {
                return Ok(MemoryStats {
                    private_bytes: counters_ex2.PrivateUsage as u64,
                    private_working_set_bytes: counters_ex2.PrivateWorkingSetSize as u64,
                });
            }

            // Fallback path for legacy builds that do not recognize `PROCESS_MEMORY_COUNTERS_EX2`.
            let mut counters_ex: PROCESS_MEMORY_COUNTERS_EX = unsafe { zeroed() };
            let cb_ex = u32::try_from(size_of::<PROCESS_MEMORY_COUNTERS_EX>()).unwrap_or(0);
            counters_ex.cb = cb_ex;

            // SAFETY: `counters_ex` is zeroed with `cb` set to exact struct size.
            let ok_ex =
                unsafe { GetProcessMemoryInfo(self_handle, (&raw mut counters_ex).cast(), cb_ex) };
            if ok_ex == 0 {
                // SAFETY: Read error code immediately.
                let err = unsafe { GetLastError() };
                return Err(OsError::System {
                    code: err,
                    context: "GetProcessMemoryInfo",
                });
            }

            Ok(MemoryStats {
                private_bytes: counters_ex.PrivateUsage as u64,
                private_working_set_bytes: counters_ex.WorkingSetSize as u64,
            })
        }

        fn trim_own_working_set_once(&self) -> Result<(), OsError> {
            // SAFETY: `SetProcessWorkingSetSize(GetCurrentProcess(), -1, -1)` is the documented
            // one-time post-init working-set trim (§4.6).
            let ok =
                unsafe { SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX) };
            if ok == 0 {
                // SAFETY: Read error code immediately.
                let err = unsafe { GetLastError() };
                return Err(OsError::System {
                    code: err,
                    context: "SetProcessWorkingSetSize",
                });
            }
            Ok(())
        }

        fn foreground_pid(&self) -> Option<Pid> {
            // SAFETY: `GetForegroundWindow` returns null when no window is in the foreground
            // (e.g., secure desktop / lock screen).
            let hwnd = unsafe { GetForegroundWindow() };
            if hwnd.is_null() {
                return None;
            }
            let mut pid: u32 = 0;
            // SAFETY: `hwnd` is non-null and `pid` is a valid out-pointer.
            unsafe {
                let _ = GetWindowThreadProcessId(hwnd, &raw mut pid);
            }
            if pid == 0 {
                None
            } else {
                Some(Pid(pid))
            }
        }

        fn process_identity(&self, pid: Pid) -> Result<ProcessIdentity, OsError> {
            let handle = Self::open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
            let ctime = Self::creation_time_for_handle(&handle)?;
            Ok(ProcessIdentity { pid, ctime })
        }

        fn process_image_name(&self, pid: Pid) -> Result<String, OsError> {
            let handle = Self::open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
            let mut buf = [0u16; 512];
            let mut len = u32::try_from(buf.len()).unwrap_or(512);

            // SAFETY: `buf` has length `len` and `QueryFullProcessImageNameW` NUL-terminates within `len`.
            let ok = unsafe {
                QueryFullProcessImageNameW(
                    handle.as_raw(),
                    PROCESS_NAME_WIN32,
                    buf.as_mut_ptr(),
                    &raw mut len,
                )
            };
            if ok == 0 {
                // SAFETY: Read error code immediately.
                let err = unsafe { GetLastError() };
                return Err(map_process_error(err, "QueryFullProcessImageNameW"));
            }

            let full = String::from_utf16_lossy(&buf[..len as usize]);
            let basename = full
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(&full)
                .to_ascii_lowercase();
            Ok(basename)
        }

        fn capture_attributes(
            &self,
            identity: ProcessIdentity,
        ) -> Result<ProcessAttributes, OsError> {
            let handle = Self::open_verified(identity, PROCESS_QUERY_LIMITED_INFORMATION)?;

            // SAFETY: `handle` is valid with `PROCESS_QUERY_LIMITED_INFORMATION`.
            let raw_prio = unsafe { GetPriorityClass(handle.as_raw()) };
            if raw_prio == 0 {
                // SAFETY: Read error code immediately.
                let err = unsafe { GetLastError() };
                return Err(map_process_error(err, "GetPriorityClass"));
            }
            let priority = PriorityClass::from_raw(raw_prio).ok_or_else(|| {
                OsError::InvalidState(format!("unexpected Win32 priority class: 0x{raw_prio:x}"))
            })?;

            let qos = Self::read_qos_for_handle(&handle)?;

            let mut mem_info = MEMORY_PRIORITY_INFORMATION { MemoryPriority: 0 };
            let mem_size = u32::try_from(size_of::<MEMORY_PRIORITY_INFORMATION>()).unwrap_or(0);
            // SAFETY: `mem_info` is a valid out-struct with exact byte size.
            let ok = unsafe {
                GetProcessInformation(
                    handle.as_raw(),
                    ProcessMemoryPriority,
                    (&raw mut mem_info).cast::<c_void>(),
                    mem_size,
                )
            };
            if ok == 0 {
                // SAFETY: Read error code immediately.
                let err = unsafe { GetLastError() };
                return Err(map_process_error(
                    err,
                    "GetProcessInformation(MemoryPriority)",
                ));
            }
            let memory_priority =
                MemoryPriority::from_raw(mem_info.MemoryPriority).ok_or_else(|| {
                    OsError::InvalidState(format!(
                        "unexpected Win32 memory priority: {}",
                        mem_info.MemoryPriority
                    ))
                })?;

            let io_priority = Self::read_io_priority_for_handle(&handle);
            Ok(ProcessAttributes {
                priority,
                qos,
                memory_priority,
                io_priority,
            })
        }

        fn set_qos(&self, identity: ProcessIdentity, qos: QosState) -> Result<(), OsError> {
            let handle = Self::open_verified(
                identity,
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_INFORMATION,
            )?;
            Self::write_qos_for_handle(&handle, qos)
        }

        fn set_memory_priority(
            &self,
            identity: ProcessIdentity,
            memory_priority: MemoryPriority,
        ) -> Result<(), OsError> {
            let handle = Self::open_verified(
                identity,
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_INFORMATION,
            )?;
            let mut mem_info = MEMORY_PRIORITY_INFORMATION {
                MemoryPriority: memory_priority.to_raw(),
            };
            let mem_size = u32::try_from(size_of::<MEMORY_PRIORITY_INFORMATION>()).unwrap_or(0);
            // SAFETY: `mem_info` is initialized with a closed-set memory priority and exact size.
            let ok = unsafe {
                SetProcessInformation(
                    handle.as_raw(),
                    ProcessMemoryPriority,
                    (&raw mut mem_info).cast::<c_void>(),
                    mem_size,
                )
            };
            if ok == 0 {
                // SAFETY: Read error code immediately.
                let err = unsafe { GetLastError() };
                return Err(map_process_error(
                    err,
                    "SetProcessInformation(MemoryPriority)",
                ));
            }
            Ok(())
        }

        fn set_priority_class(
            &self,
            identity: ProcessIdentity,
            priority: PriorityClass,
        ) -> Result<(), OsError> {
            let handle = Self::open_verified(
                identity,
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_INFORMATION,
            )?;
            // SAFETY: `handle` is verified and `priority.to_raw()` is a closed-set Win32 constant.
            let ok = unsafe { SetPriorityClass(handle.as_raw(), priority.to_raw()) };
            if ok == 0 {
                // SAFETY: Read error code immediately.
                let err = unsafe { GetLastError() };
                return Err(map_process_error(err, "SetPriorityClass"));
            }
            Ok(())
        }

        fn set_io_priority(
            &self,
            identity: ProcessIdentity,
            io_priority: IoPriority,
        ) -> Result<(), OsError> {
            let handle = Self::open_verified(
                identity,
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_INFORMATION,
            )?;
            Self::write_io_priority_for_handle(&handle, io_priority)
        }

        fn self_test_own_qos_roundtrip(&self) -> Result<(), OsError> {
            let self_pid = self.current_pid();
            let identity = self.process_identity(self_pid)?;
            let handle = Self::open_verified(
                identity,
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_INFORMATION,
            )?;

            let original = Self::read_qos_for_handle(&handle)?;
            Self::write_qos_for_handle(&handle, QosState::ECO_QOS)?;
            let applied = Self::read_qos_for_handle(&handle);
            // Always restore the original QoS state even if read-back failed.
            let restore_res = Self::write_qos_for_handle(&handle, original);

            let applied_state = applied?;
            restore_res?;

            let applied_exec = applied_state.normalized_execution_speed();
            if applied_exec.control_mask != POWER_THROTTLING_EXECUTION_SPEED
                || applied_exec.state_mask != POWER_THROTTLING_EXECUTION_SPEED
            {
                return Err(OsError::InvalidState(String::from(
                    "self-test EcoQoS write did not read back EXECUTION_SPEED",
                )));
            }
            Ok(())
        }
    }

    /// Blocks until `pid` terminates using `OpenProcess(SYNCHRONIZE)` + `WaitForSingleObject(INFINITE)`.
    ///
    /// Returns `Ok(())` immediately if the process has already exited.
    pub fn wait_for_process_exit(pid: Pid) -> Result<(), OsError> {
        let _ = wait_for_process_exit_timeout(pid, INFINITE)?;
        Ok(())
    }

    /// Waits up to `timeout_ms` for `pid` to terminate.
    ///
    /// Returns `Ok(true)` if the process exited (or had already exited),
    /// `Ok(false)` on timeout.
    pub fn wait_for_process_exit_timeout(pid: Pid, timeout_ms: u32) -> Result<bool, OsError> {
        const SYNCHRONIZE: u32 = 0x0010_0000;
        const WAIT_TIMEOUT: u32 = 258;
        let handle = match Win32OsApi::open_process(pid, SYNCHRONIZE) {
            Ok(h) => h,
            Err(OsError::ProcessExited) => return Ok(true),
            Err(err) => return Err(err),
        };
        // SAFETY: `handle` is a valid process handle opened with `SYNCHRONIZE`.
        let wait_res = unsafe { WaitForSingleObject(handle.as_raw(), timeout_ms) };
        if wait_res == WAIT_OBJECT_0 {
            Ok(true)
        } else if wait_res == WAIT_TIMEOUT {
            Ok(false)
        } else {
            // SAFETY: Read error code immediately.
            let err = unsafe { GetLastError() };
            Err(OsError::System {
                code: err,
                context: "WaitForSingleObject(process)",
            })
        }
    }

    /// Spawns a detached sibling role of the current `hush.exe` binary without a console window.
    pub fn spawn_self_role(args: &[&str]) -> Result<Pid, OsError> {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let exe = std::env::current_exe()
            .map_err(|err| OsError::InvalidState(format!("current_exe failed: {err}")))?;
        let child = std::process::Command::new(exe)
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|err| OsError::InvalidState(format!("spawn_self_role failed: {err}")))?;
        Ok(Pid(child.id()))
    }

    fn map_process_error(code: u32, context: &'static str) -> OsError {
        // ERROR_INVALID_PARAMETER (87) is returned by OpenProcess when a PID no longer exists.
        const ERROR_INVALID_PARAMETER: u32 = 87;
        match code {
            ERROR_ACCESS_DENIED => OsError::AccessDenied,
            ERROR_INVALID_PARAMETER => OsError::ProcessExited,
            other => OsError::System {
                code: other,
                context,
            },
        }
    }
}

#[cfg(windows)]
pub use win::{spawn_self_role, wait_for_process_exit, wait_for_process_exit_timeout, Win32OsApi};
