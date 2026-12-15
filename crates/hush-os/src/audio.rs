//! Out-of-process WASAPI audio probe (`hush probe-audio`, §4.4, INV-10).
//!
//! Isolates COM (`ole32` / `mmdevapi`) inside a short-lived child process so the
//! resident `hush run` agent never loads COM DLLs into its working set.
//! Parent invocations enforce a strict 250 ms kill timeout; any timeout or error
//! counts as "all processes audible" (`AudioProbeError::TimedOut` / `Failed`).

#[cfg(windows)]
mod win {
    use core::ffi::c_void;
    use core::ptr;
    use std::collections::BTreeSet;
    use std::io::Read;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use hush_core::governor::{AudioProbe, AudioProbeError};
    use hush_core::os_api::OsError;
    use hush_core::types::Pid;
    use windows_sys::core::{GUID, HRESULT};
    use windows_sys::Win32::System::Com::{
        CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_ALL, COINIT_MULTITHREADED,
    };

    const PROBE_TIMEOUT: Duration = Duration::from_millis(250);
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    /// Out-of-process audio probe spawning `hush.exe probe-audio` with a 250 ms hard kill timeout.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct Win32AudioProbe;

    impl AudioProbe for Win32AudioProbe {
        fn probe_audible_pids(&self) -> Result<BTreeSet<Pid>, AudioProbeError> {
            let exe = std::env::current_exe().map_err(|_| AudioProbeError::Failed)?;
            let mut child = Command::new(exe)
                .arg("probe-audio")
                .creation_flags(CREATE_NO_WINDOW)
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .map_err(|_| AudioProbeError::Failed)?;

            let deadline = Instant::now() + PROBE_TIMEOUT;
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        if !status.success() {
                            return Err(AudioProbeError::Failed);
                        }
                        let mut out = String::new();
                        if let Some(mut stdout) = child.stdout.take() {
                            let _ = stdout.read_to_string(&mut out);
                        }
                        let mut pids = BTreeSet::new();
                        for line in out.lines() {
                            if let Ok(raw) = line.trim().parse::<u32>() {
                                if raw != 0 {
                                    pids.insert(Pid(raw));
                                }
                            }
                        }
                        return Ok(pids);
                    }
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            let _ = child.kill();
                            let _ = child.wait();
                            return Err(AudioProbeError::TimedOut);
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(AudioProbeError::Failed);
                    }
                }
            }
        }
    }

    // Standard Windows WASAPI COM GUIDs (verified against Windows SDK `mmdeviceapi.h` / `audiopolicy.h`).
    static CLSID_MM_DEVICE_ENUMERATOR: GUID =
        GUID::from_u128(0xbcde_0395_e52f_467c_8e3d_c457_9291_692e);
    static IID_IMM_DEVICE_ENUMERATOR: GUID =
        GUID::from_u128(0xa956_64d2_9614_4f35_a746_de8d_b636_17e6);
    static IID_IAUDIO_SESSION_MANAGER2: GUID =
        GUID::from_u128(0x77aa_99a0_1bd6_484f_8bc7_2c65_4c9a_9b6f);
    static IID_IAUDIO_SESSION_CONTROL2: GUID =
        GUID::from_u128(0xbfb7_ff88_7239_4fc9_8fa2_07c9_50be_9c6d);

    const E_RENDER: u32 = 0;
    const E_CONSOLE: u32 = 0;
    const E_COMMUNICATIONS: u32 = 2;
    const AUDIO_SESSION_STATE_ACTIVE: i32 = 1;

    #[repr(C)]
    struct IUnknownVtbl {
        query_interface:
            unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
        add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        release: unsafe extern "system" fn(*mut c_void) -> u32,
    }

    #[repr(C)]
    struct IMMDeviceEnumeratorVtbl {
        base: IUnknownVtbl,
        enum_audio_endpoints: *const c_void,
        get_default_audio_endpoint:
            unsafe extern "system" fn(*mut c_void, u32, u32, *mut *mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct IMMDeviceVtbl {
        base: IUnknownVtbl,
        activate: unsafe extern "system" fn(
            *mut c_void,
            *const GUID,
            u32,
            *const c_void,
            *mut *mut c_void,
        ) -> HRESULT,
    }

    #[repr(C)]
    struct IAudioSessionManager2Vtbl {
        base: IUnknownVtbl,
        get_audio_session_control: *const c_void,
        get_simple_audio_volume: *const c_void,
        get_session_enumerator: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct IAudioSessionEnumeratorVtbl {
        base: IUnknownVtbl,
        get_count: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT,
        get_session: unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> HRESULT,
    }

    #[repr(C)]
    struct IAudioSessionControl2Vtbl {
        base: IUnknownVtbl,
        get_state: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT,
        get_display_name: *const c_void,
        set_display_name: *const c_void,
        get_icon_path: *const c_void,
        set_icon_path: *const c_void,
        get_grouping_param: *const c_void,
        set_grouping_param: *const c_void,
        register_audio_session_notification: *const c_void,
        unregister_audio_session_notification: *const c_void,
        get_session_identifier: *const c_void,
        get_session_instance_identifier: *const c_void,
        get_process_id: unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT,
    }

    struct ComPtr(*mut c_void);

    impl Drop for ComPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Every `ComPtr` holds a valid COM object whose first field is its vtable pointer.
                unsafe {
                    let vtbl = *(self.0.cast::<*const IUnknownVtbl>());
                    ((*vtbl).release)(self.0);
                }
            }
        }
    }

    struct ComInitGuard;
    impl Drop for ComInitGuard {
        fn drop(&mut self) {
            // SAFETY: Paired with successful `CoInitializeEx` in `probe_active_audio_pids_com`.
            unsafe {
                CoUninitialize();
            }
        }
    }

    /// Queries Windows WASAPI audio sessions on the default console and communications render
    /// endpoints, returning every PID with an active (`AudioSessionStateActive`) session.
    pub fn probe_active_audio_pids_com() -> Result<BTreeSet<Pid>, OsError> {
        // SAFETY: `CoInitializeEx(null, COINIT_MULTITHREADED)` initializes MTA COM for this thread.
        let hr = unsafe {
            CoInitializeEx(
                ptr::null(),
                u32::from_ne_bytes(COINIT_MULTITHREADED.to_ne_bytes()),
            )
        };
        if hr < 0 {
            return Err(OsError::System {
                code: u32::from_ne_bytes(hr.to_ne_bytes()),
                context: "CoInitializeEx",
            });
        }
        let _com_guard = ComInitGuard;

        let mut enum_raw: *mut c_void = ptr::null_mut();
        // SAFETY: `CLSID_MM_DEVICE_ENUMERATOR` and `IID_IMM_DEVICE_ENUMERATOR` are valid COM IDs.
        let hr_create = unsafe {
            CoCreateInstance(
                &raw const CLSID_MM_DEVICE_ENUMERATOR,
                ptr::null_mut(),
                CLSCTX_ALL,
                &raw const IID_IMM_DEVICE_ENUMERATOR,
                &raw mut enum_raw,
            )
        };
        if hr_create < 0 || enum_raw.is_null() {
            return Err(OsError::System {
                code: u32::from_ne_bytes(hr_create.to_ne_bytes()),
                context: "CoCreateInstance(MMDeviceEnumerator)",
            });
        }
        let enumerator = ComPtr(enum_raw);

        let mut pids = BTreeSet::new();
        for role in [E_CONSOLE, E_COMMUNICATIONS] {
            collect_endpoint_pids(enumerator.0, role, &mut pids);
        }
        Ok(pids)
    }

    fn collect_endpoint_pids(enumerator: *mut c_void, role: u32, out_pids: &mut BTreeSet<Pid>) {
        let mut dev_raw: *mut c_void = ptr::null_mut();
        // SAFETY: `enumerator` is a valid `IMMDeviceEnumerator` COM pointer.
        let hr_dev = unsafe {
            let vtbl = *(enumerator.cast::<*const IMMDeviceEnumeratorVtbl>());
            ((*vtbl).get_default_audio_endpoint)(enumerator, E_RENDER, role, &raw mut dev_raw)
        };
        if hr_dev < 0 || dev_raw.is_null() {
            return;
        }
        let device = ComPtr(dev_raw);

        let mut mgr_raw: *mut c_void = ptr::null_mut();
        // SAFETY: `device` is a valid `IMMDevice` COM pointer.
        let hr_mgr = unsafe {
            let vtbl = *(device.0.cast::<*const IMMDeviceVtbl>());
            ((*vtbl).activate)(
                device.0,
                &raw const IID_IAUDIO_SESSION_MANAGER2,
                CLSCTX_ALL,
                ptr::null(),
                &raw mut mgr_raw,
            )
        };
        if hr_mgr < 0 || mgr_raw.is_null() {
            return;
        }
        let mgr = ComPtr(mgr_raw);

        let mut sess_enum_raw: *mut c_void = ptr::null_mut();
        // SAFETY: `mgr` is a valid `IAudioSessionManager2` COM pointer.
        let hr_se = unsafe {
            let vtbl = *(mgr.0.cast::<*const IAudioSessionManager2Vtbl>());
            ((*vtbl).get_session_enumerator)(mgr.0, &raw mut sess_enum_raw)
        };
        if hr_se < 0 || sess_enum_raw.is_null() {
            return;
        }
        let sess_enum = ComPtr(sess_enum_raw);

        let mut count: i32 = 0;
        // SAFETY: `sess_enum` is a valid `IAudioSessionEnumerator`.
        let hr_cnt = unsafe {
            let vtbl = *(sess_enum.0.cast::<*const IAudioSessionEnumeratorVtbl>());
            ((*vtbl).get_count)(sess_enum.0, &raw mut count)
        };
        if hr_cnt < 0 || count <= 0 {
            return;
        }

        for idx in 0..count {
            let mut ctrl_raw: *mut c_void = ptr::null_mut();
            // SAFETY: `idx` is inside `0..count`.
            let hr_get = unsafe {
                let vtbl = *(sess_enum.0.cast::<*const IAudioSessionEnumeratorVtbl>());
                ((*vtbl).get_session)(sess_enum.0, idx, &raw mut ctrl_raw)
            };
            if hr_get < 0 || ctrl_raw.is_null() {
                continue;
            }
            let ctrl = ComPtr(ctrl_raw);

            let mut session2_raw: *mut c_void = ptr::null_mut();
            // SAFETY: Query `IAudioSessionControl2` on valid `IAudioSessionControl`.
            let hr_qi = unsafe {
                let vtbl = *(ctrl.0.cast::<*const IUnknownVtbl>());
                ((*vtbl).query_interface)(
                    ctrl.0,
                    &raw const IID_IAUDIO_SESSION_CONTROL2,
                    &raw mut session2_raw,
                )
            };
            if hr_qi < 0 || session2_raw.is_null() {
                continue;
            }
            let session2 = ComPtr(session2_raw);

            let mut state: i32 = 0;
            let mut pid: u32 = 0;
            // SAFETY: `session2` is a valid `IAudioSessionControl2`.
            let (hr_state, hr_pid) = unsafe {
                let vtbl = *(session2.0.cast::<*const IAudioSessionControl2Vtbl>());
                (
                    ((*vtbl).get_state)(session2.0, &raw mut state),
                    ((*vtbl).get_process_id)(session2.0, &raw mut pid),
                )
            };
            if hr_state >= 0 && hr_pid >= 0 && state == AUDIO_SESSION_STATE_ACTIVE && pid != 0 {
                out_pids.insert(Pid(pid));
            }
        }
    }
}

#[cfg(windows)]
pub use win::{probe_active_audio_pids_com, Win32AudioProbe};
