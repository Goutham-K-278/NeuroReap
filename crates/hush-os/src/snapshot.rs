//! Win32 process snapshot, visible top-level window enumeration, stand-down query, and
//! lazy structural inspection (F19: cheap snapshot checks first, handle last).

#[cfg(windows)]
mod win {
    use core::mem::{size_of, zeroed};
    use std::collections::BTreeSet;

    use hush_core::os_api::{OsApi, OsError};
    use hush_core::policy::{ProcessStructuralInfo, StructuralFlags, SystemStandDown};
    use hush_core::process_tree::ProcessSnapshotEntry;
    use hush_core::types::{CreationTime, Pid, ProcessIdentity};
    use windows_sys::core::BOOL;
    use windows_sys::Win32::Foundation::{
        GetLastError, FILETIME, HWND, INVALID_HANDLE_VALUE, LPARAM,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcessId, GetProcessTimes, IsImmersiveProcess, OpenProcess,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows_sys::Win32::UI::Shell::{
        SHQueryUserNotificationState, QUNS_BUSY, QUNS_PRESENTATION_MODE,
        QUNS_RUNNING_D3D_FULL_SCREEN,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindow, GetWindowThreadProcessId, IsWindowVisible, GW_OWNER,
    };

    use crate::handle::OwnedHandle;
    use crate::process::Win32OsApi;

    /// Returns the Windows Terminal Services session ID for `pid`, or `None` on failure.
    pub fn current_session_id() -> u32 {
        // SAFETY: `GetCurrentProcessId` has no preconditions.
        let pid = unsafe { GetCurrentProcessId() };
        session_id_for_pid(pid).unwrap_or(0)
    }

    fn session_id_for_pid(pid: u32) -> Option<u32> {
        let mut session_id: u32 = 0;
        // SAFETY: `session_id` is a valid writable `u32` out-pointer.
        let ok = unsafe { ProcessIdToSessionId(pid, &raw mut session_id) };
        if ok != 0 {
            Some(session_id)
        } else {
            None
        }
    }

    /// Queries `SHQueryUserNotificationState` for fullscreen, D3D exclusive, or presentation mode (§5.2 Step 1).
    pub fn query_system_stand_down(paused: bool) -> SystemStandDown {
        let mut state: i32 = 0;
        // SAFETY: `state` is a valid out-pointer for `QUERY_USER_NOTIFICATION_STATE`.
        let hr = unsafe { SHQueryUserNotificationState(&raw mut state) };
        if hr != 0 {
            return SystemStandDown {
                fullscreen_or_d3d: false,
                presentation_mode: false,
                paused,
            };
        }
        SystemStandDown {
            fullscreen_or_d3d: state == QUNS_BUSY || state == QUNS_RUNNING_D3D_FULL_SCREEN,
            presentation_mode: state == QUNS_PRESENTATION_MODE,
            paused,
        }
    }

    /// Enumerates PIDs that currently own at least one visible top-level desktop window.
    fn enumerate_visible_window_pids() -> BTreeSet<Pid> {
        unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
            // SAFETY: `lparam` is a valid pointer to our stack `BTreeSet<Pid>` for the duration of `EnumWindows`.
            let set = unsafe { &mut *(lparam as *mut BTreeSet<Pid>) };
            // SAFETY: `hwnd` is supplied by Win32 `EnumWindows`.
            let visible = unsafe { IsWindowVisible(hwnd) } != 0;
            if visible {
                // Only count unowned top-level windows (GW_OWNER == null) as root app windows.
                // SAFETY: `hwnd` is a valid window handle.
                let owner = unsafe { GetWindow(hwnd, GW_OWNER) };
                if owner.is_null() {
                    let mut pid: u32 = 0;
                    // SAFETY: `pid` is a valid writable out-pointer.
                    unsafe {
                        let _ = GetWindowThreadProcessId(hwnd, &raw mut pid);
                    }
                    if pid != 0 {
                        set.insert(Pid(pid));
                    }
                }
            }
            1
        }

        let mut pids = BTreeSet::new();
        let ptr = (&raw mut pids) as isize;
        // SAFETY: `enum_proc` matches `WNDENUMPROC` and `ptr` remains valid until `EnumWindows` returns.
        unsafe {
            let _ = EnumWindows(Some(enum_proc), ptr);
        }
        pids
    }

    /// Takes a snapshot of running processes via `CreateToolhelp32Snapshot` without opening
    /// handles to deny-listed or foreign-session processes (F19).
    pub fn take_process_snapshot() -> Result<Vec<ProcessSnapshotEntry>, OsError> {
        let my_session = current_session_id();
        let visible_pids = enumerate_visible_window_pids();

        // SAFETY: `CreateToolhelp32Snapshot` takes integer flags and returns a snapshot handle.
        let raw_snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if raw_snap == INVALID_HANDLE_VALUE || raw_snap.is_null() {
            // SAFETY: Read error code immediately.
            let err = unsafe { GetLastError() };
            return Err(OsError::System {
                code: err,
                context: "CreateToolhelp32Snapshot",
            });
        }
        let Some(snap) = OwnedHandle::from_raw(raw_snap) else {
            return Err(OsError::InvalidState(String::from(
                "null snapshot handle from CreateToolhelp32Snapshot",
            )));
        };

        // SAFETY: `PROCESSENTRY32W` is a plain C struct; `dwSize` is set before use.
        let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
        entry.dwSize = u32::try_from(size_of::<PROCESSENTRY32W>()).unwrap_or(0);

        let mut results = Vec::new();
        // SAFETY: `snap` is valid and `entry.dwSize` is initialized.
        let mut ok = unsafe { Process32FirstW(snap.as_raw(), &raw mut entry) };
        while ok != 0 {
            let pid_raw = entry.th32ProcessID;
            if pid_raw > 4 {
                let nul_pos = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let image_name =
                    String::from_utf16_lossy(&entry.szExeFile[..nul_pos]).to_ascii_lowercase();
                let session_id = session_id_for_pid(pid_raw).unwrap_or(0);
                let same_session = session_id != 0 && session_id == my_session;

                // Only read creation time for same-session, non-deny-listed processes (F19).
                let ctime = if same_session && !hush_core::policy::is_builtin_denied(&image_name) {
                    query_creation_time(pid_raw).unwrap_or(CreationTime(0))
                } else {
                    CreationTime(0)
                };

                results.push(ProcessSnapshotEntry {
                    identity: ProcessIdentity {
                        pid: Pid(pid_raw),
                        ctime,
                    },
                    ppid: Pid(entry.th32ParentProcessID),
                    session_id,
                    image_name,
                    has_visible_top_level_window: visible_pids.contains(&Pid(pid_raw)),
                    is_same_user: same_session,
                    job_id: None,
                    owner_window_pid: None,
                });
            }
            // SAFETY: `snap` and `entry` remain valid for the duration of the loop.
            ok = unsafe { Process32NextW(snap.as_raw(), &raw mut entry) };
        }

        Ok(results)
    }

    fn query_creation_time(pid: u32) -> Option<CreationTime> {
        // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` is read-only.
        let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        let handle = OwnedHandle::from_raw(raw)?;
        let mut c: FILETIME = unsafe { zeroed() };
        let mut e: FILETIME = unsafe { zeroed() };
        let mut k: FILETIME = unsafe { zeroed() };
        let mut u: FILETIME = unsafe { zeroed() };
        // SAFETY: `handle` is valid and all four `FILETIME` out-pointers are valid.
        let ok = unsafe {
            GetProcessTimes(
                handle.as_raw(),
                &raw mut c,
                &raw mut e,
                &raw mut k,
                &raw mut u,
            )
        };
        if ok == 0 {
            return None;
        }
        Some(CreationTime(
            (u64::from(c.dwHighDateTime) << 32) | u64::from(c.dwLowDateTime),
        ))
    }

    /// Performs Step 5 + Step 6 lazy structural inspection ONLY AFTER Steps 1 to 4 pass (F19).
    pub fn inspect_process_structural(
        os: &Win32OsApi,
        identity: ProcessIdentity,
    ) -> Result<ProcessStructuralInfo, OsError> {
        let attributes = os.capture_attributes(identity)?;

        // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` is read-only.
        let raw =
            unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, identity.pid.as_u32()) };
        let Some(handle) = OwnedHandle::from_raw(raw) else {
            return Err(OsError::AccessDenied);
        };
        // SAFETY: `handle` is a valid process handle.
        let is_immersive_uwp = unsafe { IsImmersiveProcess(handle.as_raw()) } != 0;

        let flags = if is_immersive_uwp {
            StructuralFlags::IMMERSIVE_UWP
        } else {
            StructuralFlags::NONE
        };
        Ok(ProcessStructuralInfo { flags, attributes })
    }
}

#[cfg(windows)]
pub use win::{
    current_session_id, inspect_process_structural, query_system_stand_down, take_process_snapshot,
};
