//! Hidden top-level message window, tray icon, `SetWinEventHook`, and `SetCoalescableTimer`.
//!
//! Design invariants enforced here:
//! - F9: Hidden **top-level** window (NOT `HWND_MESSAGE`) so it receives `TaskbarCreated`
//!   broadcasts and restores the tray icon after an `explorer.exe` restart.
//! - F36: `SetCoalescableTimer` (`WM_TIMER`) keeps firing even while the user holds open
//!   the tray's modal popup menu (`TrackPopupMenu`).
//! - §4.2: `MsgWaitForMultipleObjectsEx` wakes on both Win32 messages AND the named
//!   `CmdStop` event so `hush stop` exits cleanly without polling.
//! - §4.3: `WM_QUERYENDSESSION` / `WM_ENDSESSION` trigger clean exit with `ExitIntent::EndSession`.

#[cfg(windows)]
mod win {
    use core::cell::RefCell;
    use core::mem::{size_of, zeroed};
    use core::ptr;

    use hush_core::os_api::OsError;
    use hush_core::sampler::SamplerMode;
    use hush_core::types::{ExitIntent, Pid};
    use windows_sys::Win32::Foundation::{
        GetLastError, HINSTANCE, HWND, LPARAM, LRESULT, POINT, WAIT_FAILED, WAIT_OBJECT_0, WPARAM,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Threading::INFINITE;
    use windows_sys::Win32::UI::Accessibility::{SetWinEventHook, UnhookWinEvent, HWINEVENTHOOK};
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
        DispatchMessageW, GetCursorPos, GetWindowThreadProcessId, KillTimer, LoadIconW,
        MsgWaitForMultipleObjectsEx, PeekMessageW, PostMessageW, PostQuitMessage, RegisterClassW,
        RegisterWindowMessageW, SetCoalescableTimer, SetForegroundWindow, TrackPopupMenu,
        TranslateMessage, EVENT_SYSTEM_FOREGROUND, IDI_APPLICATION, MF_STRING, MSG,
        MWMO_INPUTAVAILABLE, PM_REMOVE, QS_ALLINPUT, TPM_BOTTOMALIGN, TPM_LEFTALIGN,
        WINEVENT_OUTOFCONTEXT, WINEVENT_SKIPOWNPROCESS, WM_COMMAND, WM_DESTROY, WM_ENDSESSION,
        WM_NULL, WM_POWERBROADCAST, WM_QUERYENDSESSION, WM_QUIT, WM_RBUTTONUP, WM_TIMER, WM_USER,
        WNDCLASSW,
    };

    use crate::instance::{to_wide_null, NamedEvent};

    const WM_HUSH_TRAY: u32 = WM_USER + 1;
    const MENU_ID_PAUSE_RESUME: usize = 1001;
    const MENU_ID_RESTORE_ALL: usize = 1002;
    const MENU_ID_QUIT: usize = 1003;
    const RECONCILE_TIMER_ID: usize = 1;
    const RECONCILE_INTERVAL_MS: u32 = 15_000;
    const RECONCILE_TOLERANCE_MS: u32 = 5_000;
    const SAMPLER_TIMER_ID: usize = 2;
    const SAMPLER_WATCH_INTERVAL_MS: u32 = 4_000;
    const SAMPLER_WATCH_TOLERANCE_MS: u32 = 1_000;
    const SAMPLER_CONTENTION_INTERVAL_MS: u32 = 2_000;
    const SAMPLER_CONTENTION_TOLERANCE_MS: u32 = 500;

    /// Callbacks invoked synchronously on the single main thread (§4.2).
    pub trait EventHandler {
        fn on_foreground(&mut self, pid: Pid);
        fn on_reconcile_tick(&mut self);
        fn on_sampler_tick(&mut self) -> SamplerMode;
        fn on_power_resume(&mut self);
        fn on_pause_toggle(&mut self);
        fn on_pause_requested(&mut self);
        fn on_resume_requested(&mut self);
        fn on_restore_all(&mut self);
        fn on_exit_requested(&mut self, intent: ExitIntent);
    }

    struct ActiveLoopState {
        taskbar_created_msg: u32,
        sampler_mode: SamplerMode,
        handler: *mut (dyn EventHandler + 'static),
    }

    thread_local! {
        static LOOP_STATE: RefCell<Option<ActiveLoopState>> = const { RefCell::new(None) };
    }

    /// Runs the Phase 1 walking-skeleton message loop on the current (main) thread.
    ///
    /// Owns and cleans up the `WinEvent` hook, coalesced timer, tray icon, and hidden
    /// top-level window before returning. Wakes immediately when `stop_event` is signaled.
    /// Registers the hidden top-level window class and creates the window (F9).
    fn create_hidden_top_level_window() -> Result<WindowGuard, OsError> {
        let class_name = to_wide_null("HushHiddenTopLevelWindow");
        let title = to_wide_null("Hush");

        // SAFETY: `GetModuleHandleW(null)` returns the current executable's `HINSTANCE`.
        let hinstance: HINSTANCE = unsafe { GetModuleHandleW(ptr::null()) };

        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(window_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: ptr::null_mut(),
            hCursor: ptr::null_mut(),
            hbrBackground: ptr::null_mut(),
            lpszMenuName: ptr::null(),
            lpszClassName: class_name.as_ptr(),
        };

        // SAFETY: `wc` is fully initialized with a valid `window_proc` and NUL-terminated class name.
        let atom = unsafe { RegisterClassW(&raw const wc) };
        if atom == 0 {
            // SAFETY: Read error code immediately.
            let err = unsafe { GetLastError() };
            return Err(OsError::System {
                code: err,
                context: "RegisterClassW",
            });
        }

        // Hidden TOP-LEVEL window (parent = null, NOT HWND_MESSAGE) so it receives `TaskbarCreated` (F9).
        // SAFETY: `class_name` and `title` are NUL-terminated UTF-16 strings.
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                class_name.as_ptr(),
                title.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                hinstance,
                ptr::null(),
            )
        };
        if hwnd.is_null() {
            // SAFETY: Read error code immediately.
            let err = unsafe { GetLastError() };
            return Err(OsError::System {
                code: err,
                context: "CreateWindowExW",
            });
        }
        Ok(WindowGuard(hwnd))
    }

    #[allow(clippy::too_many_lines)]
    pub fn run_agent_message_loop(
        stop_event: &NamedEvent,
        pause_event: &NamedEvent,
        resume_event: &NamedEvent,
        handler: &mut dyn EventHandler,
    ) -> Result<(), OsError> {
        let window_guard = create_hidden_top_level_window()?;
        let hwnd = window_guard.0;

        let taskbar_msg_name = to_wide_null("TaskbarCreated");
        // SAFETY: `taskbar_msg_name` is NUL-terminated UTF-16.
        let taskbar_created_msg = unsafe { RegisterWindowMessageW(taskbar_msg_name.as_ptr()) };

        // Bind thread-local state for the duration of the loop; cleared unconditionally on drop.
        let _state_guard = LoopStateGuard::install(taskbar_created_msg, handler);

        add_tray_icon(hwnd);
        let _tray_guard = TrayGuard(hwnd);

        // SAFETY: Out-of-context hook delivered on this thread's message loop (§4.2).
        let hook: HWINEVENTHOOK = unsafe {
            SetWinEventHook(
                EVENT_SYSTEM_FOREGROUND,
                EVENT_SYSTEM_FOREGROUND,
                ptr::null_mut(),
                Some(win_event_proc),
                0,
                0,
                WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS,
            )
        };
        if hook.is_null() {
            // SAFETY: Read error code immediately.
            let err = unsafe { GetLastError() };
            return Err(OsError::System {
                code: err,
                context: "SetWinEventHook",
            });
        }
        let _hook_guard = HookGuard(hook);

        // SAFETY: `SetCoalescableTimer` delivers `WM_TIMER` even inside modal tray menus (F36).
        let timer_ok = unsafe {
            SetCoalescableTimer(
                hwnd,
                RECONCILE_TIMER_ID,
                RECONCILE_INTERVAL_MS,
                None,
                RECONCILE_TOLERANCE_MS,
            )
        };
        if timer_ok == 0 {
            // SAFETY: Read error code immediately.
            let err = unsafe { GetLastError() };
            return Err(OsError::System {
                code: err,
                context: "SetCoalescableTimer",
            });
        }
        // SAFETY: `hwnd` is valid; registers the 4 s (tol 1 s) tiered CPU sampler timer (§4.5).
        let _ = unsafe {
            SetCoalescableTimer(
                hwnd,
                SAMPLER_TIMER_ID,
                SAMPLER_WATCH_INTERVAL_MS,
                None,
                SAMPLER_WATCH_TOLERANCE_MS,
            )
        };
        let _timer_guard = TimerGuard { hwnd };

        // Main event pump: waits on Win32 messages AND CmdStop / CmdPause / CmdResume (§4.2).
        let wait_handles = [
            stop_event.as_raw(),
            pause_event.as_raw(),
            resume_event.as_raw(),
        ];
        let mut msg: MSG = unsafe { zeroed() };
        loop {
            // SAFETY: `wait_handles` holds 3 valid event handles; blocks until message or command signal.
            let wait_res = unsafe {
                MsgWaitForMultipleObjectsEx(
                    3,
                    wait_handles.as_ptr(),
                    INFINITE,
                    QS_ALLINPUT,
                    MWMO_INPUTAVAILABLE,
                )
            };

            if wait_res == WAIT_OBJECT_0 {
                // `hush stop` signaled the named stop event: record exit_intent and exit cleanly.
                with_handler(|h| h.on_exit_requested(ExitIntent::StopOrUpgrade));
                break;
            }
            if wait_res == WAIT_OBJECT_0 + 1 {
                with_handler(|h| h.on_pause_requested());
                continue;
            }
            if wait_res == WAIT_OBJECT_0 + 2 {
                with_handler(|h| h.on_resume_requested());
                continue;
            }
            if wait_res == WAIT_FAILED {
                // SAFETY: Read error code immediately.
                let err = unsafe { GetLastError() };
                return Err(OsError::System {
                    code: err,
                    context: "MsgWaitForMultipleObjectsEx",
                });
            }

            // Drain all queued Win32 messages before sleeping again.
            loop {
                // SAFETY: `msg` is a valid writable `MSG` struct on the stack.
                let has_msg =
                    unsafe { PeekMessageW(&raw mut msg, ptr::null_mut(), 0, 0, PM_REMOVE) };
                if has_msg == 0 {
                    break;
                }
                if msg.message == WM_QUIT {
                    return Ok(());
                }
                // SAFETY: Standard Win32 message dispatch.
                unsafe {
                    let _ = TranslateMessage(&raw const msg);
                    let _ = DispatchMessageW(&raw const msg);
                }
            }
        }

        Ok(())
    }

    struct WindowGuard(HWND);
    impl Drop for WindowGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was created in `run_agent_message_loop` and is destroyed last.
                unsafe {
                    let _ = DestroyWindow(self.0);
                }
            }
        }
    }

    struct LoopStateGuard;

    impl LoopStateGuard {
        #[allow(clippy::transmute_ptr_to_ptr)]
        fn install(taskbar_created_msg: u32, handler: &mut dyn EventHandler) -> Self {
            // SAFETY: Erase lifetime to `'static` strictly for the duration of `run_agent_message_loop`.
            // `LoopStateGuard::drop` unconditionally clears `LOOP_STATE` before `run_agent_message_loop`
            // returns, guaranteeing `handler_ptr` is never dereferenced after `handler`'s borrow ends.
            let raw_ptr: *mut dyn EventHandler = core::ptr::from_mut(handler);
            let handler_ptr: *mut (dyn EventHandler + 'static) = unsafe {
                core::mem::transmute::<*mut dyn EventHandler, *mut (dyn EventHandler + 'static)>(
                    raw_ptr,
                )
            };
            LOOP_STATE.with(|slot| {
                *slot.borrow_mut() = Some(ActiveLoopState {
                    taskbar_created_msg,
                    sampler_mode: SamplerMode::Watch4s,
                    handler: handler_ptr,
                });
            });
            Self
        }
    }

    impl Drop for LoopStateGuard {
        fn drop(&mut self) {
            LOOP_STATE.with(|slot| {
                *slot.borrow_mut() = None;
            });
        }
    }

    struct TrayGuard(HWND);
    impl Drop for TrayGuard {
        fn drop(&mut self) {
            remove_tray_icon(self.0);
        }
    }

    struct HookGuard(HWINEVENTHOOK);
    impl Drop for HookGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was returned by `SetWinEventHook` on this thread.
                unsafe {
                    let _ = UnhookWinEvent(self.0);
                }
            }
        }
    }

    struct TimerGuard {
        hwnd: HWND,
    }
    impl Drop for TimerGuard {
        fn drop(&mut self) {
            // SAFETY: `self.hwnd` is still valid because `_window_guard` drops after `_timer_guard`.
            unsafe {
                let _ = KillTimer(self.hwnd, RECONCILE_TIMER_ID);
                let _ = KillTimer(self.hwnd, SAMPLER_TIMER_ID);
            }
        }
    }

    fn build_tray_data(hwnd: HWND) -> NOTIFYICONDATAW {
        let mut data: NOTIFYICONDATAW = unsafe { zeroed() };
        data.cbSize = u32::try_from(size_of::<NOTIFYICONDATAW>()).unwrap_or(0);
        data.hWnd = hwnd;
        data.uID = 1;
        data.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
        data.uCallbackMessage = WM_HUSH_TRAY;
        // SAFETY: `LoadIconW(null, IDI_APPLICATION)` loads the standard shared system icon (no destroy needed).
        data.hIcon = unsafe { LoadIconW(ptr::null_mut(), IDI_APPLICATION) };
        let tip = to_wide_null("Hush Resource Governor");
        let copy_len = tip.len().min(data.szTip.len());
        data.szTip[..copy_len].copy_from_slice(&tip[..copy_len]);
        data
    }

    fn add_tray_icon(hwnd: HWND) {
        let data = build_tray_data(hwnd);
        // SAFETY: `data` is initialized with exact `cbSize`.
        unsafe {
            let _ = Shell_NotifyIconW(NIM_ADD, &raw const data);
        }
    }

    fn remove_tray_icon(hwnd: HWND) {
        let data = build_tray_data(hwnd);
        // SAFETY: `data` identifies the tray icon added for `hwnd`.
        unsafe {
            let _ = Shell_NotifyIconW(NIM_DELETE, &raw const data);
        }
    }

    fn show_tray_menu(hwnd: HWND) {
        // SAFETY: Standard Win32 popup menu creation and cleanup on the main UI thread.
        unsafe {
            let menu = CreatePopupMenu();
            if menu.is_null() {
                return;
            }
            let pause_label = to_wide_null("Pause / Resume");
            let restore_label = to_wide_null("Restore All Now");
            let quit_label = to_wide_null("Quit Hush");
            let _ = AppendMenuW(menu, MF_STRING, MENU_ID_PAUSE_RESUME, pause_label.as_ptr());
            let _ = AppendMenuW(menu, MF_STRING, MENU_ID_RESTORE_ALL, restore_label.as_ptr());
            let _ = AppendMenuW(menu, MF_STRING, MENU_ID_QUIT, quit_label.as_ptr());

            let mut pt = POINT { x: 0, y: 0 };
            let _ = GetCursorPos(&raw mut pt);
            let _ = SetForegroundWindow(hwnd);
            let _ = TrackPopupMenu(
                menu,
                TPM_LEFTALIGN | TPM_BOTTOMALIGN,
                pt.x,
                pt.y,
                0,
                hwnd,
                ptr::null(),
            );
            // Required by Win32 KB135788 so clicking outside the popup menu dismisses it cleanly.
            let _ = PostMessageW(hwnd, WM_NULL, 0, 0);
            let _ = DestroyMenu(menu);
        }
    }

    fn with_handler<F, R>(f: F) -> Option<R>
    where
        F: FnOnce(&mut dyn EventHandler) -> R,
    {
        LOOP_STATE.with(|slot| {
            let ptr = slot.borrow().as_ref().map(|s| s.handler);
            ptr.map(|handler_ptr| {
                // SAFETY: Single-threaded message loop; `LoopStateGuard` guarantees `handler_ptr`
                // is live and exclusively accessed on this thread.
                let handler = unsafe { &mut *handler_ptr };
                f(handler)
            })
        })
    }

    fn update_sampler_timer(hwnd: HWND, new_mode: SamplerMode) {
        let prev = LOOP_STATE.with(|slot| {
            let mut borrow = slot.borrow_mut();
            borrow.as_mut().map(|s| {
                let old = s.sampler_mode;
                s.sampler_mode = new_mode;
                old
            })
        });
        if prev == Some(new_mode) {
            return;
        }
        match new_mode {
            SamplerMode::Disabled => unsafe {
                let _ = KillTimer(hwnd, SAMPLER_TIMER_ID);
            },
            SamplerMode::Watch4s => unsafe {
                let _ = SetCoalescableTimer(
                    hwnd,
                    SAMPLER_TIMER_ID,
                    SAMPLER_WATCH_INTERVAL_MS,
                    None,
                    SAMPLER_WATCH_TOLERANCE_MS,
                );
            },
            SamplerMode::Contention2s => unsafe {
                let _ = SetCoalescableTimer(
                    hwnd,
                    SAMPLER_TIMER_ID,
                    SAMPLER_CONTENTION_INTERVAL_MS,
                    None,
                    SAMPLER_CONTENTION_TOLERANCE_MS,
                );
            },
        }
    }

    unsafe extern "system" fn win_event_proc(
        _hook: HWINEVENTHOOK,
        _event: u32,
        hwnd: HWND,
        _id_object: i32,
        _id_child: i32,
        _event_thread: u32,
        _event_time: u32,
    ) {
        if hwnd.is_null() {
            return;
        }
        let mut pid: u32 = 0;
        // SAFETY: `hwnd` is non-null and `pid` is a valid stack out-pointer.
        unsafe {
            let _ = GetWindowThreadProcessId(hwnd, &raw mut pid);
        }
        if pid != 0 {
            with_handler(|h| h.on_foreground(Pid(pid)));
        }
    }

    unsafe extern "system" fn window_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let taskbar_msg =
            LOOP_STATE.with(|slot| slot.borrow().as_ref().map_or(0, |s| s.taskbar_created_msg));

        if taskbar_msg != 0 && msg == taskbar_msg {
            add_tray_icon(hwnd);
            return 0;
        }

        match msg {
            WM_TIMER if wparam == RECONCILE_TIMER_ID => {
                with_handler(|h| h.on_reconcile_tick());
                let is_disabled = LOOP_STATE.with(|slot| {
                    slot.borrow()
                        .as_ref()
                        .is_some_and(|s| s.sampler_mode == SamplerMode::Disabled)
                });
                if is_disabled {
                    if let Some(mode) = with_handler(|h| h.on_sampler_tick()) {
                        update_sampler_timer(hwnd, mode);
                    }
                }
                0
            }
            WM_TIMER if wparam == SAMPLER_TIMER_ID => {
                if let Some(mode) = with_handler(|h| h.on_sampler_tick()) {
                    update_sampler_timer(hwnd, mode);
                }
                0
            }
            WM_HUSH_TRAY => {
                let event = u32::try_from(lparam & 0xFFFF).unwrap_or(0);
                if event == WM_RBUTTONUP {
                    show_tray_menu(hwnd);
                }
                0
            }
            WM_COMMAND => {
                let cmd_id = wparam & 0xFFFF;
                if cmd_id == MENU_ID_PAUSE_RESUME {
                    with_handler(|h| h.on_pause_toggle());
                } else if cmd_id == MENU_ID_RESTORE_ALL {
                    with_handler(|h| h.on_restore_all());
                } else if cmd_id == MENU_ID_QUIT {
                    with_handler(|h| h.on_exit_requested(ExitIntent::UserQuit));
                    // SAFETY: Terminates the current thread's message loop cleanly.
                    unsafe {
                        PostQuitMessage(0);
                    }
                }
                0
            }
            WM_QUERYENDSESSION => {
                // Return TRUE (1) after recording exit intent early (§4.3).
                with_handler(|h| h.on_exit_requested(ExitIntent::EndSession));
                1
            }
            WM_ENDSESSION => {
                if wparam != 0 {
                    with_handler(|h| h.on_exit_requested(ExitIntent::EndSession));
                    // SAFETY: Exit the message loop cleanly during logoff/shutdown.
                    unsafe {
                        PostQuitMessage(0);
                    }
                }
                0
            }
            WM_POWERBROADCAST => {
                // PBT_APMRESUMEAUTOMATIC (18) / PBT_APMRESUMESUSPEND (7)
                if wparam == 18 || wparam == 7 {
                    with_handler(|h| h.on_power_resume());
                }
                1
            }
            WM_DESTROY => {
                // SAFETY: Standard Win32 quit signal on window destruction.
                unsafe {
                    PostQuitMessage(0);
                }
                0
            }
            // SAFETY: Forward unhandled messages to `DefWindowProcW`.
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }
}

#[cfg(windows)]
pub use win::{run_agent_message_loop, EventHandler};
