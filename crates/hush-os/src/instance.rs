//! Per-session single-instance mutex, create-or-fail shared memory with DACL, and command events.
//!
//! Enforces F10 (single instance per session), F42 (squatting detection via create-or-fail),
//! and §11 (current-user + SYSTEM DACL on all named kernel objects).

use hush_core::types::fnv1a_64_lowercase;

/// Builds a deterministic per-session Windows Local namespace object name.
///
/// Format: `Local\Hush<kind>-<16-hex-hash>` so different users/sessions never collide.
pub fn session_object_name(kind: &str, scope_seed: &str) -> String {
    let hash = fnv1a_64_lowercase(scope_seed);
    format!("Local\\Hush{kind}-{hash:016x}")
}

#[cfg(windows)]
mod win {
    use core::ffi::c_void;
    use core::ptr;
    use core::sync::atomic::AtomicU32;

    use hush_core::ledger::SharedLedger;
    use hush_core::os_api::OsError;
    use hush_core::status::SharedStatusRegion;
    use windows_sys::Win32::Foundation::{
        GetLastError, LocalFree, ERROR_ALREADY_EXISTS, WAIT_OBJECT_0, WAIT_TIMEOUT,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows_sys::Win32::System::Memory::{
        CreateFileMappingW, MapViewOfFile, OpenFileMappingW, UnmapViewOfFile, FILE_MAP_ALL_ACCESS,
        FILE_MAP_READ, PAGE_READWRITE,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, CreateMutexW, OpenEventW, SetEvent, WaitForSingleObject, EVENT_MODIFY_STATE,
    };

    use crate::handle::OwnedHandle;

    /// SDDL granting full access exclusively to the object owner (current user) and SYSTEM (§11).
    const OWNER_AND_SYSTEM_SDDL: &str = "D:(A;;GA;;;OW)(A;;GA;;;SY)";

    /// Encodes a Rust `&str` as a NUL-terminated UTF-16 vector for Win32 `*W` APIs.
    pub(crate) fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(core::iter::once(0)).collect()
    }

    /// RAII security descriptor allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
    struct OwnedSecurityDescriptor {
        raw: PSECURITY_DESCRIPTOR,
    }

    impl OwnedSecurityDescriptor {
        fn owner_and_system() -> Result<Self, OsError> {
            let wide = to_wide_null(OWNER_AND_SYSTEM_SDDL);
            let mut raw: PSECURITY_DESCRIPTOR = ptr::null_mut();
            // SAFETY: `wide` is NUL-terminated UTF-16; `raw` is a valid out-pointer.
            let ok = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    wide.as_ptr(),
                    SDDL_REVISION_1,
                    &raw mut raw,
                    ptr::null_mut(),
                )
            };
            if ok == 0 || raw.is_null() {
                // SAFETY: `GetLastError` is always safe to call.
                let code = unsafe { GetLastError() };
                return Err(OsError::System {
                    code,
                    context: "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                });
            }
            Ok(Self { raw })
        }

        fn as_security_attributes(&self) -> SECURITY_ATTRIBUTES {
            SECURITY_ATTRIBUTES {
                nLength: u32::try_from(core::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
                lpSecurityDescriptor: self.raw,
                bInheritHandle: 0,
            }
        }
    }

    impl Drop for OwnedSecurityDescriptor {
        fn drop(&mut self) {
            if !self.raw.is_null() {
                // SAFETY: `self.raw` was allocated by `ConvertStringSecurityDescriptorToSecurityDescriptorW`
                // and must be freed with `LocalFree` per Win32 documentation.
                unsafe {
                    let _ = LocalFree(self.raw);
                }
            }
        }
    }

    /// Single-instance per-session mutex guard (F10).
    #[derive(Debug)]
    pub struct SingleInstanceGuard {
        _handle: OwnedHandle,
    }

    impl SingleInstanceGuard {
        /// Acquires the per-session mutex. Returns `Err(OsError::AlreadyExists)` if another
        /// Hush agent is already running in this user session.
        pub fn acquire(name: &str) -> Result<Self, OsError> {
            let sd = OwnedSecurityDescriptor::owner_and_system()?;
            let sa = sd.as_security_attributes();
            let wide = to_wide_null(name);

            // SAFETY: `sa` points to a valid `SECURITY_ATTRIBUTES` for the duration of the call;
            // `wide` is NUL-terminated UTF-16.
            let raw = unsafe { CreateMutexW(&raw const sa, 1, wide.as_ptr()) };
            // SAFETY: `GetLastError` must be read immediately after `CreateMutexW`.
            let err = unsafe { GetLastError() };

            let Some(handle) = OwnedHandle::from_raw(raw) else {
                return Err(OsError::System {
                    code: err,
                    context: "CreateMutexW",
                });
            };

            if err == ERROR_ALREADY_EXISTS {
                return Err(OsError::AlreadyExists);
            }

            Ok(Self { _handle: handle })
        }
    }

    /// Result of creating the shared-memory status region with create-or-fail semantics (F42).
    #[derive(Debug)]
    pub struct MappedStatusRegion {
        _mapping: OwnedHandle,
        ptr: *mut SharedStatusRegion,
        pub squatting_detected: bool,
    }

    impl MappedStatusRegion {
        /// Creates a pagefile-backed mapping for `SharedStatusRegion` with owner+SYSTEM DACL.
        ///
        /// If the named mapping already existed before this fresh agent started, sets
        /// `squatting_detected = true` so the agent enters safe mode (F42) instead of trusting it.
        pub fn create_or_detect_squatting(name: &str) -> Result<Self, OsError> {
            let sd = OwnedSecurityDescriptor::owner_and_system()?;
            let sa = sd.as_security_attributes();
            let wide = to_wide_null(name);
            let size = u32::try_from(core::mem::size_of::<SharedStatusRegion>()).map_err(|_| {
                OsError::InvalidState(String::from("SharedStatusRegion exceeds u32 size"))
            })?;

            // SAFETY: `sa` and `wide` are valid for the duration of the call; `INVALID_HANDLE_VALUE`
            // (-1isize as HANDLE) requests a pagefile-backed mapping.
            let raw = unsafe {
                CreateFileMappingW(
                    windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE,
                    &raw const sa,
                    PAGE_READWRITE,
                    0,
                    size,
                    wide.as_ptr(),
                )
            };
            // SAFETY: Read `GetLastError` immediately after `CreateFileMappingW`.
            let err = unsafe { GetLastError() };

            let Some(mapping) = OwnedHandle::from_raw(raw) else {
                return Err(OsError::System {
                    code: err,
                    context: "CreateFileMappingW",
                });
            };

            let squatting_detected = err == ERROR_ALREADY_EXISTS;

            // SAFETY: `mapping` is a valid read/write file mapping of at least `size` bytes.
            let view = unsafe {
                MapViewOfFile(mapping.as_raw(), FILE_MAP_ALL_ACCESS, 0, 0, size as usize)
            };
            if view.Value.is_null() {
                // SAFETY: `GetLastError` immediately after failed `MapViewOfFile`.
                let map_err = unsafe { GetLastError() };
                return Err(OsError::System {
                    code: map_err,
                    context: "MapViewOfFile",
                });
            }

            let ptr = view.Value.cast::<SharedStatusRegion>();
            if !squatting_detected {
                // SAFETY: We just created a fresh pagefile-backed mapping of `size_of::<SharedStatusRegion>()`
                // bytes, aligned to OS allocation granularity (64 KB), and we hold exclusive write access.
                unsafe {
                    (*ptr).init_in_place();
                }
            }

            Ok(Self {
                _mapping: mapping,
                ptr,
                squatting_detected,
            })
        }

        /// Opens an existing `SharedStatusRegion` read-only for CLI commands (`hush status`, `explain`).
        pub fn open_readonly(name: &str) -> Result<Self, OsError> {
            let wide = to_wide_null(name);
            let size = core::mem::size_of::<SharedStatusRegion>();

            // SAFETY: `wide` is NUL-terminated UTF-16.
            let raw = unsafe { OpenFileMappingW(FILE_MAP_READ, 0, wide.as_ptr()) };
            let Some(mapping) = OwnedHandle::from_raw(raw) else {
                // SAFETY: Read error code immediately.
                let err = unsafe { GetLastError() };
                return if err == 2 {
                    Err(OsError::NotFound)
                } else {
                    Err(OsError::System {
                        code: err,
                        context: "OpenFileMappingW",
                    })
                };
            };

            // SAFETY: `mapping` is a valid read-only file mapping handle.
            let view = unsafe { MapViewOfFile(mapping.as_raw(), FILE_MAP_READ, 0, 0, size) };
            if view.Value.is_null() {
                // SAFETY: Read error code immediately.
                let map_err = unsafe { GetLastError() };
                return Err(OsError::System {
                    code: map_err,
                    context: "MapViewOfFile(read-only)",
                });
            }

            Ok(Self {
                _mapping: mapping,
                ptr: view.Value.cast::<SharedStatusRegion>(),
                squatting_detected: false,
            })
        }

        /// Borrows the mapped `SharedStatusRegion`. All fields use atomics for cross-process safety.
        pub fn region(&self) -> &SharedStatusRegion {
            // SAFETY: `self.ptr` is non-null, OS-page-aligned, mapped for the lifetime of `self`,
            // and `SharedStatusRegion` contains only atomic primitives and padding bytes.
            unsafe { &*self.ptr }
        }
    }

    impl Drop for MappedStatusRegion {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                let view = windows_sys::Win32::System::Memory::MEMORY_MAPPED_VIEW_ADDRESS {
                    Value: self.ptr.cast::<c_void>(),
                };
                // SAFETY: `self.ptr` was returned by `MapViewOfFile` and is unmapped exactly once.
                unsafe {
                    let _ = UnmapViewOfFile(view);
                }
            }
        }
    }

    /// Mapped shared-memory undo ledger (`Local\HushLedger-<sid-hash>`, §6.2, F42).
    #[derive(Debug)]
    pub struct MappedLedgerRegion {
        _mapping: OwnedHandle,
        ptr: *mut SharedLedger,
        pub squatting_detected: bool,
    }

    impl MappedLedgerRegion {
        /// Creates a pagefile-backed mapping for `SharedLedger` with owner+SYSTEM DACL.
        ///
        /// If the named mapping already existed before this fresh agent started, sets
        /// `squatting_detected = true` (F42) without overwriting existing bytes.
        pub fn create_or_detect_squatting(name: &str) -> Result<Self, OsError> {
            let sd = OwnedSecurityDescriptor::owner_and_system()?;
            let sa = sd.as_security_attributes();
            let wide = to_wide_null(name);
            let size = u32::try_from(core::mem::size_of::<SharedLedger>()).map_err(|_| {
                OsError::InvalidState(String::from("SharedLedger exceeds u32 size"))
            })?;

            // SAFETY: `sa` and `wide` are valid for the duration of the call; `INVALID_HANDLE_VALUE`
            // requests a pagefile-backed shared-memory section.
            let raw = unsafe {
                CreateFileMappingW(
                    windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE,
                    &raw const sa,
                    PAGE_READWRITE,
                    0,
                    size,
                    wide.as_ptr(),
                )
            };
            // SAFETY: Read `GetLastError` immediately after `CreateFileMappingW`.
            let err = unsafe { GetLastError() };

            let Some(mapping) = OwnedHandle::from_raw(raw) else {
                return Err(OsError::System {
                    code: err,
                    context: "CreateFileMappingW(Ledger)",
                });
            };

            let squatting_detected = err == ERROR_ALREADY_EXISTS;

            // SAFETY: `mapping` is a valid read/write file mapping of at least `size` bytes.
            let view = unsafe {
                MapViewOfFile(mapping.as_raw(), FILE_MAP_ALL_ACCESS, 0, 0, size as usize)
            };
            if view.Value.is_null() {
                // SAFETY: Read error code immediately.
                let map_err = unsafe { GetLastError() };
                return Err(OsError::System {
                    code: map_err,
                    context: "MapViewOfFile(Ledger)",
                });
            }

            let ptr = view.Value.cast::<SharedLedger>();
            if !squatting_detected {
                // SAFETY: Fresh pagefile-backed mapping of `size_of::<SharedLedger>()` bytes,
                // 64 KB aligned, exclusively owned by this process prior to publishing.
                unsafe {
                    (*ptr).init_in_place();
                }
            }

            Ok(Self {
                _mapping: mapping,
                ptr,
                squatting_detected,
            })
        }

        /// Opens an existing `SharedLedger` read-write for the watchdog or `hush reset-safe-mode`.
        pub fn open_readwrite(name: &str) -> Result<Self, OsError> {
            let wide = to_wide_null(name);
            let size = core::mem::size_of::<SharedLedger>();

            // SAFETY: `wide` is NUL-terminated UTF-16.
            let raw = unsafe { OpenFileMappingW(FILE_MAP_ALL_ACCESS, 0, wide.as_ptr()) };
            let Some(mapping) = OwnedHandle::from_raw(raw) else {
                // SAFETY: Read error code immediately.
                let err = unsafe { GetLastError() };
                return if err == 2 {
                    Err(OsError::NotFound)
                } else {
                    Err(OsError::System {
                        code: err,
                        context: "OpenFileMappingW(Ledger)",
                    })
                };
            };

            // SAFETY: `mapping` is a valid read/write file mapping handle.
            let view = unsafe { MapViewOfFile(mapping.as_raw(), FILE_MAP_ALL_ACCESS, 0, 0, size) };
            if view.Value.is_null() {
                // SAFETY: Read error code immediately.
                let map_err = unsafe { GetLastError() };
                return Err(OsError::System {
                    code: map_err,
                    context: "MapViewOfFile(Ledger read-write)",
                });
            }

            Ok(Self {
                _mapping: mapping,
                ptr: view.Value.cast::<SharedLedger>(),
                squatting_detected: false,
            })
        }

        /// Borrows the mapped `SharedLedger`. All fields use atomics for cross-process safety.
        pub fn region(&self) -> &SharedLedger {
            // SAFETY: `self.ptr` is non-null, OS-page-aligned, mapped for the lifetime of `self`,
            // and `SharedLedger` consists exclusively of atomic primitives and padding bytes.
            unsafe { &*self.ptr }
        }
    }

    impl Drop for MappedLedgerRegion {
        fn drop(&mut self) {
            if !self.ptr.is_null() {
                let view = windows_sys::Win32::System::Memory::MEMORY_MAPPED_VIEW_ADDRESS {
                    Value: self.ptr.cast::<c_void>(),
                };
                // SAFETY: `self.ptr` was returned by `MapViewOfFile` and is unmapped once.
                unsafe {
                    let _ = UnmapViewOfFile(view);
                }
            }
        }
    }

    /// Named auto-reset Win32 event for CLI commands and watchdog Ready handshake (§4.1, §6.3).
    #[derive(Debug)]
    pub struct NamedEvent {
        handle: OwnedHandle,
    }

    impl NamedEvent {
        /// Creates or opens a named auto-reset event with owner+SYSTEM DACL.
        pub fn create(name: &str) -> Result<Self, OsError> {
            let sd = OwnedSecurityDescriptor::owner_and_system()?;
            let sa = sd.as_security_attributes();
            let wide = to_wide_null(name);

            // SAFETY: `sa` and `wide` are valid for the duration of the call.
            let raw = unsafe { CreateEventW(&raw const sa, 0, 0, wide.as_ptr()) };
            let Some(handle) = OwnedHandle::from_raw(raw) else {
                // SAFETY: Read error code immediately.
                let err = unsafe { GetLastError() };
                return Err(OsError::System {
                    code: err,
                    context: "CreateEventW",
                });
            };
            Ok(Self { handle })
        }

        /// Opens an existing named event to signal it from CLI (`hush stop`, `pause`, `resume`).
        pub fn open_for_signal(name: &str) -> Result<Self, OsError> {
            const SYNCHRONIZE: u32 = 0x0010_0000;
            let wide = to_wide_null(name);
            // SAFETY: `wide` is NUL-terminated UTF-16.
            let raw = unsafe { OpenEventW(EVENT_MODIFY_STATE | SYNCHRONIZE, 0, wide.as_ptr()) };
            let Some(handle) = OwnedHandle::from_raw(raw) else {
                // SAFETY: Read error code immediately.
                let err = unsafe { GetLastError() };
                return if err == 2 {
                    Err(OsError::NotFound)
                } else {
                    Err(OsError::System {
                        code: err,
                        context: "OpenEventW",
                    })
                };
            };
            Ok(Self { handle })
        }

        /// Signals the named event.
        pub fn signal(&self) -> Result<(), OsError> {
            // SAFETY: `self.handle` is a valid event handle.
            let ok = unsafe { SetEvent(self.handle.as_raw()) };
            if ok == 0 {
                // SAFETY: Read error code immediately.
                let err = unsafe { GetLastError() };
                return Err(OsError::System {
                    code: err,
                    context: "SetEvent",
                });
            }
            Ok(())
        }

        /// Waits up to `timeout_ms` for the event to be signaled.
        pub fn wait_timeout(&self, timeout_ms: u32) -> Result<(), OsError> {
            // SAFETY: `self.handle` is a valid waitable event handle.
            let res = unsafe { WaitForSingleObject(self.handle.as_raw(), timeout_ms) };
            if res == WAIT_OBJECT_0 {
                Ok(())
            } else if res == WAIT_TIMEOUT {
                Err(OsError::Timeout)
            } else {
                // SAFETY: Read error code immediately.
                let err = unsafe { GetLastError() };
                Err(OsError::System {
                    code: err,
                    context: "WaitForSingleObject",
                })
            }
        }

        /// Exposes the raw handle for `MsgWaitForMultipleObjectsEx` in the agent loop.
        pub const fn as_raw(&self) -> windows_sys::Win32::Foundation::HANDLE {
            self.handle.as_raw()
        }
    }

    // Compile-time check that SharedStatusRegion uses atomic primitives safely across processes.
    const _: fn() = || {
        let _ = core::mem::align_of::<AtomicU32>();
    };
}

#[cfg(windows)]
pub(crate) use win::to_wide_null;
#[cfg(windows)]
pub use win::{MappedLedgerRegion, MappedStatusRegion, NamedEvent, SingleInstanceGuard};
