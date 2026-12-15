//! RAII wrapper for Win32 `HANDLE` values so handles never leak on early returns or errors.

#[cfg(windows)]
mod win {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};

    /// Owns a non-null, valid Win32 `HANDLE` and closes it automatically on `Drop`.
    #[derive(Debug)]
    pub struct OwnedHandle(HANDLE);

    impl OwnedHandle {
        /// Wraps a raw handle if it is neither null nor `INVALID_HANDLE_VALUE`.
        pub fn from_raw(raw: HANDLE) -> Option<Self> {
            if raw.is_null() || raw == INVALID_HANDLE_VALUE {
                None
            } else {
                Some(Self(raw))
            }
        }

        /// Returns the raw `HANDLE` for passing to Win32 APIs while owned.
        pub const fn as_raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            // SAFETY: `self.0` was validated non-null and non-INVALID_HANDLE_VALUE on construction
            // and is uniquely owned by this `OwnedHandle`.
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
pub use win::OwnedHandle;
