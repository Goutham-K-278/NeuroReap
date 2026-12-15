//! Per-user HKCU Run autostart registration (`hush install` / `hush uninstall`, §9 P4).

#[cfg(windows)]
mod win {
    use core::ptr;

    use hush_core::os_api::OsError;
    use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY,
        HKEY_CURRENT_USER, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    use crate::instance::to_wide_null;

    const RUN_SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
    const VALUE_NAME: &str = "Hush";

    struct OwnedRegKey(HKEY);

    impl Drop for OwnedRegKey {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was opened/created by `Reg*KeyExW` and is closed once.
                unsafe {
                    let _ = RegCloseKey(self.0);
                }
            }
        }
    }

    /// Registers `"<exe_path>" run` in `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Hush`.
    pub fn install_hkcu_run() -> Result<String, OsError> {
        let exe = std::env::current_exe()
            .map_err(|err| OsError::InvalidState(format!("current_exe failed: {err}")))?;
        let command_line = format!("\"{}\" run", exe.display());

        let subkey_w = to_wide_null(RUN_SUBKEY);
        let value_name_w = to_wide_null(VALUE_NAME);
        let command_w = to_wide_null(&command_line);

        let mut hkey: HKEY = ptr::null_mut();
        // SAFETY: `subkey_w` is NUL-terminated UTF-16; `hkey` is a valid out-pointer.
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                subkey_w.as_ptr(),
                0,
                ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                ptr::null(),
                &raw mut hkey,
                ptr::null_mut(),
            )
        };
        if status != 0 || hkey.is_null() {
            return Err(OsError::System {
                code: status,
                context: "RegCreateKeyExW(HKCU Run)",
            });
        }
        let _guard = OwnedRegKey(hkey);

        let byte_len = u32::try_from(command_w.len() * 2)
            .map_err(|_| OsError::InvalidState(String::from("command line exceeds u32 bytes")))?;

        // SAFETY: `command_w` is NUL-terminated UTF-16 and `byte_len` includes the trailing NUL.
        let set_status = unsafe {
            RegSetValueExW(
                hkey,
                value_name_w.as_ptr(),
                0,
                REG_SZ,
                command_w.as_ptr().cast::<u8>(),
                byte_len,
            )
        };
        if set_status != 0 {
            return Err(OsError::System {
                code: set_status,
                context: "RegSetValueExW(Hush)",
            });
        }

        Ok(command_line)
    }

    /// Removes `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Hush` if present.
    ///
    /// Returns `Ok(true)` if removed, `Ok(false)` if it was not registered.
    pub fn uninstall_hkcu_run() -> Result<bool, OsError> {
        let subkey_w = to_wide_null(RUN_SUBKEY);
        let value_name_w = to_wide_null(VALUE_NAME);

        let mut hkey: HKEY = ptr::null_mut();
        // SAFETY: `subkey_w` is NUL-terminated UTF-16.
        let open_status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey_w.as_ptr(),
                0,
                KEY_SET_VALUE,
                &raw mut hkey,
            )
        };
        if open_status == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        if open_status != 0 || hkey.is_null() {
            return Err(OsError::System {
                code: open_status,
                context: "RegOpenKeyExW(HKCU Run)",
            });
        }
        let _guard = OwnedRegKey(hkey);

        // SAFETY: `hkey` is open with `KEY_SET_VALUE` and `value_name_w` is NUL-terminated UTF-16.
        let del_status = unsafe { RegDeleteValueW(hkey, value_name_w.as_ptr()) };
        if del_status == ERROR_FILE_NOT_FOUND {
            return Ok(false);
        }
        if del_status != 0 {
            return Err(OsError::System {
                code: del_status,
                context: "RegDeleteValueW(Hush)",
            });
        }
        Ok(true)
    }
}

#[cfg(windows)]
pub use win::{install_hkcu_run, uninstall_hkcu_run};
