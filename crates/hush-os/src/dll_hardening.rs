//! Early DLL search-order hardening (§11: prevents DLL planting from cwd or binary directory).

/// Restricts Win32 DLL loading to `%SystemRoot%\System32` before any OS subsystem loads DLLs.
///
/// Must be called as the first operation inside `main()`. On non-Windows hosts this is a no-op.
pub fn harden_dll_search_order() {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::LibraryLoader::{
            SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32,
        };
        // SAFETY: `SetDefaultDllDirectories` takes a bitmask constant and has no pointer preconditions.
        // Failure is non-fatal on legacy builds without KB2533623, though all supported targets
        // (Windows 10 22H2 / Windows 11 24H2-26H2) support it natively.
        unsafe {
            let _ = SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
        }
    }
}
