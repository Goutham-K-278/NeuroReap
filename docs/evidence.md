# Evidence Log (Phase 1)

Every claim below is separated into verified (executed in this session) vs unverified (requires real Windows 10/11 hardware).

## Verified in This Session (14 Dec 2026, Linux x86_64 Sandbox)

| ID | Check | Command | Observed Result |
|---|---|---|---|
| P1-V1 | Formatting | `cargo fmt --all --check` | Exit 0 (clean) |
| P1-V2 | Linux lint + strict clippy | `cargo clippy --workspace --all-targets -- -D warnings` | Exit 0 (0 warnings) |
| P1-V3 | Windows FFI type-check + clippy against real `windows-sys 0.61.2` | `cargo clippy --workspace --target x86_64-pc-windows-gnu -- -D warnings` | Exit 0 (0 warnings across all 4 crates) |
| P1-V4 | Unit, boundary, corruption, seqlock concurrency, and engine tests | `cargo test --workspace --locked` | 10/10 passed in 0.01 s |
| P1-V5 | Release footprint build (Linux binary) | `cargo build --release --locked --bin hush` | Exit 0; stripped binary size = 292 KiB |
| P1-V6 | CLI smoke execution | `hush --version`, `hush doctor`, `hush nonexistent-cmd` | Correct output; invalid command returns exit code 2 |
| P1-V7 | Zero-network static check (§11) | `grep -rnE 'std::net\|winsock\|winhttp\|wininet\|TcpStream\|UdpSocket' crates/` | 0 matches |
| P1-V8 | Spike S1 lab control-flow tests | `python3 lab/test_s1_lab.py` | 5/5 passed in 0.002 s |

## Pending Windows Hardware Verification (Gate G0 & Gate G1)

| ID | Target | How to Verify on Your Windows Laptop |
|---|---|---|
| S1 | Real Win32 capture/demote/restore exactness | `python lab/s1_lab.py <notepad_pid>` |
| G1-RAM | Steady-state Private WS <= 3 MB, Private Bytes <= 4 MB (ceiling 6 / 8 MB) | Run `hush.exe run` for 10 min, then check `hush.exe doctor --mem` and `Get-Counter '\Process(hush*)\Working Set - Private','\Process(hush*)\Private Bytes'` |
| G1-TRAY | Tray icon visible, survives `explorer.exe` restart (`TaskbarCreated`), Quit exits cleanly | Launch `hush.exe run`, restart Explorer in Task Manager, confirm icon returns, click Quit |
| G1-STOP | `hush.exe stop` wakes `MsgWaitForMultipleObjectsEx`, sets `exit_intent`, and exits cleanly | Run `hush.exe run`, then `hush.exe stop` from another terminal |
| S12 / C-15 | `SetCoalescableTimer` keeps firing while tray popup menu is open | Hold tray menu open for 90 s and inspect `hush.exe status` |
