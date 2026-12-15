# Hush v2.1 Operational Runbooks

## RB-1: An App Feels Slow or Unresponsive ("Stuck Slow")

1. **Immediate Relief (Restore Everything Now):**
   - Run `hush pause` (or right-click the tray icon and select **Pause / Resume** or **Restore All Now**).
   - This immediately restores all `T2` and `T3` ledger slots and stops further throttling.
2. **Inspect Why Hush Touched the App:**
   - Run `hush explain <pid-or-image.exe>` (for example, `hush explain code.exe`) to see the exact 10-step §5.2 eligibility verdict and which rule matched or exempted it.
   - Run `hush status` to verify active profile, throttled slot count, and `SafeMode` state.
3. **Permanent Exemption:**
   - Add an `[[rule]]` entry in `%LOCALAPPDATA%\Hush\config.toml`:
     ```toml
     [[rule]]
     match = { image = "my_app.exe" }
     action = "ignore"
     ```
   - Or switch `[general].mode = "observe"` to log decisions without touching OS attributes.
4. **Verify Zero Orphaned Attributes:**
   - Run `hush audit` to inspect `orphan_audit.tsv`.
   - On Windows, run `python bench/census.py snapshot` before and after testing to confirm all process priorities and QoS flags match baseline.

---

## RB-2: Hush Entered SafeMode

Hush enters `SafeMode` automatically to protect system stability when:
- **Crash Loop (`CrashLoop`):** 3 unexpected agent crashes occur within 10 minutes (24-hour safe mode).
- **Hook Misses (`HookMisses`):** 3 missed `EVENT_SYSTEM_FOREGROUND` events occur within 10 minutes.
- **Audio Probe Failures (`AudioProbeFailures`):** 3 out-of-process `hush probe-audio` failures/timeouts occur within 10 minutes.
- **Memory Ceiling (`MemoryCeiling`):** Agent private working set exceeds `[budget].private_ws_ceiling_mb`.

### Recovery Steps
1. Run `hush doctor` and `hush status` to identify the `SafeModeReason`.
2. Export a privacy-safe diagnostic bundle before resetting:
   ```powershell
   hush bundle --redact
   ```
   This writes `%LOCALAPPDATA%\Hush\hush-bundle-redacted.zip` containing `doctor.txt`, `status.txt`, `audit.tsv`, and `config.canonical.toml` with all process names replaced by deterministic `redacted-<hash>` tokens.
3. If the cause was a bad `config.toml` edit (for example, `private_ws_ceiling_mb` set too low), fix or remove `config.toml`; Hush automatically falls back to `config.lkg.toml` on invalid configs.
4. Clear the 24-hour lock when ready:
   ```powershell
   hush reset-safe-mode
   ```

---

## RB-3: Clean Upgrade & Rollback

### Upgrade
1. Stop the running supervisor and restore all processes cleanly:
   ```powershell
   hush stop
   ```
2. Verify `hush status` reports no active supervisor/agent and `hush audit` reports clean.
3. Replace `hush.exe` with the new binary and verify `hush doctor`.
4. Start the new version:
   ```powershell
   hush watch
   ```

### Rollback / Uninstall
1. Run:
   ```powershell
   hush uninstall --restore
   ```
   This stops Hush, restores any active throttled slots, and removes the `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Hush` autostart entry.
2. Delete `%LOCALAPPDATA%\Hush\` if you also want to remove local config, checkpoint, and audit files.
