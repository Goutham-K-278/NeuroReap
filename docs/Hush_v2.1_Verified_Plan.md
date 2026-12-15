# Hush v2.1: Verified Engineering Plan for a Tiny, Hard-to-Break Windows Resource Governor

**Version** 2.1 (final, independently verified) · **Date** 14 Dec 2026 · **Supersedes** v2.0 (11 Dec 2026) and v1.0 (10 Dec 2026) · **Owner** Goutham
**Platform** Windows only, x64 first · **Rigor tier** 3 for the safety layer, 2 for everything else (§1.5)
**Working name** "Hush" (search for name clashes before you publish)

> **How to read this document.** Every section explains *why* before *what*, so you learn the reasoning, not only the answer. Tags used throughout:
> **[Doc]** documented Win32 API · **[Undoc]** undocumented or semi-documented native API that may change · **[Verified 11-Dec-2026]** I checked it against a primary source today · **[Model-verified]** checked by the executable model in this repo (`hush_model_check.py`, §6.6) · **[Unverified]** I could not test it in this session; you must verify it in the named spike · **[Hypothesis]** a target or estimate that a measurement will confirm or kill.
> *This session had no Windows machine. Nothing here was run against real Win32 APIs. Section 17 lists exactly what is verified and what is not.*

---

## 0. Read this first

### 0.1 Verdict in seven lines

1. **The idea is worth building, and this version is safe to start from.** v2.1 is v2.0 after an independent verification pass (`VERIFICATION_REPORT.md`: 20 findings, **1 critical**, 8 major) and a fix pass in which **every fix is proven by a test that fails without it**.
2. **The critical defect was in my own v2.0 design:** the "never fight" rule dropped the undo slot when another program rewrote *any one* attribute of a throttled process, leaving Hush's EcoQoS on it forever. v2.0's checker could not see it (845 of 3,000 traces ended that way while the checker reported 0). v2.1 keeps **per-attribute ownership**, and the rebuilt model catches that exact regression.
3. **Evidence:** the rebuilt model (`hush_model_check.py` v2) runs 3,000 crash-injected traces with **0 baseline violations, full coverage of 12 dangerous paths, and all 16 deliberately broken variants caught**. Mutation score 63 % (was 50 %); the survivors are labels, equivalent mutants, redundant checks and benefit-only liveness paths (§6.6, §17).
4. **Six more design changes came out of verification:** audio probe moved out of the agent (it cannot be built with `windows-sys`, and COM would cost RAM), timers survive the tray menu, a clean-quit protocol exists, hogs can layer on demoted processes, only window-owning apps are demoted, and the screen-off state keeps a slow guard tick (§0.5).
5. **RAM stays a first-class requirement** (Private WS ≤ 3 MB target, 6 MB ceiling, CI-gated), which is why the daemon is Rust and the audio probe is a separate short-lived role.
6. **Dates are now honest.** v2.0's 29 April 2027 assumed about 175 hours for a first Rust and Win32 project. A stated three-point estimate gives about 327 hours. **MVP-lite late April 2027, full MVP late June, v1.0 late September (P50)**, with a recalibration rule after P1 (§0.3).
7. **Your first action is unchanged and now tested:** Spike S1 with `s1_lab.py` v2, whose rollback and per-attribute restore were exercised against a fake kernel32 (5 of 5 control-flow tests pass; the real Win32 calls remain to be confirmed on your machine).

### 0.2 What changed from v1.0 (the 15 changes that matter)

| # | Topic | v1.0 | v2.0 | Why (detail in §2) |
|---|---|---|---|---|
| 1 | Processes | Agent + elevated helper + watchdog + settings UI | **One binary, two roles** (agent, watchdog) + CLI. No helper | F3 |
| 2 | Undo record | JSON journal flushed to disk before each action | **Write-ahead ledger in shared memory** held by the watchdog, plus a debounced on-disk checkpoint for the double-fault case | F1 |
| 3 | Idle priority | Throttle = EcoQoS + idle priority + low memory priority, always | **EcoQoS + low memory priority only.** Priority drops (to Below Normal) only under CPU contention, via the hog governor | F4 |
| 4 | Eligibility | Skip by name, UWP, signer | Adds the **"explicit choice" rule** (only touch processes at Normal priority with system-managed QoS) and a **work-in-progress exemption** | F4, F6 |
| 5 | "0 % CPU" gate | CPU sampler gated by "CPU is high" (circular) | **Coalesced coarse timer, gated by display/idle/lock state**, escalating to a full snapshot only above threshold | F2 |
| 6 | Event robustness | Hook only | Hook **plus a 15 s reconcile tick** that cross-checks reality | F8 |
| 7 | Process discovery | ETW (admin) or snapshot fallback | **Snapshot-first (`NtQuerySystemInformation`)**; ETW dropped | F3 |
| 8 | Tray | "Native tray" | **Hidden top-level window** (not message-only) so it receives `TaskbarCreated`; handles logoff/shutdown/power | F9 |
| 9 | UI | Tray + optional WebView settings | **No WebView.** Native tray menu, TOML config, CLI. GUI is post-1.0 | F12 |
| 10 | Language path | Python prototype of the daemon, then port to Rust | **Python = lab only. The engine is written once, in Rust**, with a Rust walking skeleton and RAM gate first (tripwire at day 14) | F11 |
| 11 | Freezer | Phase 5, behind a beta flag | **Deferred past v1.0** with explicit entry criteria | F15 |
| 12 | Memory governor | Phase 3 before Rust | Memory priority stays (needs evidence). **Gated trim is a post-1.0 experiment** | §5.5 |
| 13 | Support matrix | Win10 22H2, Win11 23H2 to 25H2 | **Win11 25H2 + 26H2 primary**; 24H2 Ent/Edu secondary; Win10 22H2 best effort | F16 |
| 14 | Signing | "Get a certificate" | **Verified reality for a student in India** and a trust plan that works unsigned (§12.5) | F17 |
| 15 | Benchmarking | A/B with ≥ 5 runs | **A/A control**, ≥ 7 interleaved runs, effect must beat the measured noise floor | F18 |

### 0.3 Phase map, hours and honest dates

**Basis of the estimate (new in v2.1).** Three-point hours per phase (optimistic / likely / pessimistic), PERT mean = (O + 4L + P) / 6, first-time-Rust assumption, **9 h/week**, **one lost week per eight worked** (exams and placements), P80 = mean hours × 1.35 (the spread of three-point sums understates correlated risk). AI-assisted coding can shorten typing but not measuring, verifying unsafe code, or waiting on soak tests; treat v2.0's faster dates as a low-confidence "fast lane".

| Phase | Name | Hours O / L / P | Mean h | P50 end | P80 end | Gate | Stop here and you still have |
|---|---|---|---|---|---|---|---|
| **P0** | Lab and ground truth (Python) | 18 / 25 / 35 | 25.5 | 05 Jan 2027 | 13 Jan 2027 | G0 | A measured understanding of your machine |
| **P1** | Rust walking skeleton + **RAM gate** | 30 / 45 / 70 | 46.7 | 15 Feb | 09 Mar | G1 | A tiny native agent that observes |
| **P2** | **Safety core first** | 40 / 60 / 95 | 62.5 | 11 Apr | 22 May | G2 | A provably recoverable action framework |
| **P3** | Observe-only agent | 20 / 30 / 45 | 30.8 | 08 May | 27 Jun | G3 | A trustworthy "what I would do and why" tool |
| **P4** | **Throttler MVP (v0.1)** | 35 / 55 / 90 | 57.5 | **27 Jun** | 03 Sep | G4 | **A shippable, defensible MVP** |
| **P5** | Hog governor | 20 / 30 / 45 | 30.8 | 24 Jul | 10 Oct | G5 | A responsiveness feature with evidence |
| **P6** | Hardening and beta | 35 / 50 / 80 | 52.5 | 08 Sep | 11 Dec | G6 | A release candidate |
| **P7** | v1.0 gate | 15 / 20 / 30 | 20.8 | **26 Sep** | 04 Jan 2028 | G7 | **v1.0** |
| **P8** | Research track (post-1.0) | open | n/a | n/a | n/a | own gates | Option value, not obligation |

**Scope ladder (choose the target, not just the date).**

| Level | Contents | Hours | P50 | P80 |
|---|---|---|---|---|
| **L1 MVP-lite** | P0-lite (S1 to S4, S7) 15 h + P1 45 h + P2-lite 35 h (ledger, watchdog, safe mode, chaos C-01 to C-07) + P3-lite 15 h (24 h observe) + P4-lite 45 h (throttler, fixed grace, audio probe) | 155 | **29 Apr 2027** | 15 Jun 2027 |
| **L2 MVP** | P0 to P4 in full | 223 | 27 Jun 2027 | 03 Sep 2027 |
| **L3 v1.0** | P0 to P7 in full | 327 | 26 Sep 2027 | 04 Jan 2028 |

**Recalibration rule.** At the end of P1, compute *actual hours ÷ planned hours* (r). Rescale every later phase by r, bounded to 0.7 to 2.0, and re-publish the dates. If r > 1.6, drop to the L1 scope and say so. **Correct stopping points are after P4 (or L1), P5 or P6, never "skip the safety work".**

### 0.4 Straight talk (honest feedback, as you prefer it)

- **My own plan had a critical flaw and I did not catch it; verification did.** v2.0's headline claim ("0 orphaned modifications") was true only for the situations its checker could express. Treat every claim in this document the same way: ask what the check *cannot* see. Section 17 lists what is still unverified.
- **The biggest risk is scope and learning load, not Windows.** You are learning Rust, Win32 and OS internals during final year. v2.0's dates assumed about 175 hours; a stated estimate says about 327. The scope ladder (§0.3) lets you ship something real at L1 and decide later whether to continue.
- **The benefit may be small, and now I can say why.** Microsoft's QoS page (fetched 14 Dec 2026) says Windows already gives Low QoS to minimized or fully occluded windowed apps and their descendants, on battery. Hush's edge is *visible-but-unfocused* apps, AC power, and non-window processes. The benchmark therefore includes a control arm where no effect is expected (§10.4). A measured no-win is a valid, publishable result.
- **"Low RAM" is easy to fake and I do not want you to.** v2.1 measures **Private Bytes and Private Working Set**, allows one honest trim after initialisation, and keeps COM (audio) out of the resident process.
- **Freezing apps stays out of v1.0.** The idle app already costs about 0 % CPU, and a frozen process keeps its RAM.
- **I still could not run Windows.** The design is reasoned from primary sources and a model of the *logic*. Every Windows-specific claim is tagged and has a spike.

### 0.5 What independent verification changed (v2.0 to v2.1)

An independent pass (`VERIFICATION_REPORT.md`, tags [RAN] / [READ] / [INFERRED]) found 20 issues. Each row below says what changed and what proves it. IDs `VE-nnn` are the report's; the new flaw-register rows are F23 to F42 (§2.1).

| VE | Sev | Finding (short) | Resolution in v2.1 | Proof |
|---|---|---|---|---|
| 001 | **S1** | Never-fight rule left Hush's EcoQoS on a process when another program rewrote *one* attribute; checker blind | **Per-attribute ownership** (§6.1 INV-11, §6.2): each attribute restored only if it still holds the value Hush applied; another program's write transfers ownership of that attribute | Model M8 caught (1,079 of 3,000); lab-script test `external_memory_write...` passes |
| 002 | S2 | "Zero timers with display off" contradicted the tick duties | **Guard tick** 60 s while slots are in use; zero timers only when none; every state transition probes first (§4.4, §4.5) | Model M13 caught; the model also exposed a transition-re-arm bug, now fixed |
| 003 | S2 | Audible rule had no invariant | **INV-10** plus two checks (never throttle an audible process; bounded time to restore) | Model M7, M13 caught |
| 004 | S2 | Hog governor blocked by Hush's own QoS bit; one undo layer per slot | **Two layers** (T2 = QoS + memory priority, T3 = priority class) in one slot; eligibility per attribute with ownership (§5.2, §5.4) | Model M14, M15 caught (hog reached on 1,198 already-demoted processes) |
| 005 | S2 | Quit indistinguishable from a crash | **Exit-intent protocol** and `hush stop` (§4.3, §6.3) | Model M9 caught (2,275 of 2,275 quits) |
| 006 | S2 | M5 unmeasurable on real software | **Orphan audit:** exact on synthetic victims; audit log vs census sweep on real apps (§10.6) | Protocol defined; measured at G2/G7 |
| 007 | S2 | `windows-sys` has no COM audio interfaces | **Audio probe is its own short-lived role** (`hush.exe probe-audio`), built with the `windows` crate behind a feature gate; tripwires in ADR-9 (§4.1, §4.7) | Crate sources inspected; cost measured in S7 |
| 008 | S2 | No signal for helper processes; suite heuristic merges apps | **T2 only for window-owning apps and their descendants**; headless out-of-tree processes never demoted; signer+directory rule dropped (§5.2) | Rule defined; real-app tests P-29 |
| 009 | S2 | Schedule unsupported | Three-point estimate, scope ladder, recalibration rule (§0.3) | Arithmetic computed |
| 010 | S3 | "≤ 3 dependencies" false as resolved | Count **direct** dependencies; freeze the measured transitive count at G1; drop `serde_derive` (§4.7) | Crate closure computed |
| 011 | S3 | E4 omitted "on battery only" and the occluded-app Low QoS rule | E4 corrected; control arm added to the A/B (§1.6, §10.4) | Page re-read |
| 012 | S3 | Slot cleanup and bound unchecked; partial trees | **Group admission** (all siblings of one demotion event admitted or refused together), slot release, bound checks (§5.2, INV-8, INV-12) | Model M11, M12, M16 caught |
| 013 | S3 | No protocol for status block and decision ring | **Seqlock on every shared record** (§6.2) | Specified |
| 014 | S3 | Tray menu modal loop starves handle-based timers | Timers via **`SetCoalescableTimer`** (message-based); test C-15 (§4.2) | API present in windows-sys 0.61.2 |
| 015 | S3 | CI assumptions unproven | **CI split:** Linux for pure logic and fuzz; Windows for build; gates on a self-hosted Windows machine until S11 passes (§14) | Spike S11 |
| 016 | S3 | "Reproducible" conflated with pinned | "Pinned and attested" now; "reproducible" only after a two-clean-build hash match (§12.5) | Check defined |
| 017 | S3 | Lab script left process demoted on failure | `s1_lab.py` v2 with rollback and per-attribute restore (Appendix A) | 5 of 5 tests against a fake kernel32 |
| 018 | S4 | G7 undefined | G7 defined (P7) | Audit script |
| 019 | S4 | Safe-mode persistence, mapping creation order | Specified (§6.3) | Specified |
| 020 | S4 | Predictable object names | Create-or-fail check on first instance (§6.3) | Specified |

---

## 1. Frame (what exactly are we building, and how will we know it works?)

### 1.1 Outcome (one sentence)

> A background program for Windows that uses almost no memory, never destabilises the machine or loses the user's work, and measurably improves foreground responsiveness and background power use, by giving the OS scheduler better information through safe, reversible, explainable actions.

### 1.2 Success criteria (numbers are **[Hypothesis]** until the named gate measures them)

| ID | Criterion | Target | How measured | Gate |
|---|---|---|---|---|
| M1 | Resident memory, steady state after 10 min | **Private Bytes ≤ 4 MB and Private WS ≤ 3 MB**; hard ceiling 8 MB / 6 MB (CI fails above) | PDH `Process(hush)\Private Bytes`, `\Working Set - Private`; `hush doctor --mem` | G1, every CI run |
| M2 | Average CPU (**including audio-probe launches**) | < 0.05 % of one core over 1 h idle desktop; < 0.2 % in active use | Process cycle time delta, agent + probe processes | G4 |
| M3 | Periodic wakeups | ≤ 0.3 per second with display on and user active; **display off: at most 1 per minute while any slot is in use, zero otherwise** | WPA / `powercfg /energy` (spike S8) | G4 |
| M4 | Promotion latency (foreground event to restored) | P95 < 50 ms | Internal timestamps in the decision ring | G4 |
| M5 | **Orphaned modifications** (a process left changed with no way back) | **Exactly 0** on synthetic victims across the chaos suite; **0 unexplained orphan candidates** in a 72 h real-app soak | Ground-truth compare (victims); `hush audit` log vs `census.py` (real apps), §10.6 | G2, G7 |
| M6 | Foreground responsiveness under a synthetic hog | Improvement larger than the A/A noise floor | `hush bench` (§10) | G5 |
| M7 | Energy proxy: background CPU-seconds in a battery scenario | Reduction beyond noise **for visible-but-unfocused apps and on AC**; **no effect expected in the control arm** (minimized apps on battery, where Windows already applies Low QoS); or a documented no-win | `hush bench` (§10.4) | G4 |
| M8 | Hard page faults per second under pressure | **No increase** (any increase rejects the memory feature) | PDH `Memory\Pages Input/sec` | P8 |
| M9 | User "undo" / manual-override rate | Trending down release over release | Local decision ring only | Beta |
| M10 | Agent crashes in a 72 h soak | 0 (any crash is a bug with a regression test) | Watchdog restart counter | G7 |

### 1.3 Constraints and environment

| Item | Value |
|---|---|
| Builder | One student, 8 to 10 h/week, final year; knows Python and Java; Rust and Win32 are new |
| Platform | Windows only; user-mode only; **no kernel driver; no admin rights required** |
| Supported (verified, see E1) | **Windows 11 25H2 and 26H2 (primary)**; 24H2 Enterprise/Education (secondary, mainstream support to 12 Oct 2027); Windows 10 22H2 **best effort** (consumer ESU to 12 Oct 2027) |
| CPU families to cover | Intel hybrid, Intel non-hybrid, AMD, later ARM64 (Qualcomm) |
| Network | **None.** No telemetry, no updater, no sockets |
| Test hardware | Your own laptop first; testers later (§10.6). You will not own the full matrix |

### 1.4 Non-goals (excluded on purpose)

Kernel driver · "Clean RAM" button · standby-list purging · periodic working-set trimming · disabling services or registry "debloat" · killing processes · game tuning or overclocking · any network use · an elevated component · an embedded web view · freezing apps in v1.0.

### 1.5 Rigor tier and why

**Tier 3 for the safety layer** (ledger, watchdog, recovery, any future freezer): it is a long-lived always-on program that modifies other programs' scheduling state on a machine people rely on. A bug there causes user-visible damage that is hard to diagnose. This means a threat model (§11), a written pre-mortem (§13), a rehearsed rollback (§12.4), a staged rollout (§12.3) and an independent review before v1.0 (P7). **Tier 2 for the rest:** design note (this document), tests from risk, portability checks, a verification gate, a README.

### 1.6 Evidence log (facts the design rests on)

| ID | Claim | Source | Checked | Confidence |
|---|---|---|---|---|
| E1 | Win11 26H2 reached general availability in Sept 2026 as an enablement package (same platform as 24H2/25H2); consumer support to Oct 2029. Win11 24H2 Home/Pro reached end of updates on 13 Oct 2026. Win10 consumer ESU extended to 12 Oct 2027 | BleepingComputer and gHacks (Oct 2026), Windows Latest (3 Nov 2026) | 14 Dec 2026 (re-read) | High (several outlets agree and the gHacks article was re-read on 14 Dec 2026 for the exact dates; Microsoft's own release-health page still not opened) |
| E2 | `SetProcessInformation(ProcessPowerThrottling)` with `EXECUTION_SPEED` opts a process into EcoQoS; before Windows 11 the same state was labelled LowQoS; **if an app does not explicitly enable it, the system uses its own heuristics** | Microsoft Learn, SetProcessInformation | 14 Dec 2026 (re-read) | High |
| E3 | Setting `ControlMask = 0` returns the process to **system-managed** power throttling | Microsoft Learn, SetProcessInformation examples | 14 Dec 2026 (re-read) | High |
| E4 | Microsoft's QoS page: foreground windowed and **audible** processes are HighQoS; MMCSS audio threads are Deadline QoS; **minimized or fully occluded windowed processes and their descendants get Low QoS, which selects the most efficient frequency and cores on battery**; since 2025 the OS may lower the **foreground** app's QoS after input inactivity, **on battery only** (opt-out exists). The page lists classification sources without stating precedence between an app's explicit EcoQoS and the audible rule | Microsoft Learn, Quality of Service (re-read 14 Dec 2026) | 14 Dec 2026 | High for the quoted rules; **precedence Unverified** (S7, S8) |
| E5 | EcoQoS is meant for work that does not contribute to the foreground experience and should not be used for performance-critical or foreground work | Microsoft Learn, SetProcessInformation remarks | 14 Dec 2026 (re-read) | High |
| E6 | `windows-sys` current release **0.101.0 (30 Nov 2026, MSRV 1.85)**; the previous long-lived line was 0.61.x (0.61.2 on 6 Oct 2025, MSRV 1.71). `toml` 1.2.3, `serde` 1.0.230 | crates.io API | 11 Dec 2026 | High |
| E7 | Azure Artifact Signing (formerly Trusted Signing) public-trust is limited to organisations in the US, Canada, EU and UK and to individuals in the US and Canada (as of Feb 2026) | A developer's write-up (secondary); a second project wiki (Oct 2026) says UK individuals are excluded too | 11 Dec 2026 | Medium (secondary sources; re-check Microsoft's page before relying on it) |
| E8 | SignPath Foundation offers free signing for open-source projects; requires an OSI-approved licence, a public repo, an automated build, a published code-signing policy and approval; **it can decline small projects** | Several project wikis and write-ups (2026) | 11 Dec 2026 | Medium |
| E9 | Bare CPython on Linux: about 9.5 MB RSS (3.1 MB anonymous, 6.4 MB file-backed) with `ctypes` imported. **Linux numbers, indicative only** | Measured in this session | 11 Dec 2026 | High for Linux, **Unverified for Windows** (spike S9) |
| E10 | Carried from v1.0 and **not re-verified by me**: Efficiency mode = EcoQoS + idle priority class; Process Lasso SmartTrim and ProBalance parameters; Chromium/Firefox background-process priority; UWP lifecycle freezing; NtSuspendProcess hazards | v1.0 references | n/a | Medium; spikes S1, S8 re-check the ones that matter |
| E11 | `windows-sys` 0.61.2 and 0.101.0 contain 24 of 27 probed symbols (GetProcessInformation, SetProcessInformation, SetWinEventHook, SetWaitableTimerEx, **SetCoalescableTimer** (0.61.2), IsImmersiveProcess, NtQuerySystemInformation under the Wdk module, and others) but **none of the COM audio interfaces**; `windows` 0.101.0 has them, with 6 required direct dependencies (9.5 MB archive) | Crate sources from static.crates.io; crates.io API | 14 Dec 2026 | High |
| E12 | Constants and struct layouts in `s1_lab.py` (access rights 0x200 and 0x1000, info classes 0 and 4, version 1, EXECUTION_SPEED 1, MEMORY_PRIORITY_LOW 2) match the SDK metadata in windows-sys 0.61.2 | Crate source | 14 Dec 2026 | High |
| E13 | toml 1.2.3 + serde 1.0.230 (derive) + windows-sys 0.61.2 resolve to **at least 12 crates**, four of them proc-macro/syntax crates that run at build time | crates.io metadata (lower bound: semver ranges ignored, default-feature optionals of toml not counted) | 14 Dec 2026 | High (lower bound) |
| E14 | Microsoft's SetProcessInformation remarks tell applications to lower their own memory priority for background work, so another program rewriting one attribute of a throttled process is a documented, plausible event | Microsoft Learn | 14 Dec 2026 | High |
| E15 | `cargo-fuzz` on Windows MSVC and foreground-event fidelity on unattended hosted runners are supported only by older issue reports and third-party documentation | Web search | 14 Dec 2026 | Low to medium |

---

## 2. Deep review of v1.0: flaw register

I went through v1.0 part by part and asked of each: *what happens when this is slow, wrong, killed, or run on a machine I do not own?* Severity: **C** critical (can harm users), **H** high (breaks a stated goal), **M** medium, **L** low.

| ID | v1.0 part | Flaw and why it breaks | Sev | v2 fix |
|---|---|---|---|---|
| **F1** | Journal "flushed to disk before each action" to survive "power loss" | **Wrong tool for the failure.** Priority class, QoS and memory priority are properties of a *running process*; they vanish when it exits or the machine reboots, so power loss leaves nothing to undo. The real failure is *agent death while processes are still alive*. A disk flush per action also costs latency, battery and SSD writes | H | Ledger lives in **shared memory held by the watchdog** (survives agent death, zero disk I/O). A debounced checkpoint file covers the rare case where both die (§6.2, §6.3) |
| **F2** | "0 % CPU" sampler gated by "system CPU above threshold" | **Circular:** to know CPU is high you must sample CPU. The claim could not be true as written | M | Coarse **coalesced timer** (4 s, tolerance 1 s), *cancelled entirely* when display is off, session locked or user idle; full process snapshot only after two consecutive high samples (§4.5) |
| **F3** | Optional elevated helper + ETW process-start events | More processes, more RAM, an elevated attack surface, an installer problem, all to detect process starts **that do not need detecting early**: nothing is throttled until the grace period (≥ 20 s) has passed | H | **Delete the helper and ETW.** Discover processes from a snapshot at demotion time and on the reconcile tick |
| **F4** | Throttle always applies **idle priority class** to every demoted app | Idle class starves user-started long jobs (compile, export, encode, backup) the moment the user switches window; it can also cause priority inversion when a low-priority thread holds a lock others wait for. The energy benefit comes from EcoQoS, not from idle class | **C** (UX) | Demotion = **EcoQoS + low memory priority**. Priority drops (Normal to Below Normal, one step, reversible) **only when the CPU is contended** and only for sustained hogs (§5.4). Plus a **work-in-progress exemption** (§5.3) |
| **F5** | "UWP/packaged apps: skip" | **Too broad.** Many packaged apps are full-trust desktop apps that the OS lifecycle manager does *not* suspend; skipping them silently drops legitimate targets. The distinction is *immersive (UWP) vs packaged desktop* | M | Skip only `IsImmersiveProcess` [Doc, Unverified in spike S2]; treat packaged desktop apps like any other |
| **F6** | Safety by name list, then structural rules | Structural rules were good but missed the strongest signal: **the app or user already made an explicit choice.** A game, DAW or audio tool at High priority, or an app that set HighQoS on itself, is telling you "do not touch me" | H | **Explicit-choice rule:** only act when priority class is Normal **and** QoS control bit is clear (system-managed) (§5.2). Model-verified (§6.6) |
| **F7** | Audio check treated as one signal among many | E2 + E4: once *you* explicitly set EcoQoS, the OS no longer applies its own heuristic that keeps audible processes at HighQoS. **The audio check is therefore mandatory, not optional.** COM audio enumeration also loads extra DLLs, so it must not stay resident | H | Audio probe on a **short-lived worker thread** at demotion time and on the reconcile tick while anything is throttled; failure to probe means *do nothing* (§4.4). Cost measured in S7/S9 |
| **F8** | Focus tracking relies on the hook alone | Hooks can miss events across UAC's secure desktop, fast user switching, lock/unlock and heavy load. A missed event leaves the user working in a throttled app | H | **15 s reconcile tick:** compare `GetForegroundWindow()` with the engine's belief and restore on mismatch; costs microseconds (§4.4) |
| **F9** | Tray icon via a hidden window (unspecified) | A **message-only window cannot receive broadcast messages**, so it never sees `TaskbarCreated` and the tray icon **disappears after any explorer.exe restart** [Doc, recalled; verify in S2]. No handling of logoff/shutdown, so changes could outlive the session's intent | M | Hidden **top-level** window; re-add icon on `TaskbarCreated`; on `WM_ENDSESSION` restore everything first (§4.3) |
| **F10** | No single-instance rule, no multi-session story | Two agents would fight over the same processes; fast user switching and RDP create several sessions | H | Named mutex per session; act only on processes in **your own session**; pause under RDP policy (§4.3, §7) |
| **F11** | Python prototype of the daemon, then port to Rust "with trace-replay parity" | **Doubles the engine work** and builds parity machinery. Python can never meet the RAM goal (E9: about 9.5 MB bare on Linux). 4 to 6 weeks for a first Rust port is unrealistic | H | Python is the **lab and oracle only**; engine written **once in Rust**, tested against traces generated by the Python model (§8 ADR-1, §10.2) |
| **F12** | Optional WebView settings UI | WebView2 costs tens of MB per process while open and adds a large dependency; contradicts the product's reason to exist | M | **No WebView in v1.0.** Tray menu + `config.toml` + CLI; a native GUI can come later |
| **F13** | "Tree-aware" via parent PID | PPID is fragile: parents exit, PIDs are reused, launchers hand off to a different process (Steam-style) | M | Tree = **creation-time-validated** parent chain **∪** same job object **∪** same signer + same install directory **∪** window-owning processes; when unsure, treat as foreground (§5.2) |
| **F14** | Journal bounded? corrupt? | Unspecified: unbounded growth, torn last line, replay of already-undone entries | M | Fixed 256-slot ledger, seqlock write protocol, idempotent replay, CRC on the checkpoint (§6.2) |
| **F15** | Freezer in the v1.0 roadmap | Highest risk, weakest payoff: ghost windows, lock-holding deadlocks, missed notifications, EDR suspicion, and a frozen process **keeps its RAM** | **C** | **Deferred past v1.0** with entry criteria (§5.6, P8) |
| **F16** | Support matrix: Win10 22H2, Win11 23H2 to 25H2 | **Stale on 11 Dec 2026** (E1): 23H2 and 24H2 Home/Pro are out of support, 26H2 is current | L | Matrix in §1.3 |
| **F17** | "Get a code-signing certificate" | For an individual in India the common free/cheap routes are narrower than v1.0 implied (E7, E8) | M | Trust plan that works **unsigned** first, signing later (§12.5) |
| **F18** | "≥ 5 runs per arm", battery A/B | No noise floor, so you cannot tell an effect from luck; battery discharge on one laptop is noisy | M | **A/A control**, ≥ 7 interleaved runs, bootstrap interval, proxies first (§10.4) |
| **F19** | Anti-cheat: "never open handles to games" | You must open a handle to *classify* a process, so the rule is self-contradictory | M | **Name-first filter from the snapshot (no handle)** and **stand down before any handle is opened** when a fullscreen/game state is active (§5.2) |
| **F20** | Sleep/resume, Modern Standby, RDP, display changes not specified | Timers and hooks behave differently across these; stuck states appear after resume | M | Explicit handlers: suspend = no action; resume = full reconcile; display-off = demote policy, no periodic timers (§4.4) |
| **F21** | Spike snippet in §7.2 | Restores a hard-coded `NORMAL_PRIORITY_CLASS`, ignores `SetPriorityClass` failure, never reads original state | L | Appendix A shows the capture-and-restore version |
| **F22** | Logging unspecified | File logging costs RAM, disk and battery; unbounded logs fill disks | L | In-memory **decision ring** (32 KB) read by the CLI; file log off by default, size-capped (§12.1) |

> **Pattern behind the worst flaws.** F1, F4, F6 and F15 share one root cause: v1.0 asked *"how do I apply optimisations?"* The real problem is *"how do I decide when not to, and how do I guarantee I can always undo?"* v2 is organised around that second question.

### 2.1 Defects found by independent verification (F23 to F42)

Found after v2.0 was written, by `VERIFICATION_REPORT.md`. Severity as in that report (S1 critical, S2 major, S3 minor, S4 observation).

| ID | VE | Sev | Flaw in v2.0 | Fixed in |
|---|---|---|---|---|
| **F23** | 001 | **S1** | Whole-state compare in replay: one foreign write to any attribute dropped the slot and left Hush's EcoQoS on the process | §6.1 INV-11, §6.2 |
| **F24** | 002 | S2 | "Zero timers with display off" contradicted the reconcile/audio/kill-switch duties; a transition could also postpone the next probe | §4.4, §4.5 |
| **F25** | 003 | S2 | The "mandatory" audible rule had no invariant and no check | §6.1 INV-10 |
| **F26** | 004 | S2 | T3 blocked by Hush's own QoS bit; slot had one undo layer | §5.2, §5.4, §6.2 |
| **F27** | 005 | S2 | No intentional-exit signal; Quit looked like a crash | §4.3, §6.3, INV-13 |
| **F28** | 006 | S2 | M5 could not be observed on real software | §10.6, §15 |
| **F29** | 007 | S2 | COM audio interfaces absent from `windows-sys`; dependency story wrong | §4.1, §4.7, ADR-9 |
| **F30** | 008 | S2 | Helper processes serving the foreground app could be demoted; signer+directory rule merged unrelated apps | §5.2 |
| **F31** | 009 | S2 | Schedule had no stated basis | §0.3 |
| **F32** | 010 | S3 | "≤ 3 dependencies" false as `cargo` resolves it | §4.7 |
| **F33** | 011 | S3 | E4 omitted "on battery only" and the occluded-app Low QoS rule | §1.6, §10.4 |
| **F34** | 012 | S3 | Slot release and capacity unchecked; siblings could be split | §5.2, INV-8, INV-12 |
| **F35** | 013 | S3 | No consistency protocol for status block and decision ring | §6.2 |
| **F36** | 014 | S3 | Handle-based timers stop in a modal tray menu | §4.2 |
| **F37** | 015 | S3 | CI feasibility assumed (fuzz, hosted-runner foreground events) | §14 |
| **F38** | 016 | S3 | "Reproducible" claimed without a mechanism | §12.5 |
| **F39** | 017 | S3 | Lab script left a process demoted on failure | Appendix A |
| **F40** | 018 | S4 | Gate G7 undefined | §9 P7 |
| **F41** | 019 | S4 | Safe-mode persistence and mapping creation order unspecified | §6.3 |
| **F42** | 020 | S4 | Predictable shared-object names | §6.3, §11 |

---

## 3. What kind of problem is this? (class, hard parts, failure modes)

**Class:** a *supervisory controller that mutates other programs' scheduling attributes* on a machine it does not own. Two properties dominate everything:

1. **It has no authority over what it controls.** Programs, drivers, the OS and the user all change the same attributes. So every action must be *conditional* ("only if still in the state I expect") and *backing off* beats fighting.
2. **Its worst failure is silent and delayed.** A stuck throttle looks like "my app got slow", not "Hush crashed". So detection and recovery must be built in, not left to bug reports.

**Hard parts, in order:** (1) deciding when *not* to act; (2) guaranteed undo after any crash; (3) staying tiny while observing a whole system; (4) proving it helped.

### 3.1 Failure-mode table

| Component | Failure | Effect | Detection | Response |
|---|---|---|---|---|
| Agent process | Killed (Task Manager), crash, panic | Throttled apps stay throttled | Watchdog waits on agent handle | Watchdog replays ledger, restarts agent (crash-loop limited) |
| Watchdog process | Killed | No recovery for the next agent crash | Agent waits on watchdog handle | Agent restores everything, respawns watchdog (or enters safe mode) |
| Agent **and** watchdog | Both killed | Orphans possible (double fault) | Next agent start reads checkpoint | Startup reconcile from checkpoint; accepted residual risk otherwise |
| WinEvent hook | Event missed or hook silently dead | User works in a throttled app | 15 s reconcile tick | Restore + log "missed event"; 3 misses in 10 min opens safe mode |
| Process snapshot API | Fails or layout changes after a Windows update | No hog detection | Startup self-test + per-call error counter | Fall back to documented Toolhelp path; else disable hog governor |
| Audio probe | Hangs or fails | Might throttle an audible app | Worker-thread timeout (250 ms) | **Treat as "audio active"** (fail closed) |
| Actuator call | `ACCESS_DENIED`, process exited | Cannot throttle or restore | Return code | Count, skip, never retry in a loop; exited means drop the ledger slot |
| PID reuse | Ledger names a dead PID reused by another program | Wrong process modified | Creation-time compare | **Never act without matching creation time** (model-verified) |
| Another tool | Task Manager or the app itself changes the same attribute | We overwrite their choice | Compare current state to "state we applied" before restoring | **Do not fight:** skip restore, drop slot |
| Config file | Typo, invalid values, wrong schema | Daemon refuses to start or misbehaves | Validation at load | Keep **last-known-good**; start in safe mode with a clear message |
| Sleep/resume, Modern Standby | Timers lost or delayed, events batched | Stale state | Power notifications | Resume = full reconcile before any action |
| Session events | Lock, RDP connect, fast user switch | Acting on the wrong session | Session notifications, per-session mutex | Act only in own session; pause under RDP |
| Memory growth | Leak or unbounded structure in the daemon | Violates the product's purpose | Self-check every 15 s vs ceiling | Above 6 MB private WS: log, enter safe mode, restart via watchdog |
| Disk full or read-only | Checkpoint/log write fails | No double-fault protection | Write error | Continue (shared-memory ledger still works); surface in `hush doctor` |
| Windows update | Behaviour of QoS or snapshot API changes | Silent wrong behaviour | Startup self-tests, compatibility table | Degrade to observe-only per feature |
| Antivirus / EDR | Blocks or flags the binary | Install or runtime failure | User report, `hush doctor` | Minimal API surface, documented API list, signing path (§12.5) |
| Another program | Rewrites **one** attribute of a throttled process (e.g. memory priority) | Our other attribute could be orphaned | Per-attribute compare at restore | Restore only attributes that still hold our value; the rewritten one is theirs (INV-11) |
| Audio after demotion | App starts audio while throttled, especially with the screen off | Glitches; explicit EcoQoS removes the OS's own audible inference (E2, E4) | Audio probe at admission and on the tick | Restore QoS layer within one probe interval; guard tick runs while slots exist (INV-10) |
| Intentional exit | User Quit, uninstall, upgrade | Watchdog respawns the agent or holds the old exe | `exit_intent` in the ledger header | Watchdog stays down when intent is set and the ledger is empty (INV-13) |
| Capacity | Tree larger than free slots | Partially throttled tree | Group admission check | Admit all siblings of the event or none (INV-12); late joiners are individual |
| Probe helper | `probe-audio` hangs or crashes | Cannot tell if audible | 250 ms kill timeout | Treat as audible; count it; 3 in 10 min opens safe mode |

---

## 4. Architecture v2

### 4.1 Process model (deliberately boring)

```
 ┌──────────────── one binary: hush.exe, four roles ───────────────────────────────────┐
 │ run          AGENT (autostart at logon, user session, NO admin)                       │
 │              main thread: message loop = hook callbacks + tray + WM_TIMER ticks      │
 │              + power/session notifications + command events; engine runs inline      │
 │ watch        WATCHDOG: waits on the agent; replays the ledger; restarts per policy;  │
 │              honours exit intent                                                      │
 │ probe-audio  SHORT-LIVED (spawned by the agent, 250 ms budget): COM, list audible    │
 │              PIDs, print them, exit. Never resident; COM never loads in the agent    │
 │ status | explain | pause | resume | stop | doctor | audit | bench | uninstall --restore│
 │              CLI: reads shared memory, signals a named event. No server, no pipe     │
 └───────────────────────────────────────────────────────────────────────────────────────┘
   shared, ACL = current user + SYSTEM, per-session names:
     Local\HushLedger-<sid-hash>   16 KB  header (magic, version, recovering flag, exit_intent,
                                           crash counter, safe_until) + 256 undo slots × 64 B
     Local\HushStatus-<sid-hash>   40 KB  status block + decision ring (256 × 128 B)
     Local\HushCmd-<sid-hash>-*    named auto-reset events: pause / resume / reload / stop
     Local\HushReady-<sid-hash>    startup handshake (§6.3)
```

**Why one binary with several roles.** The OS maps the same image once and shares those pages across processes, so extra roles cost little *private* memory, and there is one artifact to sign, install, version and test. **Why no elevated helper, no pipe server, no WebView.** Each is a process or thread, a parser and an attack surface; the CLI reads memory the agent already maintains.

**Why the audio probe is its own process (new in v2.1, F29).** `windows-sys` has no COM interfaces (E11); the `windows` crate does, with a bigger dependency tree. Loading COM in the resident agent would keep its DLLs, heap and apartment in the process that must stay near 3 MB, and a hung audio service could stall it. A separate short-lived process keeps all of that out of the agent, can be killed on a timeout, and confines the larger dependency to one code path. The price is a process launch per probe; ADR-9 sets the measurement and the tripwire to move the probe back in-process if that price is too high.

**Why a user-session agent and not a Windows service.** Services run in Session 0 and cannot observe the user's desktop windows, so a service cannot see focus changes. **[Doc]**

### 4.2 Thread model: one thread does almost everything

| Thread | Job | Never does |
|---|---|---|
| **Main** (Normal priority) | `GetMessage` loop: WinEvent callbacks (out-of-context hooks are delivered here, which requires the message loop **[Doc]**), tray messages, **`WM_TIMER` from `SetCoalescableTimer`** for demotion deadlines and ticks, power and session notifications; `MsgWaitForMultipleObjectsEx` for command events; runs the engine inline | COM, disk I/O, unbounded waits, anything that can hang on another program |
| **Checkpoint worker** (ephemeral) | Atomic write of the checkpoint file at most once per 30 s, only when the slot set changed | Touching engine state |

**Why message-based timers (F36).** A tray popup menu or dialog runs its own modal message loop on this thread. Waitable-timer and event handles waited on by `MsgWaitForMultipleObjectsEx` are not serviced inside that loop, which would stop demotion deadlines and the reconcile tick while a menu stays open. `SetCoalescableTimer` delivers `WM_TIMER` messages with a tolerance, so coalescing is kept and the modal loop dispatches them. `SetCoalescableTimer` exists in `windows-sys` 0.61.2 (E11); that it keeps firing inside the menu loop is **[Unverified]**: **chaos test C-15** opens the menu for 90 s and expects the tick to fire. Command events (pause, stop) wait until the menu closes; that is documented behaviour.

**Why one thread.** The engine is a state machine whose bugs are races. A single thread removes the class: no locks, no check-then-act windows, no extra stacks. Each handler costs microseconds, far below the 50 ms promotion target (M4). **Do not throttle the agent's own main thread.**

### 4.3 Lifecycle, exit intent and "do no harm on exit"

| Event | Handler |
|---|---|
| Start (`hush run`) | Named mutex per session (second instance exits); **create the ledger mapping with create-or-fail** (an already-existing object on first start means squatting, so start in safe mode, F42); spawn the watchdog and wait for the `Ready` handshake (5 s, else safe mode); validate config (keep last-known-good); startup self-tests (snapshot layout; QoS read/write round-trip on **itself**); **replay any undo from the mapping and the checkpoint first**; only then enter normal mode |
| **Quit** (tray, `hush stop`, uninstall, upgrade) | Restore everything, **verify the ledger is empty**, write `exit_intent` (1 quit, 2 stop/uninstall/upgrade, 3 end of session), exit with code 0. The watchdog, seeing intent set and the ledger empty, exits too. `hush stop` waits until both processes are gone (5 s timeout), so replacing the executable is safe (F27) |
| Crash or kill | No intent set: the watchdog replays and restarts per §6.3 |
| `WM_QUERYENDSESSION` / `WM_ENDSESSION` | Restore everything **before** returning; intent 3 |
| `TaskbarCreated` | Re-add the tray icon (requires a **top-level hidden window**, F9) |
| `WM_POWERBROADCAST` suspend / resume | Suspend: stop acting. Resume: full reconcile and probe, then re-arm timers |
| Display on/off, `WTS_SESSION_LOCK` / `UNLOCK` / remote connect | **Every state transition runs an immediate reconcile and audio probe, then re-arms the timers** (the model found that re-arming first can postpone the next probe past its bound) |
| `hush pause` / tray Pause | Restore everything, stop acting, keep observing |
| `hush uninstall --restore` | Same as stop, then remove the autostart entry and the checkpoint; never deletes user config silently |

### 4.4 Event sources and ticks (event-driven first, slow ticks second)

| Signal | API | Purpose | Admin? |
|---|---|---|---|
| Foreground changed | `SetWinEventHook(EVENT_SYSTEM_FOREGROUND)` with `WINEVENT_OUTOFCONTEXT` + `WINEVENT_SKIPOWNPROCESS` **[Doc]** | Core trigger | No |
| Minimize / restore | `EVENT_SYSTEM_MINIMIZESTART/END` | Re-evaluate the foreground set | No |
| **Reconcile tick, display on** | `SetCoalescableTimer`, 15 s, tolerance 5 s | Foreground cross-check, prune dead processes, `DISABLED` file, memory self-check | No |
| **Audio probe cadence** | One `probe-audio` launch (returns all audible PIDs) | At admission of a demotion group; then every **30 s** while any slot is in use (display on), **60 s** with display off. Parameter in config; measured in S7 | No |
| **Guard tick, display off** | `SetCoalescableTimer`, 60 s, tolerance 30 s, **armed only while at least one slot is in use** | Same duties as the reconcile tick plus the audio probe. With no slot in use there is **no timer** | No |
| **State transitions** | Display on/off, lock/unlock, resume, RDP connect/disconnect | **Immediate reconcile and probe, then re-arm** | No |
| Power source, battery saver | `RegisterPowerSettingNotification` | Switch policy | No |
| Sleep / resume | `WM_POWERBROADCAST` | Stop / full reconcile | No |
| Session lock, unlock, remote | `WTSRegisterSessionNotification` | Policy and per-session behaviour | No |
| Fullscreen, game, presentation | `SHQueryUserNotificationState` **[Doc]** | **Stand down completely** | No |
| Memory pressure (post-1.0 only) | `CreateMemoryResourceNotification` wait handle | Gate for the trim experiment | No |
| User idle | `GetLastInputInfo` | Longer grace when active | No |

**Why the guard tick exists (F24).** With the screen off, every non-audible background process is demoted after 0 s (§5.3). Nothing tells Hush when one of them starts audio later (a call, an alarm), and an explicit EcoQoS removes the OS's own audible inference (E2, E4). A 60 s tick, armed only while something is throttled, bounds the exposure; the model checks the bound (INV-10).

### 4.5 CPU sampler (fixing the circular gate, F2)

```
display off | locked | user idle > 5 min | on RDP   ->  the CPU SAMPLER has no timer
                                                        (the guard tick of §4.4 is separate and exists
                                                         only while a slot is in use)
otherwise:  every 4 s (tolerance 1 s)  GetSystemTimes()          ~ microseconds
            if total CPU > 70 % for 2 samples  ->  snapshot every 2 s until calm for 10 s
snapshot = NtQuerySystemInformation(SystemProcessInformation) [Undoc but long-stable;
           what Task Manager-style tools and psutil's Windows backend use; present in windows-sys
           under the Wdk module, E11]; one call returns every process's CPU times, no handles
fallback  = CreateToolhelp32Snapshot + GetProcessTimes on candidates only [Doc]
```

**Why this is honest.** The always-on cost is one coalesced sampler firing at most 0.25 times a second *only while the user is actively using the machine*, a 15 s reconcile tick, and event callbacks. With the screen off there is at most one guard tick per minute, and only while something is throttled. **[Hypothesis]** until WPA confirms in S8.

### 4.6 Memory budget (design numbers; **[Hypothesis]** until Gate G1)

| Component | Budget | Notes |
|---|---|---|
| Process table | ≤ 64 KB | ≤ 512 processes × 96 B; fixed capacity, reject beyond |
| Timer heap + per-process state | ≤ 24 KB | Bounded by process table |
| Ledger mapping | 16 KB | 256 slots × 64 B, shared |
| Status block + decision ring | 40 KB | Shared; not private memory |
| Config (parsed rules) | ≤ 16 KB | Parser buffers freed after load |
| `probe-audio` helper | transient, not resident | ≤ 3 MB private WS, ≤ 30 ms per launch, ≤ 0.02 % average CPU at the configured cadence; tripwire in ADR-9 |
| Main thread stack | small commit | Do not create extra threads that commit stacks |
| Runtime, imports, heap overhead | rest | Measured, not guessed |
| **Totals** | **Private Bytes ≤ 4 MB, Private WS ≤ 3 MB** | Ceiling 8 MB / 6 MB fails CI |

**Rules that keep it small (enforced by review and CI):** no async runtime; no regex engine (use a tiny glob matcher); no `clap` (hand-parse a handful of subcommands); no logging framework; `panic = "abort"`, `opt-level = "z"`, `lto = "fat"`, `codegen-units = 1`, `strip = true`; system allocator; fixed-capacity buffers on hot paths; every collection has a documented upper bound (INV-8). **The one allowed trim:** call `SetProcessWorkingSetSize(self, -1, -1)` *once* after initialisation to drop init-only pages, and report both numbers honestly in `hush doctor`.

### 4.7 Dependencies (few, pinned, and counted honestly)

| Crate | Why | Decision |
|---|---|---|
| `windows-sys` | Raw Win32 bindings for everything except COM audio (24 of 27 probed symbols present, E11) | **Pin exactly.** Start on **0.61.2** (stable for 14 months, MSRV 1.71); move to 0.101.x only after it is ≥ 14 days old with a patch release and your build passes |
| `windows` | **Only** the `probe-audio` role: `IMMDeviceEnumerator`, `IAudioSessionManager2`, `IAudioSessionEnumerator` (E11) | Pin exactly; **feature-gated** to that module and minimal features (`Win32_Media_Audio`, `Win32_System_Com`, `Win32_Foundation`); has 6 required direct dependencies, counted in the freeze below. Tripwire in ADR-9 |
| `toml` | Parse `config.toml` once | `default-features = false`, parse feature only, **no `serde` and no `serde_derive`**: read into `toml::Table` and validate by hand (feature names **[Unverified]**, confirm at P1). Dropping the derive removes four build-time proc-macro crates (E13) |

**Counting rule (F32).** The Definition of Done counts **direct** dependencies (at most 3) and **freezes the transitive count measured by `cargo tree` at Gate G1**, recorded in `docs/deps.md` and enforced by `cargo deny` bans and an allow-list. Any new transitive crate needs an ADR line. Every other need is at most 100 lines of your own code. `cargo deny` and `cargo audit` in CI; `Cargo.lock` committed; build with `--locked`.

---

## 5. Policy design (when to act, and mostly when not to)

### 5.1 Action tiers (escalation ladder)

| Tier | Action | Default | Ships in |
|---|---|---|---|
| T0 | **Never touch** (structural and policy rules, §5.2) | Always | v0.1 |
| T1 | **Observe** and explain | On | v0.1 |
| T2 | **Demote:** EcoQoS + low memory priority on eligible background processes | On | v0.1 |
| T3 | **Restrain hogs:** one step down in priority class, only under CPU contention, temporary | On | v0.5 |
| T4 | Working-set trim, gated by real memory pressure | **Off, experimental** | post-1.0 (P8) |
| T5 | Freeze (suspend) | **Not built** | post-1.0, only if entry criteria met (§5.6) |

### 5.2 Eligibility: default-deny, cheap checks first, handle last

Evaluate in this order. **The first "no" ends the evaluation.** Steps 1 to 4 use only the process *snapshot* (no handle opened), which is what makes the anti-cheat stand-down real (F19).

| # | Check | Must be | Source |
|---|---|---|---|
| 1 | **System-level stand-down:** fullscreen app, D3D exclusive, presentation mode, or `pause` active | None active | `SHQueryUserNotificationState`, state flags |
| 2 | **Session and ownership:** same session as the agent, same user, not session 0, not a service | Yes | Snapshot |
| 3 | **Name deny-list (no handle):** shell and input stack, security software, VPN and remote-desktop clients, IMEs, accessibility tools, known anti-cheat and game launchers, Hush's own binary | Not listed | Snapshot image name + built-in list + user list |
| 4 | **T2 population (new, F30):** the process **owns a visible top-level window, or descends (creation-time-validated parent chain) from one that does.** Headless processes outside such a tree (language servers started elsewhere, build daemons, container and database back ends) are **never T2 candidates**; they can only meet T3 under CPU contention | Yes for T2 | Snapshot + window enumeration |
| 5 | **Structural (now open a limited handle):** not critical, not protected (PPL), not elevated unless the agent is, **not immersive (UWP)** [F5], image path and signer plausible | Pass | `QueryFullProcessImageName`, token, `IsImmersiveProcess` |
| 6 | **Explicit-choice rule, per attribute (F23, F26):** each attribute a layer writes must be at its default **or owned by Hush** (owned = the ledger holds it and the current value equals the value Hush applied). T2 needs QoS control bit clear (or owned) **and** priority class Normal (or owned). T3 needs priority class Normal (or owned) **and** QoS control bit clear (or owned). An explicit HighQoS or raised priority class set by anyone else blocks both layers. Memory priority is captured and restored whatever it holds | Yes | `GetPriorityClass`, `GetProcessInformation(ProcessPowerThrottling)`, `(ProcessMemoryPriority)` + ledger |
| 7 | **Not foreground:** not in the foreground set = window-owning process ∪ its validated tree ∪ same job object ∪ owner/ancestor-window processes. **The v2.0 "same signer + install directory" clause is dropped:** it merged every app of a suite (Office, Adobe, JetBrains) into one set | Yes | Engine state |
| 8 | **Not audible** (mandatory, INV-10) and not using mic or camera [Unverified detection, spike S7]; **probe failure counts as audible** | Yes | `probe-audio` |
| 9 | **Not work-in-progress** (§5.3) | Yes | Engine state |
| 10 | **Not on the user's `ignore` rules**; precedence *user rule > structural safety > profile default*; a user rule can **never** override T0 without `i_know_what_i_am_doing = true` | Yes | Config |

**Group admission (F34, INV-12).** Demotion is judged per *tree per demotion event*. Collect the members that pass steps 1 to 9; count those that do not already hold a slot; if free slots are fewer, **refuse all of them**, otherwise **admit all**. A process that appears later is judged on its own and is simply not throttled if no slot is free (the safe direction). The model found that admitting the first sibling without reserving room lets other trees take the remaining slots in the same instant; making demotion one group operation removes that.

**Why the rule is per attribute (F23).** v2.0 compared the whole state at restore time. When another program rewrote *any* one attribute, Hush concluded "someone else owns this" and dropped its undo, leaving its own EcoQoS bit on the process for good (845 of 3,000 model traces; E14 says the triggering call is one Microsoft tells applications to make). Ownership now follows each attribute separately.

**Why headless out-of-tree processes are excluded from T2 (F30).** Hush cannot see which process the foreground app is waiting on. A window-owning app and its descendants are the population the OS itself already classifies as background when hidden (E4); a windowless helper started elsewhere is exactly the kind of process another app may depend on. INV-9 (uncertainty means do nothing) decides.

### 5.3 Grace periods, adaptive and honest

| Context | Grace before demotion | Reasoning |
|---|---|---|
| AC power, user active | 45 s | Little to gain, much to annoy |
| Battery | 20 s | Saving matters |
| Battery saver on | 10 s | The user asked for savings |
| Display off or session locked (and not audible) | 0 s, **then the guard tick keeps probing audio while any slot is in use (§4.4)** | Nobody can be waiting on the window; **strongest battery win** |
| Alt-Tab storm (> 4 switches in 10 s) | Extend to 2× | Avoid thrash |

**Promote instantly, demote lazily:** the first foreground event restores synchronously; the grace timer only delays demotion. **Work-in-progress exemption** [Hypothesis, tune in P3]: a process tree that was foreground within the last 10 min **and** used more than 15 % of one core averaged over the last 30 s is treated as "the user's job is running" (build, export, render, large copy) and is exempt unless battery is below 20 %. This replaces v1.0's blanket idle class, which would have slowed exactly those jobs.

### 5.4 Hog governor (T3, ProBalance-style, layered over T2)

1. **Gate:** sample only when the sampler (§4.5) reports sustained high total CPU.
2. Compute per-process CPU % from snapshot deltas. Candidates are background processes, **including processes T2 already demoted and headless processes** (T3 is the only layer that may touch those, and only under contention), that pass §5.2 steps 1 to 3, 5, 6, 7 and 10, and exceed 25 % for 8 s.
3. **T3 writes only the priority class** (Normal to Below Normal, one step) into the **same slot** as T2's attributes, in its own attribute fields; it never rewrites a slot wholesale (model mutation M14). A process with no slot needs a free one; at capacity T3 does nothing.
4. **Layer-only restore:** after 10 s of calm, restore the priority attribute alone. Promotion (focus) restores every layer. Each attribute is restored only if it still holds the value Hush applied (INV-11).
5. Never raise anything above its original priority.

**Why this section changed (F26).** In v2.0, step 5 of the eligibility ladder required the QoS control bit to be clear, but T2 sets that bit, so T3 could never act on a process T2 had demoted, which is the common case. Ownership-aware eligibility fixes this; the model reaches T3 on already-demoted processes 1,198 times, and the variant that reintroduces the v2.0 rule never does (mutation M15).

**Test that proves it does no harm:** a legitimate long job (video encode, compile) in the background must finish in nearly the same wall time (≤ +10 %) while a foreground task gets faster. If it fails, T3 stays off by default.

### 5.5 Memory: what stays and what moves out

| Feature | v2 decision | Why |
|---|---|---|
| **Low memory priority** for demoted processes | In T2, **pending spike S6/S7 evidence** | Documented, reversible, and tells the memory manager which pages to evict first under pressure. Kept only if the pressure experiment shows no harm |
| Periodic or scheduled trim | **Never** | The "RAM cleaner" anti-pattern: pages fault straight back |
| Standby-list purge | **Never** | Standby is your disk cache |
| Pressure-gated trim of one big idle background process | **Post-1.0 experiment (P8)** | Needs a low-memory notification **and** a high page-in rate; self-correcting penalty if hard faults rise within 10 s |
| Leak advisor | Optional notification, never kills | Post-1.0 |

### 5.6 The freezer: deferred, with entry criteria

**Why not in v1.0.** (1) Payoff: an idle app costs about 0 % CPU already, and a suspended process **keeps its working set**, so freezing does not lower RAM. (2) Cost: ghost windows, lock-holding deadlocks, expiring keepalives, missed notifications, EDR suspicion of any tool that suspends other processes. (3) It needs the whole safety layer plus a circuit breaker to be tolerable. (4) `NtSuspendProcess` is **[Undoc]**.

**Entry criteria to build it (all must hold):** v1.0 shipped; Phase 3 telemetry shows at least three apps you actually use burn background CPU or wakeups **after** T2 throttling; the chaos suite passes with the freezer enabled in a test build; a per-app opt-in design exists; and the model (§6.6) has been extended with suspend/resume count discipline and still passes.

**Cheaper alternatives to evaluate first:** tighter T2 for the offending app; `IGNORE_TIMER_RESOLUTION` for timer-heavy apps [Doc, E2]; asking the vendor. A hard CPU cap through a job object is documented, but **a process cannot be removed from a job once assigned**, so it is effectively irreversible for the process's life and rejected.

### 5.7 Profiles and `config.toml` (v2 sketch)

| Profile | Behaviour |
|---|---|
| **Balanced** (default) | T2 + T3 |
| **Battery saver** | Shorter grace, T2 applied to more categories |
| **Performance / game** | Stand down entirely while fullscreen/game |
| **Presentation / focus** | Do nothing visible; no notifications |
| **Observe only** | Collect and explain only (first 24 h after install; also safe mode) |

```toml
schema_version = 2                 # unknown newer versions -> refuse to load, keep last-known-good

[general]
mode = "balanced"                  # observe | balanced | battery | performance
stand_down_on_fullscreen = true

[demote]
enabled = true
grace_seconds = { ac = 45, battery = 20, saver = 10, locked = 0 }
apply = ["ecoqos", "memory_priority_low"]       # no "priority_idle" in v2
population = "window_owners"                   # ADR-10: window-owning apps and descendants only

[hog_governor]
enabled = true
cpu_percent = 25
sustained_seconds = 8
action = "below_normal"
restore_after_calm_seconds = 10

[work_in_progress]
foreground_within_minutes = 10
cpu_percent_30s = 15
exempt_unless_battery_below = 20

[audio_probe]
mode = "helper"                    # helper | in_process (ADR-9 tripwire decides)
interval_seconds = { display_on = 30, display_off = 60 }
kill_after_ms = 250

[ticks]
reconcile_seconds = 15
guard_seconds = 60                 # display off; armed only while a slot is in use

[budget]                           # the daemon polices itself
private_ws_ceiling_mb = 6

[[rule]]
match  = { image = "spotify.exe", signer = "Spotify AB" }   # match on path+signer, never name alone
action = "ignore"
```

---

## 6. Safety design (what makes it hard to break)

### 6.1 Invariants (each is a testable sentence, each has a mutation that must fail it)

| ID | Invariant | How it is enforced | Evidence (traces caught of 3,000) |
|---|---|---|---|
| **INV-1** | **Write-ahead, per attribute:** the undo record for an attribute is valid in the ledger *before* that attribute is written | Ledger write, then actuator | M2 apply-before-ledger: 701 of 3,000 |
| **INV-2** | **Promote instantly:** after a foreground event no process in the foreground set holds a Hush change | Synchronous restore in the handler | M3: 1,958 of 3,000 |
| **INV-3** | **Identity:** every action is bound to *(handle, creation time)*; a recycled PID is never touched, even when its state coincides with a value Hush applied | Open, compare creation time, then act; replay does the same | M4: 281 of 3,000 |
| **INV-4** | **Grace honoured:** nothing is demoted earlier than its grace period after its last demotion event | Generation counter on every timer | M1: 357 of 3,000 |
| **INV-5** | **Never fight:** an attribute is never written back over a value another program wrote after Hush | Compare-then-write, per attribute | M6: 1,265 of 3,000 |
| **INV-6** | **Restore the saved original**, not a default | Ledger stores the original per attribute | M5: 2,207 of 3,000 |
| **INV-7** | The daemon, its watchdog, its probe and the CLI are never targets | Hard-coded self-exclusion | Unit test |
| **INV-8** | **Bounded and released:** every table has a fixed upper bound; slots of exited processes are released; capacity is fully usable | Fixed capacities; cleanup on reconcile | M12 stale slots: 1,350 of 3,000; M16 off-by-one: coverage assertion |
| **INV-9** | **Uncertainty means do nothing** (fail open for the user, closed for the actuator) | Every unknown or error path returns "skip" | Review checklist + chaos |
| **INV-10** | **Never throttle an audible process; restore within one probe interval of audio starting** | Probe at admission; re-probe on the tick; probe failure = audible | M7: 1,199 of 3,000; M13 no tick with display off: 305 of 3,000 |
| **INV-11** | **Attribute ownership:** Hush restores exactly the attributes that still hold what it applied; a foreign write to one attribute transfers that attribute only | Per-attribute replay (§6.2) | M8 whole-state compare (the v2.0 flaw): 1,079 of 3,000; M14 layer clobber: 1,165 of 3,000 |
| **INV-12** | **Group admission:** the siblings of one demotion event are all admitted or all refused | One group handler | M11 per-process capacity: 251 of 3,000 |
| **INV-13** | **Intentional exit stays exited:** after Quit or stop the watchdog does not restart the agent | `exit_intent` in the ledger header | M9: 2,275 of 3,000 |
| **INV-14** | **Safe mode acts on nothing:** after a crash loop, no change is applied | Engine started with `safe = true` | M10: 306 of 3,000 |
| **INV-15** | **The engine's belief matches ground truth:** a process the engine calls THROTTLED really carries Hush's change, and a restart rebuilds state | Reconcile | Check `engine-belief-diverged` (added after mutation testing) |

Liveness (not safety): the hog governor must be reachable on already-demoted processes (M15: coverage assertion).

### 6.2 The ledger (the heart of recovery), per attribute

**Layout:** a pagefile-backed named file mapping with an ACL for the current user and SYSTEM only. Header (magic, version, agent generation, `recovering` flag, **`exit_intent`**, **crash counter and `safe_until`**) + **256 slots × 64 B**:

```
slot: seq:u32 | pid:u32 | ctime:u64 (creation FILETIME) | mask:u32 (bit0 PRIO, bit1 QOS, bit2 MEM)
      prio: orig:u32, applied:u32
      qos : orig_control:u32, orig_state:u32, applied_control:u32, applied_state:u32
      mem : orig:u32, applied:u32                                   -> 52 bytes used, padded to 64
```

**Layers share one slot.** T2 owns the QoS and memory fields; T3 owns the priority fields. A layer fills only its own fields and sets its own mask bits; **it never rewrites the slot wholesale** (that is mutation M14, which loses the other layer's undo).

**Write protocol (seqlock):** set `seq` odd, fill the layer's fields and mask bits, set `seq` even, **then** write each attribute. A reader ignores a slot whose `seq` is odd because nothing of that update has been applied yet. A crash leaves either "not applied, slot not yet valid" or "applied, slot valid". **[Model-verified]**

**Replay (idempotent; used by agent restore, watchdog, startup, quit):**
```
for each valid slot:
    h = OpenProcess(QUERY_LIMITED | SET_INFORMATION, pid)
    if h fails or creation_time(h) != slot.ctime:  clear slot; continue            # INV-3
    cur = read priority, QoS (control,state), memory priority
    for each attribute whose mask bit is set (or only the requested layer's):
        if cur[attr] == slot.applied[attr]:  write slot.orig[attr]                  # INV-11
        # else: another program wrote it after us; it is theirs, leave it
        clear that mask bit
    if mask == 0: free the slot                                                     # INV-8
```
Restoring twice is harmless. **Accepted limitations:** (L-1) a foreign write of the *same value* Hush applied is indistinguishable from Hush's own and is restored; (L-2) Windows has no compare-and-swap for these attributes, so a write can land between our read and our write.

**Why shared memory and not a file (F1).** Process attributes do not survive the process or a reboot, so durability against power loss is pointless; what must survive is *the agent's death*. A mapping stays alive while any process holds a handle, and the watchdog holds one.

**Double fault:** `ledger.ckpt` (CRC32 + version; also stores `safe_until`) is rewritten atomically at most every 30 s and only when the slot set changes. At the next start, if the mapping is fresh but the checkpoint lists slots, replay them with the same identity and ownership checks. After a reboot every entry fails the creation-time check and is dropped, which is correct.

**Every shared structure has a consistency protocol (F35).** The status block has a header `seq`. The decision ring has a monotonic `head:u64` and a per-record `seq` (odd while being written). Readers copy a record, re-read its `seq`, retry up to 3 times, bounds-check every index and length, and treat all fields as untrusted input.

### 6.3 Supervision

| Rule | Detail |
|---|---|
| Mutual watch | Agent waits on the watchdog's process handle; watchdog waits on the agent's. **Whoever survives performs the replay**, guarded by a compare-exchange on the header's `recovering` flag |
| **Exit intent (F27, INV-13)** | The agent writes `exit_intent` only after restoring everything and verifying the ledger is empty. A watchdog that sees an agent exit **with intent set and an empty ledger exits too**; with no intent it treats the exit as a crash. `hush stop` waits for both to be gone before returning |
| Restart policy | Exponential backoff (1 s, 2 s, 4 s ...). **Crash-loop breaker:** 3 crashes in 10 minutes starts the agent in **safe mode (observe only)**; the crash counter and `safe_until` (24 h) live in the **ledger header and the checkpoint**, so a restart of either role keeps them (F41). `hush reset-safe-mode` clears it |
| **Mapping creation and handshake (F41, F42)** | The launching agent creates the mapping with **create-or-fail** (the per-session mutex guarantees no legitimate instance exists, so an already-existing object means squatting: start in safe mode and say so). It then spawns the watchdog, which opens the mapping and signals `Local\HushReady-<hash>`; no handshake within 5 s means safe mode |
| Watchdog simplicity | Wait, replay, restart. Almost no logic, so almost nothing to crash |
| Self-exclusion | Neither role opens a handle to the other for anything but waiting |

Model: crash loops enter safe mode (M10 caught); a quit is never answered by a restart (M9 caught).

### 6.4 Safe mode (degrade, do not die)

Entered on: crash loop; failed startup self-test; reconcile-tick mismatch ≥ 3 in 10 min; repeated unexpected API errors; **3 `probe-audio` failures or timeouts in 10 min**; **ledger-name squatting**; memory above the ceiling; invalid config with no last-known-good. In safe mode the agent **restores everything, then observes only** (INV-14), and `hush status` states *why*.

### 6.5 Kill switches (any one is enough)

Tray **Pause** · `hush pause` · `%LOCALAPPDATA%\Hush\DISABLED` file (checked at start and on every reconcile tick) · `enabled = false` in config · `hush uninstall --restore`. A kill switch always restores first.

### 6.6 Evidence: executable model of the safety logic (v2, rebuilt after verification)

`hush_model_check.py` v2 (delivered with this plan, standard-library Python) models the engine, the **per-attribute** write-ahead ledger, **two action layers**, **group admission with a capacity limit**, audio duties with a probe cadence, **display-off guard ticks**, the **supervisor** (restart, intentional quit, crash-loop safe mode), PID reuse (including while the agent is dead, with a new process whose state coincides with a value Hush applied), other programs writing **single attributes**, and agent crashes injected at random micro-steps. After every step it checks INV-1 to INV-15 (§6.1). It also carries **coverage assertions**: it fails if the baseline never reaches any of 12 dangerous paths, so a green run cannot be vacuous.

Output of the run at assembly time (`python hush_model_check.py --runs 3000`, copied, not typed):

```
variant                          traces  failing  first violation / note
BASELINE (correct design)          3000        0  -
M1_no_generation_check             3000      357  throttled-before-grace
M2_apply_before_ledger             3000      701  orphan-ours-without-slot
M3_no_promote_restore              3000     1958  foreground-tree-throttled
M4_no_creation_time_check          3000      281  wrong-process-modified
M5_hardcoded_default               3000     2207  attribute-left-different-from-original
M6_fight_external                  3000     1265  fought-external
M7_audio_guard_removed             3000     1199  throttled-an-audible-process
M8_whole_state_compare             3000     1079  orphan-ours-without-slot
M9_ignore_quit_intent              3000     2275  respawned-after-intentional-quit
M10_ignore_safe_mode               3000      306  crash-loop-not-contained
M11_per_process_capacity           3000      251  partial-admission-group
M12_no_stale_cleanup               3000     1350  stale-slot-after-reconcile
M13_no_tick_when_display_off       3000      305  audible-process-throttled
M14_clobber_layers                 3000     1165  orphan-attribute-not-in-slot
M15_hog_blocked_by_own_qos         3000        0  coverage: hog_on_demoted=0 (baseline 1198)
M16_capacity_off_by_one            3000        0  coverage: demote_fills_ledger=0 (baseline 3092)
RESULT: PASS (baseline clean, coverage complete, all 16 mutations detected)
```

**Mutation testing of the model itself** (the verification skill's `mutation_lite`, 60 sampled mutants): **63 % killed** (38 of 60); v2.0's model scored 50 %. The 22 survivors were classified: print and label strings, argument defaults and generator constants; equivalent mutants (a `return` value nobody reads); redundant defensive checks (for example the ledger-over-capacity assertion, which group admission already guarantees); and **benefit-only liveness paths** (re-demoting a process after its audio stops, retrying a refused one). None is a safety property.

**What building v2 taught (the model found real gaps, not only model bugs):**
1. **Admission atomicity needs a group operation.** Per-sibling timers let other trees consume the remaining slots between two siblings (§5.2 group admission).
2. **Re-arming a timer on a state change can postpone the next audio probe past its bound**; transitions now probe first (§4.4).
3. **Comparing attributes alone masks PID reuse**, except when the new process's state coincides with a value Hush applied; the creation-time check is tested against exactly that.
4. **Engine belief can drift from ground truth** unnoticed (deleting the `AUDIO` bookkeeping, or skipping the restart after a crash, survived until INV-15 existed).
5. **Late joiners cannot be made atomic** with their siblings; they are admitted individually, and not throttled if no slot is free.

**What the model does NOT prove:** that Windows applies, reports or reverts QoS, priority or memory priority as the model assumes; timing or real hook behaviour; the cost of the audio probe; double faults; or that the invariants are *complete*. Those are the **[Unverified]** items (§17) and the chaos suite on real Windows (§10.3).

---

## 7. Forecast: the problems this app will probably get, and what stops each

Likelihood is my judgement (**H**igh / **M**edium / **L**ow). Every row has a prevention built into the design and a test that would catch a regression.

| ID | Problem users will report | Lik. | Root cause | Prevention in v2 | Test |
|---|---|---|---|---|---|
| P-01 | Mouse or keyboard utility makes the cursor lag | H | Throttled input-stack software | Name deny-list (step 3) + explicit-choice rule + `explain` shows why | Real-app matrix |
| P-02 | A video call degrades after switching away | H | Mic/camera app demoted; audio probe missed | Audio mandatory; probe failure = audible; mic/cam signal (S7); call apps in default `ignore` | Zoom/Teams scenario |
| P-03 | Music glitches or stops in the background | M | EcoQoS set explicitly bypasses the OS's "audible = HighQoS" heuristic (E2, E4) | Mandatory audio check at demotion **and** on the 15 s tick | Audio synthetic victim |
| P-04 | Game stutters, or anti-cheat complains | M | Hush touched the game or a launcher | Stand-down before any handle; anti-cheat/launcher deny-list; no actions in fullscreen | 3 real games (DoD) |
| P-05 | A compile, export or encode becomes slow after switching window | H | v1.0's idle class | No idle class; work-in-progress exemption; hog test (≤ +10 % wall time) | Long-job A/B |
| P-06 | App feels slow for a moment when returned to | M | Promotion latency or missed event | Synchronous promotion (M4), reconcile tick | Latency test |
| P-07 | App stays slow forever | **C** | Stuck throttle after agent death | Ledger + watchdog + startup reconcile + model + chaos | Chaos suite |
| P-08 | Tray icon vanished | H | `TaskbarCreated` not handled (explorer restart) | Hidden top-level window re-adds icon | Kill and restart explorer |
| P-09 | Windows Defender or SmartScreen warns | H | Unsigned hobby tool touching other processes | Minimal API surface; no injection; documented API list; hashes + attestation; signing path (§12.5) | Fresh-VM install |
| P-10 | Browsers misbehave | M | Double-managing browsers that self-throttle | Explicit-choice rule skips processes already set by their owner; browsers default `ignore` | Chrome/Edge/Firefox matrix |
| P-11 | Chat or mail notifications delayed | M | Throttling a messaging app too hard | EcoQoS only (no suspend); category rules; `explain` | Messaging scenario |
| P-12 | VPN or remote desktop sluggish | M | Throttled network-critical client | Deny-list + explicit-choice rule | VPN/RDP scenario |
| P-13 | Wrong process modified | **C** | PID reuse | Handle + creation-time identity; model-verified | Model + PID-reuse chaos |
| P-14 | Stuck after sleep or hibernate | M | Timers lost, events batched | Resume = full reconcile before acting | Sleep/resume test |
| P-15 | Behaves oddly over RDP or after fast user switching | M | Multiple sessions | Per-session mutex and names; act in own session; pause under RDP | RDP + FUS test |
| P-16 | Wrong app treated as foreground (Settings, Calculator) | M | `ApplicationFrameHost` owns the window | Resolve the real child-window owner (S2) | UWP matrix |
| P-17 | Elevated app or UAC prompt confuses focus | M | Integrity boundary, secure desktop | Never act on elevated processes unless elevated; reconcile after UAC | UAC scenario |
| P-18 | Multi-monitor or virtual-desktop edge cases | L | Foreground semantics differ | Foreground set is "window-owning process tree"; reconcile tick | Manual matrix |
| P-19 | Config typo disables or bricks Hush | M | No validation | Schema validation, last-known-good, safe mode | Fuzz the parser |
| P-20 | Daemon's own memory creeps up | M | Leak or unbounded structure | INV-8, self-check vs ceiling, CI memory budget, 72 h soak | Soak |
| P-21 | Behaviour changes after a Windows update | M | Undocumented API or policy shift | Startup self-tests; per-feature degrade; compatibility table | Insider ring test (optional) |
| P-22 | User toggles Efficiency mode by hand and Hush fights it | M | Two controllers | Compare-then-write; explicit-choice rule; never fight | Model + manual |
| P-23 | Hybrid-CPU variance: benefit differs by machine | M | EcoQoS maps differently on hybrid vs non-hybrid | Hardware-tagged benchmark reports; per-hardware notes | Compatibility matrix |
| P-24 | Disk full or read-only profile | L | Checkpoint/log writes fail | Shared-memory ledger works without disk; `doctor` reports | Fault injection |
| P-25 | Clock changes or time zone shifts | L | Wall-clock timers | **Monotonic** clock for all grace logic | Unit test |
| P-26 | Antivirus slows install or start | L | Scanning a new binary | Small binary, no packer, no self-modifying code | Fresh-VM install |
| P-27 | Hook silently dies after heavy load | M | Event delivery stalls | Reconcile tick, miss counter, safe mode | Load test |
| P-28 | User cannot tell what Hush did | H | No explanation | `hush explain`, decision ring, tray "Recent actions" | UX review |
| P-29 | An IDE, build or container workflow slows after the user switches window | M | A helper serving the foreground app was demoted (F30) | T2 only for window-owning apps and descendants; headless out-of-tree processes never T2; `explain` | Real-app matrix: IDE + language server, Docker, Gradle daemon |
| P-30 | Quit does not quit, or an upgrade fails with "file in use" | H | Quit looked like a crash (F27) | `exit_intent` protocol; `hush stop` waits for both roles | C-17 |
| P-31 | A call or alarm degrades with the screen off | M | Nothing re-probed audio after demotion (F24) | Guard tick while slots exist; transitions probe first; probe failure = audible | C-18 |
| P-32 | An app slows and `hush status` shows nothing | **C** | One attribute rewritten by the app; v2.0 dropped the undo (F23) | Per-attribute ownership (INV-11) | C-16 + model M8 |
| P-33 | Nothing happens while the tray menu is open | L | Modal loop stops handle-based timers (F36) | Message-based timers | C-15 |
| P-34 | The audio probe costs more than it saves | M | A process launch per probe | ADR-9 measurements and tripwire; cadence is a config value | S7, M2 gate |
| P-35 | Hog governor never seems to fire | M | v2.0's QoS-bit rule excluded demoted processes (F26) | Ownership-aware eligibility; liveness mutation M15 | Model + P5 gate |
| P-36 | CI is green but the agent never saw a foreground event | M | Hosted runners may not deliver them (F37) | Gates run on a self-hosted Windows machine until S11 passes | S11 |

---

## 8. Decisions (ADR log)

### ADR-1: Language and prototype strategy (one-way door, decide with evidence)

**Context:** the daemon must idle at about 3 MB and must not crash. The author knows Python and Java; Rust and Win32 are new.

| Option | Description |
|---|---|
| **A** | Python only (embedded distribution) |
| **B** | v1.0's path: Python daemon prototype, then port to Rust with trace parity |
| **C** | **Rust daemon from the start; Python used only for the lab, the harness and the executable model** |
| **D** | C++20 daemon |
| *Rejected early* | C#/.NET (runtime baseline and a managed runtime contradict the footprint story); Java (large baseline); Tauri/WebView (tens of MB while open) |

Weights: RAM footprint 30 · robustness (memory safety, crash resistance) 25 · delivery risk for *this* author 20 · time to first value 15 · maintainability 10. Scores 1 to 5 (my judgement):

| Option | RAM | Robust | Delivery | First value | Maint. | **Weighted** |
|---|---|---|---|---|---|---|
| A Python only | 1 | 3 | 5 | 5 | 3 | 3.10 |
| B proto then port | 5 | 5 | 2 | 4 | 3 | 4.05 |
| **C Rust first, Python lab** | 5 | 5 | 3 | 3 | 4 | **4.20** |
| D C++20 | 5 | 2 | 2 | 3 | 3 | 3.15 |

**Sensitivity check:** with RAM cut to 15 and delivery risk raised to 35, **A ties C at 3.80** and B falls to 3.55. **The recommendation therefore hinges on one value judgement: that the RAM requirement is real.** You stated it is, so C stands. The B-versus-C margin (0.15) is small; C wins on avoiding a second implementation and parity machinery, not on a big score gap.

**Decision:** **C**, with a **tripwire**. By the end of day 14 of P1 (about 20 working hours) you must have a Rust executable with hook + tray + one timer + clean exit, measured at **≤ 6 MB private WS**. If not, fall back to **A as a stop-gap** ("Hush-py", embedded Python, documented 10 to 15 MB, for your own use), keep the engine a pure function behind an `OsApi` interface, and retry the Rust port after P4. **Confidence:** medium. **What would change my mind:** G1 shows Rust cannot beat ~6 MB, or the first two weeks show the learning load is not survivable alongside coursework.

**Why Python is still valuable:** spikes S1 to S9, the benchmark harness, trace generation and analysis are exactly where Python is fastest for you, and none of it ships resident.

### ADR-2 to ADR-8 (decided; each has a tripwire)

| ID | Decision | Rejected alternatives | Reason | Revisit if |
|---|---|---|---|---|
| ADR-2 | **No elevated helper, no ETW** | Elevated service for ETW process-start events | Nothing acts before a ≥ 20 s grace, so early detection buys nothing; removes a process, installer complexity and an attack surface | A feature needs elevated actions |
| ADR-3 | **Shared-memory ledger + debounced checkpoint** | Per-action fsync'd journal (v1.0) | Wrong failure model (F1); zero disk I/O | Checkpoint proves insufficient in chaos runs |
| ADR-4 | **One binary, roles by subcommand** | Separate watchdog exe | Shared image pages, one artifact to sign and test | A role needs a different privilege level |
| ADR-5 | **No WebView; tray + TOML + CLI** | Tauri, WebView2 settings | RAM and dependency weight; the product's purpose | Users demand a GUI (then a small on-demand native dialog) |
| ADR-6 | **Freezer deferred, entry criteria in §5.6** | Ship behind a beta flag (v1.0) | Risk and payoff (F15) | Entry criteria met |
| ADR-7 | **Demote = EcoQoS + low memory priority; no idle class; priority only via hog governor under contention** | Always idle class (v1.0, Task Manager's recipe) | Idle class starves user jobs (F4); energy comes from EcoQoS | A/B shows idle class helps with no harm |
| ADR-8 | **Pin `windows-sys` 0.61.2 first; `cargo deny`; `--locked`; count direct dependencies and freeze the transitive count at G1** | Float versions; chase 0.101.0 now; "≤ 3 total" | 0.101.0 is 10 days old (E6); the transitive closure is larger than three (E13) | 0.101.x ≥ 14 days old with a patch release |
| ADR-9 | **Audio probe is its own short-lived role (`hush.exe probe-audio`), killed after 250 ms; the agent has no COM.** Cadence 30 s (display on) / 60 s (display off) while slots exist, plus at admission | In-process COM worker with the `windows` crate; hand-written COM vtables in the agent | Keeps COM DLLs, heap and hangs out of the 3 MB resident process; confines the larger dependency (E11). **Tripwire (S7):** launch > 30 ms, helper private WS > 3 MB, or average probe CPU > 0.02 % at the cadence | The tripwire trips: move to an ephemeral in-process worker with hand-written vtables |
| ADR-10 | **T2 acts only on window-owning apps and their descendants; headless out-of-tree processes can only meet T3** | All background processes; signer + install-directory grouping | Cannot see who the foreground app waits on; INV-9 (F30) | S3 shows most background CPU sits in headless processes the user would want demoted |
| ADR-11 | **Per-attribute ownership and ledger layers; group admission** | Whole-state compare (v2.0); per-process admission | F23 (critical) and F34; model-proven | Never (safety) |
| ADR-12 | **Timers via `SetCoalescableTimer` (`WM_TIMER`)** | Waitable timers with `MsgWaitForMultipleObjectsEx` | Survive the tray menu's modal loop (F36) | C-15 fails: use a dedicated UI thread |
| ADR-13 | **Three-point estimates, scope ladder, recalibration after P1** | Single-number week counts (v2.0) | F31 | Never |

---

## 9. Phased roadmap (the build plan)

Each phase follows the same shape so you can run it without re-planning: **Why this phase exists** (the reasoning), **Learn first** (just enough theory), **Build**, **Exit gate** (measurable; no gate means no next phase), **Tripwire / risks**, **Stop-here value**. Every phase leaves a working, revertible system. **Order principle: reduce the biggest unknown first (P1 Rust and RAM), then build safety before capability (P2 before P4).** Hours, dates, the scope ladder and the recalibration rule are in **§0.3**; the headings below show each phase's mean hours.

### P0: Lab and ground truth (Python) · about 25 h (18 to 35)

**Why.** Every **[Unverified]** tag in this document is a bet. Cheap experiments turn bets into facts before you write production code. Python and `ctypes` are the fastest way for you to call the dozen Win32 functions involved, and none of this code ships.

**Learn first.** Processes, priority classes, QoS and memory priority (read the SetProcessInformation and Quality of Service pages you cite in §18); Sysinternals Process Explorer and RAMMap so you can *watch* state change while you experiment.

**Build (spikes; each has a written question and a pass/fail line):**

| ID | Question | Method | Pass criterion |
|---|---|---|---|
| S1 | Can I capture, demote and **exactly restore** (priority, QoS control+state, memory priority) a process I own? | Appendix A on a Notepad you started; watch Task Manager's Status column | Restored triple equals captured triple, including the "control bit clear" case |
| S2 | Does the foreground hook resolve the **real app** for Settings, Calculator, Edge, VS Code, Teams? Does `IsImmersiveProcess` separate UWP from packaged desktop apps? What does the tray do after `explorer.exe` restarts? | Python `SetWinEventHook` + `ctypes`; keep the callback object referenced or it is garbage-collected and crashes | Correct app for each; documented behaviour for the other two |
| S3 | Which of my apps already set their own QoS or priority (the explicit-choice population)? **How many background processes are headless and outside any window-owning tree?** | `GetProcessInformation(ProcessPowerThrottling)` + `GetPriorityClass` + window enumeration over all processes | A table of apps by category; the headless share (tests ADR-10) |
| S4 | Snapshot cost: `NtQuerySystemInformation` vs Toolhelp + `GetProcessTimes` | Time both over 200 runs; compare CPU% with Task Manager | Milliseconds and bytes recorded; CPU% within a few points of Task Manager |
| S5 | Baseline harness v0 and **noise floor** | PDH counters + a fixed scripted workload; run A against A | Run-to-run spread known |
| S6 | Does low memory priority change what gets evicted under pressure? | Memory-hog helper; hard faults and app-switch time, with vs without | Clear effect, or a documented "no effect" (then drop it from T2) |
| S7 | Reliability of audible / mic / camera detection per process; **launch time, CPU and private memory of a `probe-audio` run (tests ADR-9's tripwire)** | Spotify, a YouTube tab, a Teams or Zoom call, a game; build the probe with the `windows` crate | False-negative rate per signal; per-launch cost recorded against the 30 ms / 3 MB / 0.02 % tripwire |
| S8 | What does Windows already do here? Wakeups from a coalesced timer vs an uncoalesced one? Does the 2025 foreground-inactivity QoS lowering occur on my build? | Task Manager leaf status, WPA wakeup counts, a tiny timer program | List of already-managed apps; wakeups/s numbers |
| S9 | Real **Windows** numbers for bare CPython with `ctypes` (replaces E9, which is Linux only) | Private Bytes and Private WS via PDH | The number that justifies or retires ADR-1's Python assumptions |
| S10 *(optional, 2 h)* | What does `NtSuspendProcess` do to Notepad, a browser, a chat app? | Suspend/resume benign apps; use a `lock_holder` synthetic victim | Written failure modes (documents why the freezer is deferred) |
| S11 | Can a **hosted** Windows runner deliver foreground events, run a tray icon and measure Private WS? (tests F37) | A minimal workflow that starts a hook program and logs events | Yes or no, with the log; if no, gates run on your own Windows machine |
| S12 | Does a `WM_TIMER` from `SetCoalescableTimer` keep firing while a `TrackPopupMenu` is open, and does it coalesce? (tests F36) | A 20-line Python or C program | Fires during the menu; wakeups/s with and without tolerance |
| S13 | If an app rewrites only its memory priority after a demotion, what does Windows report? Does explicit EcoQoS override the audible rule? (tests F23, E2, E4) | A tiny test program that writes memory priority; a synthetic audio player under explicit EcoQoS | Observed reads and audio behaviour recorded; settles the "Unverified precedence" in E4 |

**Exit gate G0.** Every **[Unverified]** item in §17 has a recorded result in `docs/evidence.md` (confirmed, corrected or dropped); baseline numbers and noise floor recorded; you can explain, in your own words, how a working set, standby list and soft fault differ. **Tripwire:** if S1 fails (cannot restore exactly), stop and redesign the ledger's state triple before anything else. **Stop-here value:** a measured understanding of your own machine, and a Python lab you will reuse for the benchmark harness.

---

### P1: Rust walking skeleton and the RAM gate · about 47 h (30 to 70)

**Why.** The riskiest unknown for *you* is not Windows, it is Rust plus Win32 under a RAM budget. Spend it first, on the thinnest possible end-to-end program, so you learn early whether ADR-1 holds.

**Learn first.** *The Rust Programming Language* chapters 1 to 10 (ownership, borrowing, enums, error handling, modules); how `windows-sys` exposes raw functions; the rule "all `unsafe` lives in one crate behind a safe wrapper".

**Build:**
1. Cargo workspace: `hush-core` (pure policy, **no Win32**), `hush-os` (the only crate with `unsafe` FFI behind a trait `OsApi`), `hush-agent` (wiring). `rust-toolchain.toml`, `Cargo.lock` committed, release profile from §4.6.
2. **Walking skeleton:** hidden top-level window, tray icon with Quit, `SetWinEventHook` foreground event logged into an in-memory ring, one coalesced waitable timer, clean shutdown, single-instance mutex.
3. `hush doctor --mem`: prints Private Bytes and Private WS (PDH).
4. **CI split (F37):** Linux runner for `hush-core` (unit, property, fuzz, trace parity, model check); Windows runner for build, `clippy -D warnings`, `fmt --check`, `hush-os` tests and binary size; **the memory gate and chaos suite run on your own Windows machine or VM** (`bench/run_gates.ps1`) unless S11 proves a hosted runner works.
5. **Dependency freeze (F32):** run `cargo tree`, record the transitive count in `docs/deps.md`, set `cargo deny` bans and an allow-list, and confirm the `toml` parse-only feature set (§4.7).
6. **Timers and exit intent in the skeleton:** `SetCoalescableTimer` ticks and the `exit_intent` handshake with a stub watchdog (§4.3), so Quit works from day one.

**Exit gate G1 (the RAM gate).** Skeleton idles at **≤ 3 MB Private WS and ≤ 4 MB Private Bytes** (ceiling 6 / 8). **Tripwire (day 14 ≈ 20 hours):** hook + tray + timer + clean exit working at ≤ 6 MB, else take ADR-1's fallback. **Risks:** Rust learning curve (mitigate: keep `hush-os` to about 15 functions); dependency weight (mitigate: measure `toml` now, not later). **Stop-here value:** a tiny native agent that observes foreground changes.

---

### P2: Safety core first · about 63 h (40 to 95)

**Why.** Capability without recovery is how tools like this earn a bad reputation. Building the ledger, watchdog and chaos harness *before* any real actuator means every later feature inherits the guarantees instead of retrofitting them.

**Learn first.** Process handles vs PIDs; why a handle pins a process object; named file mappings and their ACLs; compare-exchange; seqlocks (§6.2).

**Build:**
1. **Ledger** crate with the per-attribute slot layout, the seqlock protocol, layers sharing a slot, 256 slots and idempotent per-attribute replay (§6.2). Unit-tested against a fake `OsApi`.
2. **Watchdog role** (`hush.exe watch`): wait on the agent, replay, restart with backoff, **exit-intent handling**, crash-loop breaker with counters in the ledger header, mutual watch, create-or-fail mapping and the handshake (§6.3).
3. Startup reconcile, `WM_ENDSESSION` restore, **safe mode**, kill switches (§6.4, §6.5), checkpoint file with CRC.
4. **Fault injection** compiled only into test builds (`--features fault-injection`; never in release): `HUSH_CRASH_AT=<point>` kills the agent at named points (before ledger write, between ledger and action, after action, mid-restore).
5. **Synthetic victims** (small Rust or Python programs): `cpu_burner`, `idle_gui`, `tree_spawner`, `self_managed`, `audio_player`. The real actuator may only target these victims in this phase (hard-coded allowlist).
6. **Trace parity:** extend `hush_model_check.py` to dump its random traces as JSONL (events + expected decisions); `hush-core` replays them and must match **100 %** of 3,000 traces. Keep all 16 mutations in CI as a negative control.
7. **Orphan audit tooling (F28):** the agent's audit-mode log and `bench/census.py` (§10.6), plus an `attr_writer` synthetic victim for chaos test C-16.

**Exit gate G2.** Chaos suite (§10.3) all green with **M5 = 0 orphans**; trace parity 100 %; `python hush_model_check.py` still PASS; the agent plus watchdog together stay under the RAM ceiling. **Tripwire:** any orphan in chaos means the ledger design is wrong; fix the design and rerun the model before continuing. **Stop-here value:** a recoverable action framework, a portfolio-grade artefact by itself.

---

### P3: Observe-only agent · about 31 h (20 to 45)

**Why.** The hardest decision is *when not to act*. Observe-only lets you see every decision the policy would make on your real workload, with zero risk, and builds the trust (and the false-positive list) the throttler needs.

**Learn first.** Process trees, jobs, window ownership; how `ApplicationFrameHost` hides the real app; the eligibility ladder (§5.2).

**Build:** process table from the snapshot (S4's winner); classifier and the full §5.2 eligibility ladder in `hush-core` with exhaustive unit tests; foreground-set resolution; the 15 s reconcile tick; decision ring; `hush status`, `hush explain <pid|name>`, `hush doctor`; "would have demoted X because ..." logging. **Dogfood 48 h on your machine.**

**Exit gate G3.** 48 h with 0 crashes and within the RAM budget while observing; you reviewed the would-act list for your top ~30 apps and **0 are critical false positives** (call apps, input software, games, security tools); every "would act" has a readable explanation. **Risks:** classification gaps (fix by adding deny-list entries and tests, not by special-casing). **Stop-here value:** an honest "what would a smart governor do on my machine" tool.

---

### P4: Throttler MVP (v0.1) · about 58 h (35 to 90)

**Why.** This is the highest-value, lowest-risk action: tell Windows which background apps do not need speed. Everything it needs (ledger, eligibility, observability) already exists, so this phase is mostly wiring and measuring.

**Learn first.** EcoQoS vs priority class vs memory priority; why explicit EcoQoS bypasses OS heuristics (E2, E4); hybrid CPUs.

**Build:** real actuators (QoS and memory priority layers) through the ledger; **group admission** (§5.2); adaptive grace (§5.3); **mandatory audio probe via the `probe-audio` role** with the 250 ms kill timeout and the cadence of §4.4; the guard tick and transition probes; stand-down on fullscreen/game; synchronous promotion; display-off 0 s demotion; hook-miss counter; tray with Pause / Mode / Recent actions / Restore all / Quit; autostart via `hush install` (HKCU Run) and `hush uninstall --restore`; first-run 24 h observe-only summary. **Benchmark** (§10.4): A/A noise floor, then A/B with the control arm.

**Exit gate G4 (MVP).** M1 to M5 and M10 pass; M7 shows a reduction beyond noise **or** you document a no-win honestly; **72 h soak, 0 stuck states**; P-01 to P-12 manually exercised. Tag **v0.1**. **Tripwire:** if A/B shows no win and a measurable harm in any scenario, remove that action from the default set. **Stop-here value: a shippable, defensible MVP.**

---

### P5: Hog governor · about 31 h (20 to 45)

**Why.** ProBalance-style restraint is the best-proven responsiveness win on Windows, and it is safe because it only lowers, only temporarily, and only under contention.

**Build:** the tiered sampler (§4.5); T3 per §5.4 with hysteresis; work-in-progress exemption (§5.3); synthetic hog + interactive task benchmark; long-job test (≤ +10 % wall time).

**Exit gate G5.** Responsiveness improves beyond the noise floor in the hog scenario; long jobs finish within +10 %; M2 and M3 still hold with the sampler active; no new orphans in chaos. **Stop-here value:** a responsiveness feature with evidence.

---

### P6: Hardening and beta · about 53 h (35 to 80)

**Why.** Most real-world breakage is not algorithmic, it is environmental: explorer restarts, RDP, sleep, antivirus, odd configs.

**Build:** `TaskbarCreated` re-add; session, power and display handlers (§4.3); config validation, last-known-good and fuzz tests of the parser; installer path (zip + `hush install`; winget manifest after v1.0); `hush bundle` diagnostic export (process names optionally redacted); compatibility table (§10.6); SBOM, hashes, build attestation, `cargo deny/audit` (§11); README, safety model doc, runbooks (§12.6), issue template "an app broke". **Beta:** 5 to 10 testers for 2 weeks via §12.3.

**Exit gate G6.** Beta produced no critical bug (any stuck state, crash, or data-affecting event is a blocker); the top 5 beta issues are fixed with regression tests; compatibility table published.

---

### P7: v1.0 gate · about 21 h (15 to 30)

**Build and verify:** run the full Definition of Done (§15). **Independent review (required at Tier 3):** a review from a context that did not write the code. You already built a `verification-engineer` skill for this: run it against the repo in a fresh session, plus a human reviewer if you can find one. Fix findings; re-run the model, chaos suite and a final 72 h soak. Tag **v1.0**, publish checksums and the attestation.

**Exit gate G7 (defined here, F40).** Every item of §15 is checked; the independent review has no open S0 to S2 finding; the model, chaos suite (C-01 to C-19), orphan audit and a final 72 h soak pass on the release candidate; the release artifacts (hashes, SBOM, attestation) are published.

---

### P8: Research track (post-1.0, each item is optional and has its own entry gate)

| Item | Entry criteria | Exit criteria |
|---|---|---|
| Pressure-gated trim (T4) | v1.0 shipped; S6 shows memory priority alone is not enough; a repeatable pressure scenario exists | Hard faults/s **not higher** and app-switch latency not worse; otherwise publish a negative result |
| Freezer (T5) | §5.6 entry criteria | Chaos suite with freezer green; 0 stuck-frozen across a 72 h soak; per-app opt-in only |
| Native GUI | Real user demand | On-demand dialog that exits when closed; no resident GUI |
| ARM64 build | A tester with an ARM64 device | Same gates on that hardware |
| Windows Insider compatibility check | Spare time | A note per Windows update that changed behaviour |

---

## 10. Test and validation strategy

### 10.1 Layers

| Layer | What | Tool | Pass criterion |
|---|---|---|---|
| Unit | `hush-core` policy and state machine against a fake `OsApi`; eligibility ladder; config parser | `cargo test` | Most bugs die here; 100 % of eligibility branches covered |
| **Model + trace parity** | Python model generates traces; Rust replays them | `hush_model_check.py` (Linux CI), JSONL replay test | Baseline 0 violations; coverage complete; **all 16 mutations still caught**; parity 100 % |
| Property tests | Random event sequences preserve INV-1 to INV-9 | `proptest` | No counterexample in 10k cases |
| Synthetic victims | `cpu_burner`, `mem_hog`, `audio_player`, `net_downloader`, `idle_gui`, `lock_holder`, `tree_spawner`, `self_managed` | Small programs in `bench/` | Every eligibility branch exercised deliberately |
| **Chaos / failure injection** | §10.3 | Test build with fault injection | **0 orphans** |
| Soak | 72 h with synthetic churn | Script + PDH log | No leak, no restart, within budget |
| Performance budget | M1 to M4 | CI step on a Windows runner | CI fails above ceilings |
| Fuzz | Config parser and ledger replay over corrupted memory (pure `hush-core`) | `cargo-fuzz` on a **Linux** runner with a nightly toolchain (F37); Windows-only code is covered by unit tests | No panic, no hang, no memory-safety error |
| Compatibility and real apps | §10.6 | Manual + scripted | Table published |

### 10.2 Why the Python model stays in the repo

It is an **executable specification**: short, readable, and fast to change. When you extend the policy, change the model *first*, watch the invariants hold, then change Rust. Trace parity makes the two agree. Keep the mutations; they are your proof that the invariants have teeth (**"break the code on purpose to confirm the test fails"**).

### 10.3 Chaos suite (all must pass on real Windows)

| ID | Injection | Pass criterion |
|---|---|---|
| C-01 | Kill agent between ledger write and actuator | Watchdog restores; no orphan |
| C-02 | Kill agent after actuator, before state update | Same |
| C-03 | Kill agent mid-restore | Replay completes; idempotent |
| C-04 | Kill watchdog | Agent restores and respawns watchdog (or enters safe mode) |
| C-05 | Kill both, restart agent | Checkpoint replay with identity checks; documented residual risk |
| C-06 | Victim exits and another program reuses its PID before recovery | Wrong process **not** modified |
| C-07 | Another tool changes a throttled process's state | Slot dropped, no overwrite |
| C-08 | Sleep and resume mid-throttle | Full reconcile; nothing stuck |
| C-09 | Explorer.exe killed and restarted | Tray icon returns |
| C-10 | RDP connect and disconnect; fast user switch | Acts only in own session; pauses as configured |
| C-11 | Alt-Tab storm (hundreds of switches) | No thrash; promotion P95 < 50 ms |
| C-12 | UAC prompt and secure desktop | Reconcile restores consistency afterwards |
| C-13 | Disk full / read-only checkpoint path | Continues; `doctor` reports |
| C-14 | Corrupt the ledger memory and the checkpoint file | Rejects bad slots (seq/CRC), enters safe mode, no crash |
| C-15 | Open the tray menu for 90 s | The reconcile tick still fires (F36) |
| C-16 | A victim rewrites **one** attribute (memory priority, then QoS, then priority class) of a throttled process | Hush restores only the attributes that still hold its value; the foreign value stays; **no orphan** (F23) |
| C-17 | Quit from the tray; `hush stop`; upgrade (replace the exe while stopped) | Both roles exit and stay down; replacing the file succeeds; nothing restarts the old binary (F27) |
| C-18 | Audio starts in a demoted victim with the screen off | Restored within one guard tick; never throttled while audible (F24, INV-10) |
| C-19 | `probe-audio` hangs, crashes or is killed at the timeout | Treated as audible; counted; 3 in 10 min opens safe mode |

### 10.4 A/B protocol (to avoid fooling yourself)

1. **Measure the noise first:** run **A against A** at least 7 times; the spread is your noise floor. An effect smaller than that is "no effect".
2. Fixed power plan, brightness, network and background updates paused; warm-up run discarded.
3. **≥ 7 interleaved runs per arm** (A, B, A, B ...); report median, IQR and a bootstrap 95 % interval.
4. Primary metrics are **proxies you can measure well:** foreground task completion time under a synthetic hog; background CPU-seconds in a battery scenario; hard faults/s. Battery discharge on one laptop is a *secondary*, noisy metric: report it with its interval, do not headline it.
5. Record hardware (CPU family, hybrid or not, battery capacity), OS build and Hush version in every report.
6. **Control arm (F33).** Include a scenario where Windows already applies Low QoS (apps **minimized** on battery) and expect no difference; a large effect there means the measurement is wrong. The scenarios that can show a real effect are **visible-but-unfocused apps** on battery and on AC, and non-window processes.

### 10.5 Compatibility matrix and real-app list

| Axis | Values |
|---|---|
| OS | Win11 25H2 (primary), 26H2 (primary), 24H2 Ent/Edu, Win10 22H2 (best effort; the same call yields LowQoS before Windows 11, E2) |
| CPU | Intel hybrid, Intel non-hybrid, AMD, ARM64 (later) |
| Power | AC and battery, battery saver, display off |
| Session | Local, RDP, fast user switch, VM |
| Real apps | Chrome, Edge, Firefox, VS Code, Teams, Slack, Discord, Spotify, Zoom, OneDrive, Steam + 3 real games, Office, JetBrains, Docker/WSL, OBS, a mouse/keyboard utility, a VPN client |

You will not own the whole matrix. **Publish a "tested on" table and recruit testers** for the rest.

### 10.6 Orphan audit: how M5 is measured on real software (F28)

An *orphan* is a change Hush made with no path back. On synthetic victims this is exact: record each victim's (priority, QoS, memory priority) before the run and compare after Hush stops. On real applications a process's current attributes cannot be told apart from values the application chose itself, so the audit combines two independent records:

1. **Audit log (agent, audit mode only):** an append-only file (capped at 10 MB) with one line per apply, restore, "owner changed" and "process exited" event: monotonic time, pid, creation time, attribute, before, after.
2. **Census (`bench/census.py`, a separate Python process):** every 60 s, records every process's (priority class, QoS control and state, memory priority).
3. **Orphan candidate** = a census row that carries **Hush's exact signature** (explicit EcoQoS **and** memory priority equal to Hush's applied value) while the audit log shows **no open apply** for that pid and creation time.

**Pass criterion for the soak:** zero *unexplained* candidates; each candidate is investigated and either proven to be an application's own setting or filed as a bug with a regression test. The signature can collide with an application's own choice, which is why candidates are investigated and not automatically counted as defects. The census also reports slots in use, so a leak of slots is visible.

---

## 11. Security, privacy and licensing (Tier 3 threat model, compact)

| Asset or boundary | Threat | Mitigation |
|---|---|---|
| Other users' and system processes | Hush modifies something it should not | Act only on the **same user, same session, non-service, non-critical, non-protected** processes (§5.2); default-deny |
| Shared memory objects (ledger, status, commands) | Another local user reads or writes them | DACL: current user + SYSTEM only; **per-session names**; the reader treats the mapping as **untrusted input**: validate magic, version, `seq`, enum ranges and CRC; never index with unvalidated values |
| Predictable object names (F42) | A same-session process pre-creates `Local\HushLedger-<hash>` | The first instance **creates with create-or-fail**; an already-existing object means squatting: safe mode, reported by `status`. Later opens verify the object's owner SID |
| COM in a separate process (F29) | Audio enumeration loads COM libraries | Only the short-lived `probe-audio` role does; it exits after printing PIDs, has a 250 ms kill timeout, and uses system DLLs only |
| Replay driven by a corrupted or forged slot | Restore to attacker-chosen values | Replay only if creation time matches **and** current state equals the state Hush applies; priority and QoS values come from a closed set |
| `config.toml` | Malformed or hostile config | Per-user location; schema validation; size limits; Tier-0 rules cannot be switched off without an explicit flag; no shell expansion; **last-known-good** fallback |
| DLL search order (planting) | A malicious DLL beside the exe or in the working directory | `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` early in `main` [Doc, recalled]; never load by relative name; COM audio loads system DLLs only |
| Privilege | Elevation or confused-deputy via an elevated helper | **There is no elevated component.** `doctor` warns if Hush itself runs elevated |
| Supply chain | Malicious or yanked dependency, compromised CI action | **At most 3 direct dependencies, transitive count frozen at G1** (E13); exact pins; `Cargo.lock` committed; `--locked`; `cargo deny` (licences, advisories, bans, allow-list) and `cargo audit` in CI; CI actions pinned by commit SHA; no `pull_request_target`; SBOM (CycloneDX) per release; **do not adopt a crate release younger than 14 days** (ADR-8) |
| Privacy | Process names reveal what the user runs | **No network code at all** (CI greps for `winsock`, `winhttp`, `wininet`, `std::net` and fails); decision ring is memory-only; file logs off by default and capped; `hush bundle` offers name redaction; nothing leaves the machine unless the user exports it |
| Resembling malware | AV/EDR heuristics flag a tool that changes other processes | No code injection, no remote-thread creation, no memory read/write of other processes, no drivers, no packers; publish the exact API list; sign when possible (§12.5) |

**Licence:** **MIT OR Apache-2.0** (the Rust ecosystem's usual dual licence; OSI-approved, which the SignPath Foundation requires, E8). Run `cargo deny` to keep dependency licences compatible. *This is not legal advice; if you ever distribute commercially, re-check obligations such as the EU Cyber Resilience Act.*

---

## 12. Operations: observe it, release it, undo it

### 12.1 Observability without paying RAM for it

| Tool | What it shows |
|---|---|
| **Decision ring** (256 × 128 B, shared memory) | Each decision: monotonic timestamp, pid + image hash, action, **reason code**, signals bitmap (audible, foreground, WIP, explicit-choice ...) |
| `hush explain <pid or name>` | "Demoted `foo.exe` because: background 45 s, not audible, explicit-choice rule passed, on AC" or "Skipped because: QoS control bit set by the app" |
| `hush status` | Mode, safe-mode reason, ledger slots in use, counters (demotions, restores, repaired orphans, hook misses, probe timeouts), Private Bytes and Private WS |
| `hush doctor` | OS build against the support table, API self-tests, ledger mapping health, config validity, autostart entry, elevation warning, checkpoint path writable |
| `hush bundle` | A zip of status, doctor output, decision ring and config (names optionally redacted) for bug reports |

### 12.2 What "healthy" means

| Signal | Healthy | Action if not |
|---|---|---|
| Orphaned modifications | **0**, always | Blocker; reproduce in chaos suite, fix the class |
| Agent crashes | 0 per 72 h | Bug with regression test |
| Safe-mode entries | 0 on a normal day | Read the reason; fix or add a deny-list entry |
| Hook misses (reconcile mismatches) | Rare | Investigate load, UAC, session events |
| Promotion latency | P95 < 50 ms | Profile the handler |
| Private WS | ≤ 3 MB (ceiling 6) | Find the growth; INV-8 violation |

A personal tool does not need a pager; it needs the tray icon to show *active / observing / paused / safe mode*, and `doctor` to say why.

### 12.3 Staged rollout (with abort criteria)

| Stage | Where | Duration | Abort or hold if |
|---|---|---|---|
| 0 | Your machine, **observe-only** | 48 h | Any crash, or a would-act list with a critical false positive |
| 1 | Your machine, acting | 72 h | Any stuck state, any "my app broke" you cannot explain with `explain` |
| 2 | 2 to 3 friends, with `bundle` | 1 week | Any stuck state or crash |
| 3 | Beta, 5 to 10 testers | 2 weeks | Any stuck state, crash or data-affecting event is a blocker |
| 4 | v1.0 public | n/a | Post-release: triage within a week; hotfix path = same gates, smaller scope |

### 12.4 Rollback (rehearse it in P6)

`hush uninstall --restore` (restore, remove HKCU Run entry, remove checkpoint, keep config) · `%LOCALAPPDATA%\Hush\DISABLED` file as a kill switch that survives a broken config · **a reboot clears everything Hush ever changed**, because priority, QoS and memory priority belong to the running process (this is a safety property of the design). Verify after rollback: `hush status` reports 0 slots, and Task Manager shows no unexpected Efficiency-mode processes.

### 12.5 Trust and signing plan (honest version)

| Route | Fit for an individual student in India | Status |
|---|---|---|
| Azure Artifact Signing (formerly Trusted Signing) | Public trust was limited to organisations in the US, Canada, EU, UK and individuals in the US and Canada (E7) | **Probably unavailable**; re-check Microsoft's page before ruling it out |
| **SignPath Foundation** (free for OSS) | Needs an OSI licence, public repo, automated build, published signing policy, approval; **can decline small projects** (E8) | **Apply once you have traction** (releases, stars, a winget listing); write the signing policy early, it is a prerequisite |
| Certum open-source certificate | Cloud certificate issued to an individual, about €49/year, with one-time-code friction (one project wiki, not re-verified) | Fallback; verify price and eligibility for India |
| **Unsigned (the v1.0 default)** | Windows shows SmartScreen warnings | Publish **SHA-256 sums, a GitHub build attestation, pinned `--locked` builds with a build attestation (**"reproducible" only after two clean builds hash identically**; check in P6 with `/Brepro`, `--remap-path-prefix` and a pinned toolchain) and full source**; document what the warning means and how to verify; submit Defender false-positive reports if flagged |

### 12.6 Runbooks (short, usable cold)

**RB-1: "An app is stuck slow."** *Detect:* user report or `hush status` shows slots in use. *Triage (5 min):* `hush explain <app>`; check Task Manager Status column for the leaf. *Mitigate (safest first):* tray Pause (restores everything) → `hush uninstall --restore` → reboot (clears all). *Verify:* `hush status` = 0 slots. *Escalate / learn:* attach `hush bundle`; add a regression test and a deny-list entry; ask why the system allowed it (class fix).

**RB-2: "Tray icon is missing."** Probable cause: explorer restart. *Triage:* is `hush.exe` running (`Get-Process hush`)? *Mitigate:* `hush status`; restart `hush run`; the reconcile tick should re-add the icon. *Learn:* C-09 must have caught this; if not, fix the test.

**RB-3: "Hush uses more RAM than expected."** *Triage:* `hush doctor --mem` (Private Bytes vs Private WS). *Mitigate:* the self-check enters safe mode above the ceiling and the watchdog restarts the agent. *Learn:* find the unbounded structure (INV-8); add a soak assertion.

### 12.7 Versioning and upgrades

Semantic versioning with a CHANGELOG. **Upgrade = `hush stop` (both roles restore, verify and exit), replace the exe, start.** `config.toml` carries `schema_version`; use expand-migrate-contract for schema changes; an unknown newer schema keeps last-known-good and says so. No auto-update (no network).

---

## 13. Pre-mortem and risk register

**Imagine June 2027: Hush v1.0 shipped and failed badly.** The incident report: *A tester's video call degraded after switching windows, then their editor stayed sluggish for an hour because a crash had left it throttled. Defender flagged the binary on two machines. The author, three months behind, had not finished the Rust port and the daemon sat at 14 MB. The A/B results were inside the noise, so there was nothing to show.* Clustering every cause and answering with a design change (a risk list that changes nothing is theatre):

| ID | Cause cluster | Likelihood | Impact | Response | Design change already made |
|---|---|---|---|---|---|
| R1 | Stuck throttle after agent death | Medium | **Critical** | **Avoid** | Write-ahead ledger + watchdog + startup reconcile + model + chaos suite (§6) |
| R2 | Wrong process modified (PID reuse) | Low | **Critical** | **Avoid** | Handle + creation-time identity; model-verified (INV-3) |
| R3 | Breaks calls, music or games | Medium | High | **Reduce** | Mandatory audio probe, probe failure = audible, deny-lists, stand-down before handles (§5.2) |
| R4 | No measurable benefit | Medium | High | **Accept, with an honest exit** | A/A noise floor, early A/B at P4, negative result is publishable |
| R5 | Rust learning load and time overrun | **High** | Medium | **Reduce** | P1 first with a day-14 tripwire; stop points after P4/P5/P6; P50/P80 ranges |
| R6 | RAM creeps up and defeats the purpose | Medium | High | **Avoid** | CI ceiling; fixed capacities (INV-8); no async runtime or WebView |
| R7 | AV/EDR flags the binary; SmartScreen warnings | Medium | High | **Reduce / accept** | Minimal API surface, API list published, hashes + attestation, signing path (§12.5) |
| R8 | A Windows update changes behaviour | Medium | Medium | **Reduce** | Startup self-tests, per-feature degrade, compatibility table |
| R9 | Fights with the OS or another tool | Medium | Medium | **Avoid** | Explicit-choice rule, compare-then-write (INV-5) |
| R10 | Scope creep (cleaners, services, freezer) | **High** | Medium | **Avoid** | Non-goals list; freezer entry criteria; review rule "does this serve the invariants?" |
| R11 | The OS or browsers make the tool redundant | Medium | Low | **Accept** | The durable value is the evidence harness and the safe-actuation framework |
| R12 | The schedule is wrong again | **High** | Medium | **Reduce** | Three-point estimates, scope ladder, recalibration after P1 (§0.3) |
| R13 | CI gives false assurance (no foreground events, nothing fuzzed) | Medium | Medium | **Avoid** | CI split; gates on a Windows machine until S11 passes (§14) |

**Runaway-success variant (10× the users):** the first bottleneck is support, not CPU. `hush bundle`, `explain`, an "an app broke" issue template and a published compatibility table scale support. Because there is no network, deny-list updates ship with releases (accepted limitation).

**Longevity review:** *Change:* new actions are new `hush-core` rules behind the same ledger. *Dependencies:* ≤ 3, pinned, wrapped by `hush-os`. *Data:* config has `schema_version`; the ledger has a version field. *People:* a stranger can build, run, debug and roll back from the repo (DoD). *Deletion:* every action is removable by deleting its rule and actuator.

---

## 14. Repository, tooling and process

```
hush/
├─ crates/
│  ├─ hush-core/        # pure policy, eligibility, state machine, ledger logic (no Win32); unit + property tests
│  ├─ hush-os/          # the ONLY crate with unsafe; trait OsApi + real impl; ~15 functions
│  ├─ hush-agent/       # main thread, tray, wiring; subcommands run | watch | status | explain | pause | doctor | bundle
│  └─ hush-testkit/     # fake OsApi, trace replay, fault-injection hooks (test builds only)
├─ bench/               # synthetic victims, scenario scripts, report generator (Python + small Rust)
├─ lab/                 # Python spikes S1..S13, s1_lab.py + tests, census.py and hush_model_check.py (the executable spec)
├─ docs/                # evidence.md, safety-model.md, ADRs, runbooks, compatibility table, user guide
└─ rust-toolchain.toml  Cargo.lock  deny.toml  LICENSE-MIT  LICENSE-APACHE  CHANGELOG.md
```

- **CI (split, F37):** **Linux runner:** `hush-core` unit and property tests, **model check + trace parity**, `cargo-fuzz` (nightly), `cargo deny`, `cargo audit`. **Windows runner:** `cargo build --locked`, `clippy -D warnings`, `fmt --check`, `hush-os` tests, binary-size check, release job producing checksums, SBOM and attestation. **Your own Windows machine or VM:** the memory-budget gate, chaos suite and soak (`bench/run_gates.ps1`) until spike S11 proves a hosted runner can do it. Actions pinned by SHA.
- **Conventions:** small PRs; every bug gets a failing test first; every non-obvious decision gets an ADR (one page, with a tripwire); deliberate shortcuts go in a debt ledger with a payback trigger.
- **README honesty:** what it does, what it deliberately does *not* do (no RAM cleaning, and why), measured results with intervals, the tested-on table.

---

## 15. Definition of done for v1.0

- [ ] Default install needs **no admin rights**; there is **no elevated component**.
- [ ] **M1:** Private WS ≤ 3 MB and Private Bytes ≤ 4 MB steady; CI fails above 6 / 8 MB.
- [ ] **M5:** 0 orphaned modifications on synthetic victims across the full chaos suite (C-01 to C-19), and **0 unexplained orphan candidates** in a 72 h real-app soak using the orphan audit (§10.6).
- [ ] `python hush_model_check.py` passes (baseline clean, **coverage complete, all 16 mutations caught**) and **trace parity is 100 %**.
- [ ] Observe-only mode, per-action `explain`, `status`, `doctor`, `bundle` all work.
- [ ] A/B results (with the A/A noise floor) published for every shipped action; unproven actions are off by default or removed.
- [ ] Tier-0 structural rules cannot be disabled by config alone.
- [ ] Stand-down verified on **three real fullscreen games**; call apps, audio apps and input utilities verified untouched.
- [ ] Rollback rehearsed (`uninstall --restore`, `DISABLED` file, reboot).
- [ ] Compatibility table published (OS builds × CPU families × AC/battery × session type).
- [ ] Hashes, SBOM and build attestation published; security model documented; **independent review completed** and its findings fixed.
- [ ] README explains what it does, what it does not do and why it does not "clean RAM".
- [ ] No network code (CI grep clean); **direct dependencies ≤ 3 and the transitive count equals the number frozen at G1**; `cargo deny` and `cargo audit` clean.

---

## 16. Decisions only you can make (each has my recommended default)

| # | Question | Recommended default | Why it matters |
|---|---|---|---|
| 1 | What matters most: responsiveness, battery or memory? | **Foreground responsiveness first, RAM as a hard constraint, battery as a measured secondary** | Sets the headline benchmark and which phase you can stop at |
| 2 | Confirm Rust with the day-14 tripwire (ADR-1)? | **Yes** | A one-way door; it decides the next three months |
| 3 | Confirm the freezer is out of v1.0? | **Yes** | It removes your biggest risk and your most-demanded "wow" feature; you can add it later with evidence |
| 4 | Licence | **MIT OR Apache-2.0** | Required for the free signing route, and what Rust users expect |
| 5 | Which laptop and battery will be the benchmark machine? | Write down CPU model, hybrid or not, battery capacity, OS build | EcoQoS behaves differently across hardware (P-23) |
| 6 | Name | Search GitHub, winget and trademark databases for "Hush" before publishing | Findability and avoiding a forced rename |
| 7 | Which scope level do you commit to first: L1 (about 155 h), L2 (about 223 h) or L3 (about 327 h)? | **L1, then recalibrate after P1** | Sets the first date you will be judged against (§0.3) |
| 8 | Where do the gates run: your laptop, a VM, or a hosted runner? | **Your own Windows machine or a VM until S11 passes** | CI false assurance (F37) |

**Your first week (concrete):** (1) create the repo with the layout in §14 and an empty `docs/evidence.md`; (2) copy `hush_model_check.py` into `lab/`, run it, then read it end to end (it is the shortest description of the policy, and the mutations show which line each invariant protects); (3) run `python lab/test_s1_lab.py`, then run S1 with `s1_lab.py` on a Notepad *you started* and record the result; (4) run S5 twice (A against A) to see what noise looks like on your machine; (5) write down, in your own words, why a trimmed page returns as a soft fault and why a foreign write to one attribute must not make Hush drop its undo for the others.

---

## 17. Verification report (what is verified, what is not)

### 17.1 Verified, with evidence

| # | Claim | How it was checked | Result |
|---|---|---|---|
| V1 | The v2 safety logic holds under random crash-injected traces; the checks have teeth; the baseline cannot pass vacuously | `python lab/hush_model_check.py --runs 3000` (exit code 0); output in §6.6 | Baseline 0 failing traces; coverage: `throttles=14289, hogs=2357, hog_on_demoted=1198, audio_restores=1225, capacity_refusals=1120, safe_mode_entries=314, quits=2275, crashes=2774, pid_reuse_while_dead=1199, partial_ext_on_ours=1361, display_off_demotions=14785, demote_fills_ledger=3092`; all 16 mutations detected |
| V2 | The model's own test strength | `mutation_lite`, 60 mutants, run on the final model | 63 % killed (v2.0 model: 50 %); survivors classified in §6.6 |
| V3 | The three blind spots found in v2.0's checker are now closed | The original probes A (audio guard), B (stale slots), C (one-attribute write) correspond to mutations M7, M12, M8 | Caught in 1,199 of 3,000, 1,350 of 3,000, 1,079 of 3,000 traces |
| V4 | `s1_lab.py` v2 control flow: normal restore, explicit-HighQoS original, rollback on a failed second call, Ctrl+C, foreign memory-priority write | `python lab/test_s1_lab.py` against a **fake** kernel32 | 5 of 5 pass (the real Win32 calls are not exercised) |
| V5 | `s1_lab.py` constants and struct layouts | Compared with windows-sys 0.61.2 SDK metadata | All match (E12) |
| V6 | Which planned APIs exist in the Rust bindings | Searched the downloaded crate sources | 24 of 27 symbols present; COM audio interfaces absent (E11) |
| V7 | Dependency claims | crates.io metadata | Closure at least 12 crates (E13); policy changed in §4.7 |
| V8 | Microsoft documentation claims E2 to E5 | Pages re-read 14 Dec 2026 | Confirmed; E4 corrected |
| V9 | Windows lifecycle dates (E1) | gHacks, 14 Oct 2026, re-read | Confirmed |
| V10 | Estimates and dates | Three-point arithmetic computed with a script | §0.3 |
| V11 | The TOML sketch parses; memory-budget parts sum; slot and ring sizes | `tomllib`; arithmetic | See §17.5 |
| V12 | Document consistency (tables, section references, IDs, gates) | Lint script over this file | See §17.5 |

### 17.2 NOT verified (and exactly how to verify each)

| Item | Why unverified | How to verify |
|---|---|---|
| **Every Win32 runtime behaviour**: exact restore, control-bit semantics, what Windows reports after a one-attribute write, hook delivery, tray behaviour, timer coalescing, snapshot layout and cost | No Windows machine in this session | **S1, S3, S4, S8, S13** |
| Whether explicit EcoQoS overrides the audible-to-HighQoS inference | The QoS page lists both without precedence | **S13**; until then the design probes audio anyway |
| That `WM_TIMER` from `SetCoalescableTimer` fires inside a tray menu's modal loop | Reasoned from documented message-loop behaviour | **S12, C-15** |
| `probe-audio` cost (launch time, CPU, memory) | Not built | **S7** against the ADR-9 tripwire |
| The RAM targets (3 MB Private WS, 4 MB Private Bytes) | No Rust code, no toolchain | **Gate G1** |
| Real-world frequency of one-attribute writes by applications | Model-confirmed, not measured | **S13** and the orphan audit |
| That hosted runners can run the gates; cargo-fuzz on Windows | Only old issue reports and third-party docs | **S11**; fuzz on Linux |
| `toml` parse-only feature names; `windows` crate minimal feature set | Not compiled | **P1** |
| Whether the 3-point hours are right for you | Judgment; no reference class | **Recalibrate after P1** (§0.3) |
| Signing eligibility for an individual in India; Microsoft's own release-health page | Secondary sources (E7, E8, E1) | Read each provider's current page |
| Bit-reproducibility of MSVC Rust builds | Not run | P6 two-clean-build check |
| That the name "Hush" is free | Not searched | §16 item 6 |
| Items carried from v1.0 (E10) | Not re-checked | The spike named in each row |

### 17.3 Assumptions

You start Mon 14 Dec 2026 at about 9 h/week with one lost week per eight; you have a Windows 11 laptop for the spikes; Rust is installable on it; no admin rights are needed for any of the product; the benchmark machine's CPU is not yet known (§16 item 5).

### 17.4 Known limitations (deliberate, with reasons)

- **L-1.** A foreign write of the *same value* Hush applied is indistinguishable from Hush's own and is restored.
- **L-2.** Read-then-write race in the actuator; Windows offers no compare-and-swap for these attributes.
- **L-3.** **Double fault** (agent and watchdog killed together) can leave a throttled process until it exits; the checkpoint narrows this, a reboot clears it.
- **L-4.** Ledger capacity is 256 slots; at the bound Hush refuses to throttle more.
- **L-5.** The model covers logic, not timing; its invariants are not proven complete.
- **L-6.** **Late joiners** of a tree (a process that appears after the demotion event) are judged individually and are not throttled if no slot is free, so a tree can be partly throttled.
- **L-7.** Headless out-of-tree processes are never demoted by T2 (ADR-10), which gives up some benefit on purpose.
- No localisation, no accessibility review of the tray menu, no formal external security review (P7 adds an independent review); ARM64 and Windows Insider builds untested.

### 17.5 Document lint (V11, V12)

Run over this file before delivery (by script, not by eye):

- **Tables:** 41 tables, all column counts consistent (no problems).
- **Section references:** 48 distinct `§` references, dangling: none.
- **IDs defined and every reference resolves:** F 42, P- 36, C- 19, E 15, INV 15, R 13, S 13, ADR 13.
- **Gates:** defined G0, G1, G2, G3, G4, G5, G6, G7; undefined references: none.
- **`config.toml` sketch:** parses with `tomllib`; sections schema_version, general, demote, hog_governor, work_in_progress, audio_probe, ticks, budget, rule.
- **Arithmetic:** memory-budget parts 64 + 24 + 16 + 40 + 16 = 160 KB; ledger slot fields 4+4+8+4+8+16+8 = 52 B padded to 64 B, 256 slots = 16 KB; decision ring 256 × 128 B = 32 KB.
- **Unresolved template placeholders:** none.

### 17.6 Closure of the 20 verification findings

| VE | Status | Level of proof |
|---|---|---|
| 001 critical | Fixed | **Proven in the model** (M8) and **tested in the lab script** |
| 002 | Fixed | Proven in the model (M13, plus the transition re-arm bug it exposed); real timer behaviour: S8, S12 |
| 003 | Fixed | Proven in the model (M7, M13) |
| 004 | Fixed | Proven in the model (M14, M15) |
| 005 | Fixed | Proven in the model (M9); real behaviour: C-17 |
| 006 | Protocol defined | Not yet measured; exercised at G2 and G7 |
| 007 | Resolved by design (ADR-9) | Crate contents verified; costs unmeasured (S7) |
| 008 | Resolved by policy (ADR-10) | Effect unmeasured (S3, real-app tests) |
| 009 | Re-estimated | Judgment with a stated basis |
| 010 | Fixed | Wording and freeze rule; closure computed |
| 011 | Fixed | Source re-read |
| 012 | Fixed | Proven in the model (M11, M12, M16) |
| 013 | Specified | Testable once Rust exists |
| 014 | Specified | Needs S12, C-15 |
| 015 | Specified | Needs S11 |
| 016 | Specified | Needs the P6 check |
| 017 | Fixed | Tested against a fake kernel32 |
| 018 | Fixed | Lint |
| 019 | Specified | Testable once Rust exists |
| 020 | Specified | Testable once Rust exists |

### 17.7 One real next step

Run `python lab/test_s1_lab.py`, then **Spike S1** with `s1_lab.py` (Appendix A) on a Notepad you started, and write the result into `docs/evidence.md`. Everything else in this plan is a bet until that restore is exact on your machine.

---

## 18. References

**Checked on 11 and 14 Dec 2026**

- SetProcessInformation (EcoQoS, memory priority, timer resolution): https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-setprocessinformation
- Quality of Service levels (HighQoS, EcoQoS, audible, Deadline, inactivity lowering): https://learn.microsoft.com/en-us/windows/win32/procthread/quality-of-service
- Windows 11 24H2 Home/Pro end of support, 26H2 recommendation: https://www.bleepingcomputer.com/news/microsoft/microsoft-windows-11-24h2-home-and-pro-reached-end-of-support/ and https://www.ghacks.net/2026/10/14/windows-11-24h2-home-and-pro-reach-end-of-support-microsoft-recommends-upgrading-to-26h2/
- Windows 10 consumer ESU extended to 12 Oct 2027: https://www.bleepingcomputer.com/news/microsoft/microsoft-quietly-extends-free-windows-10-esu-support-to-october-2027/
- 26H2 and the lifecycle table: https://www.windowslatest.com/2026/11/03/hate-windows-11-changes-windows-10-has-11-months-left-and-microsoft-is-now-offering-the-faster-update-that-barely-changes-anything/
- Crate versions: https://crates.io/crates/windows-sys · https://crates.io/crates/toml · https://crates.io/crates/serde
- Crate sources inspected for API presence: https://static.crates.io/crates/windows-sys/windows-sys-0.61.2.crate · https://static.crates.io/crates/windows/windows-0.101.0.crate
- Code-signing landscape (secondary sources): https://zenn.dev/shm_7ec/articles/signpath-oss-code-signing · https://github.com/FrankRay78/NetPace/wiki/Distribution-and-signing · https://signpath.org
- `cargo-fuzz` on Windows (issue reports, not re-verified on current toolchains): https://github.com/rust-lang/rust/issues/89339 · https://github.com/rust-fuzz/cargo-fuzz/issues/358 · https://rust-fuzz.github.io/book/cargo-fuzz/windows/dll-fuzzing.html

**Carried from v1.0, not re-verified by me today (read them before relying on them)**

- NtSuspendProcess remarks: https://ntdoc.m417z.com/ntsuspendprocess
- Raymond Chen on why suspending threads is dangerous: https://devblogs.microsoft.com/oldnewthing/20250411-00/?p=111066
- `DisableProcessWindowsGhosting`: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-disableprocesswindowsghosting
- Introducing EcoQoS: https://devblogs.microsoft.com/performance-diagnostics/introducing-ecoqos/
- Efficiency mode needs idle priority + power throttling (Microsoft Q&A): https://learn.microsoft.com/en-us/answers/questions/2155580/how-do-i-force-a-python-script-to-run-in-efficienc
- Working sets and soft page faults: https://msdn.microsoft.com/en-us/library/cc441804
- Process Lasso SmartTrim and ProBalance: https://bitsum.com/?p=2933 · https://bitsum.com/apps/process-lasso/docs/algorithms/probalance/
- The memory-optimisation hoax: https://itprotoday.com/cloud-computing/memory-optimization-hoax · https://www.howtogeek.com/171424/why-memory-optimizers-and-ram-boosters-are-worse-than-useless
- EnergyStarX (open-source EcoQoS tool and its caveats): https://github.com/JasonWei512/EnergyStarX/blob/develop/README.md
- `SetWinEventHook`: https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setwineventhook
- Chromium and Firefox background-process priority: https://cobalt.googlesource.com/cobalt/+/master%5E/base/process/process_win.cc · https://sources.debian.org/src/firefox/148.0-1/hal/windows/WindowsProcessPriority.cpp
- UWP lifecycle and job-object freezing: https://www.orangecyberdefense.com/no/blog/threat/attack-technique-abuse-of-the-uwp-lifecycle-and-windows-job-objects · https://learn.microsoft.com/en-us/windows/uwp/debug-test-perf/optimize-suspend-resume

**Learn from (in this order):** Sysinternals Process Explorer, RAMMap and Process Monitor · *Windows Internals* (processes, scheduling, memory management) · *The Rust Programming Language* · `windows-sys` documentation · Windows Performance Recorder/Analyzer tutorials.

*End of plan. Next action: Spike S1 (Appendix A).*

---

## Appendix A: Spike S1 lab script v2 (capture, demote, exactly restore)

**Status.** The Win32 calls are **not executed** (no Windows in the authoring session). The control flow (rollback if the second call fails, undo on Ctrl+C, per-attribute restore that never overwrites another program's write, exact return of an explicit-HighQoS original) is covered by `lab/test_s1_lab.py`, **5 of 5 tests passing against a fake kernel32**. Constants and structs were checked against the SDK metadata (E12). Run it on a Notepad *you started*, and confirm on real Windows: (1) that `GetProcessInformation` accepts the `Version` field as written; (2) that restoring with `ControlMask = 0` really returns the process to system-managed (E3); (3) what Task Manager's Status column shows while it is demoted.

```python
"""S1 lab v2: capture, demote and EXACTLY restore one process you started (e.g. notepad.exe).

Windows only. The Win32 calls themselves are NOT executed in the authoring session (no Windows);
the control flow (rollback, per-attribute restore, interrupt handling) is tested against a fake
kernel32 in test_s1_lab.py. Usage:  python s1_lab.py <pid>
Pass = the state printed after the restore equals the state printed before.
"""
import ctypes
import sys
from ctypes import wintypes as wt

k32 = ctypes.WinDLL("kernel32", use_last_error=True)

PROCESS_SET_INFORMATION = 0x0200
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROC_INFO_MEMORY_PRIORITY = 0        # PROCESS_INFORMATION_CLASS: ProcessMemoryPriority
PROC_INFO_POWER_THROTTLING = 4       # PROCESS_INFORMATION_CLASS: ProcessPowerThrottling
THROTTLING_CURRENT_VERSION = 1
EXECUTION_SPEED = 0x1
MEMORY_PRIORITY_LOW = 2              # values checked against windows-sys 0.61.2 metadata on 14 Dec 2026


class PowerThrottling(ctypes.Structure):
    _fields_ = [("Version", wt.ULONG), ("ControlMask", wt.ULONG), ("StateMask", wt.ULONG)]


class MemPriority(ctypes.Structure):
    _fields_ = [("MemoryPriority", wt.ULONG)]


k32.OpenProcess.restype = wt.HANDLE
k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.CloseHandle.argtypes = [wt.HANDLE]
k32.GetPriorityClass.restype = wt.DWORD
k32.GetPriorityClass.argtypes = [wt.HANDLE]
for _fn in (k32.GetProcessInformation, k32.SetProcessInformation):
    _fn.restype = wt.BOOL
    _fn.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD]


def _ok(result):
    if not result:
        raise ctypes.WinError(ctypes.get_last_error())
    return result


def capture(h):
    """Return (priority class, QoS (control, state), memory priority)."""
    pt, mp = PowerThrottling(THROTTLING_CURRENT_VERSION, 0, 0), MemPriority(0)
    _ok(k32.GetProcessInformation(h, PROC_INFO_POWER_THROTTLING, ctypes.byref(pt), ctypes.sizeof(pt)))
    _ok(k32.GetProcessInformation(h, PROC_INFO_MEMORY_PRIORITY, ctypes.byref(mp), ctypes.sizeof(mp)))
    return (_ok(k32.GetPriorityClass(h)), (pt.ControlMask, pt.StateMask), mp.MemoryPriority)


def _set_qos(h, control, state):
    pt = PowerThrottling(THROTTLING_CURRENT_VERSION, control, state)
    _ok(k32.SetProcessInformation(h, PROC_INFO_POWER_THROTTLING, ctypes.byref(pt), ctypes.sizeof(pt)))


def _set_mem(h, value):
    mp = MemPriority(value)
    _ok(k32.SetProcessInformation(h, PROC_INFO_MEMORY_PRIORITY, ctypes.byref(mp), ctypes.sizeof(mp)))


def restore(h, original, applied, quiet=False):
    """Per-attribute undo (INV-5/INV-6): each attribute is restored only if it still holds the value
    we applied; an attribute someone else changed after us is theirs and is left alone.
    Returns the set of attributes that were restored."""
    cur = capture(h)
    done = set()
    if cur[1] == applied[1]:
        _prio, (control, state), _mem = original
        # control bit clear -> ControlMask 0 -> the system manages power throttling again
        _set_qos(h, control & EXECUTION_SPEED, state & EXECUTION_SPEED)
        done.add("qos")
    elif not quiet:
        print("QoS changed by someone else after we applied ours: NOT restoring it (do not fight)")
    if cur[2] == applied[2]:
        _set_mem(h, original[2])
        done.add("mem")
    elif not quiet:
        print("memory priority changed by someone else after we applied ours: NOT restoring it")
    return done


def demote(h):
    """v2 demotion = explicit EcoQoS + low memory priority. The priority class is NOT touched.
    If anything goes wrong part-way (a failed call, Ctrl+C), exactly what may have been written is undone."""
    before = capture(h)
    would_apply = (before[0], (EXECUTION_SPEED, EXECUTION_SPEED), MEMORY_PRIORITY_LOW)
    try:
        _set_qos(h, EXECUTION_SPEED, EXECUTION_SPEED)
        _set_mem(h, MEMORY_PRIORITY_LOW)
    except BaseException:
        restore(h, before, would_apply, quiet=True)      # per-attribute: only what we actually wrote
        raise
    return capture(h)                # the state WE applied, needed for compare-then-restore


def run(pid, wait=input):
    h = _ok(k32.OpenProcess(PROCESS_SET_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION, False, pid))
    try:
        before = capture(h)
        print("before :", before)
        applied = None
        try:
            applied = demote(h)
            print("applied:", applied, " (check Task Manager > Details > Status for the efficiency leaf)")
            wait("Press Enter to restore...")
        finally:                      # also runs on Ctrl+C or any error after a successful demote
            if applied is not None:
                restore(h, before, applied)
        after = capture(h)
        print("after  :", after)
        print("PASS" if after == before else "DIFFERS: expected only if another program changed an attribute while we waited")
        return before, after
    finally:
        k32.CloseHandle(h)


if __name__ == "__main__":
    run(int(sys.argv[1]))
```

---

## Appendix B: Commands you will use

```text
# executable specification of the safety logic (any OS, standard library only)
python lab/hush_model_check.py --runs 3000        # exit 0 = baseline clean, coverage complete, all 16 mutations caught
python lab/test_s1_lab.py                         # control-flow tests of the lab script (fake kernel32)

# memory gate on Windows (PowerShell); Private WS and Private Bytes, not WorkingSet64
Get-Counter '\Process(hush*)\Working Set - Private','\Process(hush*)\Private Bytes'

# Rust CI essentials (from P1)
cargo build --release --locked
cargo clippy --locked -- -D warnings
cargo fmt --check
cargo tree                                        # record the transitive count in docs/deps.md at G1
cargo deny check ; cargo audit
```
