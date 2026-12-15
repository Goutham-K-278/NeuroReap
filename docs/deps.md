# Dependency Freeze (Phase 1 / ADR-8)

Recorded on 14 Dec 2026 via `cargo tree --target x86_64-pc-windows-gnu`.

## Summary

- **Direct external dependencies:** 1 (`windows-sys = "=0.61.2"`) - budget <= 3
- **Transitive external crates:** 2 (`windows-sys 0.61.2`, `windows-link 0.2.1`)
- **Non-Windows external dependencies:** 0 (`hush-core`, `hush-testkit`, and non-Windows `hush-os` use Rust `std` only)
- **Network / async / regex / CLI proc-macro crates:** 0 (enforced in `deny.toml`)

## Exact Windows Dependency Tree

```text
hush-agent v0.1.0-alpha.1
├── hush-core v0.1.0-alpha.1
└── hush-os v0.1.0-alpha.1
    ├── hush-core v0.1.0-alpha.1
    └── windows-sys v0.61.2
        └── windows-link v0.2.1
```

## Notes for Later Phases

- `toml` (`1.2.3+spec-1.1.0`) was verified on crates.io on 14 Dec 2026 to support `default-features = false, features = ["parse", "std"]` without `serde` or `serde_derive`. It will be added in Phase 3/4 when `config.toml` loading is wired, and the transitive count will be re-recorded here.
- `windows` crate (COM audio interfaces for `probe-audio`) remains deferred to Phase 4 behind an explicit feature gate per ADR-9.
