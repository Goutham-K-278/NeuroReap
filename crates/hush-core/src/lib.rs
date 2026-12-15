//! `hush-core`: pure, zero-dependency domain model, bounded shared-memory structures,
//! write-ahead safety ledger, actuator, CRC32 checkpoint, supervisor policy, and CLI.

pub mod actuator;
pub mod audit;
pub mod bundle;
pub mod checkpoint;
pub mod cli;
pub mod config;
pub mod governor;
pub mod grace;
pub mod ledger;
pub mod observer;
pub mod os_api;
pub mod policy;
pub mod process_tree;
pub mod ring;
pub mod sampler;
pub mod shield;
pub mod skeleton;
pub mod status;
pub mod supervisor;
pub mod types;
pub mod warm_ring;

// Compile-time memory-budget and ABI layout assertions (§4.1, §4.6, §6.2, §17.5).
const _: () = {
    assert!(
        core::mem::size_of::<ring::DecisionRecord>() == 128,
        "DecisionRecord must be exactly 128 bytes"
    );
    assert!(
        core::mem::size_of::<ring::DecisionRing>() == 64 + 256 * 128,
        "DecisionRing must be 64 B header + 32 KB records"
    );
    assert!(
        core::mem::size_of::<status::SharedStatusRegion>() <= 40 * 1024,
        "SharedStatusRegion must fit within the 40 KB shared-memory budget"
    );
    assert!(
        core::mem::size_of::<ledger::LedgerHeader>() == 64,
        "LedgerHeader must be exactly 64 bytes"
    );
    assert!(
        core::mem::size_of::<ledger::LedgerSlot>() == 64,
        "LedgerSlot must be exactly 64 bytes"
    );
    assert!(
        core::mem::size_of::<ledger::SharedLedger>() == 64 + 256 * 64,
        "SharedLedger must be 64 B header + 16 KB (256 x 64 B) slots"
    );
};
