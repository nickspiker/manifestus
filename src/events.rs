//! The engine's outbound event leg — the fourth side of its contract beside `read(lba)` / `write(lba)` / `flush()`.
//!
//! manifestus core carries no logger and no destination knowledge; it calls `emit` on an injected sink and the embedder decides where events land.
//! Photon (host) sinks to `log.vsf`; the ferros kernel sinks survivable events to `Ledger::Vault::Repair` / `Ledger::Vault::Reap` (see ferros LEDGER.md).
//! Engine-fatal conditions (cannot commit, both mirrors failing) are NOT events — they are `Err` returns, and the embedder routes them outside the vault (RAM diag ring, framebuffer, pstore), because the ledger is a tenant of the vault and the vault cannot record its own death.
//!
//! v0 skeleton: the trait and the event set exist; emit-site wiring through `Vault`/`Mirror` is the follow-up pass, so the event taxonomy can be reviewed before it fans out through signatures.

/// A survivable engine event — something the engine noticed, handled, and continued past.
/// Notify-always: the RATE of repairs is the flash-death early warning, so even silently-handled repairs must reach the sink.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StorageEvent {
    /// A write's read-back mismatched and the retry succeeded. (lba)
    VerifyRetried { lba: u64 },
    /// A block failed verification and its content was relocated forward. (from, to)
    BlockRelocated { from: u64, to: u64 },
    /// A secondary mirror failed and was dropped for the session; the vault is running unmirrored.
    MirrorDegraded,
    /// A reap window completed. (scanned, live, moved — block counts)
    ReapWindow { scanned: u64, live: u64, moved: u64 },
    /// An append was about to overwrite a block the committed index still references — the lap guard refused before a byte was written (the 43-dangling class, caught pre-loss). The clean invariant was already broken upstream when this fires; the refusal preserves the value, this event is the confession.
    LiveLapAverted { lba: u64 },
    /// The spine moved to a fresh residence (migrating profile). (from, to: first blocks on the device)
    SpineMoved { from: u64, to: u64 },
    /// The spine's move came due with no residence reserved and no clean run in the tract for one: put off, the spine staying where it is. Emitted once per stretch of commits that put it off. (the head's generation)
    MigrationPutOff { generation: u64 },
    /// An open that let writes go before its walk (`Vault::puts_early`) found, the walk done, a live block inside the clean space the head's entry recorded: the recorded reap was past what the index allows. Nothing had been appended there (an append onto a live block is an error, never an event), and the reap the walk derived is the one in use from here. (the entry's reap, the derived one)
    EarlyReapShort { recorded: u64, derived: u64 },
    /// A block of a woven tract failed its reader's check and was made again from its span's parity ([`crate::parity::mend`]); `written` says whether it was then written back to its position, or served to the read alone because that write failed. (tract position)
    Mended { lba: u64, written: bool },
    /// A block of a woven tract failed its reader's check and its span's parity did not make it again: the read is refused as a mirrored vault's is. (tract position)
    MendRefused { lba: u64 },
    /// A span of a woven tract was checked against its own parity ([`crate::parity::scrub_span`]) and did not hold: `written` blocks of it were made again and written, or none where `placed` is false, its parity not saying which blocks are at fault (its live blocks are still mended at their reads). A span that checks emits nothing. (the span's first tract position)
    Scrubbed { span: u64, written: u64, placed: bool },
}

/// The injected sink. Implementations must be cheap and non-blocking from the engine's point of view — buffering and durability are the embedder's problem, not the engine's.
/// `Send` because embedders hold the storage (and the boxed sink inside it) across threads — kete's FlatStorage is cloned into worker threads thruout photon, and an un-Send sink poisons every one of those spawns.
pub trait EventSink: Send {
    fn emit(&mut self, event: StorageEvent);
}

/// Discards everything. The default when an embedder has no destination yet.
#[derive(Debug, Default, Clone, Copy)]
pub struct NullSink;

impl EventSink for NullSink {
    fn emit(&mut self, _event: StorageEvent) {}
}
