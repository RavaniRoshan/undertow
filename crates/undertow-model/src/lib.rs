//! Stable data schemas shared by every Undertow crate.
//!
//! This crate performs no OS calls and contains no platform-specific code.

mod diff;
mod event;
mod finding;
mod ids;
mod query;
mod run;

pub use diff::*;
pub use event::*;
pub use finding::*;
pub use ids::*;
pub use query::*;
pub use run::*;

/// Schema version written into every persisted or exported record.
pub const SCHEMA_VERSION: u32 = 1;

/// Hard caps that are part of the public capture contract.
pub const DEFAULT_QUEUE_CAPACITY: usize = 8_192;
pub const MAX_FIELD_BYTES: usize = 4_096;
pub const DEFAULT_MAX_EVENTS: u64 = 1_000_000;
pub const DEFAULT_MAX_STORED_BYTES: u64 = 1 << 30;
