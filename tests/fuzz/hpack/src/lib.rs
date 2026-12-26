#[path = "../../../../src/proto/hpack.rs"]
#[allow(dead_code)]
pub mod hpack;

// For h2names: the agent's reader of header blocks, as it is, and the wire
// types it reads.
#[path = "../../../../src/wire.rs"]
#[allow(dead_code)]
pub mod wire;

#[path = "../../../../src/proto/h2meta.rs"]
#[allow(dead_code)]
pub mod h2meta;

pub mod choose;
pub mod enc;
