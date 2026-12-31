//! Everything that passes between an interface and the program behind it. Both sides use these types, so a changed
//! field is a compiler error and not a surprise at run time. Only plain data belongs here: the interfaces run in a
//! browser and must not pull in the engine.
pub mod admin;
pub mod desktop;
pub mod log;

/// Version of the product. The interfaces have none of their own.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
