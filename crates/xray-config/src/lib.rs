pub mod geodata;
#[cfg(feature = "lua")]
pub mod geodata_lua;
pub mod loader;
pub mod schema;
pub use geodata::GeoDataLoader;
pub use loader::{load_config, strip_jsonc};
pub use schema::*;
