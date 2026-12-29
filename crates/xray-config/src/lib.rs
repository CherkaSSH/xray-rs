pub mod geodata;
#[cfg(feature = "lua")]
pub mod geodata_lua;
pub mod loader;
pub mod schema;
pub mod singbox;
pub use geodata::GeoDataLoader;
pub use loader::{load_config, strip_jsonc};
pub use schema::*;
pub use singbox::{is_singbox_json, parse_config_value, translate_if_singbox};
