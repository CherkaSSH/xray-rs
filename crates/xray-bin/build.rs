use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=xray-order.lds");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let profile = env::var("PROFILE").unwrap_or_default();

    if target_os == "linux" && profile != "debug" {
        let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
        let order_script = manifest_dir.join("xray-order.lds");
        println!(
            "cargo:rustc-link-arg-bin=xray-rs=-Wl,-T,{}",
            order_script.display()
        );
        println!("cargo:rustc-link-arg-bin=xray-rs=-Wl,--gc-sections");
        if target_env == "gnu" {
            // Pack PIE relative relocations via DT_RELR (glibc 2.36+), cutting
            // .rela.dyn from ~767 KiB to ~13 KiB and halving startup r--p RSS.
            println!("cargo:rustc-link-arg-bin=xray-rs=-Wl,-z,pack-relative-relocs");
        }
    }
}
