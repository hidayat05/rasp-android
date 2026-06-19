fn main() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "android" {
        println!("cargo:rustc-link-arg=-Wl,--gc-sections");
        println!("cargo:rustc-link-arg=-Wl,--strip-all");
        let retain = format!(
            "{}/retain-symbols.txt",
            std::env::var("CARGO_MANIFEST_DIR").unwrap()
        );
        println!("cargo:rustc-link-arg=-Wl,--retain-symbols-file,{retain}");
    }
    println!("cargo:rerun-if-changed=retain-symbols.txt");
}
