fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rustc-check-cfg=cfg(oldframe_native_remill)");
    println!("cargo:rerun-if-env-changed=OLDFRAME_REMILL_PRODUCTION");
    if let Some(directory) = std::env::var_os("OLDFRAME_REMILL_PRODUCTION").filter(|value| !value.is_empty()) {
        assert_eq!(std::env::var("TARGET").as_deref(), Ok("x86_64-pc-windows-msvc"));
        let directory = std::path::PathBuf::from(directory).canonicalize().expect("native Remill production directory");
        let table = directory.join("blocks.rs");
        let archive = directory.join("oldframe_remill_native.lib");
        assert!(table.is_file() && archive.is_file(), "prepare verified AMD64 production blocks first");
        println!("cargo:rerun-if-changed={}", table.display());
        println!("cargo:rerun-if-changed={}", archive.display());
        std::fs::copy(table, std::path::PathBuf::from(std::env::var_os("OUT_DIR").unwrap()).join("remill_blocks.rs")).unwrap();
        println!("cargo:rustc-cfg=oldframe_native_remill");
        println!("cargo:rustc-link-search=native={}", directory.display());
        println!("cargo:rustc-link-lib=static=oldframe_remill_native");
    }
    if std::env::var("TARGET").as_deref() == Ok("x86_64-pc-windows-msvc") {
        // Original resource 1: Common Controls v6, asInvoker, no UI access.
        // Match the native host assembly architecture, not the PE32 guest.
        println!("cargo:rustc-link-arg-bin=oldframe-game=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-bin=oldframe-game=/MANIFESTUAC:level='asInvoker' uiAccess='false'");
        println!("cargo:rustc-link-arg-bin=oldframe-game=/MANIFESTDEPENDENCY:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='amd64' publicKeyToken='6595b64144ccf1df' language='*'");
    }
}
