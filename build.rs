fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("TARGET").as_deref() == Ok("x86_64-pc-windows-msvc") {
        // Original resource 1: Common Controls v6, asInvoker, no UI access.
        // Match the native host assembly architecture, not the PE32 guest.
        println!("cargo:rustc-link-arg-bin=oldframe-game=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg-bin=oldframe-game=/MANIFESTUAC:level='asInvoker' uiAccess='false'");
        println!("cargo:rustc-link-arg-bin=oldframe-game=/MANIFESTDEPENDENCY:type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='amd64' publicKeyToken='6595b64144ccf1df' language='*'");
    }
}
