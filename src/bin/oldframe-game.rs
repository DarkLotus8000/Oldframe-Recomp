// The original instructions and guest memory remain PE32. Only the native
// production executable uses x86-64; the independent i686 bridge is separate.
#[cfg(all(windows, not(all(target_arch = "x86_64", target_env = "msvc"))))]
compile_error!("oldframe-game requires x86_64-pc-windows-msvc; the i686 Remill bridge is verification-only");

use std::process::ExitCode;

fn main() -> ExitCode {
    match warframe_u51_decoder_recomp::runtime::run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            warframe_u51_decoder_recomp::logging::error(error);
            ExitCode::FAILURE
        }
    }
}
