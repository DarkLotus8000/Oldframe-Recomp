use std::process::ExitCode;

fn main() -> ExitCode {
    match warframe_u51_decoder_recomp::runtime::run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("[Error] {error}");
            ExitCode::FAILURE
        }
    }
}
