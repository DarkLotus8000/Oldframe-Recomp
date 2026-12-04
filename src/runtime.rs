//! Production process state for continuous translated game execution.
//!
//! This module deliberately does not reuse the deterministic startup fixtures.
//! It obtains paths and command-line state from the process that is actually
//! running. Windows host imports will be added here as translated startup
//! reaches them.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchContext {
    executable: PathBuf,
    installation_root: PathBuf,
    arguments: Vec<OsString>,
    #[cfg(windows)]
    command_line_wide: Vec<u16>,
}

impl LaunchContext {
    pub fn from_current_process() -> Result<Self, String> {
        let executable = std::env::current_exe()
            .map_err(|error| format!("cannot locate the recompiled executable: {error}"))?;
        let installation_root = executable
            .parent()
            .ok_or_else(|| {
                format!(
                    "executable has no parent directory: {}",
                    executable.display()
                )
            })?
            .to_path_buf();
        let arguments = std::env::args_os().skip(1).collect();
        #[cfg(windows)]
        let command_line_wide = windows_command_line()?;
        Ok(Self {
            executable,
            installation_root,
            arguments,
            #[cfg(windows)]
            command_line_wide,
        })
    }

    pub fn executable(&self) -> &Path {
        &self.executable
    }

    pub fn installation_root(&self) -> &Path {
        &self.installation_root
    }

    pub fn arguments(&self) -> &[OsString] {
        &self.arguments
    }

    #[cfg(windows)]
    pub fn command_line_wide(&self) -> &[u16] {
        &self.command_line_wide
    }
}

/// Start the production runtime. Continuous guest execution is intentionally
/// rejected at the current verified boundary instead of borrowing fixture
/// values or reporting a fabricated successful launch.
pub fn run() -> Result<(), String> {
    let context = LaunchContext::from_current_process()?;
    Err(format!(
        "production runtime initialized from {} (installation root {}); translated production execution is not connected (bounded verification reaches 0x00CAD492)",
        context.executable().display(),
        context.installation_root().display()
    ))
}

#[cfg(windows)]
fn windows_command_line() -> Result<Vec<u16>, String> {
    use std::slice;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCommandLineW() -> *const u16;
    }

    let pointer = unsafe { GetCommandLineW() };
    if pointer.is_null() {
        return Err("GetCommandLineW returned null".into());
    }
    let mut length = 0usize;
    while unsafe { *pointer.add(length) } != 0 {
        length = length
            .checked_add(1)
            .ok_or("process command line is too long")?;
    }
    Ok(unsafe { slice::from_raw_parts(pointer, length + 1) }.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_context_uses_the_running_process() {
        let context = LaunchContext::from_current_process().unwrap();
        assert_eq!(context.executable(), std::env::current_exe().unwrap());
        assert_eq!(
            context.executable().parent(),
            Some(context.installation_root())
        );
        assert_eq!(
            context.arguments(),
            std::env::args_os().skip(1).collect::<Vec<_>>()
        );
        #[cfg(windows)]
        assert_eq!(context.command_line_wide().last(), Some(&0));
    }
}
