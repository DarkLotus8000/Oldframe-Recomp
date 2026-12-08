//! Console diagnostics shared by the runtime and native tools.
use std::{fmt::Display, io::{self, IsTerminal}};

/// Construct filesystem paths using the host's separator, including relative paths.
pub fn native_path(path: impl AsRef<std::path::Path>) -> std::path::PathBuf {
    path.as_ref().components().collect()
}

/// Only normalize filesystem diagnostics, not URLs or cache-key strings.
pub fn path_text(path: impl AsRef<std::path::Path>) -> String {
    let path=path.as_ref().to_string_lossy();
    if cfg!(windows) { path.replace('/', "\\") } else { path.into_owned() }
}

fn color_enabled(stderr: bool) -> bool {
    let terminal = if stderr { io::stderr().is_terminal() } else { io::stdout().is_terminal() };
    if !terminal || std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetStdHandle(kind: u32) -> isize;
            fn GetConsoleMode(handle: isize, mode: *mut u32) -> i32;
            fn SetConsoleMode(handle: isize, mode: u32) -> i32;
        }
        let mut mode = 0;
        unsafe {
            let handle = GetStdHandle(if stderr { -12i32 as u32 } else { -11i32 as u32 });
            return GetConsoleMode(handle, &mut mode) != 0
                && (mode & 4 != 0 || SetConsoleMode(handle, mode | 4) != 0);
        }
    }
    #[cfg(not(windows))]
    { true }
}

fn prefix(label: &str, color: &str, enabled: bool) -> String {
    if enabled { format!("\x1b[{color}m{label}:\x1b[0m") } else { format!("{label}:") }
}

pub fn error(message: impl Display) {
    eprintln!("{} {message}", prefix("ERROR", "31", color_enabled(true)));
}

pub fn warning(message: impl Display) {
    eprintln!("{} {message}", prefix("WARNING", "33", color_enabled(true)));
}

pub fn pass(message: impl Display) {
    println!("{} {message}", prefix("PASS", "32", color_enabled(false)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filesystem_paths_use_host_separators() {
        let expected=std::path::Path::new("target").join("pipeline").join("build.log");
        assert_eq!(native_path("target/pipeline/build.log"),expected);
        assert_eq!(path_text("target/pipeline/build.log"),expected.to_string_lossy());
    }

    #[test]
    fn standard_colors_only_wrap_prefixes() {
        assert_eq!(prefix("ERROR", "31", true), "\x1b[31mERROR:\x1b[0m");
        assert_eq!(prefix("WARNING", "33", true), "\x1b[33mWARNING:\x1b[0m");
        assert_eq!(prefix("PASS", "32", true), "\x1b[32mPASS:\x1b[0m");
        assert_eq!(prefix("PASS", "32", false), "PASS:");
        assert_eq!(prefix("ERROR", "31", false), "ERROR:");
        assert_eq!(prefix("WARNING", "33", false), "WARNING:");
    }
}
