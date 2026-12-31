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

pub fn error_message(line: &str) -> Option<&str> {
    let message = line.strip_prefix("ERROR: ")
        .or_else(|| line.strip_prefix("[Error] "))
        .or_else(|| line.strip_prefix("\x1b[31mERROR:\x1b[0m "))
        .or_else(|| line.strip_prefix("\x1b[31mERROR: "))?;
    Some(message.strip_suffix("\x1b[0m").unwrap_or(message))
}

pub fn warning_message(line: &str) -> Option<&str> {
    let message = line.strip_prefix("WARNING: ")
        .or_else(|| line.strip_prefix("\x1b[33mWARNING:\x1b[0m "))
        .or_else(|| line.strip_prefix("\x1b[33mWARNING: "))?;
    Some(message.strip_suffix("\x1b[0m").unwrap_or(message))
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
    fn diagnostic_parsing_preserves_plain_and_colored_messages() {
        for colored in [false, true] {
            let error = format!("{} missing address", prefix("ERROR", "31", colored));
            let warning = format!("{} stale evidence", prefix("WARNING", "33", colored));
            assert_eq!(error_message(&error), Some("missing address"));
            assert_eq!(warning_message(&warning), Some("stale evidence"));
            assert_eq!(error_message(&warning), None);
            assert_eq!(warning_message(&error), None);
        }
        assert_eq!(error_message("\x1b[31mERROR: missing address\x1b[0m"), Some("missing address"));
        assert_eq!(error_message("[Error] missing address"), Some("missing address"));
        assert_eq!(error_message("INFO: ERROR: missing address"), None);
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
