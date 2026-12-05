//! Extract original U5.1 Lua source using the existing cache reader.

#[path = "../src/cache.rs"]
mod cache;

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufReader};
use std::path::{Component, Path};
use std::process::ExitCode;

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn read_u32(record: &mut &[u8]) -> Option<u32> {
    let (bytes, remaining) = record.split_at_checked(4)?;
    *record = remaining;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn lua_payload(asset: &[u8]) -> Option<&[u8]> {
    let mut record = asset.get(16..)?;
    let count = read_u32(&mut record)?;
    for _ in 0..count {
        let length = read_u32(&mut record)? as usize;
        record = record.get(length..)?;
    }
    let _reserved = read_u32(&mut record)?;
    let resource_type = read_u32(&mut record)?;
    let source_len = read_u32(&mut record)? as usize;
    if resource_type != 0x47 {
        return None;
    }
    record.get(..source_len)
}

fn windows_1252(byte: u8) -> char {
    const EXTENDED: [char; 32] = [
        '€', '\u{81}', '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', '\u{8d}', 'Ž',
        '\u{8f}', '\u{90}', '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', '\u{9d}',
        'ž', 'Ÿ',
    ];
    match byte {
        0x80..=0x9f => EXTENDED[usize::from(byte - 0x80)],
        _ => char::from(byte),
    }
}

fn source_text(asset: &[u8]) -> io::Result<String> {
    let source = lua_payload(asset).ok_or_else(|| invalid("unrecognized H.Font Lua record"))?;
    if source.contains(&0) {
        return Err(invalid("Lua source contains a NUL byte"));
    }
    Ok(match std::str::from_utf8(source) {
        Ok(text) => text.to_owned(),
        Err(_) => source.iter().copied().map(windows_1252).collect(),
    })
}

fn source_path(name: &str) -> io::Result<std::path::PathBuf> {
    let normalized = name.replace('\\', "/");
    let path = Path::new(&normalized);
    if normalized.is_empty()
        || normalized.split('/').any(|part| part.is_empty() || part == "." || part == ".."
            || part.chars().any(|c| c.is_control() || "<>:\"|?*".contains(c)))
        || path.components().any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(invalid(format!("invalid Lua path: {name}")));
    }
    Ok(path.to_path_buf())
}

fn extract_sources(installation: &Path, output: &Path) -> io::Result<()> {
    let folder = installation.join("Cache.Windows");
    let entries = cache::read_toc(&folder.join("H.Font.toc"))?;
    let mut archive = BufReader::new(File::open(folder.join("H.Font.cache"))?);
    let mut paths = HashSet::new();
    let mut scripts = Vec::new();
    for entry in entries.iter().filter(|entry| entry.path.to_ascii_lowercase().ends_with(".lua")) {
        let relative = source_path(&entry.path)?;
        if !paths.insert(relative.to_string_lossy().to_ascii_lowercase()) {
            return Err(invalid(format!("duplicate Lua path: {}", entry.path)));
        }
        let mut asset = Vec::new();
        cache::extract(&mut archive, entry, &mut asset)?;
        let text = source_text(&asset).map_err(|error| invalid(format!("{}: {error}", entry.path)))?;
        scripts.push((relative, text));
    }
    if scripts.is_empty() {
        return Err(invalid("no Lua source records in H.Font"));
    }
    let mut saved = 0;
    for (relative, text) in &scripts {
        let destination = output.join(relative);
        if fs::read(&destination).ok().as_deref() == Some(text.as_bytes()) {
            continue;
        }
        fs::create_dir_all(destination.parent().unwrap())?;
        fs::write(destination, text)?;
        saved += 1;
    }
    println!("Lua source: {} records, {saved} written, {} unchanged", scripts.len(), scripts.len() - saved);
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() != 2 {
        eprintln!("Usage: extract-lua <Warframe installation> <output directory>");
        return ExitCode::from(2);
    }
    match extract_sources(Path::new(&args[0]), Path::new(&args[1])) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_source_between_dependencies_and_trailing_metadata() {
        let mut asset = vec![0; 16];
        asset.extend(1u32.to_le_bytes());
        asset.extend(4u32.to_le_bytes());
        asset.extend(b"/foo");
        asset.extend(0u32.to_le_bytes());
        asset.extend(0x47u32.to_le_bytes());
        asset.extend(4u32.to_le_bytes());
        asset.extend(b"--\xf6\ntrailing metadata");
        assert_eq!(source_text(&asset).unwrap(), "--ö\n");
        assert!(source_text(&asset[..35]).is_err());
    }

    #[test]
    fn preserves_relative_lua_paths() {
        assert_eq!(source_path("Lotus/Scripts/Test.lua").unwrap(), Path::new("Lotus/Scripts/Test.lua"));
        for name in ["../Test.lua", "Lotus/../Test.lua", "C:/Test.lua", "/Test.lua"] {
            assert!(source_path(name).is_err());
        }
    }
}
