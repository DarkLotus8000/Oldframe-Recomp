use std::path::Path;

fn normalize_sentences(text: &str) -> String {
    let characters: Vec<_> = text.chars().collect();
    let mut output = String::with_capacity(text.len());
    let mut index = 0;
    while index < characters.len() {
        if index > 0 && characters[index] == ' ' && matches!(characters[index - 1], '.' | '!' | '?') {
            let mut end = index;
            while end < characters.len() && characters[end] == ' ' {
                end += 1;
            }
            if end - index >= 2 && end < characters.len()
                && (characters[end].is_ascii_uppercase() || characters[end].is_ascii_digit()
                    || characters[end] == '`')
            {
                output.push(' ');
                index = end;
                continue;
            }
        }
        output.push(characters[index]);
        index += 1;
    }
    output
}

fn collapse_blank_lines(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut prior_blank = false;
    for line in text.split_inclusive('\n') {
        let blank = line.trim().is_empty();
        if !blank || !prior_blank {
            output.push_str(line);
        }
        prior_blank = blank;
    }
    output
}

fn format_line_prose(text: &str, suffix: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut fenced = false;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_start();
        if suffix == "md" && trimmed.starts_with("```") {
            fenced = !fenced;
            output.push_str(line);
            continue;
        }
        let prose = !fenced && (suffix == "md"
            || suffix == "rs" && ["//", "/*", "*"].iter().any(|prefix| trimmed.starts_with(prefix))
            || suffix == "toml" && trimmed.starts_with('#')
            || suffix == "cmd" && {
                let lower = trimmed.to_ascii_lowercase();
                lower.starts_with("rem ") || lower.starts_with("::")
            });
        if prose {
            output.push_str(&normalize_sentences(line));
        } else {
            output.push_str(line);
        }
    }
    output
}

pub fn formatted(path: &Path, text: &str) -> String {
    let collapsed = collapse_blank_lines(text);
    let suffix=path.extension().and_then(|value|value.to_str()).unwrap_or("").to_ascii_lowercase();
    format_line_prose(&collapsed,&suffix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consecutive_blank_lines_collapse_to_one() {
        assert_eq!(formatted(Path::new("sample.rs"), "fn a() {}\n\n\nfn b() {}\n"),
                   "fn a() {}\n\nfn b() {}\n");
    }

    #[test]
    fn markdown_fences_and_rust_strings_are_preserved() {
        assert_eq!(formatted(Path::new("sample.md"), "Text.  Next.\n```\nCode.  Exact\n```\n"),
                   "Text. Next.\n```\nCode.  Exact\n```\n");
        assert_eq!(formatted(Path::new("sample.rs"), "let x = \"Keep.  Exact\"; // First.  Second.\n"),
                   "let x = \"Keep.  Exact\"; // First.  Second.\n");
    }
}
