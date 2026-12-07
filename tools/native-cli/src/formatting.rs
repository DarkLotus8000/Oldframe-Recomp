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

fn python_comment_start(line: &str, mut triple: Option<u8>) -> (Option<usize>, Option<u8>) {
    let bytes = line.as_bytes();
    let mut quote = None;
    let mut escaped = false;
    let mut index = 0;
    while index < bytes.len() {
        if let Some(delimiter) = triple {
            if index + 2 < bytes.len() && bytes[index..index + 3] == [delimiter; 3] {
                triple = None;
                index += 3;
            } else {
                index += 1;
            }
            continue;
        }
        if let Some(delimiter) = quote {
            if escaped {
                escaped = false;
            } else if bytes[index] == b'\\' {
                escaped = true;
            } else if bytes[index] == delimiter {
                quote = None;
            }
            index += 1;
            continue;
        }
        if index + 2 < bytes.len() && matches!(bytes[index], b'\'' | b'"')
            && bytes[index..index + 3] == [bytes[index]; 3]
        {
            triple = Some(bytes[index]);
            index += 3;
        } else if matches!(bytes[index], b'\'' | b'"') {
            quote = Some(bytes[index]);
            index += 1;
        } else if bytes[index] == b'#' {
            return (Some(index), triple);
        } else {
            index += 1;
        }
    }
    (None, triple)
}

fn format_python(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut triple = None;
    let mut doc_delimiter = None;
    let mut first_statement = true;
    let mut prior_colon = false;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim_start();
        let delimiter = if trimmed.starts_with("\"\"\"") { Some(b'"') }
            else if trimmed.starts_with("'''") { Some(b'\'') } else { None };
        if let Some(delimiter) = doc_delimiter {
            output.push_str(&normalize_sentences(line));
            if line.as_bytes().windows(3).any(|window| *window == [delimiter; 3]) {
                doc_delimiter = None;
            }
        } else if let Some(delimiter) = delimiter.filter(|_| first_statement || prior_colon) {
            output.push_str(&normalize_sentences(line));
            let count = line.as_bytes().windows(3).filter(|window| **window == [delimiter; 3]).count();
            if count < 2 {
                doc_delimiter = Some(delimiter);
            }
        } else {
            let (comment, next_triple) = python_comment_start(line, triple);
            triple = next_triple;
            if let Some(index) = comment {
                output.push_str(&line[..index]);
                output.push_str(&normalize_sentences(&line[index..]));
            } else {
                output.push_str(line);
            }
        }
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            first_statement = false;
            prior_colon = trimmed.trim_end().ends_with(':');
        }
    }
    output
}

pub fn formatted(path: &Path, text: &str) -> String {
    let collapsed = collapse_blank_lines(text);
    match path.extension().and_then(|value| value.to_str()).unwrap_or("").to_ascii_lowercase().as_str() {
        "py" => format_python(&collapsed),
        suffix => format_line_prose(&collapsed, suffix),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_strings_remain_meaningful_while_prose_is_normalized() {
        let source = "\"\"\"First.  Second.\"\"\"\nVALUE = \"Keep.  Exact\"\n# Third.  Fourth.\n";
        let expected = "\"\"\"First. Second.\"\"\"\nVALUE = \"Keep.  Exact\"\n# Third. Fourth.\n";
        assert_eq!(formatted(Path::new("sample.py"), source), expected);
        let multiline = "\"\"\"First.  Second.\nThird.  Fourth.\n\"\"\"\nVALUE = \"Keep.  Exact\"\n";
        assert_eq!(formatted(Path::new("sample.py"), multiline),
                   "\"\"\"First. Second.\nThird. Fourth.\n\"\"\"\nVALUE = \"Keep.  Exact\"\n");
    }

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
