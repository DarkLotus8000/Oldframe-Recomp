use std::path::Path;

// Sentence-space normalization only recognizes ASCII punctuation and ASCII word starts.
fn extra_sentence_spaces(text:&str)->bool{
    let bytes=text.as_bytes();
    let mut i=0;
    while i+2<bytes.len(){
        if matches!(bytes[i],b'.'|b'!'|b'?') && bytes[i+1]==b' ' && bytes[i+2]==b' '{
            let mut end=i+3;
            while bytes.get(end)==Some(&b' '){end+=1;}
            if bytes.get(end).is_some_and(|b|b.is_ascii_uppercase()||b.is_ascii_digit()||*b==b'`'){return true;}
            i=end;
        }else{i+=1;}
    }
    false
}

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

fn is_prose(trimmed:&str,suffix:&str)->bool{
    suffix=="md" ||
        suffix=="rs"&&["//","/*","*"].iter().any(|prefix|trimmed.starts_with(prefix)) ||
        suffix=="toml"&&trimmed.starts_with('#') ||
        suffix=="cmd"&&(trimmed.as_bytes().get(..4).is_some_and(|b|b.eq_ignore_ascii_case(b"rem "))||trimmed.starts_with("::"))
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
        let prose = !fenced && is_prose(trimmed,suffix);
        if prose && extra_sentence_spaces(line) {
            output.push_str(&normalize_sentences(line));
        } else {
            output.push_str(line);
        }
    }
    output
}

/// Check the same rules without allocating rewritten copies of an unchanged file.
pub fn is_formatted(path:&Path,text:&str)->bool{
    let suffix=path.extension().and_then(|value|value.to_str()).unwrap_or("").to_ascii_lowercase();
    let mut fenced=false;
    let mut prior_blank=false;
    for line in text.split_inclusive('\n'){
        let trimmed=line.trim_start();
        let blank=trimmed.is_empty();
        if blank&&prior_blank{return false;}
        prior_blank=blank;
        if suffix=="md"&&trimmed.starts_with("```"){fenced=!fenced;continue;}
        if !fenced&&is_prose(trimmed,&suffix)&&extra_sentence_spaces(line){return false;}
    }
    true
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
    fn allocation_free_check_matches_rewriting(){
        let samples=["","\n","\r\n\t\n","Text.  Next.\n","Text!   2.\n","Text?  `x`\n",
            "Text.  lowercase\n","Ä.  Ö\n","// Hi.  Next\n","REM Hi.  Next\n",
            "```\nText.  Next\n```\n","\u{2003}\n\n","let a = \"A.  B\";\n","Text.  "];
        for extension in ["rs","md","cmd","txt","toml"]{
            let path=std::path::PathBuf::from(format!("sample.{extension}"));
            for sample in samples{
                assert_eq!(is_formatted(&path,sample),formatted(&path,sample)==sample,"{extension}: {sample:?}");
            }
        }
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
