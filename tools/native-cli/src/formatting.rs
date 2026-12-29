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

fn is_prose(trimmed:&str,suffix:&str)->bool{
    suffix=="md" ||
        suffix=="rs"&&["//","/*","*"].iter().any(|prefix|trimmed.starts_with(prefix)) ||
        suffix=="toml"&&trimmed.starts_with('#') ||
        suffix=="cmd"&&(trimmed.as_bytes().get(..4).is_some_and(|b|b.eq_ignore_ascii_case(b"rem "))||trimmed.starts_with("::"))
}

// A closing fence must use the opening marker and at least its length.
fn markdown_fence_line(trimmed:&str,fence:&mut Option<(u8,usize)>)->bool{
    let marker=trimmed.as_bytes().first().copied();
    let length=marker.filter(|b|matches!(*b,b'`'|b'~')).map_or(0,|marker|
        trimmed.as_bytes().iter().take_while(|&&b|b==marker).count());
    if let Some((kind,width))=*fence{
        if marker==Some(kind)&&length>=width&&trimmed[length..].trim().is_empty(){
            *fence=None;
        }
        return true;
    }
    if let Some(kind)=marker{
        if length>=3&&(kind!=b'`'||!trimmed[length..].contains('`')){
            *fence=Some((kind,length));
            return true;
        }
    }
    false
}

/// Check the same rules without allocating rewritten copies of an unchanged file.
pub fn is_formatted(path:&Path,text:&str)->bool{
    let suffix=path.extension().and_then(|value|value.to_str()).unwrap_or("").to_ascii_lowercase();
    let mut fence=None;
    let mut prior_blank=false;
    for line in text.split_inclusive('\n'){
        let trimmed=line.trim_start();
        if suffix=="md"&&markdown_fence_line(trimmed,&mut fence){
            prior_blank=false;
            continue;
        }
        let blank=trimmed.is_empty();
        if blank&&prior_blank{return false;}
        prior_blank=blank;
        if is_prose(trimmed,&suffix)&&extra_sentence_spaces(line){return false;}
    }
    true
}

pub fn formatted(path: &Path, text: &str) -> String {
    let suffix=path.extension().and_then(|value|value.to_str()).unwrap_or("").to_ascii_lowercase();
    let mut output=String::with_capacity(text.len());
    let mut fence=None;
    let mut prior_blank=false;
    for line in text.split_inclusive('\n'){
        let trimmed=line.trim_start();
        if suffix=="md"&&markdown_fence_line(trimmed,&mut fence){
            prior_blank=false;
            output.push_str(line);
            continue;
        }
        let blank=trimmed.is_empty();
        if blank&&prior_blank{continue;}
        prior_blank=blank;
        if is_prose(trimmed,&suffix)&&extra_sentence_spaces(line){
            output.push_str(&normalize_sentences(line));
        }else{
            output.push_str(line);
        }
    }
    output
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
    fn markdown_fences_preserve_blank_lines_and_matching_markers() {
        let path=Path::new("sample.md");
        let code="````rust\n\n\n```\nText.  Exact\n```` not a closing fence\n````\n~~~text\n\n\nText.  Exact\n~~~\n";
        assert!(is_formatted(path,code));
        assert_eq!(formatted(path,code),code);
        let source=format!("Text.  Next.\n\n\n{code}\n\nAfter.  Next.\n");
        let expected=format!("Text. Next.\n\n{code}\nAfter. Next.\n");
        assert!(!is_formatted(path,&source));
        assert_eq!(formatted(path,&source),expected);
        assert!(is_formatted(path,&expected));
    }

    #[test]
    fn markdown_fences_and_rust_strings_are_preserved() {
        assert_eq!(formatted(Path::new("sample.md"), "Text.  Next.\n```\nCode.  Exact\n```\n"),
                   "Text. Next.\n```\nCode.  Exact\n```\n");
        assert_eq!(formatted(Path::new("sample.rs"), "let x = \"Keep.  Exact\"; // First.  Second.\n"),
                   "let x = \"Keep.  Exact\"; // First.  Second.\n");
    }
}
