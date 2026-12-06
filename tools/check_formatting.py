"""Check and repair repository whitespace rules without changing code strings."""

from __future__ import annotations

import argparse
import ast
import io
import re
import subprocess
import tokenize
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TEXT_SUFFIXES = {".cmd", ".md", ".py", ".rs", ".toml", ".txt"}
SENTENCE_GAP = re.compile(r"(?<=[.!?]) {2,}(?=[A-Z0-9`])")

def repository_paths():
    output = subprocess.check_output(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        cwd=ROOT,
    )
    seen = set()
    for raw in output.split(b"\0"):
        if not raw:
            continue
        path = ROOT / raw.decode()
        if path.is_file() and (path.suffix.lower() in TEXT_SUFFIXES or path.name == ".gitignore"):
            seen.add(path)
            yield path
    generated = [ROOT / "src/lifted.rs", ROOT / "src/startup_lifted.rs"]
    generated.extend((ROOT / "src/startup_lifted").glob("*.rs"))
    for path in generated:
        if path.exists() and path not in seen:
            yield path

def collapse_blank_lines(text):
    lines = text.splitlines(keepends=True)
    result = []
    previous_blank = False
    for line in lines:
        blank = not line.strip()
        if blank and previous_blank:
            continue
        result.append(line)
        previous_blank = blank
    return "".join(result)

def replace_spans(text, spans):
    lines = text.splitlines(keepends=True)
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line))
    edits = []
    for start, end in spans:
        begin = offsets[start[0] - 1] + start[1]
        finish = offsets[end[0] - 1] + end[1]
        original = text[begin:finish]
        replacement = SENTENCE_GAP.sub(" ", original)
        if replacement != original:
            edits.append((begin, finish, replacement))
    for begin, finish, replacement in sorted(edits, reverse=True):
        text = text[:begin] + replacement + text[finish:]
    return text

def python_comment_and_docstring_spans(text):
    spans = []
    tokens = list(tokenize.generate_tokens(io.StringIO(text).readline))
    spans.extend((token.start, token.end) for token in tokens if token.type == tokenize.COMMENT)
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return spans
    doc_positions = set()
    for node in ast.walk(tree):
        body = getattr(node, "body", None)
        if (isinstance(body, list) and body and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)):
            if isinstance(body[0].value.value, str):
                doc_positions.add((body[0].value.lineno, body[0].value.col_offset))
    spans.extend((token.start, token.end) for token in tokens
                 if token.type == tokenize.STRING and token.start in doc_positions)
    return spans

def prose_spans(path, text):
    if path.suffix.lower() == ".py":
        return python_comment_and_docstring_spans(text)
    lines = text.splitlines(keepends=True)
    spans = []
    fenced = False
    for number, line in enumerate(lines, 1):
        stripped = line.lstrip()
        if path.suffix.lower() == ".md" and stripped.startswith("```"):
            fenced = not fenced
            continue
        if fenced:
            continue
        prose = path.suffix.lower() == ".md"
        prose |= path.suffix.lower() == ".rs" and stripped.startswith(("//", "/*", "*"))
        prose |= path.suffix.lower() == ".toml" and stripped.startswith("#")
        prose |= path.suffix.lower() == ".cmd" and stripped.lower().startswith(("rem ", "::"))
        if prose:
            spans.append(((number, 0), (number, len(line))))
    return spans

def formatted(path, text):
    text = collapse_blank_lines(text)
    return replace_spans(text, prose_spans(path, text))

def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--fix", action="store_true")
    args = parser.parse_args(argv)
    failures = []
    for path in repository_paths():
        original = path.read_text(encoding="utf-8")
        updated = formatted(path, original)
        if updated == original:
            continue
        failures.append(path.relative_to(ROOT))
        if args.fix:
            path.write_text(updated, encoding="utf-8", newline="\n")
    if failures and not args.fix:
        raise SystemExit("formatting violations: " + ", ".join(map(str, failures)))
    if args.fix:
        print(f"formatted {len(failures)} files")

if __name__ == "__main__":
    main()
