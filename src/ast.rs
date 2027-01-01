//! Tree-sitter: kosongkan komentar dan isi string agar aturan kode hanya mencocokkan kode asli.
use tree_sitter::{Language, Parser};

pub fn code_only(lower_path: &str, text: &str) -> Option<String> {
    let language: Language = match lower_path.rsplit_once('.')?.1 {
        "py" => tree_sitter_python::LANGUAGE.into(),
        "js" | "jsx" | "mjs" | "cjs" => tree_sitter_javascript::LANGUAGE.into(),
        _ => return None,
    };
    let mut parser = Parser::new();
    parser.set_language(&language).ok()?;
    let tree = parser.parse(text, None)?;
    let mut bytes = text.as_bytes().to_vec();
    let mut cursor = tree.walk();
    loop {
        let node = cursor.node();
        let hidden = matches!(
            node.kind(),
            "comment" | "string_content" | "string_fragment"
        );
        if hidden {
            for b in &mut bytes[node.byte_range()] {
                if *b != b'\n' {
                    *b = b' ';
                }
            }
        }
        if !hidden && cursor.goto_first_child() {
            continue;
        }
        while !cursor.goto_next_sibling() {
            if !cursor.goto_parent() {
                return String::from_utf8(bytes).ok();
            }
        }
    }
}
