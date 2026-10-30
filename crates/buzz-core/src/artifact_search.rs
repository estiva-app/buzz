//! Estiva: what search reads of an artifact's current save (SPEC §5.2, §6.13,
//! §13.3). A save names its text's format in a `content-format` tag; the relay
//! reads the words of a format it knows and never indexes `content` raw, so a
//! block document's keys, ids and type names are never words.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/every-file-is-an-artifact-the-relay-keeps-in-order.md
use crate::artifact::{ArtifactEnvelope, ArtifactOp};
use nostr::Event;
use serde_json::Value;

/// The SPEC §13.3 block document, the one text format the relay reads.
pub const BLOCKS_FORMAT: &str = "estiva-blocks-1";

/// The type whose text must name its format, and whose `key` is searched.
pub const PROJECT_TYPE: &str = "osnova.project";

/// Most UTF-8 bytes of a save's text that are indexed. An event may be 512 KiB
/// and Postgres refuses a tsvector over 1 MiB, which would refuse the save; a
/// quarter of a megabyte of words stays well under it in every word mix.
pub const MAX_TEXT_BYTES: usize = 256 * 1024;

/// Why a project save with text and no `content-format` is refused.
pub const TEXT_FORMAT_MISSING: &str =
    "a project's text must name its format in a content-format tag";

/// The words of one save, by field. Search ranks a hit by the best field that
/// holds a typed word: title, then summary and key, then text.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SearchFields {
    /// The `title` tag.
    pub title: String,
    /// The `summary` tag.
    pub summary: String,
    /// The `key` tag, for a type that names it ([`PROJECT_TYPE`]).
    pub key: String,
    /// The words of `content`, one block per line; empty for a format the
    /// relay does not read, a body that does not parse, or no label.
    pub text: String,
}

fn tag<'a>(event: &'a Event, name: &str) -> Option<&'a str> {
    event.tags.iter().find_map(|t| match t.as_slice() {
        [n, v, ..] if n == name => Some(v.as_str()),
        _ => None,
    })
}

/// Whether a save must be refused because it carries a project's text without
/// saying its format. Other types' unlabelled text is accepted and not searched.
pub fn text_format_missing(event: &Event, env: &ArtifactEnvelope) -> bool {
    env.artifact_type == PROJECT_TYPE
        && env.op != ArtifactOp::Delete
        && !event.content.is_empty()
        && tag(event, "content-format").is_none()
}

/// What search reads of a save; `None` for a delete, which nothing finds.
pub fn search_fields(event: &Event, env: &ArtifactEnvelope) -> Option<SearchFields> {
    if env.op == ArtifactOp::Delete {
        return None;
    }
    let text = match tag(event, "content-format") {
        Some(BLOCKS_FORMAT) => block_text(&event.content),
        _ => String::new(),
    };
    let field = |name| words(tag(event, name).unwrap_or_default());
    Some(SearchFields {
        title: field("title"),
        summary: field("summary"),
        key: if env.artifact_type == PROJECT_TYPE {
            field("key")
        } else {
            String::new()
        },
        text: words(&text),
    })
}

/// A field as Postgres can store it: a NUL (`\u0000` in JSON) is no word, and
/// Postgres text refuses it, which would refuse the save.
fn words(field: &str) -> String {
    field.replace('\0', "")
}

/// The text of a §13.3 block document: each text run's words, every attribute
/// left out, and a run marked as a `reference` contributing nothing (a mention
/// is a `nostr:` URI, not words). A body that does not parse has no text.
pub fn block_text(content: &str) -> String {
    let Ok(doc) = serde_json::from_str::<Value>(content) else {
        return String::new();
    };
    let mut text = String::new();
    collect(&doc, &mut text);
    if text.len() > MAX_TEXT_BYTES {
        let mut end = MAX_TEXT_BYTES;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text.trim_end().to_owned()
}

fn collect(node: &Value, out: &mut String) {
    if node.get("type").and_then(Value::as_str) == Some("text") {
        let reference = node
            .get("marks")
            .and_then(Value::as_array)
            .is_some_and(|m| {
                m.iter()
                    .any(|m| m.get("type").and_then(Value::as_str) == Some("reference"))
            });
        if let (false, Some(words)) = (reference, node.get("text").and_then(Value::as_str)) {
            out.push_str(words);
        }
        return;
    }
    let Some(children) = node.get("content").and_then(Value::as_array) else {
        return;
    };
    for child in children {
        collect(child, out);
    }
    // A block ends its line, so a word never runs into the next block's.
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr::{EventBuilder, Keys, Kind, Tag};
    use serde_json::json;

    fn save(op: &str, ty: &str, extra: &[[&str; 2]], content: &str) -> (Event, ArtifactEnvelope) {
        let prev = "aa".repeat(32);
        let mut tags = vec![
            ["ar", "1"],
            ["d", "6f1c8a3e-3f7a-4c55-9a52-0b1f2b0c9d11"],
            ["h", "0b7d6c0e-8c1e-4f3a-9d5e-2f6b8a1c4e22"],
            ["type", ty],
            ["op", op],
        ];
        if op != "create" {
            tags.push(["prev", &prev]);
        }
        if op != "delete" {
            tags.push(["title", "Launch plan"]);
        }
        tags.extend_from_slice(extra);
        let event = EventBuilder::new(Kind::Custom(45010), content)
            .tags(
                tags.iter()
                    .map(|t| Tag::parse(t.map(str::to_owned)).unwrap()),
            )
            .sign_with_keys(&Keys::generate())
            .unwrap();
        let env = crate::artifact::validate(&event).unwrap();
        (event, env)
    }

    #[test]
    fn a_block_document_gives_its_runs_and_nothing_else() {
        let doc = json!({"type":"doc","content":[
            {"type":"heading","id":"h1","attrs":{"level":1},"content":[{"type":"text","text":"Rollout"}]},
            {"type":"paragraph","id":"p1","content":[
                {"type":"text","text":"Ask "},
                {"type":"text","text":"nostr:npub1zzz","marks":[{"type":"reference","attrs":{"uri":"nostr:npub1zzz"}}]},
                {"type":"text","text":" about the ","marks":[{"type":"bold"}]},
                {"type":"text","text":"docs","marks":[{"type":"link","attrs":{"href":"https://x.example/paragraph"}}]}]},
            {"type":"codeBlock","id":"c1","attrs":{"language":"ts"},"content":[{"type":"text","text":"let x"}]},
            {"type":"table","id":"t1","content":[{"type":"tableRow","content":[
                {"type":"tableHeader","content":[{"type":"paragraph","content":[{"type":"text","text":"cell"}]}]}]}]},
            {"type":"attachment","id":"a1","attrs":{"url":"https://x.example/secret.pdf"}}]});
        assert_eq!(
            block_text(&doc.to_string()),
            "Rollout\nAsk  about the docs\nlet x\ncell"
        );
    }

    #[test]
    fn a_body_that_does_not_parse_has_no_text() {
        assert_eq!(
            block_text("{\"type\":\"doc\",\"content\":[{\"type\":\"text\""),
            ""
        );
        assert_eq!(block_text("plain words"), "");
        assert_eq!(block_text("{\"type\":\"doc\"}"), "");
    }

    #[test]
    fn long_text_is_cut_on_a_character_boundary() {
        let long = "é".repeat(MAX_TEXT_BYTES); // two bytes each
        let doc = json!({"type":"doc","content":[{"type":"paragraph","id":"p","content":[{"type":"text","text":long}]}]});
        let text = block_text(&doc.to_string());
        assert_eq!(text.len(), MAX_TEXT_BYTES);
        assert!(text.chars().all(|c| c == 'é'));
    }

    #[test]
    fn fields_follow_the_type_and_the_label() {
        let body = json!({"type":"doc","content":[{"type":"paragraph","id":"p","content":[{"type":"text","text":"zebra"}]}]}).to_string();
        let labelled = [
            ["content-format", BLOCKS_FORMAT],
            ["summary", "Short"],
            ["key", "LP"],
            ["status", "active"],
        ];
        let (e, env) = save("update", PROJECT_TYPE, &labelled, &body);
        assert_eq!(
            search_fields(&e, &env),
            Some(SearchFields {
                title: "Launch plan".into(),
                summary: "Short".into(),
                key: "LP".into(),
                text: "zebra".into(),
            })
        );
        assert!(!text_format_missing(&e, &env));
        // Another type: no key, and text with no label is accepted, unread.
        let (e, env) = save("create", "acme.note", &[["key", "K"]], &body);
        let fields = search_fields(&e, &env).unwrap();
        assert_eq!((fields.key.as_str(), fields.text.as_str()), ("", ""));
        assert!(!text_format_missing(&e, &env));
        // A format the relay does not read is accepted and not searched.
        let (e, env) = save(
            "create",
            PROJECT_TYPE,
            &[["content-format", "text/x-other"]],
            &body,
        );
        assert_eq!(search_fields(&e, &env).unwrap().text, "");
        assert!(!text_format_missing(&e, &env));
        // A NUL is dropped from every field: Postgres text cannot hold one.
        let nul = json!({"type":"doc","content":[{"type":"paragraph","id":"p","content":[{"type":"text","text":"ze\u{0}bra"}]}]}).to_string();
        let (e, env) = save(
            "create",
            PROJECT_TYPE,
            &[["content-format", BLOCKS_FORMAT], ["summary", "a\0b"]],
            &nul,
        );
        let fields = search_fields(&e, &env).unwrap();
        assert_eq!(
            (fields.summary.as_str(), fields.text.as_str()),
            ("ab", "zebra")
        );
    }

    #[test]
    fn a_project_with_text_and_no_label_is_refused_and_a_delete_has_no_words() {
        let (e, env) = save("create", PROJECT_TYPE, &[], "{\"type\":\"doc\"}");
        assert!(text_format_missing(&e, &env));
        let (e, env) = save("create", PROJECT_TYPE, &[], "");
        assert!(!text_format_missing(&e, &env));
        let (e, env) = save("delete", PROJECT_TYPE, &[], "");
        assert!(!text_format_missing(&e, &env));
        assert_eq!(search_fields(&e, &env), None);
    }
}
