//! Estiva: what search reads of a file's current fields (SPEC §6.13, §13.3).
//! The relay keeps one row of words per file, rewritten from the file's
//! current values whenever a write changes them, and never indexes a text's
//! raw JSON: a block document's keys, ids and type names are never words.
//! Nothing here touches storage, so the rules are tested alone.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/search-finds-a-file-by-the-words-of-its-current-fields.md
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/search-looks-in-the-base-and-every-field-an-added-app-marks-as-words.md

use std::sync::atomic::{AtomicBool, Ordering};

use serde_json::Value;

use crate::fields::{DELETED_FIELD, TEXT_FIELD};
use crate::kind::{KIND_DOCUMENT, KIND_FILE, KIND_LL_ISSUE, KIND_LL_PROJECT, KIND_NAMED_FILE};

/// The SPEC §13.3 block document, the one labelled text format the relay reads.
pub const BLOCKS_FORMAT: &str = "estiva-blocks-1";

/// A named type search finds (§6.1: a named file's type is its first record's
/// `k`): a highlight, found by its title.
pub const HIGHLIGHT_TYPE: &str = "osnova.highlight";

/// A named type search finds: an Artifact, a page an AI made, found by its
/// title, summary and the words on its page (TYPES.md `osnova.artifact`).
pub const ARTIFACT_TYPE: &str = "osnova.artifact";

/// The §13.7 page format an Artifact's text is written in.
pub const HTML_FORMAT: &str = "estiva-html-1";

/// The types search finds by their words, each by its first-record kind and,
/// for a named file, its type. A type is listed in NIP-11 `file_search` once
/// every file of it is indexed. Kind 30852 in search is one of the named
/// types here, told apart by `#k`.
pub const INDEXED_TYPES: [(u32, &str); 6] = [
    (KIND_LL_PROJECT, "osnova.project"),
    (KIND_LL_ISSUE, "osnova.issue"),
    (KIND_DOCUMENT, "osnova.document"),
    (KIND_FILE, "osnova.topic"),
    (KIND_NAMED_FILE, HIGHLIGHT_TYPE),
    (KIND_NAMED_FILE, ARTIFACT_TYPE),
];

/// The NIP-11 name of a file of `kind` whose first record names type `k`, when
/// search finds it: a named file by its `k`, every other indexed kind by its
/// own name. `None` for a file search never finds.
pub fn indexed_type(kind: u32, k: Option<&str>) -> Option<&'static str> {
    INDEXED_TYPES
        .iter()
        .find(|(ik, name)| *ik == kind && (kind != KIND_NAMED_FILE || k == Some(*name)))
        .map(|(_, name)| *name)
}

/// Whether a file of `kind` whose first record names type `k` is indexed: a
/// named file only when its type is a highlight or an Artifact, every other
/// indexed kind always.
pub fn is_indexed_file(kind: u32, k: Option<&str>) -> bool {
    indexed_type(kind, k).is_some()
}

/// The fields a project's words come from (TYPES.md): its title, summary, key
/// and text. Status, lead and archived are not words.
pub const WORD_FIELDS: [&str; 4] = ["title", "summary", "key", TEXT_FIELD];

/// The fields an issue's words come from: its title, summary, ref (searched
/// as its key) and text. Status, assignee and project are not words.
pub const ISSUE_WORD_FIELDS: [&str; 4] = ["title", "summary", "ref", TEXT_FIELD];

/// The slot of a word field a type does not have: no field is named this.
pub const NO_FIELD: &str = "";

/// The fields a document's words come from: its title, summary and text. It
/// has no key.
pub const DOCUMENT_WORD_FIELDS: [&str; 4] = ["title", "summary", NO_FIELD, TEXT_FIELD];

/// The fields a topic's words come from: its title and summary. A topic has
/// no text of its own: what an old first record carries in `content` is not
/// its words, and its conversation is found as messages are.
pub const TOPIC_WORD_FIELDS: [&str; 4] = ["title", "summary", NO_FIELD, NO_FIELD];

/// The fields a highlight's words come from: its title. Its word, sources and
/// passages are not words: the passage is found as its page is.
pub const HIGHLIGHT_WORD_FIELDS: [&str; 4] = ["title", NO_FIELD, NO_FIELD, NO_FIELD];

/// The fields an Artifact's words come from: its title, summary and the words
/// on its page. It has no key.
pub const ARTIFACT_WORD_FIELDS: [&str; 4] = ["title", "summary", NO_FIELD, TEXT_FIELD];

/// The fields a file of `kind` and type `k`'s words come from, in the order
/// title, summary, key, text; [`NO_FIELD`] where the type has none.
pub fn word_fields(kind: u32, k: Option<&str>) -> [&'static str; 4] {
    match kind {
        KIND_LL_ISSUE => ISSUE_WORD_FIELDS,
        KIND_DOCUMENT => DOCUMENT_WORD_FIELDS,
        KIND_FILE => TOPIC_WORD_FIELDS,
        KIND_NAMED_FILE if k == Some(ARTIFACT_TYPE) => ARTIFACT_WORD_FIELDS,
        KIND_NAMED_FILE => HIGHLIGHT_WORD_FIELDS,
        _ => WORD_FIELDS,
    }
}

/// Which indexed types search answers (SPEC §6.13): each once the backfill
/// has found every file of it indexed, so a type joining the index never
/// takes search away from one already in it.
#[derive(Debug, Default)]
pub struct Ready([AtomicBool; INDEXED_TYPES.len()]);

impl Ready {
    fn slot(&self, name: &str) -> Option<&AtomicBool> {
        let i = INDEXED_TYPES.iter().position(|(_, n)| *n == name)?;
        self.0.get(i)
    }

    /// Mark files of the type named `name` searchable.
    pub fn mark(&self, name: &str) {
        if let Some(slot) = self.slot(name) {
            slot.store(true, Ordering::Release);
        }
    }

    /// Whether files of the type named `name` are searchable.
    pub fn is_ready(&self, name: &str) -> bool {
        self.slot(name).is_some_and(|s| s.load(Ordering::Acquire))
    }

    /// The searchable types, by NIP-11 name.
    pub fn types(&self) -> Vec<&'static str> {
        INDEXED_TYPES
            .iter()
            .filter(|(_, name)| self.is_ready(name))
            .map(|(_, name)| *name)
            .collect()
    }
}

/// Most UTF-8 bytes of a text that are indexed (SPEC §6.13 lets a relay read
/// only the first 256 KiB). Postgres refuses a tsvector over 1 MiB, which
/// would fail the write; a quarter of a megabyte of words stays well under it.
pub const MAX_TEXT_BYTES: usize = 256 * 1024;

/// Most UTF-8 bytes indexed of a title, summary or key, so that the four
/// fields together stay under the tsvector limit however long one is.
pub const MAX_FIELD_BYTES: usize = 16 * 1024;

/// Whether files of this first-record kind are indexed.
pub fn is_indexed_kind(kind: u32) -> bool {
    INDEXED_TYPES.iter().any(|(k, _)| *k == kind)
}

/// The type a first-record kind holds, for a refusal's words: a named file's
/// is its `k`.
pub fn type_of_kind(kind: u32, k: Option<&str>) -> String {
    match (kind, k) {
        (KIND_NAMED_FILE, Some(k)) => k.to_owned(),
        (KIND_NAMED_FILE, None) => "a named type".to_owned(),
        _ => indexed_type(kind, None).map_or_else(|| format!("kind {kind}"), str::to_owned),
    }
}

/// Whether a change to `field` of a file of `kind` can change its words or
/// whether it is found at all. A change does not name its file's type, so for
/// a named file it is any field one of its indexed types is found by: the
/// re-index then reads the words its own type has.
pub fn changes_words(kind: u32, field: &str) -> bool {
    field == DELETED_FIELD
        || (field != NO_FIELD
            && INDEXED_TYPES
                .iter()
                .filter(|(k, _)| *k == kind)
                .any(|(_, name)| word_fields(kind, Some(name)).contains(&field)))
}

/// A file's current text and the format its writer named.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Text<'a> {
    /// The value as written.
    pub value: &'a str,
    /// Its `content-format` tag, when it has one.
    pub format: Option<&'a str>,
}

/// The words of one file, by field. Search ranks a hit by the best field that
/// holds a typed word: title, then summary and key, then text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchWords {
    /// The title.
    pub title: String,
    /// The summary.
    pub summary: String,
    /// The key.
    pub key: String,
    /// The words of the text, one block or line per line.
    pub text: String,
}

/// What search reads of a file's current values.
pub fn search_words(title: &str, summary: &str, key: &str, text: Text<'_>) -> SearchWords {
    let words = match text.format {
        Some(BLOCKS_FORMAT) => block_text(text.value),
        Some(HTML_FORMAT) => html_text(text.value),
        // A text with no label is §13.2 marker text (§13.4).
        None => marker_text(text.value),
        // A format the relay does not read adds no words.
        Some(_) => String::new(),
    };
    SearchWords {
        title: cut(&plain(title), MAX_FIELD_BYTES),
        summary: cut(&plain(summary), MAX_FIELD_BYTES),
        key: cut(&plain(key), MAX_FIELD_BYTES),
        text: cut(&plain(&words), MAX_TEXT_BYTES).trim_end().to_owned(),
    }
}

/// A field as Postgres can store it: a NUL (`\u0000` in JSON) is no word, and
/// Postgres text refuses it, which would fail the write.
fn plain(field: &str) -> String {
    field.replace('\0', "")
}

/// `text` cut to at most `max` bytes, on a character boundary.
fn cut(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.to_owned();
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// The words of a §13.3 block document: each text run's words, every
/// attribute left out, and a run marked as a `reference` adding nothing (a
/// mention is a `nostr:` URI, not words). A body that does not parse adds none.
pub fn block_text(content: &str) -> String {
    let Ok(doc) = serde_json::from_str::<Value>(content) else {
        return String::new();
    };
    let mut text = String::new();
    collect(&doc, &mut text);
    text
}

fn collect(node: &Value, out: &mut String) {
    if out.len() > MAX_TEXT_BYTES {
        return;
    }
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

/// The words on a §13.7 page: its text, a block per line, with what a
/// stylesheet, a script, a template or a title holds left out. Read with an
/// HTML tokenizer, so a `<` inside an attribute or a comment never makes words
/// and a tag's name or attributes never are any.
// why: https://github.com/estiva-app/estiva-docs/blob/main/decisions/an-artifact-is-shared-like-a-signal-and-the-document-app-draws-the-whole-page.md
pub fn html_text(content: &str) -> String {
    use html5ever::tendril::StrTendril;
    use html5ever::tokenizer::{BufferQueue, Tokenizer, TokenizerOpts};

    let tokenizer = Tokenizer::new(PageWords::default(), TokenizerOpts::default());
    let input = BufferQueue::default();
    input.push_back(StrTendril::from(content));
    let _ = tokenizer.feed(&input);
    tokenizer.end();
    tokenizer.sink.out.take()
}

/// Elements whose content is never words on the page.
const UNSEEN: [&str; 5] = ["style", "script", "noscript", "template", "title"];

/// Elements that sit inside a line: every other tag ends one.
const INLINE: [&str; 32] = [
    "a", "abbr", "b", "bdi", "bdo", "cite", "code", "data", "del", "dfn", "em", "font", "i", "ins",
    "kbd", "label", "mark", "q", "rp", "rt", "ruby", "s", "samp", "small", "span", "strong", "sub",
    "sup", "time", "u", "var", "wbr",
];

/// What [`html_text`] keeps as it reads.
#[derive(Default)]
struct PageWords {
    out: std::cell::RefCell<String>,
    /// The [`UNSEEN`] elements the reader is inside, innermost last: only the
    /// innermost one's own end tag closes it.
    unseen: std::cell::RefCell<Vec<String>>,
}

impl html5ever::tokenizer::TokenSink for PageWords {
    type Handle = ();

    fn process_token(
        &self,
        token: html5ever::tokenizer::Token,
        _line: u64,
    ) -> html5ever::tokenizer::TokenSinkResult<()> {
        use html5ever::tokenizer::states::RawKind;
        use html5ever::tokenizer::{TagKind, Token, TokenSinkResult};

        match token {
            Token::CharacterTokens(words) if self.unseen.borrow().is_empty() => {
                let mut out = self.out.borrow_mut();
                if out.len() <= MAX_TEXT_BYTES {
                    out.push_str(&words);
                }
            }
            Token::TagToken(tag) => {
                let name: &str = &tag.name;
                if UNSEEN.contains(&name) {
                    match tag.kind {
                        // A browser ignores `/>` here: `<script/>` still hides all to `</script>`.
                        TagKind::StartTag => {
                            self.unseen.borrow_mut().push(name.to_owned());
                            // What a stylesheet or a script holds is never tags: read it to its end tag.
                            if name != "template" {
                                return TokenSinkResult::RawData(RawKind::Rawtext);
                            }
                        }
                        TagKind::EndTag => {
                            let mut unseen = self.unseen.borrow_mut();
                            if unseen.last().is_some_and(|open| open == name) {
                                unseen.pop();
                            }
                        }
                    }
                } else if !INLINE.contains(&name) {
                    // A block ends its line, so a word never runs into the next block's.
                    let mut out = self.out.borrow_mut();
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                }
            }
            _ => {}
        }
        TokenSinkResult::Continue
    }
}

/// The words of §13.2 marker text: line prefixes, inline markers and fences
/// taken out, a `[label](url)` link keeping only its label, and a `nostr:`
/// mention adding nothing. A marker that §13.2 would draw literally stays.
pub fn marker_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(MAX_TEXT_BYTES));
    for line in text.lines() {
        if out.len() > MAX_TEXT_BYTES {
            break;
        }
        let line = line.trim_start();
        if line.starts_with("```") {
            // A fence's own line holds only its marker and a language name.
            continue;
        }
        let line = strip_line_prefix(line);
        inline_words(line, &mut out);
        out.push('\n');
    }
    out
}

fn strip_line_prefix(line: &str) -> &str {
    for prefix in ["## ", "# ", "> ", "- ", "• "] {
        if let Some(rest) = line.strip_prefix(prefix) {
            return rest;
        }
    }
    let digits = line.bytes().take_while(u8::is_ascii_digit).count();
    if digits > 0 {
        if let Some(rest) = line[digits..].strip_prefix(". ") {
            return rest;
        }
    }
    line
}

/// Push a line's words: links reduced to their label, mentions dropped, and
/// a marker run dropped where §13.2's two rules make it a marker.
fn inline_words(line: &str, out: &mut String) {
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '[' {
            if let Some((label, next)) = link_at(&chars, i) {
                inline_words(&label, out);
                i = next;
                continue;
            }
        }
        if starts_with_at(&chars, i, "nostr:") && (i == 0 || chars[i - 1].is_whitespace()) {
            while i < chars.len() && !chars[i].is_whitespace() {
                i += 1;
            }
            continue;
        }
        if c == '*' || c == '`' || (c == '_' && chars.get(i + 1) == Some(&'_')) {
            let run = chars[i..].iter().take_while(|&&x| x == c).count();
            let before = i.checked_sub(1).map(|j| chars[j]);
            let after = chars.get(i + run).copied();
            let opens = after.is_some_and(|a| !a.is_whitespace())
                && (c == '`' || before.is_none_or(|b| !b.is_alphanumeric()));
            let closes = before.is_some_and(|b| !b.is_whitespace())
                && (c == '`' || after.is_none_or(|a| !a.is_alphanumeric()));
            if !(opens || closes) {
                out.extend(&chars[i..i + run]);
            }
            i += run;
            continue;
        }
        out.push(c);
        i += 1;
    }
}

fn starts_with_at(chars: &[char], at: usize, word: &str) -> bool {
    word.chars()
        .enumerate()
        .all(|(k, w)| chars.get(at + k) == Some(&w))
}

/// A `[label](url)` starting at `at`: its label and the index after it.
fn link_at(chars: &[char], at: usize) -> Option<(String, usize)> {
    let close = (at + 1..chars.len()).find(|&k| chars[k] == ']')?;
    if chars.get(close + 1) != Some(&'(') {
        return None;
    }
    let end = (close + 2..chars.len()).find(|&k| chars[k] == ')')?;
    if chars[close + 2..end].iter().any(|c| c.is_whitespace()) || end == close + 2 {
        return None;
    }
    Some((chars[at + 1..close].iter().collect(), end + 1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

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
            "Rollout\nAsk  about the docs\nlet x\ncell\n"
        );
    }

    #[test]
    fn a_labelled_body_that_does_not_parse_has_no_words() {
        let words = |body| {
            search_words(
                "",
                "",
                "",
                Text {
                    value: body,
                    format: Some(BLOCKS_FORMAT),
                },
            )
            .text
        };
        assert_eq!(words("{\"type\":\"doc\",\"content\":[{\"type\""), "");
        assert_eq!(words("plain words"), "");
        assert_eq!(words("{\"type\":\"doc\"}"), "");
    }

    #[test]
    fn marker_text_keeps_its_words_and_drops_markers_links_and_mentions() {
        let text = "# Launch plan\n- **Bold** and *it* and __under__ and `code`s\n\
                    > see [the docs](https://x.example/paragraph) now\n\
                    1. ask nostr:npub1zzz today\n```ts\nlet x\n```\n2*3*4 snake_case";
        assert_eq!(
            marker_text(text),
            "Launch plan\nBold and it and under and codes\nsee the docs now\n\
             ask  today\nlet x\n2*3*4 snake_case\n"
        );
    }

    #[test]
    fn the_label_decides_how_the_text_is_read() {
        let body = json!({"type":"doc","content":[{"type":"paragraph","id":"p","content":[{"type":"text","text":"zebra"}]}]}).to_string();
        let labelled = search_words(
            "Launch plan",
            "Short",
            "LP",
            Text {
                value: &body,
                format: Some(BLOCKS_FORMAT),
            },
        );
        assert_eq!(
            labelled,
            SearchWords {
                title: "Launch plan".into(),
                summary: "Short".into(),
                key: "LP".into(),
                text: "zebra".into(),
            }
        );
        // No label: marker text, read for its words.
        let unlabelled = search_words(
            "",
            "",
            "",
            Text {
                value: "**zebra** crossing",
                format: None,
            },
        );
        assert_eq!(unlabelled.text, "zebra crossing");
        // A format the relay does not read adds no words.
        let other = search_words(
            "",
            "",
            "",
            Text {
                value: "zebra",
                format: Some("text/x-other"),
            },
        );
        assert_eq!(other.text, "");
    }

    #[test]
    fn a_nul_is_dropped_and_long_fields_are_cut_on_a_character_boundary() {
        let words = search_words(
            "a\0b",
            &"é".repeat(MAX_FIELD_BYTES),
            "",
            Text {
                value: &"é".repeat(MAX_TEXT_BYTES),
                format: None,
            },
        );
        assert_eq!(words.title, "ab");
        assert_eq!(words.summary.len(), MAX_FIELD_BYTES);
        assert_eq!(words.text.len(), MAX_TEXT_BYTES);
        assert!(words.text.chars().all(|c| c == 'é'));
    }

    #[test]
    fn only_word_fields_and_deleted_change_the_words() {
        for field in ["title", "summary", "key", "description", "deleted"] {
            assert!(changes_words(KIND_LL_PROJECT, field), "{field}");
        }
        for field in ["status", "lead", "archived", "member:ab", "ref"] {
            assert!(!changes_words(KIND_LL_PROJECT, field), "{field}");
        }
        for field in ["title", "summary", "ref", "description", "deleted"] {
            assert!(changes_words(KIND_LL_ISSUE, field), "{field}");
        }
        for field in ["status", "assignee", "project", "key", "member:ab"] {
            assert!(!changes_words(KIND_LL_ISSUE, field), "{field}");
        }
        assert!(is_indexed_kind(KIND_LL_PROJECT));
        assert!(is_indexed_kind(KIND_LL_ISSUE));
        assert!(is_indexed_kind(crate::kind::KIND_DOCUMENT));
        // Of named files, only a highlight: another named type is never words.
        assert!(is_indexed_file(KIND_NAMED_FILE, Some("osnova.highlight")));
        assert!(!is_indexed_file(KIND_NAMED_FILE, Some("osnova.decision")));
        assert!(!is_indexed_file(KIND_NAMED_FILE, None));
        assert!(is_indexed_file(KIND_LL_ISSUE, None));
        assert!(!is_indexed_file(9802, Some("osnova.highlight")));
        assert_eq!(type_of_kind(KIND_LL_ISSUE, None), "osnova.issue");
        assert_eq!(
            type_of_kind(KIND_NAMED_FILE, Some("acme.invoice")),
            "acme.invoice"
        );
    }

    /// A type is searchable on its own: issues joining never take projects
    /// away while they are being indexed.
    #[test]
    fn each_type_is_searchable_on_its_own() {
        let ready = Ready::default();
        assert!(ready.types().is_empty());
        ready.mark("osnova.project");
        assert_eq!(ready.types(), ["osnova.project"]);
        assert!(!ready.is_ready("osnova.issue"));
        ready.mark("osnova.issue");
        ready.mark("acme.invoice");
        assert_eq!(ready.types(), ["osnova.project", "osnova.issue"]);
        assert!(!ready.is_ready(HIGHLIGHT_TYPE));
        assert!(!ready.is_ready("osnova.document"));
        ready.mark("osnova.document");
        ready.mark("osnova.topic");
        assert_eq!(
            ready.types(),
            [
                "osnova.project",
                "osnova.issue",
                "osnova.document",
                "osnova.topic"
            ]
        );
        ready.mark(HIGHLIGHT_TYPE);
        assert_eq!(ready.types().last(), Some(&"osnova.highlight"));
        // Artifacts joining, of the same kind, never take highlights away while they are indexed.
        assert!(!ready.is_ready(ARTIFACT_TYPE));
        ready.mark(ARTIFACT_TYPE);
        assert_eq!(ready.types()[4..], ["osnova.highlight", "osnova.artifact"]);
    }

    /// An Artifact is found by its title, summary and the words on its page; a
    /// highlight, of the same kind, still only by its title.
    #[test]
    fn an_artifact_is_found_by_the_words_on_its_page() {
        assert!(is_indexed_file(KIND_NAMED_FILE, Some(ARTIFACT_TYPE)));
        assert_eq!(
            indexed_type(KIND_NAMED_FILE, Some(ARTIFACT_TYPE)),
            Some(ARTIFACT_TYPE)
        );
        assert_eq!(
            indexed_type(KIND_NAMED_FILE, Some(HIGHLIGHT_TYPE)),
            Some(HIGHLIGHT_TYPE)
        );
        assert_eq!(
            indexed_type(KIND_LL_ISSUE, Some("anything")),
            Some("osnova.issue")
        );
        assert_eq!(
            word_fields(KIND_NAMED_FILE, Some(ARTIFACT_TYPE)),
            ["title", "summary", "", "description"]
        );
        let page = "<h1>Review</h1><p>The <b>zephyr</b>quartz sits <a href=\"x<y\">here</a></p>\
                    <style>p{color:red}/* lostword */</style><script>scriptword()</script>\
                    <template><p>templateword</p></template><!-- commentword --><td>cell</td><td>two</td>";
        let found = search_words(
            "Title",
            "Sum",
            "",
            Text {
                value: page,
                format: Some(HTML_FORMAT),
            },
        );
        assert_eq!(found.text, "Review\nThe zephyrquartz sits here\ncell\ntwo");
        for absent in [
            "lostword",
            "scriptword",
            "templateword",
            "commentword",
            "href",
            "color",
        ] {
            assert!(!found.text.contains(absent), "{absent}");
        }
        // As a browser reads it: `<script/>` still hides to `</script>`, a
        // stray end tag never ends a template, and `<sub>` keeps one word.
        let tricky = "<script src=\"c.js\"/>hiddenword</script><p>CO<sub>2</sub> levels</p>\
                      <template><div>draft</div></noscript>planword</template><p>end</p>";
        assert_eq!(html_text(tricky).trim_end(), "CO2 levels\nend");
    }

    /// A document has no key and a topic no text: a change to a field a type
    /// does not have never touches its words, and no field is named by the
    /// empty slot.
    #[test]
    fn a_topic_has_no_text_and_a_document_no_key() {
        assert_eq!(
            word_fields(KIND_DOCUMENT, None),
            ["title", "summary", "", "description"]
        );
        assert_eq!(word_fields(KIND_FILE, None), ["title", "summary", "", ""]);
        assert!(changes_words(KIND_DOCUMENT, TEXT_FIELD));
        assert!(!changes_words(KIND_FILE, TEXT_FIELD));
        assert!(!changes_words(KIND_DOCUMENT, "key"));
        assert!(!changes_words(KIND_FILE, NO_FIELD));
        assert!(changes_words(KIND_FILE, "summary"));
    }

    /// A highlight is found by its title: renaming it changes its words and
    /// deleting it takes it out; its word, sources and passages are never words.
    #[test]
    fn a_highlight_is_found_by_its_title() {
        assert_eq!(
            word_fields(KIND_NAMED_FILE, Some(HIGHLIGHT_TYPE)),
            ["title", "", "", ""]
        );
        assert!(changes_words(KIND_NAMED_FILE, "title"));
        assert!(changes_words(KIND_NAMED_FILE, DELETED_FIELD));
        // A change names no type: a named file's summary and text are an Artifact's words, so they re-index it.
        for field in ["summary", "description"] {
            assert!(changes_words(KIND_NAMED_FILE, field), "{field}");
        }
        for field in ["word", "sources", "status"] {
            assert!(!changes_words(KIND_NAMED_FILE, field), "{field}");
        }
    }
}
