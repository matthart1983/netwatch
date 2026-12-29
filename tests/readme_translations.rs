//! The translated READMEs cover the first part of README.md: what netwatch
//! is, how to install and run it, and the tabs. Nobody reviewing a change
//! reads all four languages, so this checks what goes stale without reading
//! the prose: the commands, links and inline code in a translation must
//! still be the English README's, every command the English README gives
//! before `## Views` must be in each translation, and every page links to
//! every language.

use std::collections::BTreeSet;
use std::path::Path;

const ENGLISH: &str = "README.md";
const TRANSLATIONS: &[&str] = &["README.zh-CN.md", "README.ja.md", "README.ru.md"];
/// The translations stop here; everything after it is linked, not copied.
const TRANSLATED_UP_TO: &str = "\n## Views\n";

const FIX: &str = "README.md changed and a translation didn't. Make the same change \
                   there, in English if you can't write the language: a stale \
                   command is worse than an untranslated one.";

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn read(name: &str) -> String {
    std::fs::read_to_string(root().join(name))
        .unwrap_or_else(|e| panic!("{name}: {e}"))
        .replace("\r\n", "\n")
}

/// A command line without its trailing `# comment`: the translations
/// translate the comments and never the commands.
fn strip_comment(line: &str) -> &str {
    match line.find(" #") {
        Some(i) => line[..i].trim_end(),
        None => line.trim_end(),
    }
}

/// Fenced code blocks, comments dropped.
fn code_blocks(md: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut open: Option<Vec<&str>> = None;
    for line in md.lines() {
        if line.starts_with("```") {
            match open.take() {
                Some(block) => out.push(block.join("\n")),
                None => open = Some(Vec::new()),
            }
        } else if let Some(block) = open.as_mut() {
            block.push(strip_comment(line));
        }
    }
    out
}

/// `inline code` outside the fenced blocks.
fn inline_code(md: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut fenced = false;
    for line in md.lines() {
        if line.starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if !fenced {
            out.extend(line.split('`').skip(1).step_by(2));
        }
    }
    out
}

/// Markdown link targets, `href`s and `src`s.
fn links(md: &str) -> BTreeSet<&str> {
    let mut out = BTreeSet::new();
    for (open, close) in [("](", ')'), ("href=\"", '"'), ("src=\"", '"')] {
        let mut rest = md;
        while let Some(i) = rest.find(open) {
            rest = &rest[i + open.len()..];
            if let Some(j) = rest.find(close) {
                out.insert(&rest[..j]);
                rest = &rest[j..];
            }
        }
    }
    out
}

fn is_readme(link: &str) -> bool {
    let file = link.split('#').next().unwrap_or(link);
    file == ENGLISH || TRANSLATIONS.contains(&file)
}

/// GitHub's anchor for a heading: lower case, spaces to hyphens, other
/// punctuation dropped.
fn anchor(heading: &str) -> String {
    heading
        .trim_start_matches('#')
        .trim()
        .to_lowercase()
        .chars()
        .filter_map(|c| match c {
            ' ' => Some('-'),
            c if c.is_alphanumeric() || c == '-' || c == '_' => Some(c),
            _ => None,
        })
        .collect()
}

#[test]
fn translations_give_the_english_readmes_commands() {
    let english = read(ENGLISH);
    let translated_part = &english[..english
        .find(TRANSLATED_UP_TO)
        .expect("README.md has a `## Views` heading; if it was renamed, update TRANSLATED_UP_TO")];
    let all = code_blocks(&english);
    let required = code_blocks(translated_part);
    for name in TRANSLATIONS {
        let blocks = code_blocks(&read(name));
        for block in &blocks {
            assert!(
                all.contains(block),
                "{name} has a code block README.md no longer has:\n{block}\n\n{FIX}"
            );
        }
        for block in &required {
            assert!(
                blocks.contains(block),
                "{name} is missing a code block README.md has:\n{block}\n\n{FIX}"
            );
        }
    }
}

#[test]
fn translations_link_only_where_the_english_readme_does() {
    let english = read(ENGLISH);
    let english_links = links(&english);
    let anchors: BTreeSet<String> = english
        .lines()
        .filter(|l| l.starts_with('#'))
        .map(anchor)
        .collect();
    for name in TRANSLATIONS {
        let text = read(name);
        for link in links(&text) {
            if is_readme(link) {
                if let Some((ENGLISH, a)) = link.split_once('#') {
                    assert!(
                        anchors.contains(a),
                        "{name} links to README.md#{a}, and README.md has no such heading"
                    );
                }
                continue;
            }
            assert!(
                english_links.contains(link),
                "{name} links to {link}, which README.md doesn't. {FIX}"
            );
            if !link.starts_with("http") {
                let file = link.split('#').next().unwrap_or(link);
                assert!(
                    root().join(file).exists(),
                    "{name} links to {file}, which doesn't exist"
                );
            }
        }
        for code in inline_code(&text) {
            assert!(
                english.contains(code),
                "{name} has `{code}`, which README.md doesn't. {FIX}"
            );
        }
    }
}

#[test]
fn every_readme_links_every_language() {
    let pages: Vec<&str> = std::iter::once(ENGLISH)
        .chain(TRANSLATIONS.iter().copied())
        .collect();
    for page in &pages {
        let text = read(page);
        let found = links(&text);
        for other in pages.iter().filter(|p| *p != page) {
            assert!(
                found.contains(other),
                "{page}'s language switcher has no link to {other}"
            );
        }
    }
}
