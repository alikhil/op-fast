use fancy_regex::{Captures, Regex};
use std::collections::HashSet;
use std::sync::LazyLock;

// Match enclosed references first so replacement text is never scanned again.
// A bare reference may contain internal spaces, but cannot span lines.
static REFERENCE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"\{\{\s*(op://[^}\r\n]+?)\s*\}\}|(?<![A-Za-z0-9\-+\\.])(op://[A-Za-z0-9%?&=._/\-]+(?: +[A-Za-z0-9%?&=._/\-]+)*)"
).unwrap()
});

fn reference<'a>(caps: &Captures<'a, str>) -> &'a str {
    caps.get(1).or_else(|| caps.get(2)).unwrap().as_str()
}

pub fn extract_references(input: &str) -> HashSet<String> {
    REFERENCE
        .captures_iter(input)
        .flatten()
        .map(|caps| reference(&caps).to_owned())
        .collect()
}

pub fn resolve_variables(input: &str) -> String {
    subst::substitute(input, &subst::Env).unwrap_or_else(|_| input.to_string())
}

pub fn substitute_references<F>(input: &str, resolver: F) -> String
where
    F: Fn(&str) -> Option<String>,
{
    REFERENCE
        .replace_all(input, |caps: &Captures<'_, str>| {
            resolver(reference(caps)).unwrap_or_else(|| caps.get(0).unwrap().as_str().to_string())
        })
        .into_owned()
}
