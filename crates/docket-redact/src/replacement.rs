use std::borrow::Cow;
use std::collections::BTreeMap;
use std::ops::Range;

pub(crate) fn apply(text: &mut Cow<'_, str>, rule: impl FnOnce(&str) -> Cow<'_, str>) -> bool {
    if let Cow::Owned(next) = rule(text) {
        *text = Cow::Owned(next);
        true
    } else {
        false
    }
}

/// Writes sorted, non-overlapping spans without rescanning inserted markers.
pub(crate) struct Replacements<'a> {
    text: &'a str,
    output: String,
    cursor: usize,
}

impl<'a> Replacements<'a> {
    pub(crate) const fn new(text: &'a str) -> Self {
        Self {
            text,
            output: String::new(),
            cursor: 0,
        }
    }

    pub(crate) fn replace(&mut self, range: Range<usize>, replacement: &str) {
        if self.output.is_empty() {
            self.output.reserve(self.text.len());
        }
        self.output.push_str(&self.text[self.cursor..range.start]);
        self.output.push_str(replacement);
        self.cursor = range.end;
    }

    pub(crate) fn finish(mut self) -> Cow<'a, str> {
        if self.output.is_empty() {
            return Cow::Borrowed(self.text);
        }
        self.output.push_str(&self.text[self.cursor..]);
        Cow::Owned(self.output)
    }
}

pub(crate) fn replace_all_counted<'a>(
    text: &'a str,
    mut matches: impl Iterator<Item = Range<usize>>,
    label: &str,
    counts: &mut BTreeMap<String, usize>,
) -> Cow<'a, str> {
    let Some(first) = matches.next() else {
        return Cow::Borrowed(text);
    };
    let mut output = Replacements::new(text);
    let marker = format!("[REDACTED:{label}]");
    let mut hits = 0;
    for range in std::iter::once(first).chain(matches) {
        output.replace(range, &marker);
        hits += 1;
    }
    let category = match label {
        "PRIVATE_KEY_UNCLOSED" => "PRIVATE_KEY",
        other => other,
    };
    *counts.entry(category.to_owned()).or_default() += hits;
    output.finish()
}
