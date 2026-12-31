use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Range;

use thiserror::Error;

use crate::entropy::placeholder_len;
use crate::replacement::Replacements;

const MAX_ENTRIES: usize = 65_536;
const MAX_KEY_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum PseudonymError {
    #[error("case pseudonym entry limit exceeded")]
    EntryLimitExceeded,
    #[error("case pseudonym key byte limit exceeded")]
    ByteLimitExceeded,
}

/// Use a fresh instance for each case. Keys are never persisted or formatted.
#[derive(Default)]
pub struct CasePseudonymizer {
    ids: [HashMap<String, usize>; 3],
    entries: usize,
    key_bytes: usize,
}

impl fmt::Debug for CasePseudonymizer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CasePseudonymizer")
            .field("entries", &self.entries)
            .field("key_bytes", &self.key_bytes)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Email,
    Ip,
    User,
}

impl Kind {
    fn labels(self) -> (&'static str, &'static str) {
        match self {
            Self::Email => ("EMAIL", "PSEUDONYM_EMAIL"),
            Self::Ip => ("IP", "PSEUDONYM_IP"),
            Self::User => ("USER", "PSEUDONYM_USER"),
        }
    }
}

struct Candidate {
    span: Range<usize>,
    kind: Kind,
    ip: Option<IpAddr>,
}

impl Candidate {
    fn order(&self) -> (usize, Reverse<usize>, Kind) {
        (self.span.start, Reverse(self.span.end), self.kind)
    }
}

// Merge already ordered scanners with one lookahead each. Even a very dense
// input doesn't require retaining every candidate or sorting the whole event.
fn merge(
    first: impl Iterator<Item = Candidate>,
    second: impl Iterator<Item = Candidate>,
) -> impl Iterator<Item = Candidate> {
    let mut left = first.peekable();
    let mut right = second.peekable();
    std::iter::from_fn(move || match (left.peek(), right.peek()) {
        (Some(a), Some(b)) if a.order() <= b.order() => left.next(),
        (_, Some(_)) => right.next(),
        _ => left.next(),
    })
}

impl CasePseudonymizer {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn id(&mut self, kind: Kind, key: String) -> Result<usize, PseudonymError> {
        let map = &mut self.ids[kind as usize];
        if let Some(&id) = map.get(&key) {
            return Ok(id);
        }
        if self.entries >= MAX_ENTRIES {
            return Err(PseudonymError::EntryLimitExceeded);
        }
        if key.len() > MAX_KEY_BYTES - self.key_bytes {
            return Err(PseudonymError::ByteLimitExceeded);
        }
        self.entries += 1;
        self.key_bytes += key.len();
        let id = map.len() + 1;
        map.insert(key, id);
        Ok(id)
    }

    /// Process one already secret-redacted field in presentation order.
    /// On error discard the entire case, including this instance and its counts.
    #[optimize(speed)]
    pub fn pseudonymize<'a>(
        &mut self,
        input: &'a str,
        counts: &mut BTreeMap<String, usize>,
    ) -> Result<Cow<'a, str>, PseudonymError> {
        let protected: Vec<_> = input
            .match_indices("[REDACTED:")
            .filter_map(|(start, _)| Some(start..start + placeholder_len(&input[start..])?))
            .collect();
        let mut markers = protected.into_iter().peekable();
        let addresses = merge(ipv4(input), ipv6(input));
        let mut output = Replacements::new(input);
        let mut end = 0;
        for hit in merge(merge(emails(input), addresses), users(input)) {
            if hit.span.start < end {
                continue;
            }
            while markers
                .next_if(|marker| marker.end <= hit.span.start)
                .is_some()
            {}
            if markers
                .peek()
                .is_some_and(|marker| marker.start < hit.span.end)
            {
                continue;
            }
            if hit.ip.is_none() && hit.span.len() > MAX_KEY_BYTES {
                return Err(PseudonymError::ByteLimitExceeded);
            }
            let key = hit.ip.map_or_else(
                || input[hit.span.clone()].to_ascii_lowercase(),
                |ip| ip.to_string(),
            );
            let id = self.id(hit.kind, key)?;
            let (label, category) = hit.kind.labels();
            end = hit.span.end;
            output.replace(hit.span, &format!("[REDACTED:{label}_{id}]"));
            *counts.entry(category.to_owned()).or_default() += 1;
        }
        Ok(output.finish())
    }
}

fn retina_asset(domain: &str) -> bool {
    let Some((scale, extension)) = domain.split_once('.') else {
        return false;
    };
    matches!(scale.as_bytes(), [b'1'..=b'4', b'x' | b'X'])
        && ["png", "jpg", "jpeg", "webp", "gif", "svg", "avif", "ico"]
            .iter()
            .any(|ext| extension.eq_ignore_ascii_case(ext))
}

// A JSON escape starts on the last backslash of an odd run. An even run
// represents literal backslashes, so the following letter belongs to the text.
fn odd_backslashes(prefix: &str) -> bool {
    prefix.bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 1
}

fn escaped_control(prefix: &str) -> bool {
    matches!(
        prefix.as_bytes(),
        [.., b'\\', b'n' | b'r' | b't' | b'f' | b'b']
    ) && odd_backslashes(&prefix[..prefix.len() - 1])
}

fn email_local(prefix: &str, italic: bool) -> &str {
    let mut local = prefix
        .rsplit(|c: char| !c.is_alphanumeric() && !".!#$%&+^_~-".contains(c))
        .next()
        .unwrap_or_default();
    if odd_backslashes(&prefix[..prefix.len() - local.len()]) {
        local = match local.as_bytes() {
            [b'n' | b'r' | b't' | b'f' | b'b', ..] => &local[1..],
            [b'u', digits @ ..]
                if digits
                    .get(..4)
                    .is_some_and(|s| s.iter().all(u8::is_ascii_hexdigit)) =>
            {
                &local[5..]
            }
            _ => local,
        };
    }
    local.trim_start_matches(|c| matches!(c, '-' | '~') || (italic && c == '_'))
}

fn email_domain(suffix: &str) -> Option<&str> {
    let token = suffix
        .split(|c: char| !c.is_ascii_alphanumeric() && !".-".contains(c))
        .next()?;
    let domain = match token.split_once("--") {
        Some((head, tail))
            if !tail.trim_end_matches('.').contains('.')
                && head.rsplit_once('.').is_some_and(|(_, tld)| valid_tld(tld)) =>
        {
            head
        }
        _ => token.strip_suffix('.').unwrap_or(token),
    };
    let (host, tld) = domain.rsplit_once('.')?;
    if !valid_tld(tld)
        || domain
            .split('.')
            .any(|part| part.is_empty() || part.starts_with('-') || part.ends_with('-'))
        || retina_asset(domain)
        || (!host.contains('.')
            && ["service", "socket", "timer", "target", "mount"]
                .iter()
                .any(|unit| tld.eq_ignore_ascii_case(unit)))
        || host.split_once('-').is_some_and(|(version, _)| {
            version.contains('.')
                && version
                    .split('.')
                    .all(|label| label.bytes().all(|b| b.is_ascii_digit()))
        })
    {
        return None;
    }
    Some(domain)
}

fn valid_tld(tld: &str) -> bool {
    (2..=63).contains(&tld.len()) && tld.bytes().all(|b| b.is_ascii_alphabetic())
}

fn emails(input: &str) -> impl Iterator<Item = Candidate> + '_ {
    input.match_indices('@').filter_map(move |(at, _)| {
        let domain = email_domain(&input[at + 1..])?;
        let end = at + 1 + domain.len();
        let local = email_local(&input[..at], input[end..].starts_with('_'));
        if local.is_empty()
            || local.starts_with('.')
            || local.ends_with('.')
            || local.contains("..")
        {
            return None;
        }
        Some(Candidate {
            span: at - local.len()..end,
            kind: Kind::Email,
            ip: None,
        })
    })
}

fn runs(input: &str, accepts: fn(u8) -> bool) -> impl Iterator<Item = Range<usize>> + '_ {
    let mut offset = 0;
    input
        .as_bytes()
        .split(move |&b| !accepts(b))
        .filter_map(move |token| {
            let start = offset;
            offset += token.len() + 1;
            (!token.is_empty()).then_some(start..start + token.len())
        })
}

fn word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn word_before(prefix: &str) -> bool {
    prefix.bytes().next_back().is_some_and(word_byte) && !escaped_control(prefix)
}

fn word_after(suffix: &str, punctuation: char) -> bool {
    suffix
        .strip_prefix(punctuation)
        .unwrap_or(suffix)
        .bytes()
        .next()
        .is_some_and(word_byte)
}

fn ipv4(input: &str) -> impl Iterator<Item = Candidate> + '_ {
    runs(input, |b| b.is_ascii_digit() || b == b'.').flat_map(move |run| {
        let mut offset = run.start;
        input[run].split("..").filter_map(move |part| {
            let start = offset;
            offset += part.len() + 2;
            let address = part.trim_matches('.');
            if !(7..=15).contains(&address.len()) {
                return None;
            }
            let start = start + (part.len() - part.trim_start_matches('.').len());
            let span = start..start + address.len();
            let before = &input[..start];
            let after = &input[span.end..];
            if word_before(before)
                || (before.ends_with('.') && !before.ends_with(".."))
                || after.starts_with('-')
                || word_after(after, '.')
            {
                return None;
            }
            let ip = address.parse::<Ipv4Addr>().ok()?;
            if ip.is_loopback() || ip.is_unspecified() || ip.is_broadcast() {
                return None;
            }
            Some(Candidate {
                span,
                kind: Kind::Ip,
                ip: Some(ip.into()),
            })
        })
    })
}

fn plausible_v6(ip: Ipv6Addr, address: &str) -> bool {
    if ip.is_unicast_link_local() || address.bytes().filter(|&b| b == b':').count() >= 3 {
        return true;
    }
    let Some((prefix, _)) = address.split_once("::") else {
        return false;
    };
    let prefix = prefix.to_ascii_lowercase();
    address.bytes().any(|b| b.is_ascii_digit())
        && prefix.len() == 4
        && (prefix == "fc00"
            || prefix.starts_with("fd")
            || prefix.starts_with('2')
            || prefix.starts_with("ff"))
}

fn zone_len(ip: Ipv6Addr, suffix: &str) -> usize {
    if !ip.is_unicast_link_local() && !matches!(ip.segments()[0], 0xff01 | 0xff02) {
        return 0;
    }
    let Some(zone) = suffix.strip_prefix('%') else {
        return 0;
    };
    if zone
        .as_bytes()
        .get(..2)
        .is_some_and(|pair| pair.iter().all(u8::is_ascii_hexdigit))
    {
        return 0;
    }
    let len = zone
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        .count();
    let name = zone[..len].trim_end_matches('.');
    if name.is_empty() { 0 } else { 1 + name.len() }
}

fn ipv6(input: &str) -> impl Iterator<Item = Candidate> + '_ {
    runs(input, |b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.')).filter_map(
        move |mut span| {
            let token = input[span.clone()].trim_end_matches('.');
            let before = &input[..span.start];
            if !token.contains(':')
                || word_before(before)
                || (before.ends_with('>') && token.starts_with("::"))
            {
                return None;
            }
            let address = if token.ends_with("::") {
                token
            } else {
                token.strip_suffix(':').unwrap_or(token)
            };
            let ip = address.parse::<Ipv6Addr>().ok()?;
            if ip.is_loopback() || ip.is_unspecified() {
                return None;
            }
            span.end = span.start + address.len();
            span.end += zone_len(ip, &input[span.end..]);
            let after = &input[span.end..];
            let bracketed = before.ends_with('[') && after.starts_with(']');
            if after.starts_with("::")
                || word_after(after, ':')
                || !(bracketed || plausible_v6(ip, address))
            {
                return None;
            }
            Some(Candidate {
                span,
                kind: Kind::Ip,
                ip: Some(ip.into()),
            })
        },
    )
}

fn separator(rest: &str) -> Option<&str> {
    rest.strip_prefix(r"\\\\")
        .or_else(|| rest.strip_prefix(r"\\"))
        .or_else(|| rest.strip_prefix('\\'))
        .or_else(|| rest.strip_prefix('/'))
}

fn home_boundary(before: &str, drive: bool) -> bool {
    if before.ends_with('/') {
        let scheme = if drive { "file:///" } else { "file://" };
        return before
            .strip_suffix(scheme)
            .is_some_and(|prefix| !word_before(prefix));
    }
    // Do not retry the /Users/ suffix of a URL's /C:/Users/ as a Unix path.
    if !drive
        && matches!(
            before.as_bytes(),
            [.., b'/', b'a'..=b'z' | b'A'..=b'Z', b':']
        )
    {
        return false;
    }
    !word_before(before) && !before.ends_with(['.', '-'])
}

fn home_suffix(input: &str, pos: usize) -> Option<&str> {
    let rest = &input[pos..];
    let (start, suffix) = if let Some(drive) = rest.strip_prefix(':') {
        let start = pos.checked_sub(1)?;
        if !input.as_bytes()[start].is_ascii_alphabetic() {
            return None;
        }
        let dir = separator(drive)?;
        if !dir.get(..5)?.eq_ignore_ascii_case("Users") {
            return None;
        }
        (start, separator(&dir[5..])?)
    } else {
        (
            pos,
            rest.strip_prefix("/Users/")
                .or_else(|| rest.strip_prefix("/home/"))?,
        )
    };
    home_boundary(&input[..start], start != pos).then_some(suffix)
}

fn users(input: &str) -> impl Iterator<Item = Candidate> + '_ {
    input.match_indices(['/', ':']).filter_map(move |(pos, _)| {
        let suffix = home_suffix(input, pos)?;
        let name = suffix
            .split(|c: char| !c.is_alphanumeric() && !"._-+@".contains(c))
            .next()?
            .trim_end_matches('.');
        if name.is_empty()
            || ["Shared", "Public", "Default"]
                .iter()
                .any(|s| name.eq_ignore_ascii_case(s))
            || (name.eq_ignore_ascii_case("All")
                && suffix
                    .get(..9)
                    .is_some_and(|s| s.eq_ignore_ascii_case("All Users")))
        {
            return None;
        }
        let start = input.len() - suffix.len();
        Some(Candidate {
            span: start..start + name.len(),
            kind: Kind::User,
            ip: None,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn losing_candidates_cost_no_budget() -> Result<(), PseudonymError> {
        for (input, key, expected) in [
            ("::ffff:192.0.2.1", "::ffff:192.0.2.1", "[REDACTED:IP_1]"),
            (
                "/home/alice@corp.com",
                "alice@corp.com",
                "/home/[REDACTED:EMAIL_1]",
            ),
            ("/home/192.0.2.1", "192.0.2.1", "/home/[REDACTED:IP_1]"),
        ] {
            let mut case = CasePseudonymizer {
                entries: MAX_ENTRIES - 1,
                key_bytes: MAX_KEY_BYTES - key.len(),
                ..CasePseudonymizer::new()
            };
            let mut counts = BTreeMap::new();
            for _ in 0..2 {
                assert_eq!(case.pseudonymize(input, &mut counts)?, expected);
            }
            assert_eq!(case.key_bytes, MAX_KEY_BYTES);
            assert_eq!(case.entries, MAX_ENTRIES);
            assert_eq!(counts.len(), 1);
            assert!(matches!(
                case.pseudonymize("/home/other", &mut counts),
                Err(PseudonymError::EntryLimitExceeded)
            ));
        }
        Ok(())
    }
}
