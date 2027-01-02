use std::sync::OnceLock;

use regex::Regex;
use url::Url;

struct RepoUrlPatterns {
    url_userinfo: Regex,
    scp_auth: Regex,
    scp_plain: Regex,
}

fn strip_git_suffix(path: &str) -> &str {
    let bytes = path.as_bytes();
    if bytes.len() >= 4 && bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".git") {
        &path[..path.len() - 4]
    } else {
        path
    }
}

fn patterns() -> Option<&'static RepoUrlPatterns> {
    static PATS: OnceLock<Option<RepoUrlPatterns>> = OnceLock::new();
    PATS.get_or_init(|| {
        Some(RepoUrlPatterns {
            url_userinfo: Regex::new(r"(?i)^([a-z][a-z0-9+.-]*://)[^/\s]*@").ok()?,
            scp_auth: Regex::new(
                r"(?i)^[^\s]+@([A-Za-z0-9.-]+):/?([^/\s@?#][^@\s?#]*?)(?:\.git)?/?$",
            )
            .ok()?,
            scp_plain: Regex::new(r"(?i)^([A-Za-z0-9.-]+):/?([^/\s@?#][^@\s?#]*?)(?:\.git)?/?$")
                .ok()?,
        })
    })
    .as_ref()
}

#[must_use]
pub fn has_unsafe_repo_path(path: &str) -> bool {
    path.contains(['\\', '%'])
        || path.contains("//")
        || path.split('/').any(|s| s == "." || s == "..")
}

fn parse_url_repo_id(raw: &str, url_userinfo: &Regex) -> Option<String> {
    if raw.chars().any(|c| c.is_control() || c.is_whitespace()) || raw.contains('\\') {
        return None;
    }
    let stripped = url_userinfo.replace(raw, "$1");
    if stripped.contains('@') {
        return None;
    }
    let (_, after_scheme) = stripped.split_once("://")?;
    if let Some((_, raw_path)) = after_scheme.split_once('/') {
        let path_only = raw_path.split(['?', '#']).next().unwrap_or(raw_path);
        if has_unsafe_repo_path(path_only) {
            return None;
        }
    }
    let parsed = Url::parse(&stripped).ok()?;
    if !matches!(
        parsed.scheme(),
        "https" | "http" | "ssh" | "git" | "git+ssh"
    ) {
        return None;
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let host = parsed.host_str()?;
    let trimmed = parsed.path().trim_matches('/');
    let clean_path = strip_git_suffix(trimmed);
    if has_unsafe_repo_path(clean_path) {
        return None;
    }
    if clean_path.is_empty() {
        Some(host.to_owned())
    } else {
        Some(format!("{host}/{clean_path}"))
    }
}

#[must_use]
pub fn normalize_repo_id(origin_url: Option<&str>) -> Option<String> {
    let raw = origin_url?.trim();
    if raw.is_empty()
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
        || raw.contains('\\')
    {
        return None;
    }
    let pats = patterns()?;
    if raw.contains("://") {
        return parse_url_repo_id(raw, &pats.url_userinfo);
    }
    if raw.contains('@') {
        let caps = pats.scp_auth.captures(raw)?;
        let host = caps.get(1)?.as_str();
        let repo_path = caps.get(2)?.as_str().trim_matches('/');
        if has_unsafe_repo_path(repo_path) {
            return None;
        }
        return (!repo_path.is_empty()).then(|| format!("{host}/{repo_path}"));
    }
    if let Some(caps) = pats.scp_plain.captures(raw) {
        let host = caps.get(1)?.as_str();
        let repo_path = caps.get(2)?.as_str().trim_matches('/');
        if has_unsafe_repo_path(repo_path) {
            return None;
        }
        if !repo_path.is_empty() {
            return Some(format!("{host}/{repo_path}"));
        }
    }
    None
}
