mod git;
mod git_config;

pub(crate) use git::validate_base_ref;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::protected::{component, valid_path};
use crate::{ProtectedPaths, TamperError};

const MAX_MODULES: usize = 64;
const MAX_MODULE_ID_LEN: usize = 64;
const MAX_PATTERNS_PER_MODULE: usize = 256;
pub(crate) const MAX_DIFF_PATHS: usize = 10_000;

const FORBIDDEN_GIT_PROBES: &[&[&str]] = &[
    &[".git"],
    &[".gitignore"],
    &[".gitattributes"],
    &[".gitmodules"],
    &[".git", "config"],
];

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SurfaceError {
    #[error("invalid editable surface: {0}")]
    InvalidSurface(String),
    #[error("invalid path: {0}")]
    InvalidPath(String),
    #[error("invalid base git ref: {0}")]
    InvalidBaseRef(String),
    #[error("path is protected by denylist: {0}")]
    Protected(String),
    #[error("path is outside the editable surface allowlist: {0}")]
    OutsideAllowlist(String),
    #[error("path matches multiple editable modules: {path} ({modules:?})")]
    AmbiguousOwner { path: String, modules: Vec<String> },
    #[error("disallowed git workspace entry: {0}")]
    UnsafeGitEntry(String),
    #[error("disallowed git repository configuration: {0}")]
    UnsafeGitConfig(String),
    #[error("git diff verification failed: {0}")]
    GitFailed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EditableModuleSpec {
    pub id: String,
    pub patterns: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SurfaceAttribution {
    pub modules: BTreeMap<String, Vec<String>>,
    pub touched_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_oid: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct CompiledModule {
    id: String,
    patterns: Vec<Vec<String>>,
    #[serde(skip)]
    folded_patterns: Vec<Vec<String>>,
}

/// Allowlist of editable modules evaluated with full-path glob semantics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EditableSurface {
    modules: Vec<CompiledModule>,
}

fn valid_module_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    let Some((&first, rest)) = bytes.split_first() else {
        return false;
    };
    bytes.len() <= MAX_MODULE_ID_LEN
        && (first.is_ascii_lowercase() || first.is_ascii_digit())
        && rest
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))
}

pub(crate) fn is_forbidden_git_segment(segment: &str) -> bool {
    segment.eq_ignore_ascii_case(".git")
        || segment.eq_ignore_ascii_case(".gitignore")
        || segment.eq_ignore_ascii_case(".gitattributes")
        || segment.eq_ignore_ascii_case(".gitmodules")
}

fn matches_full(pattern: &[String], parts: &[&str]) -> bool {
    let mut matched = vec![false; parts.len() + 1];
    matched[0] = true;
    for token in pattern {
        if token == "**" {
            if let Some(first) = matched.iter().position(|v| *v) {
                matched[first..].fill(true);
            }
        } else {
            for i in (0..parts.len()).rev() {
                matched[i + 1] = matched[i] && component(token, parts[i]);
            }
            matched[0] = false;
        }
    }
    matched.last() == Some(&true)
}

fn compile_pattern(raw: &str) -> Result<(Vec<String>, Vec<String>, String), SurfaceError> {
    if !raw.is_ascii()
        || raw.ends_with('/')
        || raw.contains(['\\', '[', ']', '{', '}'])
        || !valid_path(raw)
        || raw.split('/').any(|s| s.contains("**") && s != "**")
    {
        return Err(SurfaceError::InvalidSurface(format!(
            "invalid editable pattern `{raw}`"
        )));
    }
    if raw.split('/').any(is_forbidden_git_segment) {
        return Err(SurfaceError::InvalidSurface(format!(
            "pattern `{raw}` targets git metadata"
        )));
    }
    let exact: Vec<String> = raw.split('/').map(ToOwned::to_owned).collect();
    let folded_key = raw.to_ascii_lowercase();
    let folded: Vec<String> = folded_key.split('/').map(ToOwned::to_owned).collect();
    if FORBIDDEN_GIT_PROBES
        .iter()
        .any(|probe| matches_full(&folded, probe))
    {
        return Err(SurfaceError::InvalidSurface(format!(
            "pattern `{raw}` matches root git metadata"
        )));
    }
    Ok((exact, folded, folded_key))
}

impl EditableSurface {
    pub fn new(modules: &[EditableModuleSpec]) -> Result<Self, SurfaceError> {
        if modules.is_empty() || modules.len() > MAX_MODULES {
            return Err(SurfaceError::InvalidSurface(format!(
                "expected 1..={MAX_MODULES} modules"
            )));
        }
        let mut seen_ids = BTreeSet::new();
        let mut seen_folded_patterns = BTreeSet::new();
        let mut compiled = Vec::with_capacity(modules.len());

        for spec in modules {
            if !valid_module_id(&spec.id) {
                return Err(SurfaceError::InvalidSurface(format!(
                    "invalid module id `{}`",
                    spec.id
                )));
            }
            if !seen_ids.insert(spec.id.as_str()) {
                return Err(SurfaceError::InvalidSurface(format!(
                    "duplicate module id `{}`",
                    spec.id
                )));
            }
            if spec.patterns.is_empty() || spec.patterns.len() > MAX_PATTERNS_PER_MODULE {
                return Err(SurfaceError::InvalidSurface(format!(
                    "module `{}` must define 1..={MAX_PATTERNS_PER_MODULE} patterns",
                    spec.id
                )));
            }
            let mut exact_patterns = Vec::with_capacity(spec.patterns.len());
            let mut folded_patterns = Vec::with_capacity(spec.patterns.len());
            for raw in &spec.patterns {
                let (exact, folded, folded_key) = compile_pattern(raw)?;
                if !seen_folded_patterns.insert(folded_key) {
                    return Err(SurfaceError::InvalidSurface(format!(
                        "duplicate case-folded pattern `{raw}`"
                    )));
                }
                exact_patterns.push(exact);
                folded_patterns.push(folded);
            }
            compiled.push(CompiledModule {
                id: spec.id.clone(),
                patterns: exact_patterns,
                folded_patterns,
            });
        }

        Ok(Self { modules: compiled })
    }

    pub fn attribute_paths(
        &self,
        paths: &[String],
        protected: &ProtectedPaths,
    ) -> Result<SurfaceAttribution, SurfaceError> {
        if paths.len() > MAX_DIFF_PATHS {
            return Err(SurfaceError::InvalidPath(format!(
                "touched path count exceeds {MAX_DIFF_PATHS}"
            )));
        }
        let mut by_module: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut touched = BTreeSet::new();

        for path in paths {
            if !path.is_ascii() || path.contains('\\') || !valid_path(path) {
                return Err(SurfaceError::InvalidPath(path.clone()));
            }
            if path.split('/').any(is_forbidden_git_segment) {
                return Err(SurfaceError::UnsafeGitEntry(path.clone()));
            }
            if let Err(error) = protected.check_candidate_paths(std::slice::from_ref(path)) {
                return match error {
                    TamperError::Protected(p) => Err(SurfaceError::Protected(p)),
                    TamperError::InvalidPath => Err(SurfaceError::InvalidPath(path.clone())),
                    other => Err(SurfaceError::Protected(other.to_string())),
                };
            }

            let parts: Vec<&str> = path.split('/').collect();
            let folded_string = path.to_ascii_lowercase();
            let folded_parts: Vec<&str> = folded_string.split('/').collect();

            let mut exact_matches = Vec::new();
            let mut folded_matches = Vec::new();
            for module in &self.modules {
                if module
                    .patterns
                    .iter()
                    .any(|pattern| matches_full(pattern, &parts))
                {
                    exact_matches.push(module.id.clone());
                }
                if module
                    .folded_patterns
                    .iter()
                    .any(|pattern| matches_full(pattern, &folded_parts))
                {
                    folded_matches.push(module.id.clone());
                }
            }

            if folded_matches.len() > 1 {
                folded_matches.sort();
                return Err(SurfaceError::AmbiguousOwner {
                    path: path.clone(),
                    modules: folded_matches,
                });
            }
            let Some(owner) = exact_matches.into_iter().next() else {
                return Err(SurfaceError::OutsideAllowlist(path.clone()));
            };

            by_module.entry(owner).or_default().insert(path.clone());
            touched.insert(path.clone());
        }

        let modules = by_module
            .into_iter()
            .map(|(id, files)| (id, files.into_iter().collect()))
            .collect();
        Ok(SurfaceAttribution {
            modules,
            touched_paths: touched.into_iter().collect(),
            base_oid: None,
        })
    }

    /// Attributes all working-tree, staged, and untracked changes against `base_ref`.
    ///
    /// # Security Precondition
    /// When `.git` is writable by the candidate, callers must pass a pre-captured immutable
    /// 40- or 64-character hex commit OID as `base_ref` (and/or protect `.git` in a
    /// [`crate::ProtectedBaseline`]) so a candidate cannot move a symbolic ref or branch
    /// pointer before attribution runs.
    pub fn attribute_git_diff(
        &self,
        repo_root: &Path,
        base_ref: &str,
        protected: &ProtectedPaths,
    ) -> Result<SurfaceAttribution, SurfaceError> {
        git::attribute_git_diff(self, repo_root, base_ref, protected)
    }
}
