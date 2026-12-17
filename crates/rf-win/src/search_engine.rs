//! Fast whole-disk file search over the built-in name index, for the F1 Search mode.
//!
//! The name index already stores files and folders of indexed roots (see [`crate::nameindex`]); this module parses
//! nothing itself but applies a [`rf_core::search_query::ParsedQuery`] over every matching ready root in one scan:
//! all name terms, excluded terms, extension/type filters, folder/file-only flags, and a folder scope. It never
//! touches the UI thread and never walks the disk; callers run it in the background and pass a cancel token.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rf_core::namefilter::NameFilter;
use rf_core::search_query::{FolderScope, ParsedQuery, category_for_name};

use crate::indexer::{self, State};
use crate::search::Matcher;

#[derive(Debug, Clone)]
pub struct SearchRequest {
    pub query: ParsedQuery,
    pub include_hidden: bool,
    pub max_results: usize,
}

impl Default for SearchRequest {
    fn default() -> Self {
        Self { query: ParsedQuery::default(), include_hidden: false, max_results: 200 }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    pub path: PathBuf,
    pub name: String,
    pub is_dir: bool,
    pub score: i32,
}

#[derive(Debug, Clone, Default)]
pub struct SearchResponse {
    pub hits: Vec<SearchHit>,
    pub elapsed: Duration,
    /// Indexed roots matching the query scope, by state.
    pub ready_roots: usize,
    pub building_roots: usize,
    pub failed_roots: usize,
    /// True when the name index has configured roots (even if none is ready yet).
    pub index_available: bool,
    /// True when a `folder: <path>` scope is not inside any indexed root (or not present in its index).
    pub scope_not_indexed: bool,
    pub truncated: bool,
    pub cancelled: bool,
}

fn root_contains(root: &Path, path: &Path) -> bool {
    if path.starts_with(root) {
        return true;
    }
    let (r, p) = (root.to_string_lossy().to_lowercase(), path.to_string_lossy().to_lowercase());
    let r = r.trim_end_matches(['\\', '/']);
    let p = p.trim_end_matches(['\\', '/']);
    p == r || p.strip_prefix(r).is_some_and(|rest| rest.starts_with(['\\', '/']))
}

/// Which roots a scope asks for, their states, and whether a path scope lies outside every root.
#[derive(Debug, Default, PartialEq, Eq)]
struct RootSelection {
    selected: Vec<(PathBuf, Option<PathBuf>)>,
    ready: usize,
    building: usize,
    failed: usize,
    scope_not_indexed: bool,
}

fn select_roots(roots: &[(PathBuf, State, bool, bool)], scope: &FolderScope) -> RootSelection {
    let mut out = RootSelection::default();
    let mut covered_path = false;
    for (root, state, local, network) in roots {
        let in_scope = match scope {
            FolderScope::All => true,
            FolderScope::Local => *local,
            FolderScope::Network => *network,
            FolderScope::Path(path) => {
                let covered = root_contains(root, path);
                if covered {
                    covered_path = true;
                }
                covered
            }
        };
        if !in_scope {
            continue;
        }
        match state {
            State::Ready => {
                out.ready += 1;
                out.selected.push((
                    root.clone(),
                    match scope {
                        FolderScope::Path(path) => Some(path.clone()),
                        _ => None,
                    },
                ));
            }
            State::Building => out.building += 1,
            State::Failed => out.failed += 1,
        }
    }
    if matches!(scope, FolderScope::Path(_)) && !roots.is_empty() && !covered_path {
        out.scope_not_indexed = true;
    }
    out
}

/// `lower_terms` are the query's terms trimmed and lower-cased once by the caller (checked against the folded name).
fn score_name(name: &str, lower_terms: &[String]) -> i32 {
    if lower_terms.is_empty() {
        return 0;
    }
    let lower = name.to_lowercase();
    let mut total = 0i32;
    for needle in lower_terms {
        let needle = needle.trim();
        if needle.is_empty() {
            continue;
        }
        let part = if needle.contains(['*', '?']) {
            300
        } else if lower == needle {
            1000
        } else if lower.starts_with(needle) {
            800
        } else if lower.split(|c: char| !c.is_alphanumeric()).any(|w| w == needle) {
            650
        } else if let Some(pos) = lower.find(needle) {
            500 - (pos.min(100) as i32)
        } else {
            100
        };
        total = total.saturating_add(part);
    }
    total.saturating_sub(name.chars().count().min(80) as i32)
}

/// Runs a parsed search over all ready roots chosen by its `folder:` scope. Blocking: call off the UI thread.
pub fn search(request: &SearchRequest, cancel: &AtomicBool) -> SearchResponse {
    let started = Instant::now();
    let mut response = SearchResponse::default();
    let query = &request.query;
    if query.is_blank() {
        response.elapsed = started.elapsed();
        return response;
    }
    if cancel.load(Ordering::Relaxed) {
        response.cancelled = true;
        response.elapsed = started.elapsed();
        return response;
    }

    let status = indexer::search_roots();
    response.index_available = !status.is_empty();
    let selection = select_roots(&status, &query.scope);
    response.ready_roots = selection.ready;
    response.building_roots = selection.building;
    response.failed_roots = selection.failed;
    response.scope_not_indexed = selection.scope_not_indexed;
    if selection.selected.is_empty() || (query.folders_only && query.files_only) {
        response.elapsed = started.elapsed();
        return response;
    }

    let terms: Vec<Matcher> = query.terms.iter().map(|t| Matcher::new(t)).collect();
    let excluded: Vec<Matcher> = query.excluded_terms.iter().map(|t| Matcher::new(t)).collect();
    let ext_filter = if !query.extensions.is_empty() || !query.excluded_extensions.is_empty() {
        Some(NameFilter { name: String::new(), exts: query.extensions.clone(), not_exts: query.excluded_extensions.clone() })
    } else {
        None
    };
    let lower_terms: Vec<String> = query.terms.iter().map(|t| t.trim().to_lowercase()).collect();
    let rank = |name: &str| -> Option<i32> {
        if terms.iter().any(|m| !m.is_match(name)) {
            return None;
        }
        if excluded.iter().any(|m| m.is_match(name)) {
            return None;
        }
        if let Some(filter) = &ext_filter
            && !filter.ext_ok(name)
        {
            return None;
        }
        if !query.file_types.is_empty() {
            let cat = category_for_name(name);
            if !query.file_types.iter().any(|t| t.matches(cat)) {
                return None;
            }
        }
        Some(score_name(name, &lower_terms))
    };
    let name_filter_needed = query.has_name_filter();
    let rank_fn: Option<crate::nameindex::NameRank<'_>> = name_filter_needed.then_some(&rank);

    let max = request.max_results.max(1);
    let fetch = max.saturating_add(1);
    let dirs_only = query.folders_only;
    let files_only = query.files_only;
    let folders_excluded = query.has_type_filter();
    let keep_all_names = query.terms.is_empty();
    let mut raw: Vec<(i32, PathBuf, bool)> = Vec::new();
    let mut any_root_truncated = false;
    let mut scanned_any = false;
    for (root, under) in selection.selected {
        if cancel.load(Ordering::Relaxed) {
            response.cancelled = true;
            break;
        }
        if let Some(found) = indexer::search_filtered_root(
            &root,
            under.as_deref(),
            request.include_hidden,
            dirs_only,
            files_only,
            folders_excluded,
            keep_all_names,
            fetch,
            rank_fn,
            &query.path_terms,
            &query.excluded_path_terms,
            cancel,
        ) {
            scanned_any = true;
            if found.len() > max {
                any_root_truncated = true;
            }
            raw.extend(found);
        }
        if cancel.load(Ordering::Relaxed) {
            response.cancelled = true;
            break;
        }
    }
    if response.cancelled {
        response.elapsed = started.elapsed();
        return response;
    }
    if matches!(query.scope, FolderScope::Path(_)) && !scanned_any {
        response.scope_not_indexed = true;
        response.elapsed = started.elapsed();
        return response;
    }

    let mut seen: HashSet<String> = HashSet::new();
    let mut hits: Vec<(i32, PathBuf, bool)> = Vec::new();
    raw.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| a.1.components().count().cmp(&b.1.components().count()))
            .then_with(|| a.1.to_string_lossy().to_lowercase().cmp(&b.1.to_string_lossy().to_lowercase()))
    });
    let mut capped = false;
    for (score, path, is_dir) in raw {
        let key = path.to_string_lossy().replace('/', "\\").to_lowercase();
        if !seen.insert(key) {
            continue;
        }
        if hits.len() >= max {
            capped = true;
            break;
        }
        hits.push((score, path, is_dir));
    }
    response.truncated = any_root_truncated || capped;
    response.hits = hits
        .into_iter()
        .map(|(score, path, is_dir)| {
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            SearchHit { path, name, is_dir, score }
        })
        .collect();
    response.elapsed = started.elapsed();
    response
}

#[cfg(test)]
mod tests {
    use super::{SearchRequest, root_contains, score_name, search, select_roots};
    use crate::indexer::State;
    use rf_core::search_query::{FolderScope, parse};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::AtomicBool;

    #[test]
    fn scope_roots_match_case_and_subfolders_only() {
        assert!(root_contains(Path::new(r"D:\"), Path::new(r"D:\Projects")));
        assert!(root_contains(Path::new(r"D:\Projects"), Path::new(r"d:\projects\a")));
        assert!(root_contains(Path::new(r"D:\Projects"), Path::new(r"D:\Projects")));
        assert!(!root_contains(Path::new(r"D:\"), Path::new(r"E:\x")));
    }

    #[test]
    fn exact_and_prefix_matches_rank_above_substrings() {
        let terms = vec!["report".to_string()];
        assert!(score_name("report", &terms) > score_name("report-2026", &terms));
        assert!(score_name("report-2026", &terms) > score_name("my-report", &terms));
        assert!(score_name("my-report", &terms) > score_name("other", &terms));
        assert_eq!(score_name("anything", &[]), 0);
    }

    #[test]
    fn scopes_select_local_network_and_path_roots_and_count_their_states() {
        let roots = vec![
            (PathBuf::from(r"C:\"), State::Ready, true, false),
            (PathBuf::from(r"D:\Data"), State::Building, true, false),
            (PathBuf::from(r"Z:\"), State::Ready, false, true),
            (PathBuf::from(r"Y:\"), State::Failed, false, true),
        ];
        let all = select_roots(&roots, &FolderScope::All);
        assert_eq!((all.ready, all.building, all.failed), (2, 1, 1));
        assert_eq!(all.selected.len(), 2);
        assert!(!all.scope_not_indexed);

        let local = select_roots(&roots, &FolderScope::Local);
        assert_eq!((local.ready, local.building, local.failed), (1, 1, 0));
        assert_eq!(local.selected, vec![(PathBuf::from(r"C:\"), None)]);

        let network = select_roots(&roots, &FolderScope::Network);
        assert_eq!((network.ready, network.building, network.failed), (1, 0, 1));
        assert_eq!(network.selected, vec![(PathBuf::from(r"Z:\"), None)]);

        let path = select_roots(&roots, &FolderScope::Path(PathBuf::from(r"Z:\Projects")));
        assert_eq!(path.ready, 1);
        assert_eq!(path.selected, vec![(PathBuf::from(r"Z:\"), Some(PathBuf::from(r"Z:\Projects")))]);

        let missing = select_roots(&roots, &FolderScope::Path(PathBuf::from(r"Q:\x")));
        assert!(missing.selected.is_empty() && missing.scope_not_indexed);
        let off = select_roots(&[], &FolderScope::Path(PathBuf::from(r"C:\")));
        assert!(!off.scope_not_indexed, "no configured roots is the index-off state, not a path-scope miss");
    }

    #[test]
    fn blank_and_cancelled_searches_stop_before_touching_roots() {
        let cancel = AtomicBool::new(false);
        let blank = search(&SearchRequest::default(), &cancel);
        assert!(blank.hits.is_empty() && !blank.cancelled && !blank.index_available);
        let cancel = AtomicBool::new(true);
        let request = SearchRequest { query: parse("report"), ..Default::default() };
        let stopped = search(&request, &cancel);
        assert!(stopped.hits.is_empty() && stopped.cancelled);
    }
}
