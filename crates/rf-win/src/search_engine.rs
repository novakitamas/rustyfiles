//! Fast whole-disk file search over the built-in name index, for the F1 Search mode.
//!
//! The name index already stores files and folders of indexed roots (see [`crate::nameindex`]); this module applies a
//! [`rf_core::search_query::ParsedQuery`] over every matching ready root in one scan: all name terms, exact quoted terms,
//! excluded terms, extension/type filters, folder/file-only flags, path component terms, and a folder scope. When
//! Everything is running its index supplements the built-in index so drives/folders left out of it (hard drives not
//! picked for indexing, excluded folders, hidden entries) are found too. It never touches the UI thread and never walks
//! the disk; callers run it in the background and pass a cancel token.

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

/// Quoted terms are exact whole-name matches (case/diacritic folded, like the other terms).
fn exact_name_matches(name: &str, exact_terms: &[Vec<char>]) -> bool {
    if exact_terms.is_empty() {
        return true;
    }
    let folded = crate::search::fold(name);
    exact_terms.iter().all(|needle| *needle == folded)
}

fn everything_literal(term: &str) -> String {
    // Windows names cannot contain `"`, so dropping an accidental quote cannot change a real name match.
    term.replace('"', " ")
}

fn normalized_path_term(term: &str) -> String {
    term.trim().replace('/', "\\").trim_matches(['\\', '/']).to_string()
}

/// Builds an Everything search expression for the positive part of the query. The expression narrows the candidates
/// (exact names as `wfn:`, path terms as `path:`, plain terms quoted); the engine still validates every result against
/// the full parsed query (all filters and exclusions) in Rust.
fn everything_expression(query: &ParsedQuery) -> Option<String> {
    let mut parts = Vec::new();
    let mut path_filter = false;
    if let FolderScope::Path(path) = &query.scope {
        let p = normalized_path_term(&path.to_string_lossy());
        if !p.is_empty() {
            parts.push(format!("path:\"{}\"", everything_literal(&p)));
            path_filter = true;
        }
    }
    for term in &query.path_terms {
        let p = normalized_path_term(term);
        if !p.is_empty() {
            parts.push(format!("path:\"{}\"", everything_literal(&p)));
            path_filter = true;
        }
    }
    for term in &query.exact_terms {
        let literal = everything_literal(term);
        if literal.is_empty() {
            continue;
        }
        if path_filter {
            parts.push(format!("\"{literal}\""));
        } else {
            parts.push(format!("wfn:\"{literal}\""));
        }
    }
    for term in &query.terms {
        let literal = everything_literal(term);
        if literal.is_empty() {
            continue;
        }
        if !path_filter && term.contains(['*', '?']) {
            parts.push(format!("wfn:\"{literal}\""));
        } else {
            parts.push(format!("\"{literal}\""));
        }
    }
    if parts.is_empty() && !query.extensions.is_empty() {
        let exts: Vec<&str> = query
            .extensions
            .iter()
            .map(String::as_str)
            .filter(|ext| !ext.is_empty() && !ext.contains(['"', ' ', ';']))
            .collect();
        if !exts.is_empty() {
            parts.push(format!("ext:{}", exts.join(";")));
        }
    }
    (!parts.is_empty()).then(|| parts.join(" "))
}

fn path_in_scope(path: &Path, scope: &FolderScope, scoped_roots: Option<&[PathBuf]>) -> bool {
    match scope {
        FolderScope::All => true,
        FolderScope::Local | FolderScope::Network => scoped_roots.is_some_and(|roots| roots.iter().any(|root| root_contains(root, path))),
        FolderScope::Path(scope) => root_contains(scope, path),
    }
}

fn is_absolute_path_text(text: &str) -> bool {
    let b = text.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/'))
        || text.starts_with(r"\\")
        || text.starts_with("//")
}

fn relative_path_parts(term: &str) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    let mut any = false;
    for part in term.split(['/', '\\']).map(str::trim) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return None;
        }
        out.push(part);
        any = true;
    }
    any.then_some(out)
}

fn normalized_absolute_path(text: &str) -> Option<PathBuf> {
    let raw = text.replace('/', "\\");
    let path = Path::new(&raw);
    if !is_absolute_path_text(text) {
        return None;
    }
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::Prefix(prefix) => out.push(prefix.as_os_str()),
            std::path::Component::RootDir => out.push(component.as_os_str()),
            std::path::Component::Normal(part) => out.push(part),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => return None,
        }
    }
    (!out.as_os_str().is_empty()).then_some(out)
}

/// Candidate paths for a path term: directly under each local fixed drive for a relative term, or the path itself for an
/// absolute one. Used when the built-in index does not cover the drive (e.g. a hard drive left out of the index) and
/// Everything is not running. Parent-directory segments are rejected so a query cannot escape its intended subtree.
fn candidate_paths_for_term(term: &str, roots: &[PathBuf]) -> Vec<PathBuf> {
    let trimmed = term.trim();
    if is_absolute_path_text(trimmed) {
        return normalized_absolute_path(trimmed).into_iter().collect();
    }
    let Some(rel) = relative_path_parts(trimmed) else { return Vec::new() };
    roots.iter().map(|root| root.join(&rel)).collect()
}

#[cfg(windows)]
fn metadata_is_hidden(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes() & 0x2 != 0
}

#[cfg(not(windows))]
fn metadata_is_hidden(_: &std::fs::Metadata) -> bool {
    false
}

fn path_is_hidden(path: &Path) -> bool {
    let mut current = Some(path);
    while let Some(part) = current {
        // Drive roots (and UNC roots) carry Hidden/System attributes by Windows convention; only entries below them count.
        if part.parent().is_none() {
            break;
        }
        if std::fs::metadata(part).map(|meta| metadata_is_hidden(&meta)).unwrap_or(false) {
            return true;
        }
        current = part.parent();
    }
    false
}

fn scope_drive_roots(scope: &FolderScope) -> Option<Vec<PathBuf>> {
    match scope {
        FolderScope::Local => Some(
            crate::drives::list_drives()
                .into_iter()
                .filter(|d| d.kind == crate::drives::DriveKind::Fixed && !d.external)
                .map(|d| d.root)
                .collect(),
        ),
        FolderScope::Network => Some(
            crate::drives::list_drives()
                .into_iter()
                .filter(|d| d.kind == crate::drives::DriveKind::Network)
                .map(|d| d.root)
                .collect(),
        ),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn direct_path_fallback(
    query: &ParsedQuery,
    rank: crate::nameindex::NameRank<'_>,
    include_hidden: bool,
    dirs_only: bool,
    files_only: bool,
    folders_excluded: bool,
    scoped_roots: Option<&[PathBuf]>,
    cancel: &AtomicBool,
    raw: &mut Vec<(i32, PathBuf, bool)>,
) -> bool {
    if !query.terms.is_empty() || !query.exact_terms.is_empty() {
        return false;
    }
    let scope_path = match &query.scope {
        FolderScope::Path(path) => Some(path.clone()),
        _ => None,
    };
    if query.path_terms.is_empty() && scope_path.is_none() {
        return false;
    }
    let mut candidates = Vec::new();
    if !query.path_terms.is_empty() {
        let roots: Vec<PathBuf> = match query.scope {
            FolderScope::Local | FolderScope::Network => scoped_roots.map(<[PathBuf]>::to_vec).unwrap_or_default(),
            _ => crate::drives::list_drives()
                .into_iter()
                .filter(|d| d.kind == crate::drives::DriveKind::Fixed && !d.no_media)
                .map(|d| d.root)
                .collect(),
        };
        for term in &query.path_terms {
            candidates.extend(candidate_paths_for_term(term, &roots));
        }
    }
    if let Some(path) = scope_path {
        candidates.push(path);
    }
    for path in candidates {
        if cancel.load(Ordering::Relaxed) {
            return true;
        }
        if raw.iter().any(|(_, existing, _)| existing == &path) {
            continue;
        }
        if !path_in_scope(&path, &query.scope, scoped_roots) {
            continue;
        }
        let Ok(meta) = std::fs::metadata(&path) else { continue };
        if !include_hidden && path_is_hidden(&path) {
            continue;
        }
        let is_dir = meta.is_dir();
        if (is_dir && (files_only || folders_excluded)) || (!is_dir && dirs_only) {
            continue;
        }
        let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
            continue;
        };
        let Some(score) = rank(&name) else { continue };
        if !crate::nameindex::path_matches(&path, &query.path_terms, &query.excluded_path_terms) {
            continue;
        }
        raw.push((score, path, is_dir));
    }
    false
}

/// Adds matching hits from Everything's index when it is running: this covers drives not picked for the built-in index
/// (for example spinning hard drives) and folders the name index leaves out. Returns true when cancelled.
#[allow(clippy::too_many_arguments)]
fn supplement_with_everything(
    query: &ParsedQuery,
    rank: crate::nameindex::NameRank<'_>,
    include_hidden: bool,
    dirs_only: bool,
    files_only: bool,
    folders_excluded: bool,
    scoped_roots: Option<&[PathBuf]>,
    max: usize,
    cancel: &AtomicBool,
    raw: &mut Vec<(i32, PathBuf, bool)>,
    truncated: &mut bool,
) -> bool {
    if !crate::everything::available() {
        return false;
    }
    let Some(expression) = everything_expression(query) else { return false };
    if cancel.load(Ordering::Relaxed) {
        return true;
    }
    let limit = max.saturating_mul(4).clamp(200, 1000);
    let found = crate::everything::search_expression(&expression, dirs_only, limit);
    if found.len() >= limit {
        *truncated = true;
    }
    for (path, is_dir) in found {
        if cancel.load(Ordering::Relaxed) {
            return true;
        }
        if (is_dir && (files_only || folders_excluded)) || (!is_dir && dirs_only) {
            continue;
        }
        let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
            continue;
        };
        let Some(score) = rank(&name) else { continue };
        if !crate::nameindex::path_matches(&path, &query.path_terms, &query.excluded_path_terms) {
            continue;
        }
        if !path_in_scope(&path, &query.scope, scoped_roots) {
            continue;
        }
        if !include_hidden && path_is_hidden(&path) {
            continue;
        }
        raw.push((score, path, is_dir));
    }
    false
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
    if query.folders_only && query.files_only {
        response.elapsed = started.elapsed();
        return response;
    }

    let terms: Vec<Matcher> = query.terms.iter().map(|t| Matcher::new(t)).collect();
    let excluded: Vec<Matcher> = query.excluded_terms.iter().map(|t| Matcher::new(t)).collect();
    let exact_folded: Vec<Vec<char>> = query.exact_terms.iter().map(|t| crate::search::fold(t)).filter(|v| !v.is_empty()).collect();
    let ext_filter = if !query.extensions.is_empty() || !query.excluded_extensions.is_empty() {
        Some(NameFilter { name: String::new(), exts: query.extensions.clone(), not_exts: query.excluded_extensions.clone() })
    } else {
        None
    };
    let lower_terms: Vec<String> = query.terms.iter().map(|t| t.trim().to_lowercase()).collect();
    let rank = |name: &str| -> Option<i32> {
        if !exact_name_matches(name, &exact_folded) {
            return None;
        }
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
        let mut score = score_name(name, &lower_terms);
        if !exact_folded.is_empty() {
            score = score.saturating_add(1000);
        }
        Some(score)
    };
    let name_filter_needed = query.has_name_filter();
    let rank_fn: Option<crate::nameindex::NameRank<'_>> = name_filter_needed.then_some(&rank);

    let max = request.max_results.max(1);
    let fetch = max.saturating_add(1);
    let dirs_only = query.folders_only;
    let files_only = query.files_only;
    let folders_excluded = query.has_type_filter();
    let keep_all_names = query.terms.is_empty();
    let path_scope_requested = matches!(query.scope, FolderScope::Path(_));
    let had_selected = !selection.selected.is_empty();
    let needs_drive_roots = matches!(query.scope, FolderScope::Local | FolderScope::Network)
        && (crate::everything::available()
            || (query.terms.is_empty() && query.exact_terms.is_empty() && !query.path_terms.is_empty()));
    let scoped_roots: Option<Vec<PathBuf>> = needs_drive_roots.then(|| scope_drive_roots(&query.scope)).flatten();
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
    if path_scope_requested && had_selected && !scanned_any {
        response.scope_not_indexed = true;
    }
    if direct_path_fallback(
        query,
        &rank,
        request.include_hidden,
        dirs_only,
        files_only,
        folders_excluded,
        scoped_roots.as_deref(),
        cancel,
        &mut raw,
    ) {
        response.cancelled = true;
        response.elapsed = started.elapsed();
        return response;
    }
    if supplement_with_everything(
        query,
        &rank,
        request.include_hidden,
        dirs_only,
        files_only,
        folders_excluded,
        scoped_roots.as_deref(),
        max,
        cancel,
        &mut raw,
        &mut any_root_truncated,
    ) {
        response.cancelled = true;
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
    use super::{
        SearchRequest, candidate_paths_for_term, direct_path_fallback, everything_expression, exact_name_matches, path_in_scope,
        path_is_hidden, root_contains, score_name, search, select_roots,
    };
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
    fn exact_quoted_terms_match_whole_names_only() {
        let exact = vec![crate::search::fold("2024")];
        assert!(exact_name_matches("2024", &exact));
        assert!(!exact_name_matches("2024_04", &exact));
        assert!(!exact_name_matches("2024.txt", &exact));
        assert!(exact_name_matches("anything", &[]));
        let phrase = vec![crate::search::fold("yıllık rapor.pdf")];
        assert!(exact_name_matches("YILLIK RAPOR.PDF", &phrase));
    }

    #[test]
    fn everything_expression_quotes_names_exact_terms_paths_and_extensions() {
        let q = parse("folder: kepek/2024");
        assert_eq!(everything_expression(&q).as_deref(), Some(r#"path:"kepek\2024""#));
        let q = parse(r#""2024""#);
        assert_eq!(everything_expression(&q).as_deref(), Some(r#"wfn:"2024""#));
        let q = parse(r#"report "2024" .config/opencode"#);
        assert_eq!(everything_expression(&q).as_deref(), Some(r#"path:".config\opencode" "2024" "report""#));
        let q = parse("ext:jpg,png");
        assert_eq!(everything_expression(&q).as_deref(), Some("ext:jpg;png"));
        assert!(everything_expression(&parse("is:folder")).is_none());
    }

    #[test]
    fn scope_paths_and_drives_filter_auxiliary_hits() {
        assert!(path_in_scope(Path::new(r"D:\kepek\2024"), &FolderScope::All, None));
        assert!(path_in_scope(Path::new(r"D:\kepek\2024"), &FolderScope::Path(PathBuf::from(r"D:\kepek")), None));
        assert!(!path_in_scope(Path::new(r"E:\kepek\2024"), &FolderScope::Path(PathBuf::from(r"D:\kepek")), None));
        let local = [PathBuf::from(r"D:\")];
        assert!(path_in_scope(Path::new(r"D:\kepek\2024"), &FolderScope::Local, Some(&local)));
        assert!(!path_in_scope(Path::new(r"Z:\kepek\2024"), &FolderScope::Local, Some(&local)));
    }

    #[test]
    fn hidden_check_ignores_drive_root_attributes() {
        let root = Path::new(r"C:\");
        if root.exists() {
            assert!(!path_is_hidden(root));
            let windows = root.join("Windows");
            if windows.exists() {
                assert!(!path_is_hidden(&windows));
            }
        }
    }

    #[test]
    fn direct_path_candidates_cover_relative_and_absolute_terms() {
        let roots = vec![PathBuf::from(r"C:\"), PathBuf::from(r"D:\")];
        assert_eq!(
            candidate_paths_for_term("kepek/2024", &roots),
            vec![PathBuf::from(r"C:\kepek\2024"), PathBuf::from(r"D:\kepek\2024")]
        );
        assert_eq!(candidate_paths_for_term(r"D:\kepek\2024", &roots), vec![PathBuf::from(r"D:\kepek\2024")]);
        assert!(candidate_paths_for_term("./..", &roots).is_empty());
        assert!(candidate_paths_for_term(r"C:\kepek\..\Windows", &roots).is_empty());
        assert_eq!(candidate_paths_for_term(r"C:\kepek\2024", &roots), vec![PathBuf::from(r"C:\kepek\2024")]);
    }

    #[test]
    fn direct_path_fallback_finds_an_absolute_folder_without_the_index() {
        let root = std::env::temp_dir().join(format!("rf-search-direct-{}", std::process::id()));
        let target = root.join("kepek").join("2024");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&target).unwrap();
        let q = parse(&format!("folder: \"{}\"", target.display()));
        let rank = |_: &str| Some(0i32);
        let mut raw = Vec::new();
        let cancelled = direct_path_fallback(&q, &rank, true, false, false, false, None, &AtomicBool::new(false), &mut raw);
        assert!(!cancelled);
        assert!(raw.iter().any(|(_, path, is_dir)| *is_dir && path.ends_with(Path::new("kepek").join("2024"))));

        let local_q = parse(&format!("folder: local \"{}\"", target.display()));
        let scope_root = target.ancestors().last().unwrap().to_path_buf();
        let mut raw = Vec::new();
        let cancelled = direct_path_fallback(
            &local_q,
            &rank,
            true,
            false,
            false,
            false,
            Some(std::slice::from_ref(&scope_root)),
            &AtomicBool::new(false),
            &mut raw,
        );
        assert!(!cancelled);
        assert!(raw.iter().any(|(_, path, is_dir)| *is_dir && path.ends_with(Path::new("kepek").join("2024"))));
        std::fs::remove_dir_all(&root).unwrap();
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
