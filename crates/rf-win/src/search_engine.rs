//! Fast whole-disk file search over the built-in name index, for the F1 Search mode.
//!
//! The name index already stores every file and folder of indexed roots (see [`crate::nameindex`]); this module applies a
//! compiled [`rf_core::search_query::QueryPlan`] over every matching ready root in one scan: all name terms, exact quoted terms,
//! excluded terms, extension/type filters, folder/file-only flags, path component terms, and a folder scope. Hidden entries stay in
//! the index and are filtered here using the caller's shown-hidden setting. When the `search_use_everything` setting is on
//! (off by default) and Everything is running, its index also supplies candidate paths; this engine still validates, ranks
//! and deduplicates every candidate against the full parsed query in Rust. It never touches the UI thread and never walks
//! the disk; callers run it in the background and pass a cancel token.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rayon::prelude::*;

use rf_core::search_query::{FolderScope, ParsedQuery, QueryPlan};

use crate::indexer::{self, State};

#[derive(Debug, Clone)]
pub struct SearchRequest {
    pub query: ParsedQuery,
    pub include_hidden: bool,
    pub max_results: usize,
    /// Ask Everything's index for extra candidates when it is running (the Rust plan still filters and ranks all of them).
    pub use_everything: bool,
}

/// The default hit limit: 0 means no limit (the file-search modal lists every match, as Everything's window does).
pub const DEFAULT_MAX_RESULTS: usize = 0;

impl Default for SearchRequest {
    fn default() -> Self {
        Self { query: ParsedQuery::default(), include_hidden: false, max_results: DEFAULT_MAX_RESULTS, use_everything: false }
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
    let limit = if max == usize::MAX { u32::MAX as usize } else { max.saturating_mul(4).max(200) };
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

    let plan = QueryPlan::compile(query);
    let rank = |name: &str| -> Option<i32> { plan.match_name(name) };
    let name_filter_needed = query.has_name_filter();
    let rank_fn: Option<crate::nameindex::NameRank<'_>> = name_filter_needed.then_some(&rank);
    let hints = crate::nameindex::NameHints::from_query(query);

    let max = if request.max_results == 0 { usize::MAX } else { request.max_results };
    let fetch = max.saturating_add(1);
    let dirs_only = query.folders_only;
    let files_only = query.files_only;
    let folders_excluded = query.has_type_filter();
    let keep_all_names = query.terms.is_empty();
    let path_scope_requested = matches!(query.scope, FolderScope::Path(_));
    let had_selected = !selection.selected.is_empty();
    let use_everything = request.use_everything && crate::everything::available();
    let needs_drive_roots = matches!(query.scope, FolderScope::Local | FolderScope::Network)
        && (use_everything || (query.terms.is_empty() && query.exact_terms.is_empty() && !query.path_terms.is_empty()));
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
            Some(&hints),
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
    if request.use_everything
        && supplement_with_everything(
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
        )
    {
        response.cancelled = true;
        response.elapsed = started.elapsed();
        return response;
    }

    let (out_hits, capped) = rank_hits(raw, max);
    response.truncated = any_root_truncated || capped;
    response.hits = out_hits;
    response.elapsed = started.elapsed();
    response
}

struct SortableHit {
    score: i32,
    depth: u32,
    key_start: usize,
    key_len: usize,
    path: PathBuf,
    is_dir: bool,
}

fn cmp_ranked(a: &SortableHit, b: &SortableHit, key_pool: &[u8]) -> std::cmp::Ordering {
    b.score.cmp(&a.score).then_with(|| a.depth.cmp(&b.depth)).then_with(|| {
        key_pool[a.key_start..a.key_start + a.key_len].cmp(&key_pool[b.key_start..b.key_start + b.key_len])
    })
}

/// Sorts ranked hits on all cores; large lists use Rayon's parallel unstable sort.
fn parallel_sort_ranked(ranked: &mut [SortableHit], key_pool: &[u8], threads: usize) {
    if ranked.len() >= 100_000 && threads > 1 {
        ranked.par_sort_unstable_by(|a, b| cmp_ranked(a, b, key_pool));
    } else {
        ranked.sort_unstable_by(|a, b| cmp_ranked(a, b, key_pool));
    }
}

/// Ranks hits by match score, then shallower paths, then lowercased path, deduplicating equal paths
/// that become adjacent after sorting. Path keys live in one byte pool instead of a String per hit.
fn rank_hits(mut raw: Vec<(i32, PathBuf, bool)>, max: usize) -> (Vec<SearchHit>, bool) {
    fn append_key(pool: &mut Vec<u8>, text: &str) -> (u32, usize) {
        let start = pool.len();
        let mut depth = 0u32;
        if text.is_ascii() {
            for &b in text.as_bytes() {
                if b == b'\\' || b == b'/' {
                    depth += 1;
                    if b == b'/' {
                        pool.push(b'\\');
                        continue;
                    }
                }
                pool.push(b.to_ascii_lowercase());
            }
        } else {
            for c in text.chars() {
                if c == '\\' || c == '/' {
                    depth += 1;
                }
                if c == '/' {
                    pool.push(b'\\');
                } else {
                    let mut buf = [0u8; 4];
                    for lc in c.to_lowercase() {
                        pool.extend_from_slice(lc.encode_utf8(&mut buf).as_bytes());
                    }
                }
            }
        }
        (depth, pool.len() - start)
    }
    let threads = std::thread::available_parallelism().map_or(4, |t| t.get()).clamp(1, 16);
    let count = raw.len();
    let (mut ranked, key_pool): (Vec<SortableHit>, Vec<u8>) = if count < 8192 || threads == 1 {
        let mut key_pool = Vec::with_capacity(count.saturating_mul(64));
        let mut ranked = Vec::with_capacity(count);
        for (score, path, is_dir) in raw {
            let key_start = key_pool.len();
            let (depth, key_len) = append_key(&mut key_pool, &path.to_string_lossy());
            ranked.push(SortableHit { score, depth, key_start, key_len, path, is_dir });
        }
        (ranked, key_pool)
    } else {
        let per = count.div_ceil(threads).max(1);
        let parts: Vec<(Vec<SortableHit>, Vec<u8>)> = raw
            .par_chunks_mut(per)
            .map(|chunk| {
                let mut pool = Vec::with_capacity(chunk.len().saturating_mul(64));
                let mut local = Vec::with_capacity(chunk.len());
                for (score, path_slot, is_dir) in chunk.iter_mut() {
                    let (score, is_dir) = (*score, *is_dir);
                    let path = std::mem::take(path_slot);
                    let key_start = pool.len();
                    let (depth, key_len) = append_key(&mut pool, &path.to_string_lossy());
                    local.push(SortableHit { score, depth, key_start, key_len, path, is_dir });
                }
                (local, pool)
            })
            .collect();
        let total: usize = parts.iter().map(|(_, pool)| pool.len()).sum();
        let mut key_pool = Vec::with_capacity(total);
        let mut ranked = Vec::with_capacity(count);
        for (mut local, pool) in parts {
            let base = key_pool.len();
            key_pool.extend_from_slice(&pool);
            for mut hit in local.drain(..) {
                hit.key_start += base;
                ranked.push(hit);
            }
        }
        (ranked, key_pool)
    };
    parallel_sort_ranked(&mut ranked, &key_pool, threads);
    let mut out_hits = Vec::with_capacity(ranked.len().min(max));
    let mut capped = false;
    let mut last_key: Option<(usize, usize)> = None;
    if ranked.len() < 8192 || threads == 1 {
        for hit in ranked {
            if let Some((start, len)) = last_key
                && key_pool[start..start + len] == key_pool[hit.key_start..hit.key_start + hit.key_len]
            {
                continue;
            }
            if out_hits.len() >= max {
                capped = true;
                break;
            }
            let name = hit.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            out_hits.push(SearchHit { path: hit.path, name, is_dir: hit.is_dir, score: hit.score });
            last_key = Some((hit.key_start, hit.key_len));
        }
        return (out_hits, capped);
    }
    // Turning every hit into its name String is per-hit allocation work: split it across workers.
    let per = ranked.len().div_ceil(threads).max(1);
    let pool = &key_pool;
    let parts: Vec<Vec<(usize, usize, SearchHit)>> = ranked
        .par_chunks_mut(per)
        .map(|chunk| {
            let mut local = Vec::with_capacity(chunk.len());
            let mut prev: Option<(usize, usize)> = None;
            for hit in chunk.iter_mut() {
                let key = (hit.key_start, hit.key_len);
                if let Some((start, len)) = prev
                    && pool[start..start + len] == pool[key.0..key.0 + key.1]
                {
                    continue;
                }
                prev = Some(key);
                let path = std::mem::take(&mut hit.path);
                let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                local.push((key.0, key.1, SearchHit { path, name, is_dir: hit.is_dir, score: hit.score }));
            }
            local
        })
        .collect();
    'outer: for chunk in parts {
        for (start, len, hit) in chunk {
            if let Some((last_start, last_len)) = last_key
                && key_pool[last_start..last_start + last_len] == key_pool[start..start + len]
            {
                continue;
            }
            if out_hits.len() >= max {
                capped = true;
                break 'outer;
            }
            out_hits.push(hit);
            last_key = Some((start, len));
        }
    }
    (out_hits, capped)
}

#[cfg(test)]
mod tests {
    use super::{
        SearchRequest, candidate_paths_for_term, direct_path_fallback, everything_expression, path_in_scope, path_is_hidden,
        root_contains, search, select_roots,
    };
    use crate::indexer::State;
    use rf_core::search_query::{FolderScope, QueryPlan, parse};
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
        let plan = QueryPlan::compile(&parse("report"));
        let score = |name: &str| plan.match_name(name).unwrap_or(-1);
        assert!(score("report") > score("report-2026"));
        assert!(score("report-2026") > score("my-report"));
        assert!(score("my-report") > score("other"));
        assert_eq!(QueryPlan::compile(&parse("is:folder")).match_name("anything"), Some(0));
    }

    #[test]
    fn exact_quoted_terms_match_whole_names_only() {
        let plan = QueryPlan::compile(&parse(r#""2024""#));
        assert!(plan.match_name("2024").is_some());
        assert!(plan.match_name("2024_04").is_none());
        assert!(plan.match_name("2024.txt").is_none());
        let phrase = QueryPlan::compile(&parse(r#""yıllık rapor.pdf""#));
        assert!(phrase.match_name("YILLIK RAPOR.PDF").is_some());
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
    fn default_request_leaves_everything_off_and_is_uncapped() {
        let request = SearchRequest::default();
        assert!(!request.use_everything);
        assert_eq!(request.max_results, super::DEFAULT_MAX_RESULTS);
        assert_eq!(request.max_results, 0, "0 means every match");
    }

    #[test]
    fn ranking_large_batches_dedups_and_caps() {
        let mut raw = Vec::new();
        for i in 0..9000 {
            let path = PathBuf::from(format!(r"C:\bulk\dir{}\item-{i:05}.txt", i % 7));
            raw.push(((i % 5) as i32, path, false));
        }
        let target = PathBuf::from(r"C:\bulk\dir0\item-00000.txt");
        raw.push((0, target.clone(), false));
        let (hits, capped) = super::rank_hits(raw.clone(), usize::MAX);
        assert!(!capped);
        assert_eq!(hits.len(), 9000, "the parallel ranking path keeps every distinct path");
        assert_eq!(hits.iter().filter(|hit| hit.path == target).count(), 1);
        assert!(hits.windows(2).all(|pair| pair[0].score >= pair[1].score));
        let (capped_hits, capped) = super::rank_hits(raw, 100);
        assert!(capped);
        assert_eq!(capped_hits.len(), 100);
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

    #[test]
    fn exact_quoted_and_path_searches_run_on_the_rust_index_with_everything_off() {
        let base = std::env::temp_dir().join(format!("rf-search-engine-{}", std::process::id()));
        let root = base.join("root");
        let index_dir = base.join("index");
        let _ = std::fs::remove_dir_all(&base);
        let leaf = format!("rfkepek-{}", std::process::id());
        let target = root.join(&leaf).join("2024");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(root.join("2024"), b"x").unwrap();
        std::fs::write(root.join("2024_04"), b"x").unwrap();
        std::fs::write(root.join("2024.txt"), b"x").unwrap();
        std::fs::write(target.join("rapor.txt"), b"x").unwrap();
        let bulk = root.join("bulk");
        std::fs::create_dir_all(&bulk).unwrap();
        for i in 0..650 {
            std::fs::write(bulk.join(format!("rfbulk-{i:03}.txt")), b"x").unwrap();
        }
        crate::indexer::start(vec![root.clone()], index_dir);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        while crate::indexer::search_roots().iter().any(|(_, state, ..)| *state != State::Ready) && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let cancel = AtomicBool::new(false);
        let exact = SearchRequest { query: parse(r#""2024""#), use_everything: false, ..Default::default() };
        let found = search(&exact, &cancel);
        let mut names: Vec<(String, bool)> = found.hits.iter().map(|h| (h.name.clone(), h.is_dir)).collect();
        names.sort();
        assert_eq!(
            names,
            vec![("2024".to_string(), false), ("2024".to_string(), true)],
            "only exact whole-name entries, file and folder: {:?}",
            found.hits
        );
        assert_eq!(found.ready_roots, 1);
        let path = SearchRequest { query: parse(&format!("{leaf}/2024")), use_everything: false, ..Default::default() };
        let found = search(&path, &cancel);
        let mut names: Vec<String> = found.hits.iter().map(|h| h.name.clone()).collect();
        names.sort();
        assert_eq!(names, vec!["2024", "rapor.txt"]);
        let only_folders = SearchRequest { query: parse(&format!("folder: {leaf}/2024")), use_everything: false, ..Default::default() };
        let found = search(&only_folders, &cancel);
        let names: Vec<String> = found.hits.iter().map(|h| h.name.clone()).collect();
        assert_eq!(names, vec!["2024"], "folder: with a path keeps only the matching folder: {:?}", found.hits);
        let many = SearchRequest { query: parse("rfbulk-"), ..Default::default() };
        let found = search(&many, &cancel);
        assert_eq!(found.hits.len(), 650, "the default request lists every match past the old 200 and 600-name caps");
        assert!(!found.truncated);
        assert!(!found.hits.iter().any(|h| h.name.contains("rapor")));
        crate::indexer::stop();
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Measuring only: `RF_INDEX=c.rfidx cargo test -p rf-win --profile fast --lib benchmark_indexed_search -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn benchmark_indexed_search_against_everything() {
        let path = std::env::var("RF_INDEX").expect("RF_INDEX");
        let ix = crate::nameindex::Index::load(Path::new(&path)).expect("load index");
        println!("index: {} entries ({} live), {} names", ix.len(), ix.live(), ix.distinct_names());
        for q in ["rapor", "a", "zzzzqx", r#""2024""#, "ext:pdf", "folder: kepek/2024", "is:folder report"] {
            let parsed = parse(q);
            let plan = QueryPlan::compile(&parsed);
            let rank = |name: &str| plan.match_name(name);
            let rank_fn: Option<crate::nameindex::NameRank<'_>> = parsed.has_name_filter().then_some(&rank);
            let hints = crate::nameindex::NameHints::from_query(&parsed);
            let cancel = AtomicBool::new(false);
            let mut best = u128::MAX;
            let mut hits = 0;
            for _ in 0..3 {
                let started = std::time::Instant::now();
                let found = ix
                    .search_filtered_with_hints(
                        None,
                        false,
                        parsed.folders_only,
                        parsed.files_only,
                        parsed.has_type_filter(),
                        parsed.terms.is_empty(),
                        200,
                        rank_fn,
                        Some(&hints),
                        &parsed.path_terms,
                        &parsed.excluded_path_terms,
                        &cancel,
                    )
                    .unwrap_or_default();
                best = best.min(started.elapsed().as_micros());
                hits = found.len();
            }
            let expression = everything_expression(&parsed);
            let started = std::time::Instant::now();
            let ev = expression.as_deref().map(|e| crate::everything::search_expression(e, parsed.folders_only, 200));
            let ev_us = started.elapsed().as_micros();
            println!(
                "{q:?}: rust {:.2} ms ({hits} hits) | everything {:.2} ms ({} rows)",
                best as f64 / 1000.0,
                ev_us as f64 / 1000.0,
                ev.map_or(0, |v| v.len())
            );
        }
        println!("-- full unlimited (nameindex + rank_hits) --");
        for q in ["a", "rapor", r#""2024""#, "ext:pdf", "folder: kepek/2024"] {
            let parsed = parse(q);
            let plan = QueryPlan::compile(&parsed);
            let rank = |name: &str| plan.match_name(name);
            let rank_fn: Option<crate::nameindex::NameRank<'_>> = parsed.has_name_filter().then_some(&rank);
            let hints = crate::nameindex::NameHints::from_query(&parsed);
            let cancel = AtomicBool::new(false);
            let started = std::time::Instant::now();
            let raw = ix
                .search_filtered_with_hints(
                    None,
                    false,
                    parsed.folders_only,
                    parsed.files_only,
                    parsed.has_type_filter(),
                    parsed.terms.is_empty(),
                    usize::MAX,
                    rank_fn,
                    Some(&hints),
                    &parsed.path_terms,
                    &parsed.excluded_path_terms,
                    &cancel,
                )
                .unwrap_or_default();
            let scan = started.elapsed();
            let t = std::time::Instant::now();
            let (hits, _) = super::rank_hits(raw, usize::MAX);
            println!("{q:?}: total {:.1} ms ({:.1} scan + {:.1} rank, {} hits)", (scan + t.elapsed()).as_secs_f64() * 1000.0, scan.as_secs_f64() * 1000.0, t.elapsed().as_secs_f64() * 1000.0, hits.len());
        }
    }
}
