//! Folder sizes from the index of Everything (voidtools), when it is running and indexes folder sizes
//! (Everything 1.4: Options › Indexes › "Index folder size"). Asked over Everything 1.4's own IPC (`WM_COPYDATA` to its
//! `EVERYTHING_TASKBAR_NOTIFICATION` window, query `EVERYTHING_IPC_COPYDATA_QUERY2W`), the way the Windhawk mod "Better file sizes
//! in Explorer details" asks for them; Everything 1.5's alpha answers on the same window class with "_(1.5a)" after it.
//!
//! One query lists every folder of a parent with its size (`parent:"<dir>" folder:`), so a listing's folders cost one round trip;
//! a folder the parent's query did not give is asked by itself (`folder:wfn:"<path>"`). Everything's reply is a `WM_COPYDATA`
//! sent to a message-only window of ours, on a thread of its own.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Sender, channel};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::DataExchange::COPYDATASTRUCT;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::WindowsAndMessaging::{
    ChangeWindowMessageFilterEx, CreateWindowExW, DefWindowProcW, DispatchMessageW, FindWindowW, GetMessageW, HWND_MESSAGE, MSG,
    MSGFLT_ALLOW, RegisterClassW, SMTO_ABORTIFHUNG, SMTO_BLOCK, SendMessageTimeoutW, TranslateMessage, WINDOW_EX_STYLE, WM_COPYDATA,
    WNDCLASSW, WS_OVERLAPPED,
};
use windows::core::{PCWSTR, w};

use crate::wide::wide;

const QUERY2W: usize = 18;
const MATCHDIACRITICS: u32 = 0x10;
const MATCHPATH: u32 = 0x04;
const MATCHCASE: u32 = 0x01;
const SORT_NAME_ASCENDING: u32 = 1;
const SORT_PATH_ASCENDING: u32 = 3;
const ITEM_FOLDER: u32 = 0x01;
const ITEM_DRIVE: u32 = 0x02;
const REQUEST_NAME: u32 = 0x01;
const REQUEST_PATH: u32 = 0x02;
const REQUEST_FULL_PATH_AND_NAME: u32 = 0x04;
const REQUEST_EXTENSION: u32 = 0x08;
const REQUEST_SIZE: u32 = 0x10;
const TIMEOUT: Duration = Duration::from_millis(1500);

/// How long a parent folder's answer is reused. A listing asks for its folders' sizes in batches, as they scroll into view (all of
/// them when sorted by size), seconds apart; each batch would otherwise bring the parent's whole list of folders again.
const REUSE_FOR: Duration = Duration::from_secs(10);
const RECENT_MAX: usize = 8;
/// Recent answers: (parent folder in lowercase, when it came, its folders' sizes by lowercase name).
static RECENT: Mutex<Vec<(String, Instant, Arc<HashMap<String, u64>>)>> = Mutex::new(Vec::new());

fn parent_key(parent: &Path) -> String {
    parent.to_string_lossy().trim_end_matches('\\').to_lowercase()
}

/// Forgets Everything's last answer about the folders inside `parent`, so they are asked again (F5).
pub fn forget(parent: &Path) {
    let key = parent_key(parent);
    RECENT.lock().retain(|(p, ..)| *p != key);
}

/// The sizes of the folders inside `parent`, by lowercase name, and whether they are a recent answer reused; a new answer costs
/// one query. `None` when Everything did not answer.
fn sizes_in(parent: &Path) -> Option<(Arc<HashMap<String, u64>>, bool)> {
    let key = parent_key(parent);
    {
        let mut recent = RECENT.lock();
        recent.retain(|(_, at, _)| at.elapsed() < REUSE_FOR);
        if let Some((.., sizes)) = recent.iter().find(|(p, ..)| *p == key) {
            return Some((sizes.clone(), true));
        }
    }
    let search = format!("parent:\"{}\" folder:", parent.to_string_lossy().trim_end_matches('\\'));
    let found = query(&search, REQUEST_NAME | REQUEST_SIZE, false).map_err(|e| log::info!("Everything: {e:#}")).ok()?;
    let sizes: Arc<HashMap<String, u64>> = Arc::new(found.into_iter().filter_map(|f| f.size.map(|s| (f.name.to_lowercase(), s))).collect());
    let mut recent = RECENT.lock();
    recent.retain(|(p, ..)| *p != key);
    if recent.len() >= RECENT_MAX {
        recent.remove(0);
    }
    recent.push((key, Instant::now(), sizes.clone()));
    Some((sizes, false))
}

/// Everything's IPC window, if it is running.
fn everything_window() -> Option<HWND> {
    unsafe {
        FindWindowW(w!("EVERYTHING_TASKBAR_NOTIFICATION_(1.5a)"), PCWSTR::null())
            .ok()
            .filter(|h| !h.is_invalid())
            .or_else(|| FindWindowW(w!("EVERYTHING_TASKBAR_NOTIFICATION"), PCWSTR::null()).ok().filter(|h| !h.is_invalid()))
    }
}

/// Whether Everything is running (its IPC window is there).
pub fn available() -> bool {
    everything_window().is_some()
}

/// The reply awaited now: (its `dwData`, where the reply's bytes go).
static AWAITED: Mutex<Option<(usize, Sender<Vec<u8>>)>> = Mutex::new(None);
/// One query at a time.
static QUERY: Mutex<u32> = Mutex::new(0);

extern "system" fn receiver_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if msg == WM_COPYDATA {
        if lparam.0 == 0 {
            return LRESULT(0);
        }
        let cds = unsafe { &*(lparam.0 as *const COPYDATASTRUCT) };
        let mut awaited = AWAITED.lock();
        if let Some((id, tx)) = awaited.as_ref()
            && *id == cds.dwData
        {
            const MAX_COPYDATA: usize = 64 * 1024 * 1024;
            let len = cds.cbData as usize;
            let bytes = if cds.lpData.is_null() || len == 0 || len > MAX_COPYDATA {
                Vec::new()
            } else {
                unsafe { std::slice::from_raw_parts(cds.lpData as *const u8, len) }.to_vec()
            };
            let _ = tx.send(bytes);
            *awaited = None;
        }
        return LRESULT(1);
    }
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}

/// Our message-only window that receives Everything's replies (made once, on a thread of its own with a message loop).
fn receiver() -> Option<isize> {
    static HWND_: OnceLock<Option<isize>> = OnceLock::new();
    *HWND_.get_or_init(|| {
        let (tx, rx) = channel();
        std::thread::Builder::new()
            .name("rf-everything".into())
            .spawn(move || unsafe {
                let class = w!("rustyfiles_everything_reply");
                let wc = WNDCLASSW {
                    lpfnWndProc: Some(receiver_proc),
                    hInstance: GetModuleHandleW(None).map(Into::into).unwrap_or_default(),
                    lpszClassName: class,
                    ..Default::default()
                };
                RegisterClassW(&wc);
                let hwnd = CreateWindowExW(WINDOW_EX_STYLE(0), class, PCWSTR::null(), WS_OVERLAPPED, 0, 0, 0, 0, Some(HWND_MESSAGE), None, None, None);
                let Ok(hwnd) = hwnd else {
                    let _ = tx.send(None);
                    return;
                };
                // (Everything may run with more rights than we do: let its message in)
                let _ = ChangeWindowMessageFilterEx(hwnd, WM_COPYDATA, MSGFLT_ALLOW, None);
                let _ = tx.send(Some(hwnd.0 as isize));
                let mut msg = MSG::default();
                while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            })
            .ok()?;
        rx.recv().ok().flatten()
    })
}

/// One item found by a query: its name or full path, folder flag, and optional size in bytes.
struct Found {
    name: String,
    dir: bool,
    size: Option<u64>,
}

/// Runs `search` and returns each result's name (as `request` asks: the name, or the full path) and size.
fn query(search: &str, request: u32, match_case: bool) -> anyhow::Result<Vec<Found>> {
    query_with(search, request, MATCHDIACRITICS | if match_case { MATCHCASE } else { 0 }, u32::MAX, SORT_NAME_ASCENDING)
}

fn query_with(search: &str, request: u32, search_flags: u32, max_results: u32, sort_type: u32) -> anyhow::Result<Vec<Found>> {
    let everything = everything_window().ok_or_else(|| anyhow::anyhow!("Everything is not running"))?;
    let reply_to = receiver().ok_or_else(|| anyhow::anyhow!("no window for Everything's reply"))?;
    let mut serial = QUERY.lock();
    *serial = serial.wrapping_add(1).max(1);
    let id = *serial as usize + 0x5246_0000;

    let text = wide(search);
    let header: [u32; 7] = [
        reply_to as u32,                                                        // reply_hwnd
        id as u32,                                                              // reply_copydata_message
        search_flags,                                                           // search_flags
        0,                                                                      // offset
        max_results,                                                            // max_results
        request,                                                                // request_flags
        sort_type,                                                              // sort_type
    ];
    let mut buf: Vec<u8> = Vec::with_capacity(28 + text.len() * 2);
    for v in header {
        buf.extend_from_slice(&v.to_le_bytes());
    }
    for c in &text {
        buf.extend_from_slice(&c.to_le_bytes());
    }
    let cds = COPYDATASTRUCT { dwData: QUERY2W, cbData: buf.len() as u32, lpData: buf.as_mut_ptr().cast() };

    let (tx, rx) = channel();
    *AWAITED.lock() = Some((id, tx));
    let sent = unsafe {
        SendMessageTimeoutW(
            everything,
            WM_COPYDATA,
            WPARAM(reply_to as usize),
            LPARAM(&cds as *const _ as isize),
            SMTO_BLOCK | SMTO_ABORTIFHUNG,
            TIMEOUT.as_millis() as u32,
            None,
        )
    };
    if sent.0 == 0 {
        *AWAITED.lock() = None;
        anyhow::bail!("Everything did not take the query");
    }
    let reply = rx.recv_timeout(TIMEOUT);
    *AWAITED.lock() = None;
    parse(&reply.map_err(|_| anyhow::anyhow!("Everything did not answer"))?)
}

/// Reads an `EVERYTHING_IPC_LIST2` reply: the header (5 DWORDs), the items (flags, offset of their data), and for each item its
/// data in the order of the request's flags (texts: a DWORD length, then that many UTF-16 units and a terminating 0).
fn parse(b: &[u8]) -> anyhow::Result<Vec<Found>> {
    if b.len() < 20 {
        anyhow::bail!("short reply");
    }
    let u32_at = |o: usize| -> anyhow::Result<u32> {
        let end = o.checked_add(4).ok_or_else(|| anyhow::anyhow!("short reply"))?;
        b.get(o..end).map(|s| u32::from_le_bytes(s.try_into().unwrap())).ok_or_else(|| anyhow::anyhow!("short reply"))
    };
    let numitems = u32_at(4)? as usize;
    let max_items = (b.len() - 20) / 8;
    if numitems > max_items {
        anyhow::bail!("short reply");
    }
    let request = u32_at(12)?;
    let mut out = Vec::with_capacity(numitems);
    for i in 0..numitems {
        let item_flags = u32_at(20 + i * 8)?;
        let dir = item_flags & (ITEM_FOLDER | ITEM_DRIVE) != 0;
        let mut p = u32_at(20 + i * 8 + 4)? as usize;
        let mut name = String::new();
        let text = |p: &mut usize| -> anyhow::Result<String> {
            let len = u32_at(*p)? as usize;
            let start = p.checked_add(4).ok_or_else(|| anyhow::anyhow!("short reply"))?;
            let byte_len = len.checked_mul(2).ok_or_else(|| anyhow::anyhow!("short reply"))?;
            let end = start.checked_add(byte_len).ok_or_else(|| anyhow::anyhow!("short reply"))?;
            let next = end.checked_add(2).ok_or_else(|| anyhow::anyhow!("short reply"))?;
            let s = b.get(start..end).ok_or_else(|| anyhow::anyhow!("short reply"))?;
            let units: Vec<u16> = s.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            *p = next;
            Ok(String::from_utf16_lossy(&units))
        };
        if request & REQUEST_NAME != 0 {
            name = text(&mut p)?;
        }
        if request & REQUEST_PATH != 0 {
            text(&mut p)?;
        }
        if request & REQUEST_FULL_PATH_AND_NAME != 0 {
            name = text(&mut p)?;
        }
        if request & REQUEST_EXTENSION != 0 {
            text(&mut p)?;
        }
        let size = if request & REQUEST_SIZE != 0 {
            let s = b.get(p..p + 8).ok_or_else(|| anyhow::anyhow!("short reply"))?;
            let v = i64::from_le_bytes(s.try_into().unwrap());
            // (-1: Everything does not know this folder's size)
            (v >= 0).then_some(v as u64)
        } else {
            None
        };
        out.push(Found { name, dir, size });
    }
    Ok(out)
}

/// The sizes Everything knows of `dirs`, in bytes (the sum of the files' sizes, as rustyfiles counts them). A folder Everything
/// does not index or has no size for is left out. Blocks for a few milliseconds per parent folder: call off the UI thread.
pub fn folder_sizes(dirs: &[PathBuf]) -> HashMap<PathBuf, u64> {
    let t0 = std::time::Instant::now();
    let mut out = HashMap::new();
    if !available() {
        return out;
    }
    // one query per parent folder: all its sub-folders at once
    let mut by_parent: HashMap<&Path, Vec<&PathBuf>> = HashMap::new();
    for d in dirs {
        if let Some(parent) = d.parent() {
            by_parent.entry(parent).or_default().push(d);
        }
    }
    let (mut queries, mut reused) = (0, 0);
    for (parent, wanted) in by_parent {
        let sizes = match sizes_in(parent) {
            Some((sizes, true)) => {
                reused += 1;
                sizes
            }
            Some((sizes, false)) => {
                queries += 1;
                sizes
            }
            None => {
                queries += 1;
                Arc::default()
            }
        };
        for d in wanted {
            let name = d.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
            if let Some(&s) = sizes.get(&name) {
                out.insert(d.clone(), s);
                continue;
            }
            // not in the parent's answer (a drive's root, say): the folder by itself
            queries += 1;
            if let Ok(found) = query(&format!("folder:wfn:\"{}\"", d.to_string_lossy()), REQUEST_SIZE, true)
                && let Some(s) = found.first().and_then(|f| f.size)
            {
                out.insert(d.clone(), s);
            }
        }
    }
    log::debug!(
        "Everything: {} of {} folder sizes in {} ms ({queries} queries, {reused} answers reused)",
        out.len(),
        dirs.len(),
        t0.elapsed().as_millis()
    );
    out
}

/// Builds an Everything search expression and flags for `pattern` (pure).
/// For multi-word queries (`"ai rustyfiles"`), earlier words match anywhere in the path (`path:ai`)
/// while the last word matches the item's own name (`rustyfiles`), avoiding descendant floods like `.git\objects\*`.
fn build_search_expr(pattern: &str, dirs_only: bool) -> (String, u32) {
    let trimmed = pattern.trim();
    let has_path_sep = trimmed.contains(['\\', '/']);
    let has_operator = trimmed.contains([':', '"', '|', '!']);
    let mut parts: Vec<String> = Vec::new();
    if dirs_only {
        parts.push("folder:".to_string());
    }
    if has_path_sep || has_operator {
        parts.push(trimmed.to_string());
        return (parts.join(" "), MATCHDIACRITICS | if has_path_sep { MATCHPATH } else { 0 });
    }
    let words: Vec<&str> = trimmed.split_whitespace().collect();
    if words.len() >= 2 {
        let (parents, leaf) = words.split_at(words.len() - 1);
        for w in parents {
            parts.push(format!("path:{w}"));
        }
        parts.push(leaf[0].to_string());
        (parts.join(" "), MATCHDIACRITICS)
    } else {
        parts.push(trimmed.to_string());
        (parts.join(" "), MATCHDIACRITICS)
    }
}

/// Searches Everything for files and folders matching `pattern` (blocking: call off the UI thread).
/// Multi-word queries match earlier words against the parent path and the last word against the name,
/// falling back to full-path matching if the reverse order yields no hits.
pub fn search(pattern: &str, dirs_only: bool, max: usize) -> Vec<(PathBuf, bool)> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() || max == 0 || !available() {
        return Vec::new();
    }
    let cap = max.min(500) as u32;
    let (expr, flags) = build_search_expr(trimmed, dirs_only);
    let mut out = match query_with(&expr, REQUEST_FULL_PATH_AND_NAME, flags, cap, SORT_PATH_ASCENDING) {
        Ok(found) => found.into_iter().filter(|f| !f.name.is_empty()).map(|f| (PathBuf::from(f.name), f.dir)).collect::<Vec<_>>(),
        Err(e) => {
            log::debug!("Everything search: {e:#}");
            Vec::new()
        }
    };
    // If multi-word `path:w1 last` found nothing (e.g. user typed leaf first, parent second), retry with MATCHPATH.
    if out.is_empty() && trimmed.contains(char::is_whitespace) && !trimmed.contains([':', '"', '|', '!']) {
        let fallback = if dirs_only { format!("folder: {trimmed}") } else { trimmed.to_string() };
        if let Ok(found) = query_with(&fallback, REQUEST_FULL_PATH_AND_NAME, MATCHDIACRITICS | MATCHPATH, cap, SORT_PATH_ASCENDING) {
            out = found.into_iter().filter(|f| !f.name.is_empty()).map(|f| (PathBuf::from(f.name), f.dir)).collect();
        }
    }
    out
}

/// Searches Everything with an expression already written in Everything's own syntax (for example
/// `path:"kepek\2024" "2024"` or `wfn:"2024"`). Used by the search engine to supplement the built-in name index with
/// drives and folders the index leaves out. Blocking: call off the UI thread.
pub fn search_expression(expression: &str, dirs_only: bool, max: usize) -> Vec<(PathBuf, bool)> {
    let expression = expression.trim();
    if expression.is_empty() || max == 0 || !available() {
        return Vec::new();
    }
    let expr = if dirs_only { format!("folder: {expression}") } else { expression.to_string() };
    let cap = max.min(u32::MAX as usize) as u32;
    match query_with(&expr, REQUEST_FULL_PATH_AND_NAME, MATCHDIACRITICS, cap, SORT_PATH_ASCENDING) {
        Ok(found) => found.into_iter().filter(|f| !f.name.is_empty()).map(|f| (PathBuf::from(f.name), f.dir)).collect(),
        Err(e) => {
            log::debug!("Everything expression search: {e:#}");
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rejects_oversized_numitems_without_oom() {
        let mut buf = vec![0u8; 20];
        buf[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse(&buf).is_err());
    }

    #[test]
    fn parse_rejects_overflowing_text_len() {
        let mut buf = vec![0u8; 32];
        buf[4..8].copy_from_slice(&1u32.to_le_bytes());
        buf[12..16].copy_from_slice(&REQUEST_NAME.to_le_bytes());
        buf[24..28].copy_from_slice(&28u32.to_le_bytes());
        buf[28..32].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(parse(&buf).is_err());
    }

    #[test]
    fn parse_valid_reply() {
        let mut buf = vec![0u8; 28];
        buf[4..8].copy_from_slice(&1u32.to_le_bytes());
        buf[12..16].copy_from_slice(&(REQUEST_NAME | REQUEST_SIZE).to_le_bytes());
        buf[20..24].copy_from_slice(&ITEM_FOLDER.to_le_bytes());
        let data_off = buf.len() as u32;
        buf[24..28].copy_from_slice(&data_off.to_le_bytes());
        // text: len=2 ("hi"), UTF-16LE + NUL
        buf.extend_from_slice(&2u32.to_le_bytes());
        buf.extend_from_slice(&(b'h' as u16).to_le_bytes());
        buf.extend_from_slice(&(b'i' as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        // size: 42
        buf.extend_from_slice(&42i64.to_le_bytes());

        let found = parse(&buf).unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].name, "hi");
        assert!(found[0].dir);
        assert_eq!(found[0].size, Some(42));
    }

    #[test]
    fn build_search_expr_scopes_parent_words_to_path_and_last_word_to_name() {
        assert_eq!(build_search_expr("ai rustyfiles", false), ("path:ai rustyfiles".into(), MATCHDIACRITICS));
        assert_eq!(build_search_expr("ai rustyfiles", true), ("folder: path:ai rustyfiles".into(), MATCHDIACRITICS));
        assert_eq!(build_search_expr("rustyfiles", false), ("rustyfiles".into(), MATCHDIACRITICS));
        assert_eq!(build_search_expr(r"ai\rustyfiles", false), (r"ai\rustyfiles".into(), MATCHDIACRITICS | MATCHPATH));
    }
}
