//! rustyfiles' helper for the jobs that need administrator rights.
//!
//! WHY ONE HELPER BEHIND ONE SWITCH: some features need administrator rights (reading a drive's file table for fast scans, the
//! Open/Save window in elevated programs, the shortcuts shared by all users...). The user decided on one switch in Settings, off by
//! default: off, rustyfiles never asks for administrator rights; on, Windows asks once and every such feature works from then on
//! (design: notes/design/2026-12-05-yonetici-anahtari.md).
//!
//! HOW "ONCE" STAYS SAFE: "once" means a scheduled task that runs this helper with the highest rights whenever the app asks, without
//! asking again. rustyfiles itself lies in the user's own folder (`%LOCALAPPDATA%\rustyfiles`), where every program of the user can
//! write: a task that ran a file from there would let any of them become administrator by replacing that file. So
//! 1. the switch's one prompt copies this helper into Program Files, where only administrators write, and the task runs that copy only;
//! 2. the helper does named, narrow jobs only, each checked here ([`Request::parse`]), never a command line or a path of the caller's
//!    choosing outside what the job allows;
//! 3. the app talks to it through a pipe only the user (and the system) may open, and checks that the other end is the Program Files
//!    copy before it believes an answer.
//!
//! This file is the pure part (names, the task's definition, the requests), tested; `win` is the part that talks to Windows.

pub mod wire;

#[cfg(windows)]
pub mod win;

/// The NTFS file table reader of rf-win, compiled in here from its file (not as a dependency on rf-win: that would bring its
/// pictures, fonts and archives into a program that runs with administrator rights). Only std and rayon.
#[cfg(windows)]
#[path = "../../rf-win/src/mft.rs"]
pub mod mft;

/// The helper's own version: a different one in the app than in Program Files means the copy there is old, and Windows has to be
/// asked once more to replace it. Raised only when the helper itself changes (not with every release of the app).
/// 3: the `shortcut` request (#384).
/// 4: shortcut changes are confirmed, the file table holds back what the caller may not list.
/// 5: who may list a folder is read from the folder itself (its descriptor through its file id), not from the volume's $Secure.
/// 6: the `deleteshared` request (items of the Public Desktop, after the helper's own question).
/// 7: the `usbstop` and `usbresume` requests (force-stopping an in-use USB drive and bringing it back, #3065).
/// 8: the file table stream reports reading progress and is flushed before the pipe closes, so a slow disk shows movement and
///    the app reads every link.
pub const HELPER_VERSION: u32 = 8;

/// The helper's file name, beside `rustyfiles.exe` in the app's folder and in Program Files.
pub const EXE_NAME: &str = "rustyfiles-elevated.exe";

/// The folder in Program Files that holds the copy the task runs.
pub const INSTALL_DIR_NAME: &str = "rustyfiles-helper";

/// How long the helper waits for the next request before it exits (it is started again by the next request).
pub const IDLE_EXIT_MS: u64 = 60_000;

/// Exit codes of `install` and `uninstall`, read by the app after Windows' prompt.
pub mod exit {
    pub const OK: u32 = 0;
    pub const BAD_ARGS: u32 = 2;
    pub const NOT_ELEVATED: u32 = 3;
    pub const FAILED: u32 = 4;
}

/// The scheduled task's name: one per user (another user of the machine turns the switch on for themselves).
pub fn task_name(sid: &str) -> String {
    format!("rustyfiles helper {sid}")
}

/// The pipe the helper listens on, one per user.
pub fn pipe_name(sid: &str) -> String {
    format!(r"\\.\pipe\rustyfiles-elevated-{sid}")
}

/// A user's security identifier as Windows writes it (`S-1-5-21-…`): only these characters may go into the task's definition, its
/// access rules and the pipe's name.
pub fn valid_sid(s: &str) -> bool {
    let mut parts = s.split('-');
    parts.next() == Some("S")
        && s.len() <= 184
        && s.split('-').count() >= 3
        && parts.all(|p| !p.is_empty() && p.len() <= 20 && p.bytes().all(|b| b.is_ascii_digit()))
}

fn xml_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&apos;"),
            c => o.push(c),
        }
    }
    o
}

/// The scheduled task: runs `exe serve` as the user `sid` with the highest rights the account has, only when started (no trigger),
/// never on battery rules or idle rules, at most one at a time, for an hour at most.
pub fn task_xml(sid: &str, exe: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>rustyfiles: does the jobs that need administrator rights when the app asks for one (Settings, Advanced). Turning the switch off there removes this task.</Description>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>{sid}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <ExecutionTimeLimit>PT1H</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe}</Command>
      <Arguments>serve</Arguments>
    </Exec>
  </Actions>
</Task>
"#,
        sid = xml_escape(sid),
        exe = xml_escape(exe),
    )
}

/// Who may do what with the task: administrators and the system everything, the user only read and run it (not change what it runs).
pub fn task_sddl(sid: &str) -> String {
    format!("D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;GRGX;;;{sid})")
}

/// Who may open the pipe: the system and the user, nobody else; the low label lets the user's normal (medium) processes write to a
/// pipe made by an elevated one.
pub fn pipe_sddl(sid: &str) -> String {
    format!("D:P(A;;GA;;;SY)(A;;GA;;;{sid})S:(ML;;NW;;;ME)")
}

/// Editable `.lnk` properties sent over the helper pipe (mirrors `rf_win::shortcut::Details`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShortcutDetails {
    pub target: String,
    pub args: String,
    pub working_dir: String,
    pub comment: String,
    pub show: i32,
    pub hotkey: u16,
    pub icon: String,
    pub icon_index: i32,
    pub run_as_admin: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortcutSave {
    pub path: String,
    pub details: ShortcutDetails,
}

/// A job the app may ask for. One line of text each; the answer is one line too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// The helper's version and whether it really has administrator rights (an account that is not an administrator gets the task
    /// all the same, with its normal rights: the app says so instead of failing later).
    Version,
    /// Read the file table of a fixed local NTFS volume and send back its names, sizes and folders ([`wire`]). Only a drive letter
    /// goes in: no path, no flag. The helper checks the volume itself.
    Mft(char),
    /// Save an existing `.lnk` under the common Start Menu or Desktop folders.
    Shortcut(ShortcutSave),
    /// Delete items that lie directly in the Public Desktop (the desktop every account shares, where installers put their shortcuts),
    /// after the helper's own question: any program of the user can reach the helper, so the user's yes is asked for by the helper
    /// itself, never taken from the caller. At most [`DELETE_SHARED_MAX`] paths.
    DeleteShared(Vec<String>),
    /// Force-stop the USB device behind drive `letter` (its disk's parent device node, disabled through the device manager).
    UsbStop(char),
    /// Enable again the USB device node with this device instance id (`USB\...`), as returned by [`Request::UsbStop`].
    UsbResume(String),
}

/// The most items one `deleteshared` request may name.
pub const DELETE_SHARED_MAX: usize = 256;

/// The longest USB device instance id a `usbresume` request may carry.
pub const USB_ID_MAX: usize = 512;

/// Whether `s` is a USB device instance id the helper may enable: printable ASCII without spaces or control characters, at most
/// [`USB_ID_MAX`] bytes, and starting with `USB\` (compared without case, as Windows' ids are upper case in practice).
pub fn valid_usb_id(s: &str) -> bool {
    (4..=USB_ID_MAX).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_graphic())
        && s[..4].eq_ignore_ascii_case("usb\\")
}

/// Whether `path` is an item directly inside `dir`: one name below it, not `dir` itself, no `..` or `.` anywhere. Pure (the helper
/// passes the canonical Public Desktop and checks the item's folder on the disk too).
pub fn is_direct_child_of(path: &std::path::Path, dir: &std::path::Path) -> bool {
    if path.components().any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::CurDir)) {
        return false;
    }
    let (p, d) = (norm_win_path(path), norm_win_path(dir));
    if d.is_empty() || p.len() <= d.len() + 1 || !p.starts_with(&d) || p.as_bytes()[d.len()] != b'\\' {
        return false;
    }
    !p[d.len() + 1..].contains('\\')
}

fn hex_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for &b in s.as_bytes() {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex_decode(h: &str) -> Option<String> {
    if !h.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(h.len() / 2);
    for pair in h.as_bytes().chunks_exact(2) {
        let s = std::str::from_utf8(pair).ok()?;
        let b = u8::from_str_radix(s, 16).ok()?;
        if b == 0 {
            return None;
        }
        bytes.push(b);
    }
    String::from_utf8(bytes).ok()
}

pub(crate) fn norm_win_path(p: &std::path::Path) -> String {
    let s = p.to_string_lossy().replace('/', "\\");
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    stripped.trim_end_matches('\\').to_ascii_lowercase()
}

/// Whether `path` is a `.lnk` strictly inside one of `allowed_roots` (pure path check; the helper
/// passes canonicalized common Start Menu / Desktop directories).
pub fn is_allowed_shortcut_path(path: &std::path::Path, allowed_roots: &[std::path::PathBuf]) -> bool {
    if !path.extension().is_some_and(|e| e.eq_ignore_ascii_case("lnk")) {
        return false;
    }
    if path.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
        return false;
    }
    let p = norm_win_path(path);
    allowed_roots.iter().any(|root| {
        let r = norm_win_path(root);
        !r.is_empty() && p.len() > r.len() && p.starts_with(&r) && p.as_bytes()[r.len()] == b'\\'
    })
}

impl Request {
    /// Reads a request line. Anything not known exactly is refused: the helper never guesses what a caller meant.
    pub fn parse(line: &str) -> Option<Request> {
        let line = line.trim_end_matches(['\r', '\n']);
        if line == "version" {
            return Some(Request::Version);
        }
        if let Some(rest) = line.strip_prefix("usbstop ") {
            let mut c = rest.chars();
            return match (c.next(), c.next()) {
                (Some(l), None) if l.is_ascii_uppercase() => Some(Request::UsbStop(l)),
                _ => None,
            };
        }
        if let Some(rest) = line.strip_prefix("usbresume ") {
            return valid_usb_id(rest).then(|| Request::UsbResume(rest.to_string()));
        }
        if let Some(rest) = line.strip_prefix("deleteshared\t") {
            let paths: Option<Vec<String>> = rest.split('\t').map(hex_decode).collect();
            let paths = paths?;
            if paths.is_empty() || paths.len() > DELETE_SHARED_MAX || paths.iter().any(|p| p.is_empty()) {
                return None;
            }
            return Some(Request::DeleteShared(paths));
        }
        if let Some(rest) = line.strip_prefix("shortcut\t") {
            let parts: Vec<&str> = rest.split('\t').collect();
            if parts.len() != 10 {
                return None;
            }
            let path = hex_decode(parts[0])?;
            if path.is_empty() || !std::path::Path::new(&path).extension().is_some_and(|e| e.eq_ignore_ascii_case("lnk")) {
                return None;
            }
            let details = ShortcutDetails {
                target: hex_decode(parts[1])?,
                args: hex_decode(parts[2])?,
                working_dir: hex_decode(parts[3])?,
                comment: hex_decode(parts[4])?,
                show: parts[5].parse().ok()?,
                hotkey: parts[6].parse().ok()?,
                icon: hex_decode(parts[7])?,
                icon_index: parts[8].parse().ok()?,
                run_as_admin: match parts[9] {
                    "1" => true,
                    "0" => false,
                    _ => return None,
                },
            };
            return Some(Request::Shortcut(ShortcutSave { path, details }));
        }
        // `mft ` and exactly one capital ASCII letter, nothing after it (not `c:`, not `C:\`, not a second letter, not a space)
        let letter = line.strip_prefix("mft ")?;
        let mut c = letter.chars();
        match (c.next(), c.next()) {
            (Some(l), None) if l.is_ascii_uppercase() => Some(Request::Mft(l)),
            _ => None,
        }
    }

    pub fn line(&self) -> String {
        match self {
            Request::Version => "version".to_string(),
            Request::Mft(l) => format!("mft {l}"),
            Request::UsbStop(l) => format!("usbstop {l}"),
            Request::UsbResume(id) => format!("usbresume {id}"),
            Request::DeleteShared(paths) => format!("deleteshared\t{}", paths.iter().map(|p| hex_encode(p)).collect::<Vec<_>>().join("\t")),
            Request::Shortcut(s) => format!(
                "shortcut\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                hex_encode(&s.path),
                hex_encode(&s.details.target),
                hex_encode(&s.details.args),
                hex_encode(&s.details.working_dir),
                hex_encode(&s.details.comment),
                s.details.show,
                s.details.hotkey,
                hex_encode(&s.details.icon),
                s.details.icon_index,
                if s.details.run_as_admin { 1 } else { 0 },
            ),
        }
    }
}

/// The answer to `version`: `"<version> elevated"` or `"<version> limited"`.
pub fn version_answer(elevated: bool) -> String {
    format!("{HELPER_VERSION} {}", if elevated { "elevated" } else { "limited" })
}

/// Reads [`version_answer`]: (version, elevated).
pub fn parse_version_answer(s: &str) -> Option<(u32, bool)> {
    let mut it = s.split_whitespace();
    let v = it.next()?.parse().ok()?;
    let e = match it.next()? {
        "elevated" => true,
        "limited" => false,
        _ => return None,
    };
    it.next().is_none().then_some((v, e))
}

/// Sends a volume's table as a [`wire`] stream: every name of every entry that is in use, leaving out what Disk usage never counts
/// (the volume's own system files, the root's own entry, reparse points: links and junctions are neither followed nor counted,
/// like the walk). `Err` when the other end is gone: the caller stops.
#[cfg(windows)]
/// Which folders' contents may go to the caller: a folder whose own security descriptor lets the caller list it (`listable`, by its
/// `$Secure` id) and whose every folder above it does too, up to the root. Indexed by record number.
///
/// WHY (reported privately): the helper reads the raw file table with administrator rights, and any program of the user may ask it
/// (the pipe is the user's). Sent whole, the table told such a program the names in folders the user cannot open: other users'
/// profiles, folders only administrators list. What a plain walk as the user sees is what goes out: a folder the user cannot list
/// keeps its name in its parent, and nothing below it is sent. A folder without a known descriptor counts as not listable.
pub fn listable_folders(t: &mft::Table, listable: &mut dyn FnMut(u32) -> bool) -> Vec<bool> {
    const ROOT: u32 = 5;
    let n = t.entries.len();
    let mut security = vec![0u32; n];
    for &(record, id) in &t.dir_security {
        if let Some(s) = security.get_mut(record as usize) {
            *s = id;
        }
    }
    // a folder's parent, by its (first) name
    let mut parent = vec![u32::MAX; n];
    for l in &t.links {
        if t.entries.get(l.record as usize).is_some_and(|e| e.dir()) && parent[l.record as usize] == u32::MAX {
            parent[l.record as usize] = l.parent;
        }
    }
    let mut own: std::collections::HashMap<u32, bool> = std::collections::HashMap::new();
    let mut own_ok = |record: u32| -> bool {
        let id = security[record as usize];
        id != 0 && *own.entry(id).or_insert_with(|| listable(id))
    };
    // 0 not yet known, 1 yes, 2 no
    let mut state = vec![0u8; n];
    let mut chain = Vec::new();
    for start in 0..n as u32 {
        if !t.entries[start as usize].dir() || state[start as usize] != 0 {
            continue;
        }
        // up to a folder already known (or the root, or a broken chain), then back down
        chain.clear();
        let mut at = start;
        let verdict = loop {
            if state[at as usize] != 0 {
                break state[at as usize] == 1;
            }
            if chain.len() > 4096 || chain.contains(&at) {
                break false;
            }
            chain.push(at);
            if at == ROOT {
                break true;
            }
            let p = parent[at as usize];
            if p as usize >= n {
                break false;
            }
            at = p;
        };
        let mut ok = verdict;
        for &d in chain.iter().rev() {
            ok = ok && own_ok(d);
            state[d as usize] = if ok { 1 } else { 2 };
        }
    }
    state.iter().map(|&s| s == 1).collect()
}

pub fn send_table<W: std::io::Write>(t: &mft::Table, letter: char, shown: &[bool], out: W) -> std::io::Result<()> {
    let mut w = wire::Writer::new(out);
    w.begin(letter, u32::try_from(t.entries.len()).unwrap_or(u32::MAX))?;
    send_links(&mut w, t, shown)?;
    w.end()
}

/// Sends the links of `t` on a writer whose stream is already open (and whose progress frames may have gone out).
pub fn send_links<W: std::io::Write>(w: &mut wire::Writer<W>, t: &mft::Table, shown: &[bool]) -> std::io::Result<()> {
    /// FILE_ATTRIBUTE_REPARSE_POINT
    const REPARSE: u32 = 0x400;
    /// Records below this are NTFS's own files ($MFT, $LogFile, $Bitmap...) and the root folder (5).
    const FIRST_USER_RECORD: u32 = 24;
    for l in &t.links {
        let Some(e) = t.entries.get(l.record as usize) else { continue };
        if !e.used() || l.record < FIRST_USER_RECORD || e.attrs & REPARSE != 0 || !shown.get(l.parent as usize).copied().unwrap_or(false) {
            continue;
        }
        w.link(&wire::WireLink { record: l.record, parent: l.parent, dir: e.dir(), size: if e.dir() { 0 } else { e.size }, name: t.name(l) })?;
    }
    Ok(())
}

/// What the helper's command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Copy this program into Program Files and register the task for `sid` (run through Windows' prompt).
    Install { sid: String },
    /// Remove the task of `sid` and the Program Files copy (run through Windows' prompt).
    Uninstall { sid: String },
    /// Listen for the app's requests (what the task runs).
    Serve,
}

pub fn parse_args(args: &[String]) -> Option<Command> {
    match args {
        [c] if c == "serve" => Some(Command::Serve),
        [c, flag, sid] if flag == "--user" && valid_sid(sid) => match c.as_str() {
            "install" => Some(Command::Install { sid: sid.clone() }),
            "uninstall" => Some(Command::Uninstall { sid: sid.clone() }),
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SID: &str = "S-1-5-21-3623811015-3361044348-30300820-1013";

    #[test]
    fn usb_stop_and_resume_requests_roundtrip_and_reject_bad_inputs() {
        assert_eq!(Request::parse("usbstop E"), Some(Request::UsbStop('E')));
        assert_eq!(Request::parse("usbstop Z\r\n"), Some(Request::UsbStop('Z')));
        for l in 'A'..='Z' {
            let r = Request::UsbStop(l);
            assert_eq!(Request::parse(&r.line()), Some(r));
        }
        for bad in [
            "usbstop", "usbstop ", "usbstop e", "usbstop 1", "usbstop E:", "usbstop EE", "usbstop  E", "usbstop E ",
            "usbstop\tE", "USBSTOP E", "usbstop E\0", "usbstop E\nusbstop D", " usbstop E", "usbstop Ç",
        ] {
            assert_eq!(Request::parse(bad), None, "{bad:?}");
        }
        let id = r"USB\VID_1234&PID_5678\SERIAL123";
        let r = Request::UsbResume(id.to_string());
        assert_eq!(r.line(), format!("usbresume {id}"));
        assert_eq!(Request::parse(&r.line()), Some(r.clone()));
        // the USB prefix is compared without case and the id is kept as sent
        let lower = r"usb\vid_1234\1";
        assert_eq!(Request::parse(&format!("usbresume {lower}")), Some(Request::UsbResume(lower.to_string())));
        let long = format!(r"USB\{}\", "A".repeat(USB_ID_MAX));
        assert_eq!(Request::parse(&format!("usbresume {long}")), None, "too long");
        for bad in [
            "usbresume",
            "usbresume ",
            r"usbresume PCI\VEN_1234\1",
            r"usbresume USBX\VID_1",
            r"usbresume USB",
            r"usbresume USB\VID 1",
            "usbresume USB\\VID\t1",
            r"usbresume USB\VID\1 ",
            "usbresume USB\\VID\\1\nversion",
            "usbresume USB\\VID\\Ç",
            "USBRESUME USB\\VID\\1",
            " usbresume USB\\VID\\1",
        ] {
            assert_eq!(Request::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_helper_version_was_raised_for_the_file_table_stream() {
        assert_eq!(HELPER_VERSION, 8);
    }

    #[test]
    fn only_a_real_sid_goes_into_the_task_and_the_pipe() {
        assert!(valid_sid(SID));
        assert!(valid_sid("S-1-5-18"));
        for bad in ["", "S-1", "S-1-5-21-x", "S-1-5-21-1)(A;;FA;;;WD", "S-1-5--1", "s-1-5-18", "S-1-5-18 ", r"S-1-5-18\..\x"] {
            assert!(!valid_sid(bad), "{bad:?}");
        }
    }

    #[test]
    fn the_task_runs_the_program_files_copy_with_serve_for_that_user_only() {
        let x = task_xml(SID, r"C:\Program Files\rustyfiles-helper\rustyfiles-elevated.exe");
        assert!(x.contains(&format!("<UserId>{SID}</UserId>")));
        assert!(x.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(x.contains(r"<Command>C:\Program Files\rustyfiles-helper\rustyfiles-elevated.exe</Command>"));
        assert!(x.contains("<Arguments>serve</Arguments>"));
        assert!(!x.contains("<Triggers>"), "only started by the app");
        // a path can't break out of the XML
        assert!(task_xml(SID, r#"C:\a"<b>&c"#).contains(r"C:\a&quot;&lt;b&gt;&amp;c"));
    }

    #[test]
    fn the_user_may_run_the_task_and_open_the_pipe_but_not_change_the_task() {
        let t = task_sddl(SID);
        assert!(t.starts_with("D:P"), "protected: no inherited rules");
        assert!(t.contains(&format!("(A;;GRGX;;;{SID})")));
        assert!(!t.contains(&format!("(A;;FA;;;{SID})")));
        let p = pipe_sddl(SID);
        assert!(p.contains(&format!("(A;;GA;;;{SID})")) && p.contains("(A;;GA;;;SY)"));
        assert!(!p.contains(";;;WD)") && !p.contains(";;;AU)"), "nobody else");
    }

    #[test]
    fn a_request_is_taken_only_when_known_exactly() {
        assert_eq!(Request::parse("version"), Some(Request::Version));
        assert_eq!(Request::parse("version\r\n"), Some(Request::Version));
        for bad in ["", "Version", "version x", " version", "run cmd.exe", "version\0"] {
            assert_eq!(Request::parse(bad), None, "{bad:?}");
        }
        assert_eq!(Request::parse(&Request::Version.line()), Some(Request::Version));
    }

    #[test]
    fn the_file_table_request_takes_one_capital_drive_letter_and_nothing_else() {
        assert_eq!(Request::parse("mft C"), Some(Request::Mft('C')));
        assert_eq!(Request::parse("mft Z\r\n"), Some(Request::Mft('Z')));
        for l in 'A'..='Z' {
            let r = Request::Mft(l);
            assert_eq!(Request::parse(&r.line()), Some(r));
        }
        for bad in [
            "mft", "mft ", "mft c", "mft 1", "mft C:", r"mft C:\", "mft CD", "mft  C", "mft C ", " mft C", "mft\tC", "MFT C", "mft C\0",
            "mft C\nmft D", "mft C\r\nversion", r"mft \\.\C:", "mft ..", r"mft C\..\x", "mft C;calc", "mft C && calc", "mft Ç", "mft Ｃ",
            "mft \u{202e}C", "mft *", "mft %", "mft C\u{301}",
        ] {
            assert_eq!(Request::parse(bad), None, "{bad:?}");
        }
    }

    /// A file table made by hand (the records of rf-win's mft tests): a folder, a file in it, a hard-linked file, a junction, a
    /// system file and a record that is not in use.
    #[cfg(windows)]
    fn small_table() -> crate::mft::Table {
        use crate::mft::tests::{file_name_attr, make_record, non_resident_data, resident, std_info};
        use crate::mft::{Table, fixup, parse_record};
        let rec = |number: u64, flags: u16, base: u64, attrs: &[(u32, Vec<u8>)]| {
            let mut r = make_record(flags, base, attrs);
            assert!(fixup(&mut r, 512));
            parse_record(&r, number)
        };
        let mut t = Table::default();
        let mut add = |r: Option<crate::mft::Record>| {
            if let Some(r) = r {
                t.add(r)
            }
        };
        // root (5) with its own entry "." in itself, as NTFS has it
        add(rec(5, 3, 0, &[(0x10, std_info(0, 0, 0x10)), (0x30, file_name_attr(5, ".", 1))]));
        // $MFT (0) in the root
        add(rec(0, 1, 0, &[(0x10, std_info(0, 0, 0x6)), (0x30, file_name_attr(5, "$MFT", 3)), (0x80, non_resident_data(1 << 20, 0, &[]))]));
        // 30: folder Docs; 31: Docs\a.txt (300 bytes); 32: Docs\b.bin (5 GB) and also Docs\b-link.bin
        add(rec(30, 3, 0, &[(0x10, std_info(0, 0, 0x10)), (0x30, file_name_attr(5, "Docs", 1))]));
        add(rec(31, 1, 0, &[(0x10, std_info(0, 0, 0x20)), (0x30, file_name_attr(30, "a.txt", 1)), (0x80, resident(&[1u8; 300], 0))]));
        add(rec(
            32,
            1,
            0,
            &[
                (0x10, std_info(0, 0, 0x20)),
                (0x30, file_name_attr(30, "b.bin", 1)),
                (0x30, file_name_attr(30, "b-link.bin", 1)),
                (0x80, non_resident_data(5_000_000_000, 0, &[])),
            ],
        ));
        // 33: a junction (reparse point) in the root; 34: a record not in use
        add(rec(33, 3, 0, &[(0x10, std_info(0, 0, 0x410)), (0x30, file_name_attr(5, "Link", 1))]));
        add(rec(34, 0, 0, &[(0x10, std_info(0, 0, 0x20)), (0x30, file_name_attr(5, "gone.txt", 1))]));
        t
    }

    #[cfg(windows)]
    #[test]
    fn a_folder_the_caller_cannot_list_keeps_its_name_and_sends_nothing_below_it() {
        let mut t = small_table();
        // the root may be listed, Docs (record 30) may not
        t.dir_security = vec![(5, 100), (30, 200)];
        let mut asked = Vec::new();
        let shown = listable_folders(&t, &mut |id| {
            asked.push(id);
            id == 100
        });
        assert!(shown[5] && !shown[30]);
        assert_eq!(asked.iter().filter(|&&i| i == 100).count(), 1, "each descriptor is checked once");
        let mut bytes = Vec::new();
        send_table(&t, 'D', &shown, &mut bytes).unwrap();
        let mut names = Vec::new();
        wire::read_stream(&mut &bytes[..], |k| names.push(k.name.to_string()), |_| {}).unwrap();
        assert!(names.contains(&"Docs".to_string()), "the folder's own name is in its listable parent");
        assert!(!names.contains(&"a.txt".to_string()), "nothing inside it goes out");
        // a folder below the root whose descriptor is unknown counts as not listable, and so does everything under it
        t.dir_security = vec![(5, 100)];
        let shown = listable_folders(&t, &mut |id| id == 100);
        assert!(shown[5] && !shown[30]);
        // no descriptor for the root: nothing at all
        t.dir_security = vec![];
        assert!(listable_folders(&t, &mut |_| true).iter().all(|s| !s));
    }

    #[test]
    fn the_table_goes_out_as_the_names_disk_usage_counts() {
        let t = small_table();
        let mut bytes = Vec::new();
        send_table(&t, 'D', &vec![true; t.entries.len()], &mut bytes).unwrap();
        let mut got = Vec::new();
        let (v, n) = wire::read_stream(&mut &bytes[..], |k| got.push((k.record, k.parent, k.dir, k.size, k.name.to_string())), |_| {}).unwrap();
        assert_eq!((v, n), ('D', 4));
        got.sort();
        assert_eq!(
            got,
            [
                (30, 5, true, 0, "Docs".to_string()),
                (31, 30, false, 300, "a.txt".to_string()),
                (32, 30, false, 5_000_000_000, "b-link.bin".to_string()),
                (32, 30, false, 5_000_000_000, "b.bin".to_string()),
            ]
        );
    }

    #[test]
    fn the_version_answer_says_whether_the_rights_are_there() {
        assert_eq!(parse_version_answer(&version_answer(true)), Some((HELPER_VERSION, true)));
        assert_eq!(parse_version_answer(&version_answer(false)), Some((HELPER_VERSION, false)));
        for bad in ["", "1", "x elevated", "1 maybe", "1 elevated extra"] {
            assert_eq!(parse_version_answer(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_command_line_is_one_of_three_shapes() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(parse_args(&s(&["serve"])), Some(Command::Serve));
        assert_eq!(parse_args(&s(&["install", "--user", SID])), Some(Command::Install { sid: SID.into() }));
        assert_eq!(parse_args(&s(&["uninstall", "--user", SID])), Some(Command::Uninstall { sid: SID.into() }));
        for bad in [&["install"][..], &["install", "--user", "S-1-5-21-x"], &["serve", "x"], &["run", "--user", SID], &[]] {
            assert_eq!(parse_args(&s(bad)), None, "{bad:?}");
        }
    }

    #[test]
    fn delete_shared_request_roundtrips_and_rejects_bad_inputs() {
        let req = Request::DeleteShared(vec![r"C:\Users\Public\Desktop\Steam.lnk".into(), r"C:\Users\Public\Desktop\Tools".into()]);
        assert_eq!(Request::parse(&req.line()), Some(req));
        for bad in ["deleteshared", "deleteshared\t", "deleteshared\t00", "deleteshared\tzz", "deleteshared\t41\t"] {
            assert_eq!(Request::parse(bad), None, "{bad:?}");
        }
        let many = Request::DeleteShared(vec!["a".into(); DELETE_SHARED_MAX + 1]);
        assert_eq!(Request::parse(&many.line()), None, "not more than the limit");
    }

    #[test]
    fn only_items_directly_in_the_folder_may_be_deleted() {
        let d = std::path::Path::new(r"C:\Users\Public\Desktop");
        assert!(is_direct_child_of(std::path::Path::new(r"C:\Users\Public\Desktop\Steam.lnk"), d));
        assert!(is_direct_child_of(std::path::Path::new(r"\\?\c:\users\public\desktop\Tools"), d));
        assert!(!is_direct_child_of(d, d));
        assert!(!is_direct_child_of(std::path::Path::new(r"C:\Users\Public\Desktop\Tools\a.lnk"), d));
        assert!(!is_direct_child_of(std::path::Path::new(r"C:\Users\Public\Desktop2\a.lnk"), d));
        assert!(!is_direct_child_of(std::path::Path::new(r"C:\Users\Public\Desktop\..\Documents"), d));
        assert!(!is_direct_child_of(std::path::Path::new(r"C:\Windows\a.dll"), d));
    }

    #[test]
    fn shortcut_request_roundtrips_and_rejects_bad_inputs() {
        let req = Request::Shortcut(ShortcutSave {
            path: r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\App.lnk".into(),
            details: ShortcutDetails {
                target: r"C:\App\app.exe".into(),
                args: "--flag \"a\tb\"\nline2".into(),
                working_dir: r"C:\App".into(),
                comment: "Türkçe İ açıklama".into(),
                show: 3,
                hotkey: 0x064b,
                icon: r"C:\Windows\System32\shell32.dll".into(),
                icon_index: -2,
                run_as_admin: true,
            },
        });
        assert_eq!(Request::parse(&req.line()), Some(req));
        for bad in [
            "shortcut",
            "shortcut\t",
            "shortcut\t00\t\t\t\t\t1\t0\t\t0\t1",
            "shortcut\t412e747874\t\t\t\t\t1\t0\t\t0\t1",
            "shortcut\t412e6c6e6b\t\t\t\t\t1\t0\t\t0\t2",
            "shortcut\tzz\t\t\t\t\t1\t0\t\t0\t0",
        ] {
            assert_eq!(Request::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn allowed_shortcut_path_checks_common_roots_strictly() {
        let roots = vec![
            std::path::PathBuf::from(r"C:\ProgramData\Microsoft\Windows\Start Menu"),
            std::path::PathBuf::from(r"C:\Users\Public\Desktop"),
        ];
        assert!(is_allowed_shortcut_path(
            std::path::Path::new(r"\\?\C:\programdata\microsoft\windows\start menu\Programs\App.LNK"),
            &roots
        ));
        assert!(is_allowed_shortcut_path(std::path::Path::new(r"C:\Users\Public\Desktop\App.lnk"), &roots));
        assert!(!is_allowed_shortcut_path(std::path::Path::new(r"C:\Users\Public\Desktop\App.txt"), &roots));
        assert!(!is_allowed_shortcut_path(
            std::path::Path::new(r"C:\ProgramData\Microsoft\Windows\Start MenuEvil\App.lnk"),
            &roots
        ));
        assert!(!is_allowed_shortcut_path(
            std::path::Path::new(r"C:\ProgramData\Microsoft\Windows\Start Menu\..\App.lnk"),
            &roots
        ));
        assert!(!is_allowed_shortcut_path(std::path::Path::new(r"C:\Users\Public\Desktop"), &roots));
    }
}
