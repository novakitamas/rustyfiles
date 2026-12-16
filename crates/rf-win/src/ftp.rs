//! FTP browsing and transfers (ftp.rs): `ftp://[user@]host[:port]/path` locations, plus explicit FTPS with
//! `ftps://` or a saved site's settings. Synchronous (suppaftp) and blocking: call off the interface thread.
//!
//! Passwords never sit in the address: a saved password comes from Windows Credential Manager (`credentials.rs`), a
//! typed one is kept in memory for this session by [`set_password`], and a missing or refused one stops a listing with
//! [`Question::Password`] in the error text for the app to ask. The old WinINet implementation is kept below in
//! `wininet_legacy` until the new backend has been tried against real servers.

use std::collections::HashMap;
use std::io::{self, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use rf_core::{Entry, EntryKind};
use serde::{Deserialize, Serialize};
use suppaftp::list::File as ListFile;
use suppaftp::types::FileType;
use suppaftp::{ActivePeerCheck, FtpError, ImplFtpStream, Mode, RustlsConnector, RustlsFtpStream, Status, TlsStream};

use crate::fileops::Tracker;
use crate::tr::tr;

const DEFAULT_PORT: u16 = 21;
/// Windows Credential Manager's largest blob (5 * 512 bytes): a password remembered for later must fit in it.
pub const MAX_REMEMBERED_PASSWORD: usize = 5 * 512;
/// How long connecting may take.
const CONNECT_FOR: Duration = Duration::from_secs(15);
/// How long the control connection and a data connection may wait for the server.
const DATA_FOR: Duration = Duration::from_secs(20);
/// How long an idle pooled connection may be reused before it is closed.
const POOL_IDLE_FOR: Duration = Duration::from_secs(45);
/// How many idle connections are kept per site.
const POOL_MAX_IDLE: usize = 1;
/// How many connections a directory transfer may use at once (passive mode only).
const MAX_TRANSFER_WORKERS: usize = 4;
/// How often a running transfer checks for a pause or cancel.
const CHECK_FOR: Duration = Duration::from_millis(25);
/// How often progress is sent to the Status Center.
const REPORT_FOR: Duration = Duration::from_millis(50);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FtpUrl {
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    /// Whether the address is `ftps://` (explicit TLS).
    pub tls: bool,
    /// Always starts with '/', no trailing '/' except for the root.
    pub path: String,
}

/// Passive or Active data connection; Passive is the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FtpMode {
    #[default]
    Passive,
    Active,
}

/// The saved settings of one FTP location, keyed by its `user@host:port` target. A password is never part of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FtpOptions {
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub anonymous: bool,
    pub mode: FtpMode,
    pub tls: bool,
}

impl FtpOptions {
    fn target(&self) -> String {
        let user = if self.anonymous {
            "anonymous".to_string()
        } else {
            self.user.clone().unwrap_or_else(|| "anonymous".to_string())
        };
        format!("{}://{user}@{}:{}", if self.tls { "ftps" } else { "ftp" }, self.host.to_ascii_lowercase(), self.port)
    }
}

pub fn is_ftp(p: &Path) -> bool {
    // byte-safe: never slice inside a multi-byte character (C:\Öğrenci)
    p.to_str().is_some_and(|s| {
        let b = s.as_bytes();
        (b.len() > 6 && b[..6].eq_ignore_ascii_case(b"ftp://"))
            || (b.len() > 7 && b[..7].eq_ignore_ascii_case(b"ftps://"))
    })
}

/// An FTP or SFTP server's location: one that is not on this PC's disks, whose items Windows' own file calls cannot reach.
pub fn is_remote(p: &Path) -> bool {
    is_ftp(p) || crate::sftp::is_sftp(p)
}

impl FtpUrl {
    pub fn parse(s: &str) -> Option<FtpUrl> {
        let s = s.replace('\\', "/");
        let (tls, rest) = if s.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("ftps://")) {
            (true, &s[7..])
        } else if s.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("ftp://")) {
            (false, &s[6..])
        } else {
            return None;
        };
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (cred, hostport) = match authority.rfind('@') {
            Some(i) => (Some(&authority[..i]), &authority[i + 1..]),
            None => (None, authority),
        };
        // (a password in the address is left out: it would sit in the history and the tab's title)
        let user = cred.map(|c| c.split(':').next().unwrap_or("")).filter(|u| !u.is_empty()).map(str::to_string);
        let (host, port) = parse_host_port(hostport)?;
        if host.is_empty() {
            return None;
        }
        let mut path = path.to_string();
        while path.contains("//") {
            path = path.replace("//", "/");
        }
        while path.len() > 1 && path.ends_with('/') {
            path.pop();
        }
        Some(FtpUrl { host, port, user, tls, path })
    }

    /// The user signed in as: the address's, or `anonymous`.
    pub fn user_name(&self) -> String {
        self.user.clone().unwrap_or_else(|| "anonymous".to_string())
    }

    /// What one connection is kept and asked about under: `ftp://user@host:port` (or `ftps://…`).
    pub fn target(&self) -> String {
        format!(
            "{}://{}@{}:{}",
            if self.tls { "ftps" } else { "ftp" },
            self.user_name(),
            self.host.to_ascii_lowercase(),
            self.port
        )
    }
}

fn parse_host_port(hostport: &str) -> Option<(String, u16)> {
    if let Some(rest) = hostport.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => p.parse().ok()?,
            Some(_) => return None,
            None => DEFAULT_PORT,
        };
        return Some((host.to_string(), port));
    }
    match hostport.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => Some((h.to_string(), p.parse().ok()?)),
        _ => Some((hostport.to_string(), DEFAULT_PORT)),
    }
}

/// What the user has to answer before a server can be listed. Carried in a listing's error text ([`Question::encode`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Question {
    /// A password for `target`: `wrong` when the one tried was refused.
    Password { target: String, wrong: bool },
}

const MARK: &str = "\u{1}ftp:";

impl Question {
    pub fn encode(&self) -> String {
        match self {
            Question::Password { target, wrong } => format!("{MARK}pw{}\n{target}", u8::from(*wrong)),
        }
    }

    /// The question a listing's error text carries, if it carries one.
    pub fn decode(error: &str) -> Option<Question> {
        let rest = error.strip_prefix(MARK)?;
        let mut lines = rest.split('\n');
        match lines.next()? {
            kind @ ("pw0" | "pw1") => Some(Question::Password { target: lines.next()?.to_string(), wrong: kind.as_bytes()[2] == b'1' }),
            _ => None,
        }
    }
}

fn configured_sites() -> &'static Mutex<HashMap<String, FtpOptions>> {
    static SITES: OnceLock<Mutex<HashMap<String, FtpOptions>>> = OnceLock::new();
    SITES.get_or_init(Default::default)
}

/// The saved locations' options (mode, FTPS, anonymous and user), applied when the settings load or change.
pub fn set_sites(sites: Vec<FtpOptions>) {
    let map = sites.into_iter().map(|s| (s.target(), s)).collect();
    *configured_sites().lock().unwrap() = map;
    invalidate_pool();
}

fn options_for(u: &FtpUrl) -> FtpOptions {
    configured_sites().lock().unwrap().get(&u.target()).cloned().unwrap_or_else(|| FtpOptions {
        host: u.host.clone(),
        port: u.port,
        user: u.user.clone(),
        anonymous: u.user.is_none(),
        mode: FtpMode::Passive,
        tls: u.tls,
    })
}

#[derive(Clone)]
struct SessionPassword {
    password: String,
    /// Save to Windows Credential Manager once a login with it succeeds.
    remember: bool,
    /// Another target's saved password to forget once this login succeeds (the location's address changed).
    forget: Option<String>,
}

/// Passwords typed for one connection target, kept in memory for this run ([`set_password`]).
fn session_passwords() -> &'static Mutex<HashMap<String, SessionPassword>> {
    static PW: OnceLock<Mutex<HashMap<String, SessionPassword>>> = OnceLock::new();
    PW.get_or_init(Default::default)
}

/// The password the user typed for `target`, used for this session's connections to it.
pub fn set_password(target: &str, password: String) {
    session_passwords().lock().unwrap().insert(
        target.to_string(),
        SessionPassword { password, remember: false, forget: None },
    );
    invalidate_pool();
}

/// The password for `target`, tried on the next connection and saved in Windows Credential Manager only once a login
/// with it succeeds. (A refused password is forgotten and never saved.)
pub fn remember_password(target: &str, password: String) -> io::Result<()> {
    set_password_remembered(target, password, true, None)
}

/// [`set_password`] with the deferred Remember choice; `forget` is another target whose saved password is removed only
/// after this password has signed in (so a mistyped replacement does not lose the old one).
pub fn set_password_remembered(target: &str, password: String, remember: bool, forget: Option<String>) -> io::Result<()> {
    session_passwords().lock().unwrap().insert(
        target.to_string(),
        SessionPassword { password, remember, forget },
    );
    invalidate_pool();
    Ok(())
}

/// Removes the session password of `target` (cheap; Windows Credential Manager is left to [`forget_saved_password`]).
pub fn forget_session_password(target: &str) {
    session_passwords().lock().unwrap().remove(target);
    invalidate_pool();
}

/// Removes the saved password of `target` from Windows Credential Manager (the session's copy is left alone).
pub fn forget_saved_password(target: &str) -> io::Result<()> {
    let result = crate::credentials::delete_ftp_password(target);
    invalidate_pool();
    result
}

/// Forgets `target`'s password in this session and removes any saved one.
pub fn forget_password(target: &str) -> io::Result<()> {
    session_passwords().lock().unwrap().remove(target);
    let result = crate::credentials::delete_ftp_password(target);
    invalidate_pool();
    result
}

/// Whether `target` has a password in Windows Credential Manager (may block: call off the UI thread).
pub fn has_saved_password(target: &str) -> bool {
    crate::credentials::load_ftp_password(target).ok().flatten().is_some()
}

/// Whether `target` has a password in memory for this run.
pub fn has_session_password(target: &str) -> bool {
    session_passwords().lock().unwrap().contains_key(target)
}

/// Marks the session password of `target` (if any) to be saved in Windows Credential Manager once its next login succeeds.
pub fn remember_session_password(target: &str) -> bool {
    let found = {
        let mut map = session_passwords().lock().unwrap();
        match map.get_mut(target) {
            Some(entry) => {
                entry.remember = true;
                true
            }
            None => false,
        }
    };
    if found {
        // (the next connection must sign in again so the password is saved into Credential Manager)
        invalidate_pool();
    }
    found
}

/// Replaces an encoded [`Question`] with a sentence a log or Status Center card can show: only a folder listing answers
/// questions in the app's dialog.
fn for_user(e: io::Error) -> io::Error {
    if Question::decode(&e.to_string()).is_some() {
        fail(tr("FTP server is waiting for a password; refresh the folder first"))
    } else {
        e
    }
}

fn fail(text: impl Into<String>) -> io::Error {
    io::Error::other(text.into())
}

fn asked(q: Question) -> io::Error {
    fail(q.encode())
}

fn describe(e: &FtpError) -> String {
    match e {
        FtpError::UnexpectedResponse(r) => {
            let body = r.as_string().unwrap_or_default();
            let body = body.trim();
            if body.is_empty() { format!("{}: {}", r.status.code(), r.status.desc()) } else { body.to_string() }
        }
        FtpError::ConnectionError(io) => io.to_string(),
        e => e.to_string(),
    }
}

fn is_data_error(e: &FtpError) -> bool {
    match e {
        FtpError::ConnectionError(_) | FtpError::BadResponse | FtpError::DataConnectionAlreadyOpen => true,
        FtpError::UnexpectedResponse(r) => matches!(r.status.code(), 421 | 425 | 426),
        _ => false,
    }
}

fn step_message(step: &str, e: &FtpError, mode: Option<FtpMode>) -> String {
    let what = describe(e);
    let mut msg = if step.contains("{error}") {
        step.replace("{error}", &what)
    } else if what.is_empty() {
        step.to_string()
    } else {
        format!("{step}: {what}")
    };
    if mode == Some(FtpMode::Active) && is_data_error(e) {
        msg.push_str(" — ");
        msg.push_str(tr("active mode may be blocked by the firewall or router; try Passive mode"));
    }
    msg
}

fn wrap(step: &str, e: FtpError) -> io::Error {
    fail(step_message(step, &e, None))
}

fn wrap_data(step: &str, e: FtpError, mode: FtpMode) -> io::Error {
    fail(step_message(step, &e, Some(mode)))
}

fn auth_refusal_text(e: &FtpError) -> Option<String> {
    match e {
        FtpError::UnexpectedResponse(r) if matches!(r.status.code(), 430 | 530) => Some(r.as_string().unwrap_or_default().to_lowercase()),
        _ => None,
    }
}

fn is_auth_refusal(e: &FtpError) -> bool {
    auth_refusal_text(e).is_some()
}

/// Whether a 430/530 refusal names bad credentials rather than a temporary limit, lock or busy account (whose saved password
/// must not be thrown away).
fn looks_like_bad_credentials(e: &FtpError) -> bool {
    let Some(msg) = auth_refusal_text(e) else { return false };
    let transient = ["too many", "locked", "limit", "try again", "temporar", "busy", "quota"];
    let credential = ["login", "password", "passwd", "credential", "user", "denied", "incorrect", "invalid", "wrong", "failed", "authentication"];
    !transient.iter().any(|w| msg.contains(w)) && credential.iter().any(|w| msg.contains(w))
}

fn tcp_connect(host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(io::Error::new(io::ErrorKind::AddrNotAvailable, format!("{host}:{port}")));
    }
    let mut last = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(s) => return Ok(s),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::other("no address")))
}

// (ring is the provider suppaftp's `rustls-ring` feature brings; the deprecation only notes ring has no post-quantum groups)
#[allow(deprecated)]
fn tls_config() -> io::Result<Arc<suppaftp::rustls::ClientConfig>> {
    static TLS: OnceLock<Result<Arc<suppaftp::rustls::ClientConfig>, String>> = OnceLock::new();
    let built = TLS.get_or_init(|| {
        let loaded = rustls_native_certs::load_native_certs();
        for e in &loaded.errors {
            log::warn!("ftp tls: reading the system certificates: {e}");
        }
        let mut roots = suppaftp::rustls::RootCertStore::empty();
        for cert in loaded.certs {
            let _ = roots.add(cert);
        }
        let provider = Arc::new(suppaftp::rustls::crypto::ring::default_provider());
        let config = suppaftp::rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("{}: {e}", tr("FTP bağlantısı")))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Arc::new(config))
    });
    built.clone().map_err(fail)
}

fn tls_connector() -> io::Result<RustlsConnector> {
    Ok(RustlsConnector::from(tls_config()?))
}

struct Conn {
    ftp: RustlsFtpStream,
    mode: FtpMode,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct PoolKey {
    generation: u64,
    target: String,
    mode: FtpMode,
    anonymous: bool,
    tls: bool,
}

struct PooledConn {
    conn: Conn,
    idle_since: Instant,
}

static POOL_GEN: AtomicU64 = AtomicU64::new(0);

fn ftp_pool() -> &'static Mutex<HashMap<PoolKey, Vec<PooledConn>>> {
    static POOL: OnceLock<Mutex<HashMap<PoolKey, Vec<PooledConn>>>> = OnceLock::new();
    POOL.get_or_init(Default::default)
}

/// Drops every reused connection; a credential or site-settings change calls this, and an operation that started
/// before that change cannot put its connection back in because its pool key has an older generation.
fn invalidate_pool() {
    POOL_GEN.fetch_add(1, Ordering::Relaxed);
    let old: Vec<PooledConn> = {
        let mut pool = ftp_pool().lock().unwrap();
        pool.drain().flat_map(|(_, idle)| idle).collect()
    };
    if !old.is_empty() {
        // (closing an FTPS stream may write its close-notify; never do that on the caller's thread, which can be the UI)
        std::thread::spawn(move || drop(old));
    }
}

fn connection_key(u: &FtpUrl, opts: &FtpOptions) -> Option<PoolKey> {
    // (Active mode creates a listener on each connection; it stays unpooled until tested against real servers)
    if opts.mode != FtpMode::Passive {
        return None;
    }
    Some(PoolKey {
        generation: POOL_GEN.load(Ordering::Relaxed),
        target: u.target(),
        mode: opts.mode,
        anonymous: opts.anonymous,
        tls: opts.tls,
    })
}

fn take_pooled(key: &PoolKey) -> Option<Conn> {
    let current = POOL_GEN.load(Ordering::Relaxed);
    let mut stale = Vec::new();
    let found = {
        let mut pool = ftp_pool().lock().unwrap();
        pool.retain(|k, idle| {
            if k.generation == current {
                true
            } else {
                stale.append(idle);
                false
            }
        });
        if key.generation != current {
            None
        } else {
            let mut found = None;
            if let Some(idle) = pool.get_mut(key) {
                while let Some(p) = idle.pop() {
                    if p.idle_since.elapsed() <= POOL_IDLE_FOR {
                        found = Some(p.conn);
                        break;
                    }
                }
                if idle.is_empty() {
                    pool.remove(key);
                }
            }
            found
        }
    };
    drop(stale);
    found
}

fn put_pooled(key: PoolKey, conn: Conn) {
    if key.generation != POOL_GEN.load(Ordering::Relaxed) {
        return;
    }
    let mut pool = ftp_pool().lock().unwrap();
    let idle = pool.entry(key).or_default();
    idle.retain(|p| p.idle_since.elapsed() <= POOL_IDLE_FOR);
    if idle.len() < POOL_MAX_IDLE {
        idle.push(PooledConn { conn, idle_since: Instant::now() });
    }
}

/// A connection leased for one operation. Dropping it discards the connection unless `release_now` was called on
/// success, so a failed, cancelled or timed-out operation never leaves a dirty connection in the pool.
struct SessionConn {
    conn: Option<Conn>,
    key: Option<PoolKey>,
    release: bool,
}

impl SessionConn {
    fn acquire(u: &FtpUrl) -> io::Result<Self> {
        let opts = options_for(u);
        let key = connection_key(u, &opts);
        let mut reused = None;
        if let Some(k) = &key
            && let Some(mut conn) = take_pooled(k)
        {
            // (a server may have closed an idle session; NOOP detects that before a command could be duplicated)
            if conn.ftp.noop().is_ok() {
                reused = Some(conn);
            }
        }
        let (conn, key) = match reused {
            Some(c) => (c, key),
            None => {
                let conn = connect_using(u, &opts)?;
                // (a login may have forgotten an old saved password and cleared the pool; keep the new connection under
                // the current generation so it can still be reused)
                let key = if key.is_some() { connection_key(u, &options_for(u)) } else { None };
                (conn, key)
            }
        };
        Ok(Self { conn: Some(conn), key, release: false })
    }

    fn ftp(&mut self) -> &mut RustlsFtpStream {
        &mut self.conn.as_mut().expect("FTP connection").ftp
    }

    fn mode(&self) -> FtpMode {
        self.conn.as_ref().expect("FTP connection").mode
    }

    fn release_now(mut self) {
        self.release = true;
    }
}

impl Drop for SessionConn {
    fn drop(&mut self) {
        let Some(conn) = self.conn.take() else { return };
        if self.release
            && let Some(key) = self.key.take()
        {
            put_pooled(key, conn);
        }
    }
}

fn connect_using(u: &FtpUrl, opts: &FtpOptions) -> io::Result<Conn> {
    let stream = tcp_connect(&u.host, u.port, CONNECT_FOR).map_err(|e| fail(format!("{}: {e}", tr("FTP bağlantısı"))))?;
    let is_ipv6 = stream.local_addr().map(|a| a.is_ipv6()).unwrap_or(false);
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(DATA_FOR));
    let _ = stream.set_write_timeout(Some(DATA_FOR));
    let mut ftp = RustlsFtpStream::connect_with_stream(stream).map_err(|e| wrap(tr("FTP bağlantısı"), e))?;
    ftp = ftp.passive_stream_builder(|addr| {
        let s = TcpStream::connect_timeout(&addr, DATA_FOR).map_err(FtpError::ConnectionError)?;
        let _ = s.set_read_timeout(Some(DATA_FOR));
        let _ = s.set_write_timeout(Some(DATA_FOR));
        Ok(s)
    });
    if opts.tls {
        let connector = tls_connector()?;
        ftp = ftp.into_secure(connector, &u.host).map_err(|e| wrap(tr("FTP bağlantısı"), e))?;
    }
    if opts.mode == FtpMode::Active {
        ftp = ftp.active_mode(DATA_FOR);
        ftp.set_active_peer_check(ActivePeerCheck::ControlPeer);
    } else if is_ipv6 {
        ftp.set_mode(Mode::ExtendedPassive);
    } else {
        ftp.set_mode(Mode::Passive);
        ftp.set_passive_nat_workaround(true);
    }
    let user = if opts.anonymous {
        "anonymous".to_string()
    } else {
        u.user.clone().or_else(|| opts.user.clone()).unwrap_or_else(|| "anonymous".to_string())
    };
    let target = u.target();
    if opts.anonymous {
        ftp.login("anonymous", "anonymous@").map_err(|e| wrap(tr("FTP bağlantısı"), e))?;
    } else {
        let typed = session_passwords().lock().unwrap().get(&target).cloned();
        let saved = match &typed {
            Some(_) => None,
            None => crate::credentials::load_ftp_password(&target).map_err(|e| fail(format!("{}: {e}", tr("FTP bağlantısı"))))?,
        };
        let (password, from_session) = match (typed, saved) {
            (Some(entry), _) => (entry.password, true),
            (None, Some(p)) => (p, false),
            (None, None) => return Err(asked(Question::Password { target, wrong: false })),
        };
        if let Err(e) = ftp.login(user.as_str(), password.as_str()) {
            if is_auth_refusal(&e) {
                let mut changed = false;
                if looks_like_bad_credentials(&e) {
                    if from_session {
                        session_passwords().lock().unwrap().remove(&target);
                        changed = true;
                    }
                    // (a refused saved password is dropped: it would keep being tried on every later run)
                    if !from_session {
                        match crate::credentials::delete_ftp_password(&target) {
                            Ok(()) => changed = true,
                            Err(err) => log::warn!("ftp: forgetting a refused saved password: {err}"),
                        }
                    }
                }
                if changed {
                    invalidate_pool();
                }
                return Err(asked(Question::Password { target, wrong: true }));
            }
            if from_session {
                session_passwords().lock().unwrap().remove(&target);
                invalidate_pool();
            }
            return Err(wrap(tr("FTP bağlantısı"), e));
        }
        if from_session {
            let entry = session_passwords().lock().unwrap().get(&target).cloned();
            let remember = entry.as_ref().is_some_and(|e| e.remember);
            let forget = entry.as_ref().and_then(|e| e.forget.clone());
            let mut saved = true;
            if remember {
                match crate::credentials::save_ftp_password(&target, &password) {
                    Ok(()) => {}
                    Err(e) => {
                        // (one try per session: a refused vault write is not repeated on every connection)
                        log::warn!("ftp: saving the remembered password: {e}");
                        saved = false;
                    }
                }
            }
            if let Some(entry) = session_passwords().lock().unwrap().get_mut(&target) {
                entry.remember = false;
                entry.forget = None;
            }
            if saved && let Some(old) = forget.filter(|old| old != &target) {
                match crate::credentials::delete_ftp_password(&old) {
                    Ok(()) => invalidate_pool(),
                    Err(e) => log::warn!("ftp: forgetting the password of the old address: {e}"),
                }
            }
        }
    }
    // (OPTS UTF8 is sent straight away: FEAT on a server that answers its single-line "no features" form stalls until timeout)
    let _ = ftp.opts("UTF8", Some("ON"));
    ftp.transfer_type(FileType::Binary).map_err(|e| wrap(tr("FTP bağlantısı"), e))?;
    Ok(Conn { ftp, mode: opts.mode })
}

fn parsed(url: &str) -> io::Result<FtpUrl> {
    FtpUrl::parse(url).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, tr("geçersiz FTP adresi")))
}

/// `name` inside the remote directory `dir` (a path on the server).
fn join(dir: &str, name: &str) -> String {
    if dir == "/" { format!("/{name}") } else { format!("{dir}/{name}") }
}

/// The address of `name` inside the directory at `dir_url`, with slashes whatever `dir_url` had (`Path::join` adds backslashes).
pub fn child_url(dir_url: &str, name: &str) -> String {
    format!("{}/{name}", dir_url.replace('\\', "/").trim_end_matches('/'))
}

/// Whether a server's name can stand for one item of the folder (no path separators, drive prefix or control characters).
fn safe_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.chars().any(|c| c.is_control() || matches!(c, '/' | '\\' | ':'))
}

fn safe_leaf_name(name: &str) -> io::Result<&str> {
    if !safe_name(name) || name.ends_with(['.', ' ']) {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("unsafe FTP entry name: {name:?}")));
    }
    let stem = name.split('.').next().unwrap_or(name);
    if matches!(
        stem.to_ascii_uppercase().as_str(),
        "CON" | "PRN" | "AUX" | "NUL"
            | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
            | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
    ) {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("reserved FTP entry name: {name:?}")));
    }
    Ok(name)
}

/// An entry as the folder view shows it; names starting with a dot are hidden, as Unix keeps them.
fn entry(name: &str, dir: bool, size: u64, modified_ms: i64) -> Entry {
    const HIDDEN: u32 = 0x2;
    const DIRECTORY: u32 = 0x10;
    let attrs = if dir { DIRECTORY } else { 0 } | if name.starts_with('.') { HIDDEN } else { 0 };
    Entry::new(name, if dir { EntryKind::Dir } else { EntryKind::File }, if dir { 0 } else { size }, modified_ms, 0, attrs)
}

fn list_on<T: TlsStream>(ftp: &mut ImplFtpStream<T>, path: &str) -> Result<Vec<Entry>, FtpError> {
    ftp.cwd(path)?;
    // (LIST through custom_data_command so the active-mode socket gets our read/write timeout too)
    let (_, stream) = ftp.custom_data_command("LIST", &[Status::AboutToSend, Status::AlreadyOpen])?;
    set_data_timeout(&stream);
    let mut reader = BufReader::new(stream);
    let lines = ImplFtpStream::<T>::get_lines_from_stream(&mut reader)?;
    reader.into_inner().finish()?;
    let mut out = Vec::new();
    for line in lines {
        let Ok(f) = ListFile::from_str(&line) else { continue };
        let name = f.name();
        if !safe_name(name) {
            continue;
        }
        let mut dir = f.is_directory();
        if f.is_symlink() && !dir {
            // a link to a folder is listed as a folder it can be opened as; the probe leaves the working folder where it was
            let candidate = join(path, name);
            if ftp.cwd(&candidate).is_ok() {
                dir = true;
                let _ = ftp.cwd(path);
            }
        }
        let size = if dir { 0 } else { f.size() as u64 };
        let modified = f.modified().duration_since(std::time::UNIX_EPOCH).ok().map_or(0, |d| d.as_millis() as i64);
        let mut e = entry(name, dir, size, modified);
        if f.is_symlink() {
            e.attrs |= rf_core::entry::attrs::REPARSE_POINT;
            e.link = true;
        }
        out.push(e);
    }
    Ok(out)
}

/// Lists a remote directory. An error may carry a [`Question`] for the user.
pub fn list(url: &str) -> io::Result<Vec<Entry>> {
    let u = parsed(url)?;
    let mut lease = SessionConn::acquire(&u)?;
    let mode = lease.mode();
    match list_on(lease.ftp(), &u.path) {
        Ok(entries) => {
            lease.release_now();
            Ok(entries)
        }
        Err(FtpError::ConnectionError(_)) => {
            // (a pooled session can close right after the health check: a read is safe to try once on a fresh connection)
            drop(lease);
            let mut fresh = SessionConn::acquire(&u)?;
            let mode = fresh.mode();
            let result = list_on(fresh.ftp(), &u.path).map_err(|e| wrap_data(tr("FTP listeleme: {error}"), e, mode));
            if result.is_ok() {
                fresh.release_now();
            }
            result
        }
        Err(e) => Err(wrap_data(tr("FTP listeleme: {error}"), e, mode)),
    }
}

const CHUNK: usize = 256 * 1024;

fn progress_units(done: u64, total: u64) -> (u32, u32) {
    if total > 0 {
        let done = ((done.min(total) as u128 * 1000 / total as u128) as u32).min(1000);
        (1000, done)
    } else {
        (0, 0)
    }
}

struct ProgressState {
    base: u64,
    total: u64,
    done: u64,
    last: Instant,
    last_check: Instant,
    last_name: Option<String>,
    /// Highest progress (0..=1000) already sent for this operation, so a failed worker's rewind never moves
    /// the progress bar backwards.
    reported: u32,
}

/// One operation's progress and cancellation: bytes where the total is known, the item's name always. Shared by
/// sequential transfers and by the worker connections of a folder transfer.
struct Progress<'a> {
    tracker: Option<&'a Tracker>,
    state: Mutex<ProgressState>,
}

impl<'a> Progress<'a> {
    fn new(tracker: Option<&'a Tracker>, bytes: u64) -> Self {
        let (base_done, base_total) = tracker.map_or((0, 0), |t| t.bytes.get());
        let base = if base_total > 0 { base_done.min(base_total) } else { 0 };
        let total = if bytes > 0 { base.saturating_add(bytes) } else { base };
        let now = Instant::now();
        let last = now.checked_sub(Duration::from_millis(100)).unwrap_or(now);
        let p = Self {
            tracker,
            state: Mutex::new(ProgressState {
                base,
                total,
                done: base,
                last,
                last_check: now,
                last_name: None,
                reported: 0,
            }),
        };
        if let Some(t) = tracker {
            let (units, done) = {
                let mut state = p.state.lock().unwrap();
                if total > 0 {
                    t.bytes.set(base, total);
                }
                let (units, done) = progress_units(state.done, state.total);
                state.reported = done;
                (units, done)
            };
            (t.on_progress)(units, done, None);
        }
        p
    }

    fn set_total_bytes(&self, bytes: u64) {
        let Some(t) = self.tracker else { return };
        let mut state = self.state.lock().unwrap();
        let total = state.base.saturating_add(bytes);
        if total != state.total {
            state.total = total;
            if total > 0 {
                t.bytes.set(state.done.min(total), total);
            }
            state.reported = progress_units(state.done, state.total).1;
        }
    }

    /// Removes bytes counted for a file that failed or was cancelled before it finished.
    fn rewind(&self, bytes: u64) {
        if self.tracker.is_none() {
            return;
        }
        let mut state = self.state.lock().unwrap();
        state.done = state.done.saturating_sub(bytes).max(state.base);
    }

    fn cancelled(&self) -> bool {
        let Some(t) = self.tracker else { return false };
        while t.paused.load(Ordering::Relaxed) {
            if t.cancel.load(Ordering::Relaxed) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        t.cancel.load(Ordering::Relaxed)
    }

    fn report(&self, name: Option<&str>, force: bool) {
        let Some(t) = self.tracker else { return };
        let now = Instant::now();
        let mut state = self.state.lock().unwrap();
        if !force && now.saturating_duration_since(state.last) < REPORT_FOR {
            return;
        }
        state.last = now;
        if let Some(n) = name {
            state.last_name = Some(n.to_string());
        }
        if state.total > 0 {
            t.bytes.set(state.done.min(state.total), state.total);
        }
        let (full, raw_done) = progress_units(state.done, state.total);
        let done = if full > 0 { raw_done.max(state.reported) } else { 0 };
        state.reported = done;
        let item = state.last_name.clone();
        // (the lock stays held while the callback runs so workers cannot report an older byte count after a newer one)
        (t.on_progress)(full, done, item);
    }

    fn start_file(&self, name: &str) {
        self.report(Some(name), true);
    }

    fn add(&self, bytes: u64, name: &str) -> bool {
        let Some(t) = self.tracker else { return true };
        let now = Instant::now();
        let (check, due) = {
            let mut state = self.state.lock().unwrap();
            state.done = state.done.saturating_add(bytes);
            let check = now.saturating_duration_since(state.last_check) >= CHECK_FOR;
            if check {
                state.last_check = now;
            }
            let due = now.saturating_duration_since(state.last) >= REPORT_FOR;
            (check, due)
        };
        if check && self.cancelled() {
            return false;
        }
        if due {
            self.report(Some(name), false);
            if t.cancel.load(Ordering::Relaxed) {
                return false;
            }
        }
        true
    }

    fn finish(&self) {
        let Some(t) = self.tracker else { return };
        let mut state = self.state.lock().unwrap();
        if state.total > 0 {
            state.done = state.total;
            state.reported = 1000;
            t.bytes.set(state.total, state.total);
            (t.on_progress)(1000, 1000, state.last_name.clone());
        }
    }
}

/// Deletes `url`: a file, or a directory with all it holds.
pub fn delete(url: &str, is_dir: bool) -> io::Result<()> {
    delete_inner(url, is_dir, None).map(|_| ())
}

/// [`delete`] with the Status Center's progress and cancel; `false` when the user cancelled.
pub fn delete_tracked(url: &str, is_dir: bool, tracker: &Tracker) -> io::Result<bool> {
    delete_inner(url, is_dir, Some(tracker))
}

fn delete_inner(url: &str, is_dir: bool, tracker: Option<&Tracker>) -> io::Result<bool> {
    if tracker.is_some_and(|t| t.cancel.load(Ordering::Relaxed)) {
        return Ok(false);
    }
    let u = parsed(url)?;
    let mut lease = SessionConn::acquire(&u).map_err(for_user)?;
    let progress = Progress::new(tracker, 0);
    let mode = lease.mode();
    let ok = delete_on(lease.ftp(), &u.path, is_dir, 0, mode, &progress)?;
    if ok {
        lease.release_now();
    }
    Ok(ok)
}

fn delete_on<T: TlsStream>(ftp: &mut ImplFtpStream<T>, path: &str, is_dir: bool, depth: u32, mode: FtpMode, progress: &Progress) -> io::Result<bool> {
    if progress.cancelled() {
        return Ok(false);
    }
    let leaf = path.rsplit('/').next().unwrap_or("");
    if !is_dir {
        progress.report(Some(leaf), true);
        ftp.rm(path).map_err(|e| wrap_data(tr("FTP silme"), e, mode))?;
        return Ok(true);
    }
    if depth > 64 {
        return Err(fail(tr("FTP silme: klasörler çok derin")));
    }
    let children = list_on(ftp, path).map_err(|e| wrap_data(tr("FTP listeleme: {error}"), e, mode))?;
    for e in children {
        let child = join(path, &e.name);
        if e.is_symlink() {
            // a link is removed as a link, never by walking into what it points at
            progress.report(Some(e.name.as_ref()), true);
            ftp.rm(&child).map_err(|e| wrap_data(tr("FTP silme"), e, mode))?;
        } else if !delete_on(ftp, &child, e.is_dir(), depth + 1, mode, progress)? {
            return Ok(false);
        }
    }
    if progress.cancelled() {
        return Ok(false);
    }
    progress.report(Some(leaf), true);
    ftp.rmdir(path).map_err(|e| wrap_data(tr("FTP silme"), e, mode))?;
    Ok(true)
}

/// Renames `url` to `new_name` in the same directory.
pub fn rename(url: &str, new_name: &str) -> io::Result<()> {
    let u = parsed(url)?;
    let mut lease = SessionConn::acquire(&u).map_err(for_user)?;
    let parent = u.path.rsplit_once('/').map_or("/", |(p, _)| if p.is_empty() { "/" } else { p }).to_string();
    let to = join(&parent, new_name);
    let mode = lease.mode();
    let result = lease.ftp().rename(u.path.as_str(), to.as_str()).map_err(|e| wrap_data(tr("FTP yeniden adlandırma"), e, mode));
    if result.is_ok() {
        lease.release_now();
    }
    result
}

/// Makes the directory `name` inside `dir_url`.
pub fn make_dir(dir_url: &str, name: &str) -> io::Result<()> {
    let u = parsed(dir_url)?;
    let mut lease = SessionConn::acquire(&u).map_err(for_user)?;
    let mode = lease.mode();
    let result = lease.ftp().mkdir(join(&u.path, name)).map_err(|e| wrap_data(tr("FTP klasör oluşturma"), e, mode));
    if result.is_ok() {
        lease.release_now();
    }
    result
}

struct DownloadPlan {
    dirs: Vec<PathBuf>,
    files: Vec<(String, PathBuf)>,
    total: u64,
}

/// Walks the remote tree once: records the folders and files to make locally and adds up the bytes, checking cancel as it goes.
fn plan_download<T: TlsStream>(
    ftp: &mut ImplFtpStream<T>,
    path: &str,
    local: &Path,
    depth: u32,
    mode: FtpMode,
    progress: &Progress,
    plan: &mut DownloadPlan,
) -> io::Result<bool> {
    if progress.cancelled() {
        return Ok(false);
    }
    if depth > 64 {
        return Err(fail(tr("FTP indirme: klasörler çok derin")));
    }
    plan.dirs.push(local.to_path_buf());
    let children = list_on(ftp, path).map_err(|e| wrap_data(tr("FTP listeleme: {error}"), e, mode))?;
    for e in children {
        if progress.cancelled() {
            return Ok(false);
        }
        // a name that could step out of the folder or that Windows cannot make is left out, the rest is still downloaded
        let Ok(leaf) = safe_leaf_name(&e.name) else {
            log::warn!("ftp download: left out {:?} in {path}", e.name);
            continue;
        };
        let child_local = local.join(leaf);
        if e.is_dir() {
            if e.is_symlink() {
                // (a folder link is not followed: it can loop or point outside the tree)
                log::warn!("ftp download: left out linked folder {:?} in {path}", e.name);
                continue;
            }
            if !plan_download(ftp, &join(path, leaf), &child_local, depth + 1, mode, progress, plan)? {
                return Ok(false);
            }
        } else {
            plan.total = plan.total.saturating_add(e.size);
            plan.files.push((join(path, leaf), child_local));
        }
    }
    Ok(true)
}

/// One-pass download of an untracked folder: lists each folder, makes it locally and downloads the files in it.
fn download_tree_now<T: TlsStream>(
    ftp: &mut ImplFtpStream<T>,
    path: &str,
    local: &Path,
    depth: u32,
    mode: FtpMode,
    progress: &Progress,
) -> io::Result<bool> {
    if progress.cancelled() {
        return Ok(false);
    }
    if depth > 64 {
        return Err(fail(tr("FTP indirme: klasörler çok derin")));
    }
    let children = list_on(ftp, path).map_err(|e| wrap_data(tr("FTP listeleme: {error}"), e, mode))?;
    std::fs::create_dir_all(local)?;
    for e in children {
        if progress.cancelled() {
            return Ok(false);
        }
        // (a name that could step out of the folder or that Windows cannot make is left out, the rest is still downloaded)
        let Ok(leaf) = safe_leaf_name(&e.name) else {
            log::warn!("ftp download: left out {:?} in {path}", e.name);
            continue;
        };
        let child_local = local.join(leaf);
        if e.is_dir() {
            if e.is_symlink() {
                // (a folder link is not followed: it can loop or point outside the tree)
                log::warn!("ftp download: left out linked folder {:?} in {path}", e.name);
                continue;
            }
            if !download_tree_now(ftp, &join(path, leaf), &child_local, depth + 1, mode, progress)? {
                return Ok(false);
            }
        } else if !download_file_on(ftp, &join(path, leaf), &child_local, mode, progress)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// A temporary name beside `local` for a download in progress; renamed to `local` only when the server finished it.
fn temp_download_path(local: &Path) -> PathBuf {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    // (a fixed short name: the remote name may already be at the 255-byte file-name limit)
    local.with_file_name(format!(".rfpart-{}-{n}", std::process::id()))
}

/// Puts the finished download over `local` in one replace, so a failed replace leaves an existing local file untouched.
fn replace_local_file(tmp: &Path, local: &Path) -> io::Result<()> {
    #[cfg(windows)]
    {
        use windows::Win32::Storage::FileSystem::{MOVEFILE_REPLACE_EXISTING, MoveFileExW};
        use windows::core::PCWSTR;
        let (from, to) = (crate::wide::long_path(tmp), crate::wide::long_path(local));
        unsafe { MoveFileExW(PCWSTR(from.as_ptr()), PCWSTR(to.as_ptr()), MOVEFILE_REPLACE_EXISTING) }
            .map_err(|e| io::Error::from_raw_os_error(e.code().0 & 0xFFFF))
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(tmp, local)
    }
}

fn set_data_timeout<T: TlsStream>(stream: &suppaftp::TransferStream<T>) {
    let tcp = stream.get_ref().get_ref();
    let _ = tcp.set_read_timeout(Some(DATA_FOR));
    let _ = tcp.set_write_timeout(Some(DATA_FOR));
}

/// Downloads `url` into the local folder `dest_dir` under its own name: a file, or a directory with all it holds. Returns what was made.
pub fn download_into(url: &str, is_dir: bool, dest_dir: &Path) -> io::Result<PathBuf> {
    download_into_inner(url, is_dir, dest_dir, None)?.ok_or_else(|| fail(tr("FTP oturumu iptal edildi")))
}

/// [`download_into`] with the Status Center's progress and cancel; `None` when the user cancelled.
pub fn download_into_tracked(url: &str, is_dir: bool, dest_dir: &Path, tracker: &Tracker) -> io::Result<Option<PathBuf>> {
    download_into_inner(url, is_dir, dest_dir, Some(tracker))
}

fn download_into_inner(url: &str, is_dir: bool, dest_dir: &Path, tracker: Option<&Tracker>) -> io::Result<Option<PathBuf>> {
    if tracker.is_some_and(|t| t.cancel.load(Ordering::Relaxed)) {
        return Ok(None);
    }
    let u = parsed(url)?;
    let raw_name = u.path.rsplit('/').next().filter(|n| !n.is_empty()).unwrap_or("ftp");
    let name = safe_leaf_name(raw_name)?.to_string();
    let local = dest_dir.join(&name);
    let mut lease = SessionConn::acquire(&u).map_err(for_user)?;
    let mode = lease.mode();
    if is_dir {
        let progress = Progress::new(tracker, 0);
        if tracker.is_some() {
            let mut plan = DownloadPlan { dirs: Vec::new(), files: Vec::new(), total: 0 };
            if !plan_download(lease.ftp(), &u.path, &local, 0, mode, &progress, &mut plan)? {
                return Ok(None);
            }
            progress.set_total_bytes(plan.total);
            for dir in &plan.dirs {
                std::fs::create_dir_all(dir)?;
            }
            if transfer_workers(plan.files.len(), mode) > 1 {
                lease.release_now();
                if !download_files_parallel(&u, &plan, &progress)? {
                    return Ok(None);
                }
            } else {
                for (remote, local_file) in &plan.files {
                    if progress.cancelled() {
                        return Ok(None);
                    }
                    if !download_file_on(lease.ftp(), remote, local_file, mode, &progress)? {
                        return Ok(None);
                    }
                }
                lease.release_now();
            }
            progress.finish();
            Ok(Some(local))
        } else {
            let ok = download_tree_now(lease.ftp(), &u.path, &local, 0, mode, &progress)?;
            if !ok {
                return Ok(None);
            }
            lease.release_now();
            progress.finish();
            Ok(Some(local))
        }
    } else {
        let total = if tracker.is_some() { lease.ftp().size(&u.path).map(|n| n as u64).unwrap_or(0) } else { 0 };
        let progress = Progress::new(tracker, total);
        let ok = download_file_on(lease.ftp(), &u.path, &local, mode, &progress)?;
        if !ok {
            return Ok(None);
        }
        lease.release_now();
        progress.finish();
        Ok(Some(local))
    }
}

fn download_file_on<T: TlsStream>(ftp: &mut ImplFtpStream<T>, path: &str, local: &Path, mode: FtpMode, progress: &Progress) -> io::Result<bool> {
    let leaf = path.rsplit('/').next().unwrap_or("").to_string();
    progress.start_file(&leaf);
    if progress.cancelled() {
        return Ok(false);
    }
    let mut stream = ftp.retr_as_stream(path).map_err(|e| wrap_data(tr("FTP indirme"), e, mode))?;
    set_data_timeout(&stream);
    let tmp = temp_download_path(local);
    let mut file = match std::fs::File::create(&tmp) {
        Ok(f) => f,
        Err(e) => {
            let _ = ftp.abort(stream);
            return Err(e);
        }
    };
    let mut buf = vec![0u8; CHUNK];
    let mut counted = 0u64;
    loop {
        let n = match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                let _ = ftp.abort(stream);
                let _ = std::fs::remove_file(&tmp);
                progress.rewind(counted);
                return Err(io::Error::other(format!("{}: {e}", tr("FTP indirme"))));
            }
        };
        if let Err(e) = file.write_all(&buf[..n]) {
            let _ = ftp.abort(stream);
            let _ = std::fs::remove_file(&tmp);
            progress.rewind(counted);
            return Err(e);
        }
        counted = counted.saturating_add(n as u64);
        if !progress.add(n as u64, &leaf) {
            let _ = ftp.abort(stream);
            let _ = std::fs::remove_file(&tmp);
            progress.rewind(counted);
            return Ok(false);
        }
    }
    if let Err(e) = stream.finish() {
        let _ = std::fs::remove_file(&tmp);
        progress.rewind(counted);
        return Err(wrap_data(tr("FTP indirme"), e, mode));
    }
    drop(file);
    if let Err(e) = replace_local_file(&tmp, local) {
        let _ = std::fs::remove_file(&tmp);
        progress.rewind(counted);
        return Err(e);
    }
    Ok(true)
}

fn transfer_workers(files: usize, mode: FtpMode) -> usize {
    if mode == FtpMode::Passive && files > 1 {
        files.clamp(2, MAX_TRANSFER_WORKERS)
    } else {
        1
    }
}

/// Downloads the planned files over a few passive connections. If a worker fails, everything not yet finished is
/// tried once more sequentially, so a server that allows only one connection still gets the transfer done.
fn download_files_parallel(u: &FtpUrl, plan: &DownloadPlan, progress: &Progress) -> io::Result<bool> {
    let workers = transfer_workers(plan.files.len(), FtpMode::Passive);
    let next = AtomicUsize::new(0);
    let aborted = AtomicBool::new(false);
    let completed: Vec<AtomicBool> = (0..plan.files.len()).map(|_| AtomicBool::new(false)).collect();
    let first_error = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..workers {
            let next = &next;
            let aborted = &aborted;
            let completed = &completed;
            let files = &plan.files;
            handles.push(scope.spawn(move || -> io::Result<()> {
                let mut lease = match SessionConn::acquire(u) {
                    Ok(lease) => lease,
                    Err(e) => {
                        aborted.store(true, Ordering::Relaxed);
                        return Err(e);
                    }
                };
                loop {
                    if aborted.load(Ordering::Relaxed) || progress.cancelled() {
                        aborted.store(true, Ordering::Relaxed);
                        return Ok(());
                    }
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= files.len() {
                        lease.release_now();
                        return Ok(());
                    }
                    let (remote, local) = &files[i];
                    let mode = lease.mode();
                    match download_file_on(lease.ftp(), remote, local, mode, progress) {
                        Ok(true) => completed[i].store(true, Ordering::Relaxed),
                        Ok(false) => {
                            aborted.store(true, Ordering::Relaxed);
                            return Ok(());
                        }
                        Err(e) => {
                            aborted.store(true, Ordering::Relaxed);
                            return Err(e);
                        }
                    }
                }
            }));
        }
        let mut first = None;
        for handle in handles {
            match handle.join() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    aborted.store(true, Ordering::Relaxed);
                    if first.is_none() {
                        first = Some(e);
                    }
                }
                Err(_) => {
                    aborted.store(true, Ordering::Relaxed);
                    if first.is_none() {
                        first = Some(fail(tr("FTP oturumu iptal edildi")));
                    }
                }
            }
        }
        first
    });
    if first_error.is_some() && !progress.cancelled() {
        // (some servers allow only one session or data transfer: finish the rest on one connection)
        let mut lease = SessionConn::acquire(u).map_err(for_user)?;
        for (i, (remote, local)) in plan.files.iter().enumerate() {
            if completed[i].load(Ordering::Relaxed) {
                continue;
            }
            if progress.cancelled() {
                return Ok(false);
            }
            let mode = lease.mode();
            if !download_file_on(lease.ftp(), remote, local, mode, progress)? {
                return Ok(false);
            }
            completed[i].store(true, Ordering::Relaxed);
        }
        lease.release_now();
    }
    if progress.cancelled() {
        return Ok(false);
    }
    Ok(completed.iter().all(|done| done.load(Ordering::Relaxed)))
}

/// A short temporary name in the same remote folder as `remote`; the upload is renamed onto `remote` only on success.
fn temp_remote_path(remote: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = remote.rsplit_once('/').map_or("/", |(d, _)| if d.is_empty() { "/" } else { d });
    let name = format!(".rfpart-{}-{n}", std::process::id());
    if dir == "/" { format!("/{name}") } else { format!("{dir}/{name}") }
}

fn abort_and_remove_upload<T: TlsStream>(ftp: &mut ImplFtpStream<T>, stream: suppaftp::TransferStream<T>, tmp: &str) {
    if ftp.abort(stream).is_ok() {
        let _ = ftp.rm(tmp);
    }
}

fn upload_stream_on<T: TlsStream>(
    ftp: &mut ImplFtpStream<T>,
    local: &Path,
    remote: &str,
    mode: FtpMode,
    progress: &Progress,
    leaf: &str,
) -> io::Result<(bool, u64)> {
    let mut file = std::fs::File::open(local)?;
    let mut stream = ftp.put_with_stream(remote).map_err(|e| wrap_data(tr("FTP yükleme: {error}"), e, mode))?;
    set_data_timeout(&stream);
    let mut buf = vec![0u8; CHUNK];
    let mut counted = 0u64;
    loop {
        let n = match file.read(&mut buf) {
            Ok(n) => n,
            Err(e) => {
                abort_and_remove_upload(ftp, stream, remote);
                progress.rewind(counted);
                return Err(e);
            }
        };
        if n == 0 {
            break;
        }
        if let Err(e) = stream.write_all(&buf[..n]) {
            let msg = format!("{}: {e}", tr("FTP yükleme: {error}").replace("{error}", &e.to_string()));
            abort_and_remove_upload(ftp, stream, remote);
            progress.rewind(counted);
            return Err(io::Error::other(msg));
        }
        counted = counted.saturating_add(n as u64);
        if !progress.add(n as u64, leaf) {
            abort_and_remove_upload(ftp, stream, remote);
            progress.rewind(counted);
            return Ok((false, 0));
        }
    }
    if let Err(e) = stream.finish() {
        let _ = ftp.rm(remote);
        progress.rewind(counted);
        return Err(wrap_data(tr("FTP yükleme: {error}"), e, mode));
    }
    Ok((true, counted))
}

fn upload_file_on<T: TlsStream>(ftp: &mut ImplFtpStream<T>, local: &Path, remote: &str, mode: FtpMode, progress: &Progress) -> io::Result<bool> {
    let leaf = local.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| remote.rsplit('/').next().unwrap_or("").to_string());
    progress.start_file(&leaf);
    if progress.cancelled() {
        return Ok(false);
    }
    let tmp = temp_remote_path(remote);
    let (ok, counted) = upload_stream_on(ftp, local, &tmp, mode, progress, &leaf)?;
    if !ok {
        return Ok(false);
    }
    if ftp.rename(tmp.as_str(), remote).is_ok() {
        return Ok(true);
    }
    // (some servers refuse RNTO over an existing name or lack rename; upload straight to the final name instead)
    progress.rewind(counted);
    let _ = ftp.rm(&tmp);
    let (ok, _) = upload_stream_on(ftp, local, remote, mode, progress, &leaf)?;
    Ok(ok)
}

fn local_tree_size(path: &Path) -> io::Result<u64> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Ok(0);
    }
    if meta.is_dir() {
        let mut total = 0u64;
        for e in std::fs::read_dir(path)? {
            total = total.saturating_add(local_tree_size(&e?.path())?);
        }
        Ok(total)
    } else {
        Ok(meta.len())
    }
}

/// Uploads the local file or folder `local` into the remote directory `dir_url` (a folder with all it holds; one that is already
/// there is written into).
pub fn upload_tree(local: &Path, dir_url: &str) -> io::Result<()> {
    let progress = Progress::new(None, 0);
    upload_tree_inner(local, dir_url, None, &progress).map(|_| ())
}

/// [`upload_tree`] with the Status Center's progress and cancel; `false` when the user cancelled.
pub fn upload_tree_tracked(local: &Path, dir_url: &str, tracker: &Tracker) -> io::Result<bool> {
    if tracker.cancel.load(Ordering::Relaxed) {
        return Ok(false);
    }
    let progress = Progress::new(Some(tracker), local_tree_size(local).unwrap_or(0));
    let ok = upload_tree_inner(local, dir_url, Some(tracker), &progress)?;
    if ok {
        progress.finish();
    }
    Ok(ok)
}

struct UploadPlan {
    /// (folder to make, its parent folder on the server)
    dirs: Vec<(String, String)>,
    /// (local file, its path on the server)
    files: Vec<(PathBuf, String)>,
}

fn plan_upload(local: &Path, remote_dir: &str, plan: &mut UploadPlan) -> io::Result<()> {
    let meta = std::fs::symlink_metadata(local)?;
    if meta.file_type().is_symlink() {
        // (a link is not followed: a folder link can loop, and its target is not inside the tree)
        log::debug!("ftp upload: left out symlink {}", local.display());
        return Ok(());
    }
    let name = local.file_name().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, tr("dosya adı yok")))?;
    let remote = join(remote_dir, &name.to_string_lossy());
    if !meta.is_dir() {
        plan.files.push((local.to_path_buf(), remote));
        return Ok(());
    }
    plan.dirs.push((remote.clone(), remote_dir.to_string()));
    for e in std::fs::read_dir(local)? {
        plan_upload(&e?.path(), &remote, plan)?;
    }
    Ok(())
}

fn ensure_remote_dir<T: TlsStream>(ftp: &mut ImplFtpStream<T>, dir: &str, parent: &str, mode: FtpMode) -> io::Result<()> {
    if let Err(e) = ftp.mkdir(dir) {
        // (already there is fine: written into; anything else must not let an empty folder count as uploaded)
        if ftp.cwd(dir).is_err() {
            return Err(wrap_data(tr("FTP klasör oluşturma"), e, mode));
        }
        let _ = ftp.cwd(parent);
    }
    Ok(())
}

fn upload_files_parallel(u: &FtpUrl, plan: &UploadPlan, progress: &Progress) -> io::Result<bool> {
    let workers = transfer_workers(plan.files.len(), FtpMode::Passive);
    let next = AtomicUsize::new(0);
    let aborted = AtomicBool::new(false);
    let completed: Vec<AtomicBool> = (0..plan.files.len()).map(|_| AtomicBool::new(false)).collect();
    let first_error = std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for _ in 0..workers {
            let next = &next;
            let aborted = &aborted;
            let completed = &completed;
            let files = &plan.files;
            handles.push(scope.spawn(move || -> io::Result<()> {
                let mut lease = match SessionConn::acquire(u) {
                    Ok(lease) => lease,
                    Err(e) => {
                        aborted.store(true, Ordering::Relaxed);
                        return Err(e);
                    }
                };
                loop {
                    if aborted.load(Ordering::Relaxed) || progress.cancelled() {
                        aborted.store(true, Ordering::Relaxed);
                        return Ok(());
                    }
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= files.len() {
                        lease.release_now();
                        return Ok(());
                    }
                    let (local, remote) = &files[i];
                    let mode = lease.mode();
                    match upload_file_on(lease.ftp(), local, remote, mode, progress) {
                        Ok(true) => completed[i].store(true, Ordering::Relaxed),
                        Ok(false) => {
                            aborted.store(true, Ordering::Relaxed);
                            return Ok(());
                        }
                        Err(e) => {
                            aborted.store(true, Ordering::Relaxed);
                            return Err(e);
                        }
                    }
                }
            }));
        }
        let mut first = None;
        for handle in handles {
            match handle.join() {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    aborted.store(true, Ordering::Relaxed);
                    if first.is_none() {
                        first = Some(e);
                    }
                }
                Err(_) => {
                    aborted.store(true, Ordering::Relaxed);
                    if first.is_none() {
                        first = Some(fail(tr("FTP oturumu iptal edildi")));
                    }
                }
            }
        }
        first
    });
    if first_error.is_some() && !progress.cancelled() {
        // (some servers allow only one session or data transfer: finish the rest on one connection)
        let mut lease = SessionConn::acquire(u).map_err(for_user)?;
        for (i, (local, remote)) in plan.files.iter().enumerate() {
            if completed[i].load(Ordering::Relaxed) {
                continue;
            }
            if progress.cancelled() {
                return Ok(false);
            }
            let mode = lease.mode();
            if !upload_file_on(lease.ftp(), local, remote, mode, progress)? {
                return Ok(false);
            }
            completed[i].store(true, Ordering::Relaxed);
        }
        lease.release_now();
    }
    if progress.cancelled() {
        return Ok(false);
    }
    Ok(completed.iter().all(|done| done.load(Ordering::Relaxed)))
}

fn upload_tree_inner(local: &Path, dir_url: &str, tracker: Option<&Tracker>, progress: &Progress) -> io::Result<bool> {
    if tracker.is_some_and(|t| t.cancel.load(Ordering::Relaxed)) || progress.cancelled() {
        return Ok(false);
    }
    if std::fs::symlink_metadata(local).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(fail(tr("cannot upload a symbolic link")));
    }
    let u = parsed(dir_url)?;
    let mut plan = UploadPlan { dirs: Vec::new(), files: Vec::new() };
    plan_upload(local, &u.path, &mut plan)?;
    if tracker.is_some_and(|t| t.cancel.load(Ordering::Relaxed)) || progress.cancelled() {
        return Ok(false);
    }
    let mut lease = SessionConn::acquire(&u).map_err(for_user)?;
    let mode = lease.mode();
    for (dir, parent) in &plan.dirs {
        if progress.cancelled() {
            return Ok(false);
        }
        ensure_remote_dir(lease.ftp(), dir, parent, mode)?;
    }
    if plan.files.is_empty() {
        lease.release_now();
        return Ok(true);
    }
    if transfer_workers(plan.files.len(), mode) > 1 {
        lease.release_now();
        return upload_files_parallel(&u, &plan, progress);
    }
    for (local_file, remote) in &plan.files {
        if progress.cancelled() {
            return Ok(false);
        }
        if !upload_file_on(lease.ftp(), local_file, remote, mode, progress)? {
            return Ok(false);
        }
    }
    lease.release_now();
    Ok(true)
}

/// Downloads `url` (a file) to `dest`.
pub fn download(url: &str, dest: &Path) -> io::Result<()> {
    let u = parsed(url)?;
    let mut lease = SessionConn::acquire(&u).map_err(for_user)?;
    let progress = Progress::new(None, 0);
    let mode = lease.mode();
    let ok = download_file_on(lease.ftp(), &u.path, dest, mode, &progress)?;
    if !ok {
        return Err(fail(tr("FTP oturumu iptal edildi")));
    }
    lease.release_now();
    progress.finish();
    Ok(())
}

/// Uploads a local file into the remote directory `dir_url`.
pub fn upload(local: &Path, dir_url: &str) -> io::Result<()> {
    if std::fs::symlink_metadata(local).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(fail(tr("cannot upload a symbolic link")));
    }
    let u = parsed(dir_url)?;
    let name = local.file_name().ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, tr("dosya adı yok")))?;
    let mut lease = SessionConn::acquire(&u).map_err(for_user)?;
    let progress = Progress::new(None, 0);
    let mode = lease.mode();
    let ok = upload_file_on(lease.ftp(), local, &join(&u.path, &name.to_string_lossy()), mode, &progress)?;
    if !ok {
        return Err(fail(tr("FTP oturumu iptal edildi")));
    }
    lease.release_now();
    progress.finish();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[test]
    fn a_child_address_has_slashes_whatever_the_folder_had() {
        assert_eq!(child_url(r"ftp://h:21\DCIM", "a b.jpg"), "ftp://h:21/DCIM/a b.jpg");
        assert_eq!(child_url("ftp://h/", "x"), "ftp://h/x");
        assert_eq!(join("/", "x"), "/x");
        assert_eq!(join("/a", "x"), "/a/x");
    }

    #[test]
    fn parse_urls() {
        let u = FtpUrl::parse("ftp://user:pw@example.com:2121/pub/dir/").unwrap();
        assert_eq!((u.host.as_str(), u.port, u.user.as_deref(), u.path.as_str(), u.tls), ("example.com", 2121, Some("user"), "/pub/dir", false));
        assert!(!format!("{u:?}").contains("pw"), "a password in the address is left out");
        let u = FtpUrl::parse(r"ftp://example.com\pub\x").unwrap();
        assert_eq!((u.port, u.path.as_str(), u.user), (21, "/pub/x", None));
        assert_eq!(FtpUrl::parse("ftp://h").unwrap().path, "/");
        let t = FtpUrl::parse("FTPS://h:990/x").unwrap();
        assert!(t.tls && t.port == 990 && t.path == "/x");
        assert_eq!(FtpUrl::parse("ftp://[::1]:2121/x").unwrap().host, "::1");
        assert!(FtpUrl::parse("http://h").is_none());
        assert!(FtpUrl::parse("ftp:///x").is_none());
        assert!(is_ftp(Path::new("FTP://h/x")));
        assert!(is_ftp(Path::new("ftps://h/x")));
        assert!(!is_ftp(Path::new(r"C:\Öğrenci")));
        assert!(!is_ftp(Path::new(r"C:\aaç")));
    }

    #[test]
    fn safe_leaf_name_rejects_traversal_and_reserved_names() {
        assert_eq!(safe_leaf_name("report.pdf").unwrap(), "report.pdf");
        assert_eq!(safe_leaf_name("my folder").unwrap(), "my folder");
        for bad in ["", ".", "..", "a/b", r"a\b", r"..\..\evil", "C:evil", "CON", "nul.txt", "foo.", "foo ", "a\0b"] {
            assert!(safe_leaf_name(bad).is_err(), "expected {bad:?} to be rejected");
        }
    }

    #[test]
    fn a_password_in_the_address_is_left_out() {
        let u = FtpUrl::parse("ftp://me:secret@h/x").unwrap();
        assert_eq!(u.user.as_deref(), Some("me"));
        assert_eq!(u.target(), "ftp://me@h:21");
        assert!(!format!("{u:?}").contains("secret"));
    }

    #[test]
    fn a_listed_entry_is_hidden_when_its_name_starts_with_a_dot() {
        let e = entry(".bashrc", false, 10, 1_700_000_000_000);
        assert_eq!((e.size, e.modified_ms, e.attrs & 0x2), (10, 1_700_000_000_000, 0x2));
        let d = entry("www", true, 4096, 0);
        assert!(d.is_dir());
        assert_eq!((d.size, d.attrs & 0x2), (0, 0));
    }

    #[test]
    fn a_question_survives_the_error_text_it_travels_in() {
        for wrong in [false, true] {
            let q = Question::Password { target: "me@h:21".into(), wrong };
            assert_eq!(Question::decode(&q.encode()), Some(q));
        }
        assert_eq!(Question::decode("550 denied"), None);
        assert_eq!(Question::decode(&format!("{MARK}what\nx")), None);
    }

    #[test]
    fn saved_options_are_found_by_user_and_server_and_scheme() {
        let _guard = MOCK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let u = FtpUrl::parse("ftps://me@Example.com/x").unwrap();
        assert_eq!(u.target(), "ftps://me@example.com:21");
        let plain = FtpUrl::parse("ftp://me@Example.com/x").unwrap();
        assert_eq!(plain.target(), "ftp://me@example.com:21");
        let opts = FtpOptions {
            host: "example.com".into(),
            port: 21,
            user: Some("me".into()),
            anonymous: false,
            mode: FtpMode::Active,
            tls: true,
        };
        set_sites(vec![opts.clone()]);
        let found = options_for(&u);
        assert_eq!(found, opts);
        let plain_opts = options_for(&plain);
        assert_eq!((plain_opts.mode, plain_opts.anonymous, plain_opts.tls), (FtpMode::Passive, false, false), "a TLS site does not upgrade the plain address");
        set_sites(Vec::new());
        let fallback = options_for(&u);
        assert_eq!((fallback.mode, fallback.anonymous, fallback.tls), (FtpMode::Passive, false, true));
    }

    #[test]
    fn progress_rewind_never_moves_the_bar_backwards() {
        let log = Arc::new(Mutex::new(Vec::<(u32, u32)>::new()));
        let log2 = log.clone();
        let tracker = Tracker::new(Box::new(move |total, done, _| log2.lock().unwrap().push((total, done))), Arc::new(AtomicBool::new(false)));
        let progress = Progress::new(Some(&tracker), 100);
        progress.add(50, "a.txt");
        progress.rewind(50);
        progress.report(Some("b.txt"), true);
        progress.add(25, "b.txt");
        progress.finish();
        let seen = log.lock().unwrap().clone();
        assert!(seen.windows(2).all(|w| w[1].0 >= w[0].0 && w[1].1 >= w[0].1), "progress must not go backwards: {seen:?}");
        assert_eq!(tracker.bytes.get(), (100, 100));
    }

    #[test]
    fn active_mode_errors_name_the_firewall_and_passive_mode() {
        let e = FtpError::ConnectionError(io::Error::new(io::ErrorKind::TimedOut, "timed out"));
        let active = wrap_data("FTP listeleme: {error}", e, FtpMode::Active).to_string();
        assert!(active.contains("firewall") && active.contains("Passive"), "{active}");
        let passive = wrap_data("FTP listeleme: {error}", FtpError::ConnectionError(io::Error::new(io::ErrorKind::TimedOut, "timed out")), FtpMode::Passive).to_string();
        assert!(!passive.contains("firewall"), "{passive}");
    }

    /// Needs a local server: `python -m pyftpdlib -p 2121 -d <dir>` and RF_FTP_TEST=ftp://127.0.0.1:2121
    #[test]
    fn live_server() {
        let Ok(base) = std::env::var("RF_FTP_TEST") else { return };
        let entries = list(&base).expect("list");
        eprintln!("{:?}", entries.iter().map(|e| e.name.to_string()).collect::<Vec<_>>());
        assert!(!entries.is_empty());
        let file = entries.iter().find(|e| !e.is_dir()).expect("a file");
        let dest = std::env::temp_dir().join(format!("rf-ftp-{}", file.name));
        download(&format!("{base}/{}", file.name), &dest).expect("download");
        assert_eq!(std::fs::metadata(&dest).unwrap().len(), file.size);
        let _ = std::fs::remove_file(dest);
    }

    // ---- in-process FTP server for the backend tests ----

    #[derive(Clone, Default)]
    struct MockFs {
        files: HashMap<String, Vec<u8>>,
        dirs: Vec<String>,
    }

    #[derive(Default)]
    struct MockStats {
        connections: AtomicUsize,
        logins: AtomicUsize,
        size_cmds: AtomicUsize,
        dele_cmds: AtomicUsize,
        close_once: AtomicBool,
        reject_rename: AtomicBool,
    }

    struct MockServer {
        addr: SocketAddr,
        stop: Arc<AtomicBool>,
        join: Option<std::thread::JoinHandle<()>>,
        stats: Arc<MockStats>,
    }

    impl Drop for MockServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(j) = self.join.take() {
                let _ = j.join();
            }
            invalidate_pool();
        }
    }

    fn norm(cwd: &str, arg: &str) -> String {
        let p = arg.replace('\\', "/");
        let joined = if p.starts_with('/') { p } else { format!("{cwd}/{p}") };
        let mut out: Vec<&str> = Vec::new();
        for seg in joined.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    out.pop();
                }
                s => out.push(s),
            }
        }
        format!("/{}", out.join("/"))
    }

    fn parent(path: &str) -> String {
        match path.rfind('/') {
            Some(0) | None => "/".to_string(),
            Some(i) => path[..i].to_string(),
        }
    }

    fn mock_server(auth: Option<(&'static str, &'static str)>) -> MockServer {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let stats = Arc::new(MockStats::default());
        let stats2 = stats.clone();
        let fs = Arc::new(Mutex::new(MockFs {
            files: HashMap::from([
                ("/readme.txt".to_string(), b"hello world".to_vec()),
                ("/docs/a.txt".to_string(), b"alpha".to_vec()),
                ("/slow.bin".to_string(), vec![1u8; 200 * 1024]),
                ("/many/one.txt".to_string(), b"one".to_vec()),
                ("/many/two.txt".to_string(), b"two".to_vec()),
                ("/many/three.txt".to_string(), b"three".to_vec()),
                ("/many/four.txt".to_string(), b"four".to_vec()),
                ("/cancel/fast.txt".to_string(), b"fast".to_vec()),
                ("/cancel/slow.bin".to_string(), vec![2u8; 200 * 1024]),
            ]),
            dirs: vec!["/".to_string(), "/docs".to_string(), "/docs/sub".to_string(), "/many".to_string(), "/cancel".to_string()],
        }));
        let fs2 = fs.clone();
        let join = std::thread::spawn(move || {
            while !stop2.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        let fs = fs2.clone();
                        let stats = stats2.clone();
                        std::thread::spawn(move || handle_session(stream, fs, auth, stats));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(5)),
                    Err(_) => break,
                }
            }
        });
        MockServer { addr, stop, join: Some(join), stats }
    }

    fn send(stream: &mut TcpStream, line: &str) {
        let _ = stream.write_all(line.as_bytes());
        let _ = stream.write_all(b"\r\n");
    }

    fn listing(fs: &MockFs, path: &str) -> String {
        let mut out = String::new();
        for d in &fs.dirs {
            if *d != "/" && parent(d) == path {
                out.push_str(&format!("drwxr-xr-x 1 0 0 0 Jan 01 2024 {}\r\n", d.rsplit('/').next().unwrap_or("")));
            }
        }
        for (f, data) in &fs.files {
            if parent(f) == path {
                out.push_str(&format!("-rw-r--r-- 1 0 0 {} Jan 01 2024 {}\r\n", data.len(), f.rsplit('/').next().unwrap_or("")));
            }
        }
        out
    }

    fn handle_session(mut stream: TcpStream, fs: Arc<Mutex<MockFs>>, auth: Option<(&'static str, &'static str)>, stats: Arc<MockStats>) {
        stats.connections.fetch_add(1, Ordering::Relaxed);
        send(&mut stream, "220 mock ftp ready");
        let reader_stream = match stream.try_clone() {
            Ok(s) => s,
            Err(_) => return,
        };
        let mut reader = BufReader::new(reader_stream);
        let mut cwd = "/".to_string();
        let mut user = String::new();
        let mut authed = false;
        let mut pasv: Option<TcpListener> = None;
        let mut active: Option<SocketAddr> = None;
        let mut rename_from: Option<String> = None;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let line = line.trim_end_matches(['\r', '\n']);
            let (cmd, rest) = line.split_once(' ').unwrap_or((line, ""));
            let cmd = cmd.to_ascii_uppercase();
            let arg = rest.trim();
            match cmd.as_str() {
                "USER" => {
                    user = arg.to_string();
                    send(&mut stream, "331 password required");
                }
                "PASS" => {
                    let ok = match auth {
                        Some((u, p)) => user == u && arg == p,
                        None => user == "anonymous" && arg == "anonymous@",
                    };
                    authed = ok;
                    if ok {
                        stats.logins.fetch_add(1, Ordering::Relaxed);
                    }
                    send(&mut stream, if ok { "230 logged in" } else { "530 login incorrect" });
                }
                "QUIT" => {
                    send(&mut stream, "221 bye");
                    break;
                }
                "TYPE" => send(&mut stream, "200 type set"),
                "NOOP" => send(&mut stream, "200 ok"),
                "ABOR" => send(&mut stream, "226 abort successful"),
                "SIZE" => {
                    stats.size_cmds.fetch_add(1, Ordering::Relaxed);
                    let target = norm(&cwd, arg);
                    match fs.lock().unwrap().files.get(&target).map(|d| d.len()) {
                        Some(n) => send(&mut stream, &format!("213 {n}")),
                        None => send(&mut stream, "550 no such file"),
                    }
                }
                "PWD" => send(&mut stream, &format!("257 \"{}\" is current directory", cwd)),
                "CWD" => {
                    let target = norm(&cwd, arg);
                    let exists = fs.lock().unwrap().dirs.contains(&target);
                    if !authed {
                        send(&mut stream, "530 not logged in");
                    } else if exists {
                        cwd = target;
                        send(&mut stream, "250 directory changed");
                    } else {
                        send(&mut stream, "550 no such directory");
                    }
                }
                "PASV" => {
                    let l = TcpListener::bind("127.0.0.1:0").unwrap();
                    let a = l.local_addr().unwrap();
                    let port = a.port();
                    pasv = Some(l);
                    active = None;
                    send(&mut stream, &format!("227 Entering Passive Mode (127,0,0,1,{},{})", port / 256, port % 256));
                }
                "EPSV" => {
                    let l = TcpListener::bind("127.0.0.1:0").unwrap();
                    let port = l.local_addr().unwrap().port();
                    pasv = Some(l);
                    active = None;
                    send(&mut stream, &format!("229 Entering Extended Passive Mode (|||{port}|)"));
                }
                "PORT" => {
                    let nums: Vec<u16> = arg.split(',').filter_map(|s| s.parse().ok()).collect();
                    if nums.len() == 6 {
                        let ip = format!("{}.{}.{}.{}", nums[0], nums[1], nums[2], nums[3]);
                        let port = nums[4] * 256 + nums[5];
                        active = format!("{ip}:{port}").parse().ok();
                        pasv = None;
                        send(&mut stream, "200 PORT command successful");
                    } else {
                        send(&mut stream, "501 bad PORT");
                    }
                }
                "EPRT" => {
                    let parts: Vec<&str> = arg.split('|').filter(|p| !p.is_empty()).collect();
                    if parts.len() == 3 {
                        active = format!("{}:{}", parts[1], parts[2]).parse().ok();
                        pasv = None;
                        send(&mut stream, "200 EPRT command successful");
                    } else {
                        send(&mut stream, "501 bad EPRT");
                    }
                }
                "LIST" | "NLST" => {
                    let target = if arg.is_empty() { cwd.clone() } else { norm(&cwd, arg) };
                    let body = {
                        let fs = fs.lock().unwrap();
                        listing(&fs, &target)
                    };
                    send(&mut stream, "150 opening data connection");
                    if let Some(mut data) = open_data(&mut pasv, &mut active) {
                        let _ = data.write_all(body.as_bytes());
                    }
                    send(&mut stream, "226 transfer complete");
                    if stats.close_once.swap(false, Ordering::Relaxed) {
                        break;
                    }
                }
                "RETR" => {
                    let target = norm(&cwd, arg);
                    let data = fs.lock().unwrap().files.get(&target).cloned();
                    match data {
                        Some(bytes) => {
                            send(&mut stream, "150 opening data connection");
                            if let Some(mut d) = open_data(&mut pasv, &mut active) {
                                if target == "/slow.bin" || target == "/cancel/slow.bin" {
                                    // a trickle so a tracked download can be cancelled halfway
                                    for chunk in bytes.chunks(1024) {
                                        if d.write_all(chunk).is_err() {
                                            break;
                                        }
                                        std::thread::sleep(Duration::from_millis(5));
                                    }
                                } else {
                                    let _ = d.write_all(&bytes);
                                }
                            }
                            send(&mut stream, "226 transfer complete");
                        }
                        None => send(&mut stream, "550 no such file"),
                    }
                }
                "STOR" => {
                    let target = norm(&cwd, arg);
                    send(&mut stream, "150 opening data connection");
                    let mut bytes = Vec::new();
                    if let Some(mut d) = open_data(&mut pasv, &mut active) {
                        if target.starts_with("/slow/") {
                            let mut chunk = [0u8; 1024];
                            loop {
                                match d.read(&mut chunk) {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        bytes.extend_from_slice(&chunk[..n]);
                                        std::thread::sleep(Duration::from_millis(1));
                                    }
                                }
                            }
                        } else {
                            let _ = d.read_to_end(&mut bytes);
                        }
                    }
                    fs.lock().unwrap().files.insert(target, bytes);
                    send(&mut stream, "226 transfer complete");
                }
                "MKD" => {
                    let target = norm(&cwd, arg);
                    fs.lock().unwrap().dirs.push(target.clone());
                    send(&mut stream, &format!("257 \"{target}\" created"));
                }
                "RMD" => {
                    let target = norm(&cwd, arg);
                    fs.lock().unwrap().dirs.retain(|d| *d != target);
                    send(&mut stream, "250 removed");
                }
                "DELE" => {
                    stats.dele_cmds.fetch_add(1, Ordering::Relaxed);
                    let target = norm(&cwd, arg);
                    let removed = fs.lock().unwrap().files.remove(&target).is_some();
                    send(&mut stream, if removed { "250 deleted" } else { "550 no such file" });
                }
                "RNFR" => {
                    let target = norm(&cwd, arg);
                    rename_from = Some(target);
                    send(&mut stream, "350 ready for RNTO");
                }
                "RNTO" => {
                    if stats.reject_rename.load(Ordering::Relaxed) {
                        rename_from = None;
                        send(&mut stream, "550 rename failed");
                        continue;
                    }
                    let to = norm(&cwd, arg);
                    if let Some(from) = rename_from.take() {
                        let mut fs = fs.lock().unwrap();
                        if let Some(v) = fs.files.remove(&from) {
                            fs.files.insert(to, v);
                        } else {
                            for d in &mut fs.dirs {
                                if *d == from {
                                    *d = to.clone();
                                } else if let Some(rest) = d.strip_prefix(&format!("{from}/")) {
                                    *d = format!("{to}/{rest}");
                                }
                            }
                        }
                        send(&mut stream, "250 renamed");
                    } else {
                        send(&mut stream, "503 RNFR first");
                    }
                }
                _ => send(&mut stream, "502 not implemented"),
            }
        }
    }

    fn open_data(pasv: &mut Option<TcpListener>, active: &mut Option<SocketAddr>) -> Option<TcpStream> {
        if let Some(l) = pasv.take() {
            let _ = l.set_nonblocking(false);
            return l.accept().ok().map(|(s, _)| s);
        }
        if let Some(addr) = active.take() {
            return TcpStream::connect(addr).ok();
        }
        None
    }

    static MOCK_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn the_backend_lists_and_transfers_against_a_server() {
        let _guard = MOCK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_sites(Vec::new());
        let srv = mock_server(None);
        let url = format!("ftp://127.0.0.1:{}/", srv.addr.port());
        let entries = list(&url).expect("list");
        let names: Vec<String> = entries.iter().map(|e| e.name.to_string()).collect();
        assert!(names.contains(&"readme.txt".to_string()) && names.contains(&"docs".to_string()), "{names:?}");
        let docs = list(&format!("{url}docs")).expect("list docs");
        assert_eq!(docs.len(), 2); // a.txt and sub

        let tmp = std::env::temp_dir().join(format!("rf-ftp-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let dest = tmp.join("readme.txt");
        download(&format!("{url}readme.txt"), &dest).expect("download");
        assert_eq!(std::fs::read(&dest).unwrap(), b"hello world");

        // mkdir, upload, rename, delete, recursive download
        make_dir(&url, "newdir").expect("mkdir");
        let local = tmp.join("up.txt");
        std::fs::write(&local, b"uploaded").unwrap();
        upload(&local, &format!("{url}newdir")).expect("upload");
        rename(&format!("{url}newdir/up.txt"), "renamed.txt").expect("rename");
        let downloaded = download_into(&format!("{url}docs"), true, &tmp).expect("download folder");
        assert_eq!(std::fs::read(downloaded.join("a.txt")).unwrap(), b"alpha");
        delete(&format!("{url}newdir"), true).expect("delete folder");

        // a directory upload carries its files
        let tree = tmp.join("tree");
        std::fs::create_dir_all(tree.join("inner")).unwrap();
        std::fs::write(tree.join("inner/x.bin"), b"xyz").unwrap();
        upload_tree(&tree, &url).expect("upload tree");
        let after = list(&format!("{url}tree/inner")).expect("listed uploaded tree");
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].name.to_string(), "x.bin");
        assert_eq!(srv.stats.size_cmds.load(Ordering::Relaxed), 0, "untracked transfers need no SIZE probe");

        let _ = std::fs::remove_dir_all(&tmp);
        set_sites(Vec::new());
    }

    #[test]
    fn repeated_listings_reuse_a_connection_and_a_settings_change_drops_it() {
        let _guard = MOCK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_sites(Vec::new());
        let srv = mock_server(None);
        let url = format!("ftp://127.0.0.1:{}/", srv.addr.port());
        assert!(!list(&url).expect("first list").is_empty());
        assert!(!list(&url).expect("second list").is_empty());
        assert_eq!(srv.stats.connections.load(Ordering::Relaxed), 1);
        assert_eq!(srv.stats.logins.load(Ordering::Relaxed), 1);
        set_sites(Vec::new());
        assert!(!list(&url).expect("list after settings change").is_empty());
        assert_eq!(srv.stats.connections.load(Ordering::Relaxed), 2);
        assert_eq!(srv.stats.logins.load(Ordering::Relaxed), 2);
        set_sites(Vec::new());
    }

    #[test]
    fn a_stale_idle_session_reconnects_and_a_delete_runs_once() {
        let _guard = MOCK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_sites(Vec::new());
        let srv = mock_server(None);
        let url = format!("ftp://127.0.0.1:{}/", srv.addr.port());
        assert!(!list(&url).expect("first list").is_empty());
        srv.stats.close_once.store(true, Ordering::Relaxed);
        assert!(!list(&url).expect("list that leaves the pooled session closed").is_empty());
        assert!(!list(&url).expect("list after the server closed the idle session").is_empty());
        assert_eq!(srv.stats.connections.load(Ordering::Relaxed), 2);

        srv.stats.close_once.store(true, Ordering::Relaxed);
        assert!(!list(&url).expect("list before the delete").is_empty());
        delete(&format!("{url}readme.txt"), false).expect("delete after reconnect");
        assert_eq!(srv.stats.connections.load(Ordering::Relaxed), 3);
        assert_eq!(srv.stats.dele_cmds.load(Ordering::Relaxed), 1, "the delete reached the server once");
        set_sites(Vec::new());
    }

    #[test]
    fn tracked_single_download_asks_for_size_but_untracked_does_not() {
        let _guard = MOCK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_sites(Vec::new());
        let srv = mock_server(None);
        let url = format!("ftp://127.0.0.1:{}/", srv.addr.port());
        let tmp = std::env::temp_dir().join(format!("rf-ftp-size-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        download(&format!("{url}readme.txt"), &tmp.join("plain.txt")).expect("untracked download");
        assert_eq!(srv.stats.size_cmds.load(Ordering::Relaxed), 0);
        std::fs::write(tmp.join("readme.txt"), b"old local file").unwrap();
        let tracker = Tracker::new(Box::new(|_, _, _| {}), Arc::new(AtomicBool::new(false)));
        let made = download_into_tracked(&format!("{url}readme.txt"), false, &tmp, &tracker).expect("tracked download").expect("not cancelled");
        assert_eq!(std::fs::read(made).unwrap(), b"hello world", "an existing local file is replaced");
        assert_eq!(srv.stats.size_cmds.load(Ordering::Relaxed), 1);
        let _ = std::fs::remove_dir_all(&tmp);
        set_sites(Vec::new());
    }

    #[test]
    fn parallel_folder_transfers_keep_progress_monotonic_and_work() {
        let _guard = MOCK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_sites(Vec::new());
        let srv = mock_server(None);
        let url = format!("ftp://127.0.0.1:{}/", srv.addr.port());
        let tmp = std::env::temp_dir().join(format!("rf-ftp-parallel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let log = Arc::new(Mutex::new(Vec::<(u32, u32)>::new()));
        let log2 = log.clone();
        let tracker = Tracker::new(Box::new(move |total, done, _| log2.lock().unwrap().push((total, done))), Arc::new(AtomicBool::new(false)));
        let made = download_into_tracked(&format!("{url}many"), true, &tmp, &tracker).expect("parallel download").expect("not cancelled");
        for (name, body) in [("one.txt", b"one".as_slice()), ("two.txt", b"two"), ("three.txt", b"three"), ("four.txt", b"four")] {
            assert_eq!(std::fs::read(made.join(name)).unwrap(), body);
        }
        let (done, total) = tracker.bytes.get();
        assert_eq!((done, total), (15, 15));
        let seen = log.lock().unwrap().clone();
        assert!(seen.windows(2).all(|w| w[1].0 >= w[0].0 && w[1].1 >= w[0].1), "progress must not go backwards: {seen:?}");
        assert!(srv.stats.connections.load(Ordering::Relaxed) >= 2, "the folder uses more than one connection");

        let tree = tmp.join("upmany");
        std::fs::create_dir_all(&tree).unwrap();
        for i in 0..4 {
            std::fs::write(tree.join(format!("u{i}.txt")), vec![b'x'; 32 * 1024]).unwrap();
        }
        let upload_tracker = Tracker::new(Box::new(|_, _, _| {}), Arc::new(AtomicBool::new(false)));
        assert!(upload_tree_tracked(&tree, &url, &upload_tracker).expect("parallel upload"));
        assert_eq!(upload_tracker.bytes.get(), (4 * 32 * 1024, 4 * 32 * 1024));
        let uploaded = list(&format!("{url}upmany")).expect("uploaded folder");
        assert_eq!(uploaded.len(), 4);
        let _ = std::fs::remove_dir_all(&tmp);
        set_sites(Vec::new());
    }

    #[test]
    fn cancelled_upload_leaves_no_partial_or_temporary_remote_file() {
        let _guard = MOCK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_sites(Vec::new());
        let srv = mock_server(None);
        let url = format!("ftp://127.0.0.1:{}/", srv.addr.port());
        make_dir(&url, "slow").expect("make slow dir");
        let tmp = std::env::temp_dir().join(format!("rf-ftp-upload-cancel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let local = tmp.join("big.bin");
        std::fs::write(&local, vec![9u8; 1024 * 1024]).unwrap();
        let cancel_now = Arc::new(AtomicBool::new(false));
        let flag = cancel_now.clone();
        let mid = Tracker::new(
            Box::new(move |_, done, _| {
                if done > 0 {
                    flag.store(true, Ordering::Relaxed);
                }
            }),
            cancel_now,
        );
        let ok = upload_tree_tracked(&local, &format!("{url}slow"), &mid);
        assert!(!ok.unwrap_or(true), "the upload was cancelled");
        let left = list(&format!("{url}slow")).expect("list slow folder");
        let names: Vec<String> = left.iter().map(|e| e.name.to_string()).collect();
        assert!(names.is_empty(), "no final or temporary remote file should remain: {names:?}");
        let _ = std::fs::remove_dir_all(&tmp);
        set_sites(Vec::new());
    }

    #[test]
    fn upload_replaces_existing_file_and_falls_back_when_rename_is_rejected() {
        let _guard = MOCK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_sites(Vec::new());
        let srv = mock_server(None);
        let url = format!("ftp://127.0.0.1:{}/", srv.addr.port());
        let tmp = std::env::temp_dir().join(format!("rf-ftp-upload-replace-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let local = tmp.join("readme.txt");
        std::fs::write(&local, b"first").unwrap();
        upload(&local, &url).expect("replace existing remote file");
        download(&format!("{url}readme.txt"), &tmp.join("first.txt")).expect("download replaced file");
        assert_eq!(std::fs::read(tmp.join("first.txt")).unwrap(), b"first");
        let entries = list(&url).expect("list after replace");
        assert!(entries.iter().all(|e| !e.name.starts_with(".rfpart")), "no temporary remote file remains");

        srv.stats.reject_rename.store(true, Ordering::Relaxed);
        std::fs::write(&local, b"second").unwrap();
        upload(&local, &url).expect("upload falls back to direct STOR when rename is rejected");
        srv.stats.reject_rename.store(false, Ordering::Relaxed);
        download(&format!("{url}readme.txt"), &tmp.join("second.txt")).expect("download fallback result");
        assert_eq!(std::fs::read(tmp.join("second.txt")).unwrap(), b"second");
        let entries = list(&url).expect("list after fallback");
        assert!(entries.iter().all(|e| !e.name.starts_with(".rfpart")), "no temporary remote file remains after fallback");
        let _ = std::fs::remove_dir_all(&tmp);
        set_sites(Vec::new());
    }

    #[test]
    fn parallel_folder_download_can_be_cancelled() {
        let _guard = MOCK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_sites(Vec::new());
        let srv = mock_server(None);
        let url = format!("ftp://127.0.0.1:{}/", srv.addr.port());
        let tmp = std::env::temp_dir().join(format!("rf-ftp-parallel-cancel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let cancel_now = Arc::new(AtomicBool::new(false));
        let flag = cancel_now.clone();
        let mid = Tracker::new(
            Box::new(move |_, done, _| {
                if done > 0 {
                    flag.store(true, Ordering::Relaxed);
                }
            }),
            cancel_now,
        );
        let result = download_into_tracked(&format!("{url}cancel"), true, &tmp, &mid).expect("cancelled folder");
        assert!(result.is_none());
        assert!(!tmp.join("cancel/slow.bin").exists(), "the slow file is removed, not left partial");
        let leftovers: Vec<_> = std::fs::read_dir(tmp.join("cancel"))
            .map(|dir| dir.filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().starts_with(".rfpart")).collect())
            .unwrap_or_default();
        assert!(leftovers.is_empty(), "no temporary download files remain: {leftovers:?}");
        let _ = std::fs::remove_dir_all(&tmp);
        set_sites(Vec::new());
    }

    #[test]
    fn active_mode_uses_a_client_listener() {
        let _guard = MOCK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let srv = mock_server(None);
        let port = srv.addr.port();
        set_sites(vec![FtpOptions {
            host: "127.0.0.1".into(),
            port,
            user: None,
            anonymous: true,
            mode: FtpMode::Active,
            tls: false,
        }]);
        let entries = list(&format!("ftp://127.0.0.1:{port}/")).expect("active list");
        assert!(entries.iter().any(|e| e.name.as_ref() == "readme.txt"));
        assert!(!list(&format!("ftp://127.0.0.1:{port}/")).expect("second active list").is_empty());
        assert_eq!(srv.stats.connections.load(Ordering::Relaxed), 2, "active mode is not pooled");
        set_sites(Vec::new());
    }

    #[test]
    fn tracked_transfers_report_progress_and_honour_cancel() {
        let _guard = MOCK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_sites(Vec::new());
        let srv = mock_server(None);
        let url = format!("ftp://127.0.0.1:{}/", srv.addr.port());
        let tmp = std::env::temp_dir().join(format!("rf-ftp-tracked-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let log = Arc::new(Mutex::new(Vec::<(u32, u32, Option<String>)>::new()));
        let log2 = log.clone();
        let tracker = Tracker::new(Box::new(move |t, d, name| log2.lock().unwrap().push((t, d, name))), Arc::new(AtomicBool::new(false)));
        let local = tmp.join("up.bin");
        std::fs::write(&local, vec![7u8; 200_000]).unwrap();
        assert!(upload_tree_tracked(&local, &url, &tracker).expect("upload"));
        assert!(!log.lock().unwrap().is_empty());
        assert_eq!(tracker.bytes.get(), (200_000, 200_000));
        let dest = download_into_tracked(&format!("{url}up.bin"), false, &tmp, &tracker).expect("download").expect("not cancelled");
        assert_eq!(std::fs::read(&dest).unwrap(), vec![7u8; 200_000]);
        assert_eq!(srv.stats.size_cmds.load(Ordering::Relaxed), 1);
        assert!(delete_tracked(&format!("{url}up.bin"), false, &tracker).expect("delete"));
        // cancelled before it starts: nothing runs and the operations say so
        let cancelled = Tracker::new(Box::new(|_, _, _| {}), Arc::new(AtomicBool::new(true)));
        assert!(!upload_tree_tracked(&local, &url, &cancelled).expect("cancelled upload"));
        assert!(download_into_tracked(&format!("{url}readme.txt"), false, &tmp, &cancelled).expect("cancelled download").is_none());
        assert!(!delete_tracked(&format!("{url}readme.txt"), false, &cancelled).expect("cancelled delete"));
        // cancelled while the file is coming in: no partial file is left under its name
        let cancel_now = Arc::new(AtomicBool::new(false));
        let flag = cancel_now.clone();
        let mid = Tracker::new(
            Box::new(move |_, done, _| {
                if done > 0 {
                    flag.store(true, Ordering::Relaxed);
                }
            }),
            cancel_now,
        );
        let slow = download_into_tracked(&format!("{url}slow.bin"), false, &tmp, &mid).expect("mid-transfer cancel");
        assert!(slow.is_none());
        assert!(!tmp.join("slow.bin").exists(), "no partial destination file");
        let _ = std::fs::remove_dir_all(&tmp);
        set_sites(Vec::new());
    }

    #[test]
    fn a_question_from_a_non_listing_operation_is_readable() {
        let e = asked(Question::Password { target: "ftp://me@h:21".into(), wrong: false });
        let msg = for_user(e).to_string();
        assert!(!msg.contains('\u{1}'), "{msg:?}");
        assert!(msg.contains("password"), "{msg}");
    }

    #[test]
    fn a_named_user_asks_for_a_password_and_a_refused_one_asks_again() {
        let _guard = MOCK_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        set_sites(Vec::new());
        let srv = mock_server(Some(("tester", "secret")));
        let port = srv.addr.port();
        let url = format!("ftp://tester@127.0.0.1:{port}/");
        let target = format!("ftp://tester@127.0.0.1:{port}");
        let e = list(&url).expect_err("no password yet").to_string();
        assert_eq!(Question::decode(&e), Some(Question::Password { target: target.clone(), wrong: false }));
        set_password(&target, "wrong".into());
        let e = list(&url).expect_err("refused").to_string();
        assert_eq!(Question::decode(&e), Some(Question::Password { target: target.clone(), wrong: true }));
        assert!(session_passwords().lock().unwrap().get(&target).is_none(), "a refused password is forgotten");
        set_password(&target, "secret".into());
        assert!(!list(&url).expect("list with the right password").is_empty());
        assert!(session_passwords().lock().unwrap().get(&target).is_some(), "the session keeps it for the next operation");
        let before = srv.stats.connections.load(Ordering::Relaxed);
        assert!(!list(&url).expect("second list").is_empty());
        assert_eq!(srv.stats.connections.load(Ordering::Relaxed), before, "the second list reuses the logged-in connection");
        forget_session_password(&target);
    }
}

/// The WinINet implementation of FTP, kept until the suppaftp backend above has been verified against real servers.
#[allow(dead_code)]
mod wininet_legacy {
    use std::path::Path;

    use rf_core::Entry;
    use windows::Win32::Networking::WinInet::{
        FTP_TRANSFER_TYPE_BINARY, FtpCreateDirectoryW, FtpDeleteFileW, FtpFindFirstFileW, FtpGetFileW, FtpPutFileW, FtpRemoveDirectoryW,
        FtpRenameFileW, INTERNET_DEFAULT_FTP_PORT, INTERNET_FLAG_NO_CACHE_WRITE, INTERNET_FLAG_PASSIVE, INTERNET_FLAG_RELOAD,
        INTERNET_OPEN_TYPE_PRECONFIG, INTERNET_SERVICE_FTP, InternetCloseHandle, InternetConnectW, InternetFindNextFileW, InternetOpenW,
    };
    use windows::Win32::Storage::FileSystem::WIN32_FIND_DATAW;
    use windows::core::PCWSTR;

    use crate::wide::wide;

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct FtpUrl {
        pub host: String,
        pub port: u16,
        pub user: Option<String>,
        pub pass: Option<String>,
        /// Always starts with '/', no trailing '/' except for the root.
        pub path: String,
    }

    pub fn is_ftp(p: &Path) -> bool {
        p.to_str().is_some_and(|s| s.len() > 6 && s.as_bytes()[..6].eq_ignore_ascii_case(b"ftp://"))
    }

    impl FtpUrl {
        pub fn parse(s: &str) -> Option<FtpUrl> {
            let s = s.replace('\\', "/");
            let rest = s.get(..6).filter(|p| p.eq_ignore_ascii_case("ftp://")).map(|_| &s[6..])?;
            let (authority, path) = match rest.find('/') {
                Some(i) => (&rest[..i], &rest[i..]),
                None => (rest, "/"),
            };
            let (cred, hostport) = match authority.rfind('@') {
                Some(i) => (Some(&authority[..i]), &authority[i + 1..]),
                None => (None, authority),
            };
            let (user, pass) = match cred {
                Some(c) => match c.split_once(':') {
                    Some((u, p)) => (Some(u.to_string()), Some(p.to_string())),
                    None => (Some(c.to_string()), None),
                },
                None => (None, None),
            };
            let (host, port) = match hostport.rsplit_once(':') {
                Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => (h, p.parse().ok()?),
                _ => (hostport, INTERNET_DEFAULT_FTP_PORT),
            };
            if host.is_empty() {
                return None;
            }
            let mut path = path.replace("//", "/");
            while path.len() > 1 && path.ends_with('/') {
                path.pop();
            }
            Some(FtpUrl { host: host.to_string(), port, user, pass, path })
        }
    }

    struct Handle(*mut core::ffi::c_void);
    impl Drop for Handle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = InternetCloseHandle(self.0);
                }
            }
        }
    }

    fn wininet_message(code: i32) -> Option<&'static str> {
        Some(match code {
            12002 => crate::tr::tr("zaman aşımı"),
            12007 => crate::tr::tr("sunucu adı çözülemedi"),
            12013 => crate::tr::tr("kullanıcı adı yanlış"),
            12014 => crate::tr::tr("parola yanlış"),
            12015 => crate::tr::tr("oturum açılamadı"),
            12029 => crate::tr::tr("sunucuya bağlanılamadı"),
            12030 => crate::tr::tr("bağlantı kesildi"),
            12031 => crate::tr::tr("bağlantı sunucu tarafından sıfırlandı"),
            12003 => crate::tr::tr("sunucu isteği reddetti"),
            12111 => crate::tr::tr("FTP oturumu iptal edildi"),
            _ => return None,
        })
    }

    fn describe(e: std::io::Error) -> String {
        match e.raw_os_error().and_then(wininet_message) {
            Some(m) => m.to_string(),
            None => e.to_string(),
        }
    }

    fn last_err(what: &str) -> std::io::Error {
        let e = std::io::Error::last_os_error();
        std::io::Error::new(e.kind(), format!("{what}: {}", describe(e)))
    }

    fn connect(u: &FtpUrl) -> std::io::Result<(Handle, Handle)> {
        let agent = wide("rustyfiles");
        let session = Handle(unsafe { InternetOpenW(PCWSTR(agent.as_ptr()), INTERNET_OPEN_TYPE_PRECONFIG.0, PCWSTR::null(), PCWSTR::null(), 0) });
        if session.0.is_null() {
            return Err(last_err("InternetOpen"));
        }
        let host = wide(&u.host);
        let user = u.user.as_deref().map(wide);
        let pass = u.pass.as_deref().map(wide);
        let p = |w: &Option<Vec<u16>>| w.as_ref().map_or(PCWSTR::null(), |w| PCWSTR(w.as_ptr()));
        let conn = Handle(unsafe {
            InternetConnectW(session.0, PCWSTR(host.as_ptr()), u.port, p(&user), p(&pass), INTERNET_SERVICE_FTP, INTERNET_FLAG_PASSIVE, None)
        });
        if conn.0.is_null() {
            return Err(last_err(crate::tr::tr("FTP bağlantısı")));
        }
        Ok((session, conn))
    }

    pub fn list(url: &str) -> std::io::Result<Vec<Entry>> {
        let u = parsed(url)?;
        let (_s, conn) = connect(&u)?;
        list_on(&conn, &u.path)
    }

    fn parsed(url: &str) -> std::io::Result<FtpUrl> {
        FtpUrl::parse(url).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, crate::tr::tr("geçersiz FTP adresi")))
    }

    fn join(dir: &str, name: &str) -> String {
        if dir == "/" { format!("/{name}") } else { format!("{dir}/{name}") }
    }

    pub fn child_url(dir_url: &str, name: &str) -> String {
        format!("{}/{name}", dir_url.replace('\\', "/").trim_end_matches('/'))
    }

    fn failed(what: &str, e: windows::core::Error) -> std::io::Error {
        std::io::Error::other(format!("{what}: {}", describe(std::io::Error::from_raw_os_error(e.code().0 & 0xFFFF))))
    }

    pub fn delete(url: &str, is_dir: bool) -> std::io::Result<()> {
        let u = parsed(url)?;
        let (_s, conn) = connect(&u)?;
        delete_on(&conn, &u.path, is_dir, 0)
    }

    fn delete_on(conn: &Handle, path: &str, is_dir: bool, depth: u32) -> std::io::Result<()> {
        let w = wide(path);
        if !is_dir {
            return unsafe { FtpDeleteFileW(conn.0, PCWSTR(w.as_ptr())) }.map_err(|e| failed(crate::tr::tr("FTP silme"), e));
        }
        if depth > 64 {
            return Err(std::io::Error::other(crate::tr::tr("FTP silme: klasörler çok derin")));
        }
        for e in list_on(conn, path)? {
            delete_on(conn, &join(path, &e.name), e.is_dir(), depth + 1)?;
        }
        unsafe { FtpRemoveDirectoryW(conn.0, PCWSTR(w.as_ptr())) }.map_err(|e| failed(crate::tr::tr("FTP silme"), e))
    }

    pub fn rename(url: &str, new_name: &str) -> std::io::Result<()> {
        let u = parsed(url)?;
        let (_s, conn) = connect(&u)?;
        let parent = u.path.rsplit_once('/').map_or("/", |(p, _)| if p.is_empty() { "/" } else { p }).to_string();
        let (from, to) = (wide(&u.path), wide(join(&parent, new_name)));
        unsafe { FtpRenameFileW(conn.0, PCWSTR(from.as_ptr()), PCWSTR(to.as_ptr())) }
            .map_err(|e| failed(crate::tr::tr("FTP yeniden adlandırma"), e))
    }

    pub fn make_dir(dir_url: &str, name: &str) -> std::io::Result<()> {
        let u = parsed(dir_url)?;
        let (_s, conn) = connect(&u)?;
        let w = wide(join(&u.path, name));
        unsafe { FtpCreateDirectoryW(conn.0, PCWSTR(w.as_ptr())) }.map_err(|e| failed(crate::tr::tr("FTP klasör oluşturma"), e))
    }

    fn safe_leaf_name(name: &str) -> std::io::Result<&str> {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.ends_with(['.', ' '])
            || name.chars().any(|c| matches!(c, '/' | '\\' | ':') || c.is_control())
        {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("unsafe FTP entry name: {name:?}")));
        }
        let stem = name.split('.').next().unwrap_or(name);
        if matches!(
            stem.to_ascii_uppercase().as_str(),
            "CON" | "PRN" | "AUX" | "NUL"
                | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
                | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
        ) {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("reserved FTP entry name: {name:?}")));
        }
        Ok(name)
    }

    pub fn download_into(url: &str, is_dir: bool, dest_dir: &Path) -> std::io::Result<std::path::PathBuf> {
        let u = parsed(url)?;
        let raw_name = u.path.rsplit('/').next().filter(|n| !n.is_empty()).unwrap_or("ftp");
        let name = safe_leaf_name(raw_name)?.to_string();
        let (_s, conn) = connect(&u)?;
        let local = dest_dir.join(&name);
        fetch(&conn, &u.path, is_dir, &local, 0)?;
        Ok(local)
    }

    fn fetch(conn: &Handle, path: &str, is_dir: bool, local: &Path, depth: u32) -> std::io::Result<()> {
        if !is_dir {
            let (remote, l) = (wide(path), wide(local));
            return unsafe {
                FtpGetFileW(conn.0, PCWSTR(remote.as_ptr()), PCWSTR(l.as_ptr()), false, 0, FTP_TRANSFER_TYPE_BINARY.0 | INTERNET_FLAG_RELOAD, None)
            }
            .map_err(|e| failed(crate::tr::tr("FTP indirme"), e));
        }
        if depth > 64 {
            return Err(std::io::Error::other(crate::tr::tr("FTP indirme: klasörler çok derin")));
        }
        std::fs::create_dir_all(local)?;
        for e in list_on(conn, path)? {
            let Ok(leaf) = safe_leaf_name(&e.name) else {
                log::warn!("ftp download: left out {:?} in {path}", e.name);
                continue;
            };
            fetch(conn, &join(path, leaf), e.is_dir(), &local.join(leaf), depth + 1)?;
        }
        Ok(())
    }

    pub fn upload_tree(local: &Path, dir_url: &str) -> std::io::Result<()> {
        if !local.is_dir() {
            return upload(local, dir_url);
        }
        let name = local
            .file_name()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, crate::tr::tr("dosya adı yok")))?
            .to_string_lossy()
            .into_owned();
        if let Err(e) = make_dir(dir_url, &name) {
            log::debug!("ftp mkdir {name}: {e}");
        }
        let inner = child_url(dir_url, &name);
        for e in std::fs::read_dir(local)? {
            upload_tree(&e?.path(), &inner)?;
        }
        Ok(())
    }

    fn list_on(conn: &Handle, path: &str) -> std::io::Result<Vec<Entry>> {
        let pattern = wide(if path == "/" { "/*".to_string() } else { format!("{path}/*") });
        let mut data = WIN32_FIND_DATAW::default();
        let find = Handle(unsafe {
            FtpFindFirstFileW(conn.0, PCWSTR(pattern.as_ptr()), Some(&mut data), INTERNET_FLAG_RELOAD | INTERNET_FLAG_NO_CACHE_WRITE, None)
        });
        let mut out = Vec::new();
        if find.0.is_null() {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error() == Some(18) {
                return Ok(out);
            }
            return Err(std::io::Error::new(e.kind(), crate::tr::tr("FTP listeleme: {error}").replace("{error}", &describe(e))));
        }
        loop {
            if let Some(e) = crate::listing::to_entry(&data) {
                out.push(e);
            }
            if unsafe { InternetFindNextFileW(find.0, &mut data as *mut _ as *mut _) }.is_err() {
                break;
            }
        }
        Ok(out)
    }

    pub fn download(url: &str, dest: &Path) -> std::io::Result<()> {
        let u = FtpUrl::parse(url).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, crate::tr::tr("geçersiz FTP adresi")))?;
        let (_s, conn) = connect(&u)?;
        let remote = wide(&u.path);
        let local = wide(dest);
        unsafe {
            FtpGetFileW(
                conn.0,
                PCWSTR(remote.as_ptr()),
                PCWSTR(local.as_ptr()),
                false,
                0,
                FTP_TRANSFER_TYPE_BINARY.0 | INTERNET_FLAG_RELOAD,
                None,
            )
        }
        .map_err(|e| {
            std::io::Error::other(format!(
                "FTP indirme: {}",
                describe(std::io::Error::from_raw_os_error(e.code().0 & 0xFFFF))
            ))
        })
    }

    pub fn upload(local: &Path, dir_url: &str) -> std::io::Result<()> {
        let u = FtpUrl::parse(dir_url).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, crate::tr::tr("geçersiz FTP adresi")))?;
        let name = local.file_name().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, crate::tr::tr("dosya adı yok")))?;
        let (_s, conn) = connect(&u)?;
        let remote_path = if u.path == "/" { format!("/{}", name.to_string_lossy()) } else { format!("{}/{}", u.path, name.to_string_lossy()) };
        let remote = wide(&remote_path);
        let l = wide(local);
        unsafe { FtpPutFileW(conn.0, PCWSTR(l.as_ptr()), PCWSTR(remote.as_ptr()), FTP_TRANSFER_TYPE_BINARY, None) }.map_err(|e| {
            std::io::Error::other(crate::tr::tr("FTP yükleme: {error}").replace("{error}", &describe(std::io::Error::from_raw_os_error(e.code().0 & 0xFFFF))))
        })
    }
}
