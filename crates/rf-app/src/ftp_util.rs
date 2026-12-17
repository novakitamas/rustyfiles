//! Small path/name helpers for saved FTP locations (shared by Home, sidebar, tags and rename).

use std::path::{Path, PathBuf};

use rf_win::ftp::FtpUrl;

use crate::settings::FtpSite;

fn cleaned_url(path: &Path) -> Option<String> {
    let s = path.to_string_lossy().replace('\\', "/");
    if s.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("ftps://")) || s.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("ftp://")) {
        Some(s)
    } else {
        None
    }
}

/// Whether `path` is an FTP/FTPS address and nothing else.
pub(crate) fn is_ftp_path(path: &Path) -> bool {
    cleaned_url(path).is_some()
}

/// The saved site whose root equals `path` (scheme, host, user, port compared canonically; trailing slash,
/// backslash and case differences do not matter).
pub(crate) fn ftp_site_index(path: &Path, sites: &[FtpSite]) -> Option<usize> {
    let path = cleaned_url(path)?;
    let want = FtpUrl::parse(&path)?;
    if want.path != "/" {
        return None;
    }
    sites.iter().position(|s| {
        FtpUrl::parse(&s.url()).is_some_and(|u| {
            u.path == "/"
                && u.host.eq_ignore_ascii_case(&want.host)
                && u.port == want.port
                && u.tls == want.tls
                && u.user_name().eq_ignore_ascii_case(&want.user_name())
        })
    })
}

/// The parent folder URL and item name of an FTP address, splitting on `/` or `\` after the authority.
pub(crate) fn ftp_parent_and_name(path: &Path) -> Option<(PathBuf, String)> {
    let s = cleaned_url(path)?;
    let scheme_len = if s.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("ftps://")) { 7 } else { 6 };
    let rest = &s[scheme_len..];
    let slash = rest.find('/')?;
    let authority_end = scheme_len + slash;
    let path_part = s[authority_end..].trim_end_matches('/');
    if path_part.is_empty() {
        return None;
    }
    let cut = path_part.rfind('/')?;
    let name = &path_part[cut + 1..];
    if name.is_empty() {
        return None;
    }
    let parent_dir = &path_part[..cut];
    let parent = if parent_dir.is_empty() {
        format!("{}/", &s[..authority_end])
    } else {
        format!("{}{}", &s[..authority_end], parent_dir)
    };
    Some((PathBuf::from(parent), name.to_string()))
}

pub(crate) fn ftp_child_path(parent: &Path, name: &str) -> PathBuf {
    let parent = parent.to_string_lossy().replace('\\', "/");
    PathBuf::from(format!("{}/{}", parent.trim_end_matches('/'), name))
}

fn network_key(target: &Path) -> String {
    let raw = target.to_string_lossy().replace('\\', "/");
    if let Some(u) = FtpUrl::parse(&raw) {
        let path = u.path.trim_end_matches('/');
        return format!("ftp|{}|{}|{}|{}", u.target().to_ascii_lowercase(), u.path, path, u.tls);
    }
    raw.trim_end_matches('/').to_ascii_lowercase()
}

/// The Home/sidebar Network locations: Windows network shortcuts followed by every saved FTP site.
/// A shortcut pointing at the same FTP root as a saved site is replaced by the saved one so there is one tile
/// with the user's chosen name. Sorted naturally by shown name.
pub(crate) fn merge_network_locations(shortcuts: Vec<(String, PathBuf)>, sites: &[FtpSite]) -> Vec<(String, PathBuf)> {
    let site_entries: Vec<(String, PathBuf, String)> = sites
        .iter()
        .map(|s| {
            let path = PathBuf::from(s.url());
            let key = network_key(&path);
            (s.display_name(), path, key)
        })
        .collect();
    let site_keys: std::collections::HashSet<String> = site_entries.iter().map(|(_, _, k)| k.clone()).collect();
    let mut out: Vec<(String, PathBuf)> = shortcuts
        .into_iter()
        .filter(|(_, p)| !site_keys.contains(&network_key(p)))
        .collect();
    out.extend(site_entries.into_iter().map(|(name, path, _)| (name, path)));
    out.sort_by(|a, b| rf_core::sort::natural_cmp(&a.0, &b.0));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(name: Option<&str>, host: &str, port: u16, user: Option<&str>, tls: bool) -> FtpSite {
        FtpSite {
            name: name.map(str::to_string),
            host: host.into(),
            port,
            user: user.map(str::to_string),
            anonymous: false,
            mode: rf_win::ftp::FtpMode::Passive,
            tls,
            remember: false,
        }
    }

    #[test]
    fn ftp_paths_split_into_parent_and_name() {
        let p = |s: &str| PathBuf::from(s);
        assert_eq!(ftp_parent_and_name(&p("ftp://me@host:21/")), None);
        assert_eq!(ftp_parent_and_name(&p("ftp://me@host/dir/file.txt")), Some((PathBuf::from("ftp://me@host/dir"), "file.txt".into())));
        assert_eq!(ftp_parent_and_name(&p("ftps://me@host:2121/")), None);
        assert_eq!(ftp_parent_and_name(&p("ftps://me@host/file.txt")), Some((PathBuf::from("ftps://me@host/"), "file.txt".into())));
        assert_eq!(ftp_parent_and_name(&p("ftp://me@host/dir/sub\\x y.txt")), Some((PathBuf::from("ftp://me@host/dir/sub"), "x y.txt".into())));
        assert_eq!(ftp_parent_and_name(&p(r"\\server\share\x")), None);
        assert_eq!(ftp_parent_and_name(&p("ftp://[::1]:2121/a/b")), Some((PathBuf::from("ftp://[::1]:2121/a"), "b".into())));
    }

    #[test]
    fn saved_sites_match_root_urls_with_slash_case_and_backslash_spellings() {
        let sites = vec![site(Some("Work"), "Example.COM", 21, Some("Me"), false), site(None, "other", 2121, Some("u"), true)];
        assert_eq!(ftp_site_index(&PathBuf::from("ftp://me@example.com/"), &sites), Some(0));
        assert_eq!(ftp_site_index(&PathBuf::from(r"ftp://ME@EXAMPLE.COM\"), &sites), Some(0));
        assert_eq!(ftp_site_index(&PathBuf::from("ftps://u@other:2121/"), &sites), Some(1));
        assert_eq!(ftp_site_index(&PathBuf::from("ftp://me@example.com/sub"), &sites), None);
        assert_eq!(ftp_site_index(&PathBuf::from("ftp://someone@other:2121/"), &sites), None);
        assert_eq!(ftp_site_index(&PathBuf::from(r"\\server\share"), &sites), None);
    }

    #[test]
    fn home_network_locations_include_every_ftp_site_and_keep_the_saved_name() {
        let sites = vec![
            site(Some("Work FTP"), "ftp.example", 21, Some("me"), false),
            site(None, "anon.example", 2121, Some("bob"), true),
        ];
        let shortcuts = vec![
            ("Router".to_string(), PathBuf::from(r"\\SynologyRouter\usbshare1")),
            ("Old FTP".to_string(), PathBuf::from("ftp://ME@ftp.example/")),
        ];
        let merged = merge_network_locations(shortcuts, &sites);
        let names: Vec<&str> = merged.iter().map(|(n, _)| n.as_str()).collect();
        assert!(names.contains(&"Work FTP"), "{names:?}");
        assert!(names.contains(&"Router"), "{names:?}");
        assert!(names.contains(&"ftps://bob@anon.example:2121"), "{names:?}");
        assert!(!names.contains(&"Old FTP"), "a shortcut for the same FTP root is replaced: {names:?}");
        assert_eq!(names.len(), 3, "{names:?}");
    }
}
