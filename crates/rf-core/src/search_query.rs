//! Query language for the F1 file search: name terms plus `type:`, `ext:`, `is:` and `folder:` filters.
//!
//! Pure Rust so the parser and type table can be tested without the UI or the Windows index. The search engine
//! (`rf-win::search_engine`) and the command palette both consume [`ParsedQuery`].

use std::cell::RefCell;
use std::path::PathBuf;

use crate::namefilter::NameFilter;

/// Which indexed roots a search looks in.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum FolderScope {
    #[default]
    All,
    /// Local fixed drives only (`folder: local`).
    Local,
    /// Mapped network roots when they are indexed (`folder: network`).
    Network,
    /// One folder subtree (`folder: D:\Projects`).
    Path(PathBuf),
}

/// Base kind of a file name, mirroring the app's extension categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileCategory {
    Image,
    Video,
    Audio,
    Archive,
    Code,
    Document,
    Spreadsheet,
    Pdf,
    Executable,
    Text,
    Other,
}

/// A user-facing `type:` value. `Document` covers documents, sheets, PDFs and plain text, as Explorer does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    Image,
    Video,
    Audio,
    Document,
    Archive,
    Code,
    Executable,
    Text,
    Spreadsheet,
    Pdf,
    Other,
}

impl FileType {
    pub fn parse(value: &str) -> Option<Self> {
        let v = value.trim().to_ascii_lowercase();
        Some(match v.as_str() {
            "image" | "images" | "picture" | "pictures" | "photo" | "photos" | "pic" | "pics" | "resim" | "resimler" => Self::Image,
            "video" | "videos" | "movie" | "movies" | "film" | "filme" => Self::Video,
            "audio" | "music" | "song" | "songs" | "sound" | "muzik" | "müzik" | "ses" => Self::Audio,
            "document" | "documents" | "doc" | "docs" | "belge" | "belgeler" => Self::Document,
            "archive" | "archives" | "zip" | "compressed" | "arsiv" | "arşiv" => Self::Archive,
            "code" | "source" | "kod" => Self::Code,
            "program" | "programs" | "app" | "apps" | "exe" | "executable" | "uygulama" => Self::Executable,
            "text" | "txt" | "metin" => Self::Text,
            "spreadsheet" | "spreadsheets" | "sheet" | "sheets" | "table" | "tablo" => Self::Spreadsheet,
            "pdf" => Self::Pdf,
            "other" | "misc" | "diger" | "diğer" => Self::Other,
            _ => return None,
        })
    }

    pub fn matches(self, category: FileCategory) -> bool {
        use FileCategory as C;
        match self {
            Self::Image => category == C::Image,
            Self::Video => category == C::Video,
            Self::Audio => category == C::Audio,
            Self::Document => matches!(category, C::Document | C::Spreadsheet | C::Pdf | C::Text),
            Self::Archive => category == C::Archive,
            Self::Code => category == C::Code,
            Self::Executable => category == C::Executable,
            Self::Text => category == C::Text,
            Self::Spreadsheet => category == C::Spreadsheet,
            Self::Pdf => category == C::Pdf,
            Self::Other => category == C::Other,
        }
    }
}

/// Category of a lower-case extension (without the dot), using the same table as the folder view's icons/kinds.
pub fn category_for_ext(ext: &str) -> FileCategory {
    use FileCategory::*;
    match ext {
        "png" | "jpg" | "jpeg" | "gif" | "bmp" | "webp" | "tif" | "tiff" | "ico" | "heic" | "heif" | "avif"
        | "svg" | "psd" | "raw" | "cr2" | "cr3" | "nef" | "arw" | "dng" | "jfif" | "exr" | "jxl" | "jxr" | "wdp" => Image,
        "mp4" | "mov" | "mkv" | "avi" | "wmv" | "webm" | "m4v" | "mpg" | "mpeg" | "flv" | "mxf" | "braw"
        | "r3d" | "m2ts" | "mts" | "3gp" | "prproj" | "aep" | "drp" => Video,
        "mp3" | "wav" | "flac" | "aac" | "ogg" | "m4a" | "wma" | "opus" | "aiff" | "aif" | "mid" => Audio,
        "zip" | "7z" | "rar" | "tar" | "gz" | "tgz" | "bz2" | "xz" | "zst" | "cab" | "iso" | "img" | "vhd" | "vhdx" => Archive,
        "rs" | "c" | "h" | "cpp" | "hpp" | "cs" | "js" | "jsx" | "ts" | "tsx" | "py" | "go" | "java" | "kt"
        | "swift" | "rb" | "php" | "html" | "htm" | "css" | "scss" | "json" | "toml" | "yaml" | "yml" | "xml"
        | "sh" | "ps1" | "bat" | "cmd" | "lua" | "sql" | "vue" | "svelte" | "dart" | "zig" | "mjs" | "cjs"
        | "ini" | "cfg" | "lock" => Code,
        "doc" | "docx" | "odt" | "rtf" | "pages" | "ppt" | "pptx" | "key" | "odp" => Document,
        "xls" | "xlsx" | "csv" | "ods" | "numbers" => Spreadsheet,
        "pdf" => Pdf,
        "exe" | "msi" | "appx" | "msix" | "dll" | "sys" | "lnk" | "url" | "com" | "scr" => Executable,
        "txt" | "md" | "log" | "nfo" | "srt" | "vtt" => Text,
        _ => Other,
    }
}

/// Category of a file name (a name with no extension or only an extension such as `.gitignore` is `Other`).
pub fn category_for_name(name: &str) -> FileCategory {
    let Some((stem, ext)) = name.rsplit_once('.') else { return FileCategory::Other };
    if stem.is_empty() || ext.is_empty() {
        return FileCategory::Other;
    }
    if ext.is_ascii() {
        category_for_ext(&ext.to_ascii_lowercase())
    } else {
        use unicode_normalization::UnicodeNormalization as _;
        let ext: String = ext.nfc().flat_map(char::to_lowercase).collect();
        category_for_ext(&ext)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryWarning {
    MissingValue(String),
    UnknownType(String),
    UnknownIs(String),
    /// A negated known filter that is not supported (negative `ext:` works; others are ignored with this warning).
    Unsupported(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedQuery {
    pub raw: String,
    /// Substrings, quoted phrases or globs; all must match the name.
    pub terms: Vec<String>,
    /// Quoted name words (`"2024"`): the whole entry name must equal one of these (folded case/diacritics like terms).
    pub exact_terms: Vec<String>,
    /// `-term` words: none may match the name.
    pub excluded_terms: Vec<String>,
    /// Path-like terms (`.config/opencode`, `D:\Projects`): all must appear as component sequences in the entry path.
    pub path_terms: Vec<String>,
    /// `-path/term` words: none may appear as a component sequence in the entry path.
    pub excluded_path_terms: Vec<String>,
    pub file_types: Vec<FileType>,
    /// Extension lists (lower case, no dot).
    pub extensions: Vec<String>,
    pub excluded_extensions: Vec<String>,
    pub folders_only: bool,
    pub files_only: bool,
    pub scope: FolderScope,
    pub warnings: Vec<QueryWarning>,
}

#[derive(Debug, Clone)]
struct Word {
    text: String,
    quoted: bool,
    /// The part after `key:` was quoted (`folder:"2024"`), though the key itself was not quoted.
    value_quoted: bool,
}

fn words(input: &str) -> Vec<Word> {
    let mut out = Vec::new();
    let mut text = String::new();
    let mut in_quotes = false;
    let mut quoted = false;
    let mut value_quoted = false;
    let mut started = false;
    for ch in input.chars() {
        if ch == '"' {
            if !started {
                quoted = true;
                started = true;
            } else if !in_quotes && text.split_once(':').is_some_and(|(_, rest)| rest.trim_matches('=').is_empty()) {
                value_quoted = true;
            }
            in_quotes = !in_quotes;
            continue;
        }
        if ch.is_whitespace() && !in_quotes {
            if started {
                out.push(Word { text: std::mem::take(&mut text), quoted, value_quoted });
                started = false;
                quoted = false;
                value_quoted = false;
            }
            continue;
        }
        started = true;
        text.push(ch);
    }
    if started {
        out.push(Word { text, quoted, value_quoted });
    }
    out
}

fn known_key(key: &str) -> bool {
    matches!(key, "folder" | "type" | "kind" | "ext" | "is")
}

fn is_absolute_search_path(value: &str) -> bool {
    let b = value.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/'))
        || value.starts_with(r"\\")
        || value.starts_with("//")
}

fn is_path_like(text: &str) -> bool {
    text.contains(['/', '\\']) && text.chars().any(|c| c != '/' && c != '\\')
}

fn next_word_is_filter(w: &Word) -> bool {
    !w.quoted && w.text.split_once(':').is_some_and(|(key, _)| known_key(&key.to_ascii_lowercase()))
}

fn add_extension_list(list: &mut Vec<String>, value: &str) -> bool {
    let mut any = false;
    for part in value.split([',', ';']) {
        let e = part.trim().trim_start_matches('=').trim_start_matches(['*', '.']);
        if e.is_empty() {
            continue;
        }
        let e: String = e.chars().flat_map(char::to_lowercase).collect();
        if !list.contains(&e) {
            list.push(e);
            any = true;
        }
    }
    any
}

/// Parses one search text (without the palette's leading `search ` prefix). Unknown `key:value` words stay ordinary
/// name terms, so typing a colon does not break the query; known keys accept both `key:value` and `key: value`.
/// Words with a path separator match entry paths as component sequences (so `.config/opencode` finds that subfolder and
/// everything under it). Quoted words without a path separator match only entries whose whole name equals the text in
/// quotes (`"2024"` does not match `2024_04`). `folder:` alone filters folders like `is:folder`; `folder: local|network|all`
/// scopes roots, `folder: <absolute path>` scopes that subtree, a relative path scopes matching path components, and any
/// other value filters folders by that name.
pub fn parse(input: &str) -> ParsedQuery {
    let mut q = ParsedQuery { raw: input.to_string(), ..Default::default() };
    let ws = words(input);
    let mut i = 0;
    while i < ws.len() {
        let w = &ws[i];
        i += 1;
        if !w.quoted {
            let (negative, body) = match w.text.strip_prefix('-') {
                Some(rest) if !rest.is_empty() => (true, rest),
                _ => (false, w.text.as_str()),
            };
            if let Some((key, rest)) = body.split_once(':') {
                let key_lower = key.to_ascii_lowercase();
                if known_key(&key_lower) {
                    let mut value = rest.trim_start_matches('=').trim().to_string();
                    let mut value_quoted = w.value_quoted;
                    if value.is_empty() {
                        if i < ws.len() && !next_word_is_filter(&ws[i]) {
                            value = ws[i].text.clone();
                            value_quoted = ws[i].quoted || ws[i].value_quoted;
                            i += 1;
                        } else if key_lower == "folder" {
                            q.folders_only = true;
                            continue;
                        } else {
                            q.warnings.push(QueryWarning::MissingValue(key_lower));
                            continue;
                        }
                    }
                    if negative {
                        if key_lower == "ext" {
                            if !add_extension_list(&mut q.excluded_extensions, &value) {
                                q.warnings.push(QueryWarning::MissingValue(key_lower));
                            }
                        } else {
                            q.warnings.push(QueryWarning::Unsupported(key_lower));
                        }
                        continue;
                    }
                    match key_lower.as_str() {
                        "folder" => {
                            let lower = value.to_ascii_lowercase();
                            match lower.as_str() {
                                "local" => q.scope = FolderScope::Local,
                                "network" | "remote" => q.scope = FolderScope::Network,
                                "all" | "any" => q.scope = FolderScope::All,
                                _ if is_absolute_search_path(&value) => q.scope = FolderScope::Path(PathBuf::from(value)),
                                _ if is_path_like(&value) => {
                                    q.folders_only = true;
                                    q.path_terms.push(value);
                                }
                                _ => {
                                    q.folders_only = true;
                                    if value_quoted {
                                        q.exact_terms.push(value);
                                    } else {
                                        q.terms.push(value);
                                    }
                                }
                            }
                        }
                        "type" | "kind" => {
                            if let Some(t) = FileType::parse(&value) {
                                if !q.file_types.contains(&t) {
                                    q.file_types.push(t);
                                }
                            } else {
                                q.warnings.push(QueryWarning::UnknownType(value.clone()));
                            }
                        }
                        "ext" => {
                            if !add_extension_list(&mut q.extensions, &value) {
                                q.warnings.push(QueryWarning::MissingValue(key_lower));
                            }
                        }
                        "is" => match value.to_ascii_lowercase().as_str() {
                            "folder" | "folders" | "dir" | "directory" | "klasör" | "klasor" => q.folders_only = true,
                            "file" | "files" | "dosya" => q.files_only = true,
                            _ => q.warnings.push(QueryWarning::UnknownIs(value.clone())),
                        },
                        _ => q.terms.push(w.text.clone()),
                    }
                    continue;
                }
            }
            if let Some(term) = w.text.strip_prefix('-')
                && !term.is_empty()
                && !term.starts_with('-')
            {
                if is_path_like(term) {
                    q.excluded_path_terms.push(term.to_string());
                } else {
                    q.excluded_terms.push(term.to_string());
                }
                continue;
            }
        }
        if !w.text.is_empty() {
            if w.quoted {
                if is_path_like(&w.text) {
                    q.path_terms.push(w.text.clone());
                } else {
                    q.exact_terms.push(w.text.clone());
                }
                continue;
            }
            let colon = w.text.split_once(':');
            let drive_path = colon.is_some_and(|(key, rest)| {
                key.len() == 1 && key.as_bytes()[0].is_ascii_alphabetic() && rest.starts_with(['\\', '/'])
            });
            let unknown_key_word = colon.is_some() && !drive_path;
            if !unknown_key_word && is_path_like(&w.text) {
                q.path_terms.push(w.text.clone());
            } else {
                q.terms.push(w.text.clone());
            }
        }
    }
    q
}

impl ParsedQuery {
    /// True when no term or filter is set: the palette shows its examples instead of searching.
    pub fn is_blank(&self) -> bool {
        self.terms.is_empty()
            && self.exact_terms.is_empty()
            && self.excluded_terms.is_empty()
            && self.path_terms.is_empty()
            && self.excluded_path_terms.is_empty()
            && self.file_types.is_empty()
            && self.extensions.is_empty()
            && self.excluded_extensions.is_empty()
            && !self.folders_only
            && !self.files_only
            && self.scope == FolderScope::All
    }

    pub fn has_type_filter(&self) -> bool {
        !self.file_types.is_empty() || !self.extensions.is_empty() || !self.excluded_extensions.is_empty()
    }

    /// True when any name-side predicate is present (terms, exclusions, types or extensions); without it the engine can
    /// scan entries directly and skip the distinct-name pass.
    pub fn has_name_filter(&self) -> bool {
        !self.terms.is_empty() || !self.exact_terms.is_empty() || !self.excluded_terms.is_empty() || self.has_type_filter()
    }
}

/// Lowercases and drops the combining dot above (U+0307) that `"İ".to_lowercase()` yields, so
/// "İ" and "i" compare equal. Dotless ı counts as i, and the Turkish diacritics count as their
/// plain letters too (ş = s, ğ = g, ü = u, ö = o, ç = c, â = a, î = i, û = u): "sarki" finds
/// "Şarkı", as on a keyboard without those letters.
pub fn fold_search(s: &str) -> Vec<char> {
    let mut out = Vec::new();
    fold_search_into(s, &mut out);
    out
}

/// [`fold_search`] into a reusable buffer, without allocating for each name (the Unicode lowercase context of a
/// capital sigma, the only contextual case mapping Rust's `str::to_lowercase` applies, falls back to it).
pub fn fold_search_into(s: &str, out: &mut Vec<char>) {
    out.clear();
    if s.contains('\u{3a3}') {
        for c in s.to_lowercase().chars() {
            fold_char_into(c, out);
        }
    } else {
        for c in s.chars().flat_map(char::to_lowercase) {
            fold_char_into(c, out);
        }
    }
}

fn fold_char_into(c: char, out: &mut Vec<char>) {
    if c == '\u{307}' {
        return;
    }
    out.push(match c {
        'ı' | 'î' => 'i',
        'ş' => 's',
        'ğ' => 'g',
        'ü' | 'û' => 'u',
        'ö' => 'o',
        'ç' => 'c',
        'â' => 'a',
        c => c,
    });
}

thread_local! {
    static FOLDED_SCRATCH: RefCell<Vec<char>> = const { RefCell::new(Vec::new()) };
}

/// `*` = any run (including empty), `?` = exactly one char. Iterative with backtracking.
pub fn glob_match(p: &[char], n: &[char]) -> bool {
    let (mut pi, mut ni) = (0, 0);
    let (mut star, mut mark) = (usize::MAX, 0);
    while ni < n.len() {
        if pi < p.len() && p[pi] == '*' {
            star = pi;
            mark = ni;
            pi += 1;
        } else if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// A compiled name term (folded once, with an ASCII fast path that allocates nothing).
#[derive(Debug, Clone)]
enum PlanPattern {
    All,
    Substr { folded: Vec<char>, ascii: Option<Vec<u8>> },
    Glob { folded: Vec<char> },
    /// `ext:` words inside a plain term: the extension and the remaining name both have to match.
    Ext(Box<PlanPattern>, NameFilter),
}

impl PlanPattern {
    fn compile(text: &str) -> Self {
        if crate::namefilter::has_ext_word(text) {
            let filter = crate::namefilter::parse(text);
            return Self::Ext(Box::new(Self::compile(&filter.name)), filter);
        }
        let folded = fold_search(text.trim());
        if folded.is_empty() {
            return Self::All;
        }
        if folded.iter().any(|&c| c == '*' || c == '?') {
            return Self::Glob { folded };
        }
        let ascii = folded.iter().all(char::is_ascii).then(|| folded.iter().map(|&c| c as u8).collect());
        Self::Substr { folded, ascii }
    }

    fn ascii_fast(&self) -> bool {
        match self {
            Self::All => true,
            Self::Substr { ascii, .. } => ascii.is_some(),
            Self::Glob { .. } => false,
            Self::Ext(inner, _) => inner.ascii_fast(),
        }
    }

    fn matches_ascii(&self, name: &str) -> bool {
        match self {
            Self::All => true,
            Self::Substr { ascii: Some(needle), .. } => find_ascii_ci(name.as_bytes(), needle).is_some(),
            Self::Substr { .. } | Self::Glob { .. } => false,
            Self::Ext(inner, filter) => filter.ext_ok(name) && inner.matches_ascii(name),
        }
    }

    fn matches_folded(&self, name: &str, folded: &[char]) -> bool {
        match self {
            Self::All => true,
            Self::Substr { folded: needle, .. } => folded.len() >= needle.len() && folded.windows(needle.len()).any(|w| w == needle.as_slice()),
            Self::Glob { folded: needle } => glob_match(needle, folded),
            Self::Ext(inner, filter) => filter.ext_ok(name) && inner.matches_folded(name, folded),
        }
    }
}

/// A compiled name-side query, built once per search: every term is folded at compile time, ASCII names are tested
/// without allocating, and a non-ASCII name is folded once for all terms and the exact-name check.
#[derive(Debug, Clone)]
pub struct QueryPlan {
    terms: Vec<PlanPattern>,
    exact: Vec<(Vec<char>, Option<Vec<u8>>)>,
    excluded: Vec<PlanPattern>,
    ext_filter: Option<NameFilter>,
    file_types: Vec<FileType>,
    lower_terms: Vec<String>,
    /// Every pattern and exact term can compare an ASCII name without folding it.
    ascii_patterns: bool,
    /// Every scoring term is ASCII.
    ascii_terms: bool,
}

impl QueryPlan {
    pub fn compile(query: &ParsedQuery) -> Self {
        let terms: Vec<PlanPattern> = query.terms.iter().map(|t| PlanPattern::compile(t)).collect();
        let exact: Vec<(Vec<char>, Option<Vec<u8>>)> = query
            .exact_terms
            .iter()
            .map(|t| fold_search(t))
            .filter(|f| !f.is_empty())
            .map(|f| {
                let ascii = f.iter().all(char::is_ascii).then(|| f.iter().map(|&c| c as u8).collect());
                (f, ascii)
            })
            .collect();
        let excluded: Vec<PlanPattern> = query.excluded_terms.iter().map(|t| PlanPattern::compile(t)).collect();
        let ext_filter = (!query.extensions.is_empty() || !query.excluded_extensions.is_empty()).then(|| NameFilter {
            name: String::new(),
            exts: query.extensions.clone(),
            not_exts: query.excluded_extensions.clone(),
        });
        let lower_terms: Vec<String> = query.terms.iter().map(|t| t.trim().to_lowercase()).collect();
        let ascii_patterns = terms.iter().all(PlanPattern::ascii_fast)
            && excluded.iter().all(PlanPattern::ascii_fast)
            && exact.iter().all(|(_, a)| a.is_some());
        let ascii_terms = lower_terms.iter().all(|t| t.is_ascii());
        Self { terms, exact, excluded, ext_filter, file_types: query.file_types.clone(), lower_terms, ascii_patterns, ascii_terms }
    }

    /// `Some(score)` when the name passes every name-side filter (exact quotes, terms, exclusions, extensions, types);
    /// `None` drops the name.
    pub fn match_name(&self, name: &str) -> Option<i32> {
        let ascii_all = name.is_ascii() && self.ascii_patterns;
        let folded_ok = if ascii_all {
            if !self.exact.is_empty() {
                let all = self.exact.iter().all(|(_, a)| {
                    let needle = a.as_deref().unwrap_or(&[]);
                    name.len() == needle.len() && name.as_bytes().eq_ignore_ascii_case(needle)
                });
                if !all {
                    return None;
                }
            }
            if self.terms.iter().any(|p| !p.matches_ascii(name)) {
                return None;
            }
            if self.excluded.iter().any(|p| p.matches_ascii(name)) {
                return None;
            }
            true
        } else {
            FOLDED_SCRATCH.with(|cell| {
                let mut buf = cell.borrow_mut();
                let folded: &mut Vec<char> = &mut buf;
                fold_search_into(name, folded);
                let folded = folded.as_slice();
                if !self.exact.is_empty() && !self.exact.iter().all(|(f, _)| f.as_slice() == folded) {
                    return false;
                }
                if self.terms.iter().any(|p| !p.matches_folded(name, folded)) {
                    return false;
                }
                if self.excluded.iter().any(|p| p.matches_folded(name, folded)) {
                    return false;
                }
                true
            })
        };
        if !folded_ok {
            return None;
        }
        if let Some(filter) = &self.ext_filter
            && !filter.ext_ok(name)
        {
            return None;
        }
        if !self.file_types.is_empty() {
            let cat = category_for_name(name);
            if !self.file_types.iter().any(|t| t.matches(cat)) {
                return None;
            }
        }
        let mut score = self.score(name);
        if !self.exact.is_empty() {
            score = score.saturating_add(1000);
        }
        Some(score)
    }

    fn score(&self, name: &str) -> i32 {
        if self.lower_terms.is_empty() {
            return 0;
        }
        let ascii_fast = name.is_ascii() && self.ascii_terms;
        let lower_owned;
        let lower: &str = if ascii_fast {
            ""
        } else {
            lower_owned = name.to_lowercase();
            &lower_owned
        };
        let mut total = 0i32;
        for needle in &self.lower_terms {
            let needle = needle.trim();
            if needle.is_empty() {
                continue;
            }
            let part = if needle.contains(['*', '?']) {
                300
            } else if ascii_fast {
                ascii_score_part(name, needle)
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
}

/// Case-insensitive search for an ASCII `needle` in an ASCII `haystack`; the first byte is filtered before
/// comparing the rest, which makes the common "not here" case cheap.
pub fn find_ascii_ci(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if haystack.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let last = haystack.len() - needle.len();
    let mut i = 0;
    while i <= last {
        if haystack[i].eq_ignore_ascii_case(&first) && haystack[i..i + needle.len()].eq_ignore_ascii_case(needle) {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn ascii_score_part(name: &str, needle: &str) -> i32 {
    let (name_b, needle_b) = (name.as_bytes(), needle.as_bytes());
    if name_b.eq_ignore_ascii_case(needle_b) {
        return 1000;
    }
    if name_b.len() >= needle_b.len() && name_b[..needle_b.len()].eq_ignore_ascii_case(needle_b) {
        return 800;
    }
    if name_b.split(|b| !b.is_ascii_alphanumeric()).any(|w| w.eq_ignore_ascii_case(needle_b)) {
        return 650;
    }
    if let Some(pos) = find_ascii_ci(name_b, needle_b) {
        return 500 - (pos.min(100) as i32);
    }
    100
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terms_and_filters_are_parsed_with_and_without_spaces() {
        let q = parse(r#"report ext:pdf,png type: document is:folder folder: "D:\My Folder" -draft"#);
        assert_eq!(q.terms, vec!["report"]);
        assert_eq!(q.excluded_terms, vec!["draft"]);
        assert_eq!(q.extensions, vec!["pdf", "png"]);
        assert_eq!(q.file_types, vec![FileType::Document]);
        assert!(q.folders_only && !q.files_only);
        assert_eq!(q.scope, FolderScope::Path(PathBuf::from(r"D:\My Folder")));
        assert!(q.warnings.is_empty());
    }

    #[test]
    fn local_network_and_default_scopes_and_quoted_phrases() {
        assert_eq!(parse("folder: local").scope, FolderScope::Local);
        assert_eq!(parse("folder:network").scope, FolderScope::Network);
        assert_eq!(parse("folder: local foo").terms, vec!["foo"]);
        let q = parse(r#""annual report" folder: D:\Projects"#);
        assert_eq!(q.exact_terms, vec!["annual report"]);
        assert!(q.terms.is_empty());
        assert_eq!(q.scope, FolderScope::Path(PathBuf::from(r"D:\Projects")));
        assert_eq!(parse("x").scope, FolderScope::All);
        assert!(parse("   ").is_blank());
    }

    #[test]
    fn quoted_words_match_exact_names_and_paths_stay_paths() {
        let q = parse(r#""2024""#);
        assert_eq!(q.exact_terms, vec!["2024"]);
        assert!(q.terms.is_empty() && q.path_terms.is_empty());
        assert!(!q.is_blank() && q.has_name_filter());
        let both = parse(r#"report "2024""#);
        assert_eq!(both.terms, vec!["report"]);
        assert_eq!(both.exact_terms, vec!["2024"]);
        let quoted_path = parse(r#""D:\My Folder""#);
        assert_eq!(quoted_path.path_terms, vec![r"D:\My Folder"]);
        assert!(quoted_path.exact_terms.is_empty());
    }

    #[test]
    fn types_extensions_and_warnings_are_understood() {
        assert!(parse("type:image").file_types == vec![FileType::Image]);
        assert!(parse("type:image type:video").file_types == vec![FileType::Image, FileType::Video]);
        assert!(parse("kind:pdf").file_types == vec![FileType::Pdf]);
        assert!(parse("ext:.JPG;png").extensions == vec!["jpg", "png"]);
        assert!(parse("-ext:tmp").excluded_extensions == vec!["tmp"]);
        let q = parse("type:unknown is:maybe ext:");
        assert!(q.warnings.iter().any(|w| matches!(w, QueryWarning::UnknownType(_))));
        assert!(q.warnings.iter().any(|w| matches!(w, QueryWarning::UnknownIs(_))));
        assert!(q.warnings.iter().any(|w| matches!(w, QueryWarning::MissingValue(_))));
        assert_eq!(parse("note:video").terms, vec!["note:video"], "unknown key stays a name term");
        let neg = parse("-type:image report");
        assert!(neg.warnings.iter().any(|w| matches!(w, QueryWarning::Unsupported(_))));
        assert_eq!(neg.terms, vec!["report"]);
        assert!(!parse("is:folder folder: local").has_name_filter());
        assert!(parse("ext:pdf").has_name_filter());
        assert!(parse("-draft").has_name_filter());
    }

    #[test]
    fn paths_search_subfolders_and_folder_works_with_or_without_a_value() {
        let q = parse(r#".config/opencode C:\Users\Tams -Users\Temp\skip"#);
        assert!(q.terms.is_empty());
        assert_eq!(q.path_terms, vec![".config/opencode", r"C:\Users\Tams"]);
        assert_eq!(q.excluded_path_terms, vec![r"Users\Temp\skip"]);
        assert!(!q.is_blank() && !q.has_name_filter());

        let only = parse("folder:");
        assert!(only.folders_only && only.warnings.is_empty() && !only.is_blank());

        let named = parse("folder: opencode");
        assert!(named.folders_only && named.scope == FolderScope::All);
        assert_eq!(named.terms, vec!["opencode"]);
        let exact_named = parse(r#"folder: "2024""#);
        assert!(exact_named.folders_only);
        assert_eq!(exact_named.exact_terms, vec!["2024"]);
        let same_token = parse(r#"folder:"2024""#);
        assert!(same_token.folders_only);
        assert_eq!(same_token.exact_terms, vec!["2024"]);
        let same_token_path = parse(r#"folder:"D:\My Folder""#);
        assert_eq!(same_token_path.scope, FolderScope::Path(PathBuf::from(r"D:\My Folder")));

        let relative = parse("folder: .config/opencode");
        assert!(relative.folders_only);
        assert_eq!(relative.path_terms, vec![".config/opencode"]);
        assert_eq!(relative.scope, FolderScope::All);

        let local = parse("folder: local");
        assert_eq!(local.scope, FolderScope::Local);
        assert!(!local.folders_only);
        assert_eq!(parse(r#"folder: "D:\My Folder""#).scope, FolderScope::Path(PathBuf::from(r"D:\My Folder")));
    }

    #[test]
    fn category_table_handles_documents_images_code_and_unknowns() {
        assert_eq!(category_for_name("photo.JPG"), FileCategory::Image);
        assert_eq!(category_for_name("main.rs"), FileCategory::Code);
        assert_eq!(category_for_name("report.pdf"), FileCategory::Pdf);
        assert_eq!(category_for_name("sheet.xlsx"), FileCategory::Spreadsheet);
        assert_eq!(category_for_name("readme.md"), FileCategory::Text);
        assert_eq!(category_for_name("archive.7z"), FileCategory::Archive);
        assert_eq!(category_for_name("blob.bin"), FileCategory::Other);
        assert_eq!(category_for_name(".gitignore"), FileCategory::Other);
        assert!(FileType::Document.matches(FileCategory::Pdf));
        assert!(FileType::Document.matches(FileCategory::Spreadsheet));
        assert!(!FileType::Image.matches(FileCategory::Pdf));
    }

    #[test]
    fn fold_search_buffer_reuse_keeps_turkish_and_sigma_context() {
        let mut buf = vec!['x'];
        fold_search_into("IŞIK", &mut buf);
        assert_eq!(buf, vec!['i', 's', 'i', 'k']);
        assert_eq!(buf, fold_search("IŞIK"));
        assert_eq!(fold_search("İ"), vec!['i']);
        fold_search_into("ΟΣ", &mut buf);
        assert_eq!(buf, vec!['ο', 'ς'], "the capital sigma's final form stays contextual");
    }

    #[test]
    fn compiled_plan_matches_exact_quoted_names_case_and_diacritic_folded() {
        let plan = QueryPlan::compile(&parse(r#""2024""#));
        assert!(plan.match_name("2024").is_some());
        assert!(plan.match_name("2024_04").is_none());
        assert!(plan.match_name("2024.txt").is_none());
        let plan = QueryPlan::compile(&parse(r#""IŞIK""#));
        assert!(plan.match_name("ışık").is_some());
        assert!(plan.match_name("Işık").is_some());
        assert!(plan.match_name("ışık.png").is_none(), "exact quote means the whole name");
        // a quoted phrase with a space stays one exact name
        let plan = QueryPlan::compile(&parse(r#""annual report.pdf""#));
        assert!(plan.match_name("Annual Report.PDF").is_some());
        assert!(plan.match_name("annual report.pdf.bak").is_none());
    }

    #[test]
    fn compiled_plan_combines_terms_exclusions_extensions_types_and_fold_scoring() {
        let plan = QueryPlan::compile(&parse(r#"rapor -eski ext:pdf,docx type:document"#));
        assert_eq!(plan.match_name("rapor.pdf"), Some(800 - 9));
        assert_eq!(plan.match_name("Rapor 2026.DOCX"), Some(800 - 15));
        assert!(plan.match_name("eski rapor.pdf").is_none());
        assert!(plan.match_name("rapor.png").is_none());
        let plan = QueryPlan::compile(&parse("rapor"));
        assert!(plan.match_name("rapor").unwrap() > plan.match_name("rapor-2026").unwrap());
        assert!(plan.match_name("rapor-2026").unwrap() > plan.match_name("my-rapor").unwrap());
        assert!(plan.match_name("my-rapor").unwrap() > plan.match_name("other-rapor").unwrap());
        assert!(plan.match_name("other").is_none());
        let plan = QueryPlan::compile(&parse("IŞIK"));
        assert!(plan.match_name("ışık").is_some());
        assert!(plan.match_name("ISIK").is_some());
        let plan = QueryPlan::compile(&parse("*.rs -test"));
        assert!(plan.match_name("main.rs").is_some());
        assert!(plan.match_name("main.rs.txt").is_none());
        assert!(plan.match_name("test.rs").is_none());
        let folders = QueryPlan::compile(&parse("is:folder"));
        // type/folder flags are handled by the caller; name side has no filter
        assert_eq!(folders.match_name("anything"), Some(0));
    }
}
