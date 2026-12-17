//! Query language for the F1 file search: name terms plus `type:`, `ext:`, `is:` and `folder:` filters.
//!
//! Pure Rust so the parser and type table can be tested without the UI or the Windows index. The search engine
//! (`rf-win::search_engine`) and the command palette both consume [`ParsedQuery`].

use std::path::PathBuf;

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
}
