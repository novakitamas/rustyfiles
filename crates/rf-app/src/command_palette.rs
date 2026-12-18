//! Command palette (Ctrl+Shift+P / F1): fuzzy-filter every command and the folders visited before (`folder_history`, unless
//! `palette_folder_history` is off), or type a path to jump. Opened by Ctrl+P (`SearchFolderHistory`) it lists past folders only;
//! opened by Ctrl+Shift+A (`SearchTabs`) the window's open tabs and the ones closed recently (issue 79, as FilePilot's tab search);
//! its Search command switches in place to the live whole-disk file search, with the visible `search ` prefix typed into
//! the same field and filters such as `type:`, `ext:`, `is:` and `folder:`; Ctrl+Shift+E (`SearchFiles`) opens the same
//! search empty so its placeholder shows.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use gpui_kit::assets::IconName as L;
use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::component::{Icon, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

use crate::actions::*;
use crate::theme::{self, Palette};

#[derive(Clone, Copy, PartialEq, Eq)]
enum CmdSpecial {
    Run,
    EnterSearch,
}

struct Cmd {
    label: &'static str,
    keys: &'static str,
    icon: L,
    action: fn() -> Box<dyn Action>,
    special: CmdSpecial,
}

macro_rules! cmd {
    ($label:expr, $keys:expr, $icon:expr, $act:expr) => {
        Cmd { label: crate::i18n::t($label), keys: $keys, icon: $icon, action: || Box::new($act), special: CmdSpecial::Run }
    };
}

macro_rules! cmd_search {
    ($label:expr, $keys:expr, $icon:expr, $act:expr) => {
        Cmd { label: crate::i18n::t($label), keys: $keys, icon: $icon, action: || Box::new($act), special: CmdSpecial::EnterSearch }
    };
}

/// The commands the palette offers: the two terminal ones only where a terminal can start (`ctx_menu::can_open_terminal`).
fn offered(mut cmds: Vec<Cmd>, terminal: bool) -> Vec<Cmd> {
    if !terminal {
        let ours = [crate::i18n::t("Terminalde aç"), crate::i18n::t("Terminalde yönetici olarak aç")];
        cmds.retain(|c| !ours.contains(&c.label));
    }
    cmds
}

fn commands() -> Vec<Cmd> {
    vec![
        cmd!("Yeni sekme", "Ctrl+T", L::Plus, NewTab),
        cmd!("Yeni pencere", "Ctrl+N", L::AppWindow, NewWindow),
        cmd!("Sekmeyi kapat", "Ctrl+W", L::X, CloseTab),
        // (in the list so that Settings › Keyboard shortcuts shows them and they can be given other keys: issue 1066)
        cmd!("Sonraki sekme", "Ctrl+Tab", L::ChevronRight, NextTab),
        cmd!("Önceki sekme", "Ctrl+Shift+Tab", L::ChevronLeft, PrevTab),
        cmd!("Sekmeyi çoğalt", "Ctrl+Shift+K", L::Copy, DuplicateTab),
        cmd!("Diğer sekmeleri kapat", "", L::X, CloseOtherTabs),
        cmd!("Tüm sekmeleri kapat", "", L::X, CloseAllTabs),
        cmd!("Kapatılan sekmeyi yeniden aç", "Ctrl+Shift+T", L::RotateCcw, ReopenClosedTab),
        cmd!("Yeni klasör", "Ctrl+Shift+N", L::FolderPlus, NewFolder),
        cmd!("Yeni metin belgesi", "", L::FilePlus, NewTextFile),
        cmd!("Bağlantıdan indir…", "", L::Download, DownloadFromLink),
        cmd!("Yenile", "F5", L::RotateCw, Refresh),
        cmd!("Ağ sürücüsüne bağlan…", "", L::Network, MapNetworkDrive),
        cmd!("Add FTP server…", "", L::Network, AddFtpServer),
        cmd!("rustyfiles'ı yeniden başlat", "Ctrl+Alt+Shift+R", L::RotateCw, RestartApp),
        cmd!("Oturumu kaydet…", "", L::Save, SaveSession),
        cmd!("Ağ sürücüsü bağlantısını kes…", "", L::Network, DisconnectNetworkDrive),
        cmd!("Geri", "Alt+←", L::ArrowLeft, GoBack),
        cmd!("İleri", "Alt+→", L::ArrowRight, GoForward),
        cmd!("Üst klasör", "Alt+↑", L::ArrowUp, GoUp),
        cmd!("Ana sayfa", "Alt+Home", L::House, GoHome),
        cmd!("Ayarlar", "Ctrl+,", L::Settings, GoSettings),
        cmd!("Geri dönüşüm kutusu", "", L::Trash, GoRecycleBin),
        cmd!("Adres çubuğuna git", "Ctrl+L", L::TextCursorInput, FocusAddress),
        cmd!("Ara", "Ctrl+F", L::Search, FocusSearch),
        cmd!("Bu klasörü filtrele", "Ctrl+Shift+F", L::ListFilter, ToggleFilter),
        cmd!("Gizli öğeleri göster/gizle", "Ctrl+H", L::Eye, ToggleHidden),
        cmd!("Detay görünümü", "Ctrl+Shift+1", L::List, ViewDetails),
        cmd!("Izgara görünümü", "Ctrl+Shift+2", L::LayoutGrid, ViewGrid),
        cmd!("Sütun görünümü", "Ctrl+Shift+3", L::Columns3, ViewColumns),
        cmd!("Kart görünümü", "Ctrl+Shift+4", L::LayoutList, ViewCards),
        cmd!("Liste görünümü", "Ctrl+Shift+5", L::TextAlignJustify, ViewList),
        cmd!("Fotoğraf görünümü", "Ctrl+Shift+6", L::Images, ViewPhotos),
        cmd!("Simgeleri büyüt", "Ctrl+=", L::ZoomIn, ZoomIn),
        cmd!("Rafa ekle", "Ctrl+Shift+S", L::Inbox, AddToShelf),
        cmd!("Rafı göster/gizle", "", L::Inbox, ToggleShelf),
        cmd!("Tam ekran", "F11", L::Maximize, ToggleFullscreen),
        cmd!("Her zaman üstte", "", L::Pin, ToggleAlwaysOnTop),
        cmd!("Kompakt görünüm", "", L::PictureInPicture2, ToggleCompactOverlay),
        cmd!("Tek tıklama ile açmayı değiştir", "", L::MousePointer, ToggleSingleClick),
        cmd!("Klasör takma adına git", "@", L::AtSign, GoToFolderAlias),
        cmd!("Geçmiş klasörlerde ara", "Ctrl+P", L::Clock, SearchFolderHistory),
        cmd!("Sekmelerde ara", "Ctrl+Shift+A", L::PanelTop, SearchTabs),
        cmd_search!("Search files…", "Ctrl+Shift+E", L::Search, SearchFiles),
        cmd!("Quick jump", "Ctrl+G", L::FolderOpen, QuickJump),
        cmd!("Sağa döndür", "", L::RotateCwSquare, RotateRight),
        cmd!("Sola döndür", "", L::RotateCcwSquare, RotateLeft),
        cmd!("Simgeleri küçült", "Ctrl+-", L::ZoomOut, ZoomOut),
        cmd!("Ada göre sırala, A'dan Z'ye", "", L::ArrowUpDown, SortNameAToZ),
        cmd!("Ada göre sırala, Z'den A'ya", "", L::ArrowUpDown, SortNameZToA),
        cmd!("Değiştirme tarihine göre sırala, en yeni önce", "", L::ArrowUpDown, SortModifiedNewestFirst),
        cmd!("Değiştirme tarihine göre sırala, en eski önce", "", L::ArrowUpDown, SortModifiedOldestFirst),
        cmd!("Oluşturma tarihine göre sırala, en yeni önce", "", L::ArrowUpDown, SortCreatedNewestFirst),
        cmd!("Oluşturma tarihine göre sırala, en eski önce", "", L::ArrowUpDown, SortCreatedOldestFirst),
        cmd!("Türe göre sırala, A'dan Z'ye", "", L::ArrowUpDown, SortTypeAToZ),
        cmd!("Türe göre sırala, Z'den A'ya", "", L::ArrowUpDown, SortTypeZToA),
        cmd!("Boyuta göre sırala, en büyük önce", "", L::ArrowUpDown, SortSizeLargestFirst),
        cmd!("Boyuta göre sırala, en küçük önce", "", L::ArrowUpDown, SortSizeSmallestFirst),
        cmd!("Çift panel aç/kapat", "Ctrl+Shift+D", L::Columns2, ToggleDualPane),
        cmd!("Panel değiştir", "F6", L::ArrowLeftRight, SwitchPane),
        cmd!("Panelleri karşılaştır", "Shift+F2", L::GitCompareArrows, ComparePanes),
        cmd!("Panellerin içeriklerini de karşılaştır", "", L::FileDiff, CompareContents),
        cmd!("Farklı olanları seç", "", L::ListChecks, SelectCompareDifferences),
        cmd!("Bölmeyi yan yana böl", "", L::Columns2, SplitPaneSideBySide),
        cmd!("Bölmeyi üst üste böl", "", L::Rows2, SplitPaneStacked),
        cmd!("Etkin bölmeyi kapat", "Ctrl+Shift+W", L::X, CloseActivePane),
        cmd!("Önizleme paneli", "Alt+P", L::PanelRight, TogglePreview),
        cmd!("Kenar çubuğu", "Ctrl+B", L::PanelLeft, ToggleSidebar),
        cmd!("Terminalde aç", "Ctrl+Shift+`", L::SquareTerminal, OpenTerminal),
        cmd!("Terminalde yönetici olarak aç", "", L::ShieldCheck, OpenTerminalAdmin),
        cmd!("Düzenleyicide aç", "", L::Code, OpenInIde),
        cmd!("Metin düzenleyicide düzenle", "F4", L::FilePen, EditFiles),
        cmd!("Klasörü düzenle", "", L::WandSparkles, OrganizeFolder),
        cmd!("Açık / koyu tema", "Ctrl+Alt+T", L::SunMoon, ToggleTheme),
        cmd!("Yeni pencerede aç", "Ctrl+Alt+Enter", L::AppWindow, OpenInNewWindow),
        cmd!("Tümünü seç", "Ctrl+A", L::SquareCheck, SelectAll),
        cmd!("Seçimi tersine çevir", "", L::ArrowLeftRight, InvertSelection),
        cmd!("Tüm grupları daralt / genişlet", "Ctrl+Shift+G", L::ChevronsDownUp, ToggleAllGroups),
        cmd!("Öğeyi seç/bırak", "Ctrl+Space", L::SquareCheck, ToggleSelection),
        cmd!("Kopyala", "Ctrl+C", L::Copy, CopyItems),
        cmd!("Kes", "Ctrl+X", L::Scissors, CutItems),
        cmd!("Yapıştır", "Ctrl+V", L::ClipboardPaste, PasteItems),
        cmd!("Seçili klasöre yapıştır", "Ctrl+Shift+V", L::ClipboardPaste, PasteIntoSelected),
        cmd!("Kısayol olarak yapıştır", "", L::Link, PasteShortcut),
        cmd!("Geri dönüşüm kutusuna taşı", "Del", L::Trash, DeleteItems),
        cmd!("Kalıcı olarak sil", "Shift+Del", L::TrashOff, DeletePermanently),
        cmd!("Yeniden adlandır", "F2", L::Pencil, RenameItem),
        cmd!("Çoğalt", "Ctrl+Alt+D", L::CopyPlus, DuplicateItems),
        cmd!("Diğer panele kopyala", "Shift+F5", L::CopyPlus, CopyToOtherPane),
        cmd!("Diğer panele taşı", "Shift+F6", L::MoveRight, MoveToOtherPane),
        cmd!("Geri al", "Ctrl+Z", L::Undo2, Undo),
        cmd!("Yolu kopyala", "Ctrl+Shift+C", L::Link, CopyPath),
        cmd!("Adı kopyala", "", L::ClipboardCopy, CopyName),
        cmd!("Adı uzantısız kopyala", "", L::TextCursorInput, CopyNameWithoutExtension),
        cmd!("Birlikte aç…", "", L::AppWindow, OpenWith),
        cmd!("Özellikler", "Alt+Enter", L::Info, Properties),
        cmd!("Sağ tık menüsü", "Shift+F10", L::Menu, ShowContextMenu),
    ]
}

/// (label, shortcut) for every command that has one (shown in Settings).
/// Every command for the shortcut editor: (label, default keys, action short name).
pub fn shortcut_entries() -> Vec<(&'static str, &'static str, String)> {
    commands()
        .into_iter()
        .map(|c| {
            let name = (c.action)().name().rsplit("::").next().unwrap_or_default().to_string();
            (c.label, c.keys, name)
        })
        .collect()
}

pub enum PaletteEvent {
    Dismiss,
    Run(Box<dyn Action>),
    Navigate(PathBuf),
    /// Open a file or go to a folder from the F1 file search.
    OpenPath { path: PathBuf, is_dir: bool },
    /// A tab of the tab search: an open one to switch to, or a closed one to open again (`TabEntry::id`).
    Tab { closed: bool, id: usize },
}

/// One tab the tab search lists.
#[derive(Clone, Debug, PartialEq)]
pub struct TabEntry {
    pub label: String,
    /// The tab's place, written out (its path), matched as well.
    pub detail: String,
    pub closed: bool,
    /// The open tab's index in the window, or the closed one's in the window's list of closed tabs.
    pub id: usize,
}

impl EventEmitter<PaletteEvent> for CommandPalette {}

/// What the palette lists.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PaletteMode {
    /// Commands, and past folders once something is typed (when the setting allows).
    Commands { with_folders: bool },
    /// Past folders only (Ctrl+P).
    Folders,
    /// The window's tabs, open and recently closed (Ctrl+Shift+A).
    Tabs,
    /// Instant whole-disk file search. Ctrl+Shift+E opens it empty with the placeholder; F1's Search command switches
    /// in place and fills the visible `search ` prefix.
    Search,
}

/// One row under the typed path's row.
#[derive(Clone, Debug, PartialEq)]
enum Row {
    /// An index into `cmds`.
    Cmd(usize),
    Folder(PathBuf),
    /// An index into `tabs`.
    Tab(usize),
}

#[derive(Default)]
struct SearchState {
    hits: Vec<rf_win::search_engine::SearchHit>,
    pending: bool,
    generation: u64,
    cancel: Option<Arc<AtomicBool>>,
    parsed: Option<rf_core::search_query::ParsedQuery>,
    ready_roots: usize,
    building_roots: usize,
    failed_roots: usize,
    index_available: bool,
    scope_not_indexed: bool,
    truncated: bool,
    elapsed: Duration,
    warnings: Vec<rf_core::search_query::QueryWarning>,
}

#[derive(Default)]
struct FolderPreviewState {
    path: Option<PathBuf>,
    entries: Vec<rf_core::Entry>,
    loading: bool,
    truncated: bool,
    failed: bool,
}

/// How many rows are listed under the typed path's row. The tab search and file search list every tab or hit and show this many at a
/// time, the rest by scrolling (issue 79: "it can only display a maximum of 12 tabs ... add a scrollbar").
const VISIBLE: usize = 12;
/// A row's height and the gap between two rows.
const ROW_H: f32 = 34.;
const ROW_GAP: f32 = 2.;
/// A search row's pitch in the virtualized list: the row plus the gap below it.
const SEARCH_ROW_H: f32 = ROW_H + ROW_GAP;
/// At most this many past folders among the commands (the folder-only mode lists [`VISIBLE`]).
const FOLDERS_AMONG_COMMANDS: usize = 5;

pub struct CommandPalette {
    input: Entity<InputState>,
    mode: PaletteMode,
    cmds: Vec<Cmd>,
    folders: Vec<crate::folder_history::Visit>,
    tabs: Vec<TabEntry>,
    /// What matches the query, best first (plus an optional path row at the top).
    filtered: Vec<Row>,
    path: Option<PathBuf>,
    selected: usize,
    /// The list's scroll place (the tab search and file search can be longer than what shows).
    scroll: ScrollHandle,
    /// The search modal's virtualized list scroll place (it can hold tens of thousands of hits).
    search_scroll: UniformListScrollHandle,
    search: SearchState,
    images: Entity<crate::image_cache::ImageCache>,
    /// The search modal's preview pane, created the first time Ctrl+Space asks for it.
    preview: Option<Entity<crate::preview::Preview>>,
    preview_open: bool,
    /// Discards a background stat for a preview target the selection has already left.
    preview_generation: u64,
    /// What is inside the selected folder while the preview pane is open on a folder.
    folder_preview: FolderPreviewState,
    folder_cancel: Option<Arc<AtomicBool>>,
    _sub: Subscription,
}

impl Drop for CommandPalette {
    fn drop(&mut self) {
        if let Some(cancel) = self.search.cancel.take() {
            cancel.store(true, Ordering::Relaxed);
        }
        if let Some(cancel) = self.folder_cancel.take() {
            cancel.store(true, Ordering::Relaxed);
        }
    }
}

/// How many of the matching rows a mode lists: every tab and every search hit (scrolling), [`VISIBLE`] of anything else.
fn listed(mode: PaletteMode, matching: usize) -> usize {
    if matches!(mode, PaletteMode::Tabs | PaletteMode::Search) { matching } else { matching.min(VISIBLE) }
}

/// The query text after the palette's visible `search ` prefix.
fn search_query_text(raw: &str) -> &str {
    let trimmed = raw.trim_start();
    if trimmed.get(..6).is_some_and(|head| head.eq_ignore_ascii_case("search")) {
        let rest = &trimmed[6..];
        if rest.is_empty() {
            return "";
        }
        if rest.chars().next().is_some_and(char::is_whitespace) {
            return rest.trim_start();
        }
    }
    raw.trim()
}

/// Ctrl+Space in the search modal toggles the preview pane (plain Space stays the text input's).
fn is_preview_shortcut(keystroke: &Keystroke) -> bool {
    keystroke.key == "space"
        && keystroke.modifiers.control
        && !keystroke.modifiers.alt
        && !keystroke.modifiers.shift
}

/// Folder preview order: folders first, then names case-insensitively.
fn sort_folder_entries(entries: &mut [rf_core::Entry]) {
    entries.sort_by(|a, b| {
        b.is_dir()
            .cmp(&a.is_dir())
            .then_with(|| a.shown().to_lowercase().cmp(&b.shown().to_lowercase()))
    });
}

/// How well `label` matches the lowercase query `q`: a substring (earlier is better), else its letters in order (fewer gaps is
/// better); `None` when it does not match.
pub(crate) fn score(label: &str, q: &str) -> Option<i32> {
    if q.is_empty() {
        return Some(0);
    }
    let l = label.to_lowercase();
    if let Some(i) = l.find(q) {
        return Some(100 - i as i32);
    }
    // subsequence match ("ykl" → "yeni klasör")
    let mut it = l.chars();
    let mut gaps = 0;
    for qc in q.chars() {
        let mut found = false;
        for c in it.by_ref() {
            if c == qc {
                found = true;
                break;
            }
            gaps += 1;
        }
        if !found {
            return None;
        }
    }
    Some(50 - gaps)
}

fn as_path(q: &str) -> Option<PathBuf> {
    let t = q.trim().trim_matches('"');
    let looks = t.len() >= 2 && (t.as_bytes()[1] == b':' || t.starts_with("\\\\") || t.starts_with('%'));
    looks.then(|| PathBuf::from(t))
}

/// The rows matching `query`, best first. Commands: every one while nothing is typed; past folders join them once something is
/// typed (at most [`FOLDERS_AMONG_COMMANDS`], a command first when both match as well). Folder mode: past folders only.
/// The tabs matching `q` (lower case), best first; every tab, open ones first, while nothing is typed.
/// How well a tab with this name and path matches the lowercase query `q`: the name counts a little more than the path. Words
/// separated by spaces each have to match the name or the path, in any order (discussion 1101: "llo rld tyf" found nothing, the
/// spaces were part of the one piece looked for).
fn tab_score(label: &str, detail: &str, q: &str) -> Option<i32> {
    let one = |w: &str| score(label, w).map(|s| s + 10).into_iter().chain(score(detail, w)).max();
    if !q.contains(char::is_whitespace) {
        return one(q);
    }
    q.split_whitespace().map(one).sum::<Option<i32>>()
}

fn filter_tabs(tabs: &[TabEntry], q: &str) -> Vec<Row> {
    let mut by: Vec<(i32, usize)> = tabs
        .iter()
        .enumerate()
        .filter_map(|(i, t)| {
            let s = tab_score(&t.label, &t.detail, q)?;
            Some((s - if t.closed { 1 } else { 0 }, i))
        })
        .collect();
    by.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    by.into_iter().map(|(_, i)| Row::Tab(i)).collect()
}

fn filter(mode: PaletteMode, cmds: &[Cmd], folders: &[crate::folder_history::Visit], query: &str) -> Vec<Row> {
    let q = query.trim().to_lowercase();
    let cmds = if matches!(mode, PaletteMode::Folders | PaletteMode::Tabs | PaletteMode::Search) { &[][..] } else { cmds };
    let mut by_cmd: Vec<(i32, usize)> = cmds.iter().enumerate().filter_map(|(i, c)| score(c.label, &q).map(|s| (s, i))).collect();
    by_cmd.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let by_folder: Vec<(i32, PathBuf)> = match mode {
        PaletteMode::Commands { with_folders: true } if !q.is_empty() => {
            crate::folder_history::rank(folders, &q).into_iter().take(FOLDERS_AMONG_COMMANDS).map(|(s, v)| (s, v.path.clone())).collect()
        }
        PaletteMode::Commands { .. } => Vec::new(),
        PaletteMode::Folders => crate::folder_history::rank(folders, &q).into_iter().map(|(s, v)| (s, v.path.clone())).collect(),
        PaletteMode::Tabs | PaletteMode::Search => Vec::new(),
    };
    // both lists are best first: merge them by how well they match
    let mut out = Vec::with_capacity(by_cmd.len() + by_folder.len());
    let (mut c, mut f) = (by_cmd.into_iter().peekable(), by_folder.into_iter().peekable());
    loop {
        let take_cmd = match (c.peek(), f.peek()) {
            (Some(a), Some(b)) => a.0 >= b.0,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => break,
        };
        if take_cmd {
            out.extend(c.next().map(|(_, i)| Row::Cmd(i)));
        } else {
            out.extend(f.next().map(|(_, p)| Row::Folder(p)));
        }
    }
    out
}

impl CommandPalette {
    fn reset_scroll(&mut self) {
        self.scroll.set_offset(point(px(0.), px(0.)));
        self.search_scroll.scroll_to_item(0, ScrollStrategy::Top);
    }

    fn scroll_selected(&self) {
        if self.mode == PaletteMode::Search {
            self.search_scroll.scroll_to_item(self.selected, ScrollStrategy::Nearest);
        } else {
            self.scroll.scroll_to_item(self.selected);
        }
    }

    /// `folders`: the remembered folders, most recent first (`folder_history::snapshot`); unused when the mode lists none.
    pub fn new(
        mode: PaletteMode,
        folders: Vec<crate::folder_history::Visit>,
        tabs: Vec<TabEntry>,
        terminal: bool,
        images: Entity<crate::image_cache::ImageCache>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let hint = match mode {
            PaletteMode::Commands { .. } => crate::t!("Komut ara veya yol yaz…"),
            PaletteMode::Folders => crate::t!("Geçmiş klasörlerde ara…"),
            PaletteMode::Tabs => crate::t!("Sekmelerde ara…"),
            PaletteMode::Search => crate::t!("Search files and folders…"),
        };
        let input = cx.new(|cx| InputState::new(window, cx).placeholder(hint));
        let sub = cx.subscribe_in(&input, window, |this, _, ev: &InputEvent, window, cx| match ev {
            InputEvent::Change => this.refilter(cx),
            InputEvent::PressEnter { .. } => this.run_selected(window, cx),
            _ => {}
        });
        input.update(cx, |s, cx| s.focus(window, cx));
        let cmds = if matches!(mode, PaletteMode::Folders | PaletteMode::Tabs | PaletteMode::Search) { Vec::new() } else { offered(commands(), terminal) };
        let mut this = Self {
            input,
            mode,
            cmds,
            folders,
            tabs,
            filtered: Vec::new(),
            path: None,
            selected: 0,
            scroll: ScrollHandle::new(),
            search_scroll: UniformListScrollHandle::new(),
            search: SearchState::default(),
            images,
            preview: None,
            preview_open: false,
            preview_generation: 0,
            folder_preview: FolderPreviewState::default(),
            folder_cancel: None,
            _sub: sub,
        };
        this.refilter(cx);
        this
    }

    fn enter_search_mode(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.mode = PaletteMode::Search;
        self.path = None;
        self.filtered.clear();
        self.selected = 0;
        self.reset_scroll();
        self.input.update(cx, |s, cx| {
            s.set_value("search ", window, cx);
            s.set_selected_range(7..7, cx);
            s.focus(window, cx);
        });
        self.refilter(cx);
        cx.notify();
    }

    fn refilter(&mut self, cx: &mut Context<Self>) {
        let raw = self.input.read(cx).value().to_string();
        if self.mode == PaletteMode::Search {
            self.path = None;
            self.search_for(&raw, cx);
            return;
        }
        // (the tab search takes no typed path)
        self.path = as_path(&raw).filter(|_| self.mode != PaletteMode::Tabs).map(|_| PathBuf::from(raw.trim().trim_matches('"')));
        self.filtered = if self.mode == PaletteMode::Tabs { filter_tabs(&self.tabs, &raw.trim().to_lowercase()) } else { filter(self.mode, &self.cmds, &self.folders, &raw) };
        self.selected = 0;
        self.reset_scroll();
        cx.notify();
    }

    fn search_for(&mut self, raw: &str, cx: &mut Context<Self>) {
        if let Some(cancel) = self.search.cancel.take() {
            cancel.store(true, Ordering::Relaxed);
        }
        self.search.generation = self.search.generation.wrapping_add(1);
        let generation = self.search.generation;
        let parsed = rf_core::search_query::parse(search_query_text(raw));
        let blank = parsed.is_blank();
        self.search.warnings = parsed.warnings.clone();
        self.search.parsed = Some(parsed.clone());
        self.search.hits.clear();
        self.filtered.clear();
        self.search.pending = false;
        self.search.ready_roots = 0;
        self.search.building_roots = 0;
        self.search.failed_roots = 0;
        self.search.index_available = false;
        self.search.scope_not_indexed = false;
        self.search.truncated = false;
        self.search.elapsed = Duration::ZERO;
        self.selected = 0;
        self.reset_scroll();
        if blank {
            if self.preview_open {
                self.clear_preview_target(cx);
            }
            cx.notify();
            return;
        }
        let settings = cx.global::<crate::settings::Settings>();
        let include_hidden = settings.search_show_hidden;
        let use_everything = settings.search_use_everything;
        // 0 = every match: the modal's virtualized list shows all findings like Everything's window.
        let request = rf_win::search_engine::SearchRequest { query: parsed, include_hidden, max_results: 0, use_everything };
        let cancel = Arc::new(AtomicBool::new(false));
        self.search.cancel = Some(cancel.clone());
        self.search.pending = true;
        cx.spawn(async move |this, cx| {
            let token = cancel.clone();
            let response = cx.background_spawn(async move { rf_win::search_engine::search(&request, &token) }).await;
            let _ = this.update(cx, |pal, cx| pal.apply_search(generation, response, cx));
        })
        .detach();
        cx.notify();
    }

    fn apply_search(&mut self, generation: u64, response: rf_win::search_engine::SearchResponse, cx: &mut Context<Self>) {
        if generation != self.search.generation || self.mode != PaletteMode::Search || response.cancelled {
            return;
        }
        self.search.pending = false;
        self.search.cancel = None;
        self.search.hits = response.hits;
        self.search.ready_roots = response.ready_roots;
        self.search.building_roots = response.building_roots;
        self.search.failed_roots = response.failed_roots;
        self.search.index_available = response.index_available;
        self.search.scope_not_indexed = response.scope_not_indexed;
        self.search.truncated = response.truncated;
        self.search.elapsed = response.elapsed;
        self.filtered.clear();
        self.selected = 0;
        self.reset_scroll();
        if self.preview_open {
            self.refresh_preview(cx);
        }
        cx.notify();
    }

    /// The hit the keyboard is standing on in Search mode (also respecting the optional path row).
    fn selected_search_hit(&self) -> Option<&rf_win::search_engine::SearchHit> {
        if self.mode != PaletteMode::Search {
            return None;
        }
        let mut ix = self.selected;
        if self.path.is_some() {
            if ix == 0 {
                return None;
            }
            ix -= 1;
        }
        self.search.hits.get(ix)
    }

    fn ensure_preview(&mut self, cx: &mut Context<Self>) -> Entity<crate::preview::Preview> {
        if self.preview.is_none() {
            let images = self.images.clone();
            self.preview = Some(cx.new(|cx| crate::preview::Preview::new(images, cx)));
        }
        self.preview.clone().expect("preview was just created")
    }

    fn cancel_folder_listing(&mut self) {
        if let Some(cancel) = self.folder_cancel.take() {
            cancel.store(true, Ordering::Relaxed);
        }
        self.folder_preview = FolderPreviewState::default();
    }

    fn clear_preview_target(&mut self, cx: &mut Context<Self>) {
        self.preview_generation = self.preview_generation.wrapping_add(1);
        self.cancel_folder_listing();
        let occluded = !self.preview_open;
        if let Some(pv) = self.preview.clone() {
            pv.update(cx, |pv, cx| {
                pv.set_target(None, cx);
                pv.set_occluded(occluded);
            });
        }
    }

    /// Reads the selected folder's top-level entries off the UI thread for the preview pane.
    fn start_folder_listing(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        if let Some(cancel) = self.folder_cancel.take() {
            cancel.store(true, Ordering::Relaxed);
        }
        self.preview_generation = self.preview_generation.wrapping_add(1);
        let generation = self.preview_generation;
        let cancel = Arc::new(AtomicBool::new(false));
        self.folder_cancel = Some(cancel.clone());
        self.folder_preview = FolderPreviewState { path: Some(path.clone()), loading: true, ..Default::default() };
        let work_path = path.clone();
        let work = cx.background_spawn(async move {
            const MAX_ENTRIES: usize = 400;
            let reached = AtomicBool::new(false);
            let mut entries: Vec<rf_core::Entry> = Vec::new();
            let result = rf_win::list_dir(
                &work_path,
                512,
                &|| cancel.load(Ordering::Relaxed) || reached.load(Ordering::Relaxed),
                &mut |batch| {
                    if entries.len() >= MAX_ENTRIES {
                        reached.store(true, Ordering::Relaxed);
                        return;
                    }
                    let room = MAX_ENTRIES - entries.len();
                    if batch.len() > room {
                        reached.store(true, Ordering::Relaxed);
                    }
                    entries.extend(batch.into_iter().take(room));
                },
            );
            let truncated = reached.load(Ordering::Relaxed);
            let failed = result.is_err() && !truncated && !cancel.load(Ordering::Relaxed);
            sort_folder_entries(&mut entries);
            (entries, truncated, failed)
        });
        cx.spawn(async move |this, cx| {
            let (entries, truncated, failed) = work.await;
            let _ = this.update(cx, |pal, cx| {
                if pal.preview_generation != generation
                    || !pal.preview_open
                    || pal.mode != PaletteMode::Search
                    || pal.folder_preview.path.as_ref() != Some(&path)
                {
                    return;
                }
                pal.folder_preview.entries = entries;
                pal.folder_preview.loading = false;
                pal.folder_preview.truncated = truncated;
                pal.folder_preview.failed = failed;
                cx.notify();
            });
        })
        .detach();
    }

    /// Shows the selected search hit in the preview pane: folders list their contents; files read their Entry off
    /// the UI thread; until that arrives a minimal Entry (name/kind) lets the pane draw the icon and name at once.
    fn refresh_preview(&mut self, cx: &mut Context<Self>) {
        if !self.preview_open || self.mode != PaletteMode::Search {
            return;
        }
        let Some((path, name, is_dir)) = self.selected_search_hit().map(|h| (h.path.clone(), h.name.clone(), h.is_dir)) else {
            self.clear_preview_target(cx);
            return;
        };
        if is_dir {
            let pv = self.ensure_preview(cx);
            pv.update(cx, |pv, cx| {
                pv.set_target(None, cx);
                pv.set_occluded(false);
            });
            self.start_folder_listing(path, cx);
            return;
        }
        self.cancel_folder_listing();
        self.preview_generation = self.preview_generation.wrapping_add(1);
        let generation = self.preview_generation;
        let pv = self.ensure_preview(cx);
        let fallback = rf_core::Entry::new(
            &name,
            if is_dir { rf_core::EntryKind::Dir } else { rf_core::EntryKind::File },
            0,
            0,
            0,
            if is_dir { rf_core::attrs::DIRECTORY } else { 0 },
        );
        pv.update(cx, |pv, cx| {
            pv.set_occluded(false);
            pv.set_target(Some((path.clone(), fallback)), cx);
        });
        let stat_path = path.clone();
        cx.spawn(async move |this, cx| {
            let stat_target = stat_path.clone();
            let entry = cx
                .background_spawn(async move {
                    let dir = stat_target.parent()?.to_path_buf();
                    let name = stat_target.file_name()?.to_string_lossy().into_owned();
                    rf_win::stat_entry(&dir, &name).ok().flatten()
                })
                .await;
            let Some(entry) = entry else { return };
            let _ = this.update(cx, |pal, cx| {
                if pal.preview_generation != generation || !pal.preview_open || pal.mode != PaletteMode::Search {
                    return;
                }
                if let Some(pv) = pal.preview.clone() {
                    pv.update(cx, |pv, cx| {
                        pv.set_occluded(false);
                        pv.set_target(Some((stat_path, entry)), cx);
                    });
                }
            });
        })
        .detach();
    }

    fn toggle_preview(&mut self, cx: &mut Context<Self>) {
        if self.mode != PaletteMode::Search {
            return;
        }
        if self.preview_open {
            self.preview_open = false;
            self.clear_preview_target(cx);
        } else {
            if self.selected_search_hit().is_none() {
                return;
            }
            self.preview_open = true;
            let _ = self.ensure_preview(cx);
            self.refresh_preview(cx);
        }
        cx.notify();
    }

    fn search_empty(&self, p: &Palette) -> AnyElement {
        let blank = self.search.parsed.as_ref().is_none_or(rf_core::search_query::ParsedQuery::is_blank);
        let mut out = div().p_3().flex().flex_col().gap_1().text_sm().text_color(p.text_secondary);
        if blank {
            out = out
                .child(div().child(crate::t!("Type a name to search indexed drives instantly.")))
                .child(div().text_xs().child(crate::t!("Filters: type:image  ext:png,jpg  is:folder  folder: local  .config/opencode")));
        } else if self.search.pending {
            out = out.child(div().child(crate::t!("Searching…")));
        } else if self.search.scope_not_indexed {
            out = out.child(div().child(crate::t!("This folder is not in the file search index.")));
        } else if self.search.ready_roots == 0 {
            let msg = if self.search.building_roots > 0 {
                crate::t!("The file search index is still building…")
            } else if self.search.failed_roots > 0 {
                crate::t!("The file search index could not be built for these drives.")
            } else if self.search.index_available {
                crate::t!("No indexed drives match this search filter.")
            } else {
                crate::t!("Turn on the name index in Settings to search all drives.")
            };
            out = out.child(div().child(msg));
        } else {
            out = out.child(div().child(crate::t!("No matching files or folders")));
        }
        if !self.search.warnings.is_empty() {
            out = out.child(div().text_xs().text_color(p.danger).child(crate::t!("Some filters were ignored or have an unknown value.")));
        }
        out.into_any_element()
    }

    fn search_footer(&self, p: &Palette) -> AnyElement {
        let mut text = if self.search.pending {
            crate::t!("Searching…").to_string()
        } else {
            format!("{} · {} ms", crate::i18n::items(self.search.hits.len()), self.search.elapsed.as_millis())
        };
        if self.search.truncated {
            text.push_str(" · ");
            text.push_str(crate::t!("More results are not shown"));
        }
        if self.search.building_roots > 0 {
            text.push_str(" · ");
            text.push_str(crate::t!("Index is building for some drives"));
        }
        text.push_str(" · ");
        text.push_str(crate::t!("Ctrl+Space preview"));
        div().px_3().pb_1().text_xs().text_color(p.text_tertiary).child(text).into_any_element()
    }

    fn render_folder_preview(&self, p: &Palette) -> AnyElement {
        let name = self
            .folder_preview
            .path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut col = v_flex()
            .id("folder-preview")
            .size_full()
            .p_3()
            .gap_2()
            .overflow_y_scroll();
        col = col.child(
            h_flex()
                .gap_2()
                .items_center()
                .child(Icon::new(L::Folder).size(px(18.)).text_color(p.text_secondary))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .overflow_hidden()
                        .whitespace_nowrap()
                        .text_ellipsis()
                        .text_sm()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(crate::rtl::display_text(&name)),
                ),
        );
        if self.folder_preview.loading {
            col = col.child(div().text_sm().text_color(p.text_secondary).child(crate::t!("Yükleniyor…")));
        } else if self.folder_preview.failed {
            col = col.child(div().text_sm().text_color(p.text_secondary).child(crate::t!("Klasör açılamadı")));
        } else if self.folder_preview.entries.is_empty() {
            col = col.child(div().text_sm().text_color(p.text_secondary).child(crate::t!("Bu klasör boş")));
        } else {
            let header = format!(
                "{} — {}{}",
                crate::t!("Folder contents"),
                crate::i18n::items(self.folder_preview.entries.len()),
                if self.folder_preview.truncated { "+" } else { "" },
            );
            col = col.child(div().text_xs().text_color(p.text_secondary).child(header));
            let rows = self.folder_preview.entries.iter().map(|e| {
                let dir = e.is_dir();
                h_flex()
                    .gap_2()
                    .items_center()
                    .h(px(24.))
                    .text_xs()
                    .child(Icon::new(if dir { L::Folder } else { L::File }).size(px(13.)).text_color(p.text_secondary))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .overflow_hidden()
                            .whitespace_nowrap()
                            .text_ellipsis()
                            .child(crate::rtl::display_text(e.shown())),
                    )
                    .children((!dir).then(|| {
                        div()
                            .text_color(p.text_tertiary)
                            .child(rf_core::format::size(e.size))
                    }))
            });
            col = col.child(v_flex().w_full().gap(px(1.)).children(rows));
        }
        col.into_any_element()
    }

    /// The rows drawn (and walked by Up/Down): the path row and the listed others (`listed`).
    fn rows(&self) -> usize {
        if self.mode == PaletteMode::Search {
            return self.search.hits.len() + usize::from(self.path.is_some());
        }
        listed(self.mode, self.filtered.len()) + usize::from(self.path.is_some())
    }

    fn run_selected(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let mut ix = self.selected;
        if let Some(p) = &self.path {
            if ix == 0 {
                cx.emit(PaletteEvent::Navigate(p.clone()));
                return;
            }
            ix -= 1;
        }
        if self.mode == PaletteMode::Search {
            if let Some(hit) = self.search.hits.get(ix) {
                cx.emit(PaletteEvent::OpenPath { path: hit.path.clone(), is_dir: hit.is_dir });
            }
            return;
        }
        match self.filtered.get(ix) {
            Some(Row::Cmd(ci)) => {
                if self.cmds[*ci].special == CmdSpecial::EnterSearch {
                    self.enter_search_mode(window, cx);
                } else {
                    cx.emit(PaletteEvent::Run((self.cmds[*ci].action)()));
                }
            }
            Some(Row::Folder(p)) => cx.emit(PaletteEvent::Navigate(p.clone())),
            Some(Row::Tab(ti)) => {
                let t = &self.tabs[*ti];
                cx.emit(PaletteEvent::Tab { closed: t.closed, id: t.id })
            }
            None => {}
        }
    }

    fn row(&self, ix: usize, icon: L, label: String, keys: SharedString, p: &Palette, cx: &mut Context<Self>) -> AnyElement {
        let sel = ix == self.selected;
        h_flex()
            .id(("pal", ix))
            .w_full()
            .h(px(ROW_H))
            .flex_shrink_0()
            .px_3()
            .gap_3()
            .items_center()
            .rounded(theme::RADIUS_SM)
            .text_sm()
            .when(sel, |d| d.bg(p.selection))
            .when(!sel, |d| d.hover(|s| s.bg(p.hover)))
            .child(Icon::new(icon).size(px(16.)).text_color(if sel { p.accent } else { p.text_secondary }))
            .child(div().flex_1().min_w_0().overflow_hidden().text_ellipsis().whitespace_nowrap().child(label))
            // (a folder's full path here can be long: it gives way first)
            .when(!keys.is_empty(), |d| {
                d.child(
                    div()
                        .max_w(px(320.))
                        .min_w_0()
                        .overflow_hidden()
                        .text_ellipsis()
                        .whitespace_nowrap()
                        .text_xs()
                        .text_color(p.text_tertiary)
                        .child(keys),
                )
            })
            .on_click(cx.listener(move |this, _, window, cx| {
                this.selected = ix;
                this.run_selected(window, cx);
            }))
            .into_any_element()
    }

    /// The rows of the full file-search list the virtualized list asks for (only the visible range is built).
    fn render_search_rows(&mut self, range: std::ops::Range<usize>, p: &Palette, cx: &mut Context<Self>) -> Vec<AnyElement> {
        range
            .filter_map(|ix| {
                let (icon, label, detail) = {
                    let hit = self.search.hits.get(ix)?;
                    let detail = hit.path.parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
                    (if hit.is_dir { L::Folder } else { L::File }, hit.name.clone(), detail)
                };
                Some(div().w_full().pb(px(ROW_GAP)).child(self.row(ix, icon, label, detail.into(), p, cx)).into_any_element())
            })
            .collect()
    }
}

impl Render for CommandPalette {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = Palette::for_window(window);
        let search_mode = self.mode == PaletteMode::Search;
        // (as high as `VISIBLE` rows at most: a longer list scrolls, and the row the keyboard is on is kept in view)
        let (list, scrolls): (AnyElement, bool) = if search_mode {
            let count = self.rows();
            let pal = p;
            let list = if count == 0 {
                div().into_any_element()
            } else {
                uniform_list("palette-search-list", count, cx.processor(move |this, range, _, cx| this.render_search_rows(range, &pal, cx)))
                    .track_scroll(&self.search_scroll)
                    .w_full()
                    .h(px(count.min(VISIBLE) as f32 * SEARCH_ROW_H))
                    .into_any_element()
            };
            (list, count > VISIBLE)
        } else {
            let mut list = v_flex()
                .id("palette-list")
                .gap(px(ROW_GAP))
                .max_h(px(VISIBLE as f32 * ROW_H + (VISIBLE - 1) as f32 * ROW_GAP))
                .overflow_y_scroll()
                .track_scroll(&self.scroll);
            let mut ix = 0;
            if let Some(path) = self.path.clone() {
                list = list.child(self.row(ix, L::FolderOpen, format!("{} {}", crate::t!("Git:"), path.display()), "Enter".into(), &p, cx));
                ix += 1;
            }
            let visible: Vec<Row> = self.filtered.iter().take(listed(self.mode, self.filtered.len())).cloned().collect();
            let scrolls = visible.len() > VISIBLE;
            for r in visible {
                let (icon, label, keys): (L, String, SharedString) = match r {
                    Row::Cmd(ci) => {
                        let c = &self.cmds[ci];
                        (c.icon, c.label.to_string(), c.keys.into())
                    }
                    Row::Folder(path) => (
                        L::Folder,
                        rf_core::history::display_name(&path),
                        path.to_string_lossy().into_owned().into(),
                    ),
                    // (a closed tab says so before its place)
                    Row::Tab(ti) => {
                        let t = &self.tabs[ti];
                        let detail = if t.closed { format!("{} · {}", crate::t!("Kapatıldı"), t.detail) } else { t.detail.clone() };
                        (if t.closed { L::RotateCcw } else { L::PanelTop }, t.label.clone(), detail.into())
                    }
                };
                list = list.child(self.row(ix, icon, label, keys, &p, cx));
                ix += 1;
            }
            (list.into_any_element(), scrolls)
        };
        let preview_open = self.mode == PaletteMode::Search && self.preview_open && self.preview.is_some();
        let viewport = window.viewport_size();
        let max_card = (f32::from(viewport.width) - 32.).max(420.);
        let card_w = if preview_open { 1000_f32.min(max_card) } else { 580_f32.min(max_card) };
        let preview_w = (card_w * 0.4).clamp(240., 390.);
        let preview_h = (f32::from(viewport.height) - 140.).clamp(240., 480.);
        let scrollbar = if search_mode {
            gpui_kit::component::scroll::Scrollbar::vertical(&self.search_scroll).id("palette-scrollbar").mode(gpui_kit::component::scroll::ScrollbarMode::Always)
        } else {
            gpui_kit::component::scroll::Scrollbar::vertical(&self.scroll).id("palette-scrollbar").mode(gpui_kit::component::scroll::ScrollbarMode::Always)
        };
        let left = v_flex()
            .flex_1()
            .min_w_0()
            .gap_2()
            .child(
                div()
                    .h(px(38.))
                    .px_2()
                    .flex()
                    .items_center()
                    .rounded(theme::RADIUS_SM)
                    .bg(p.hover)
                    .child(
                        crate::text_menu::input(&self.input)
                            .appearance(false)
                            .prefix(
                                Icon::new(match self.mode {
                                    PaletteMode::Folders => L::Clock,
                                    PaletteMode::Search => L::Search,
                                    _ => L::Command,
                                })
                                    .size(px(14.))
                                    .text_color(p.text_secondary),
                            ),
                    ),
            )
            .child(div().relative().w_full().child(list).when(scrolls, |d| d.child(scrollbar)))
            .when(self.mode == PaletteMode::Search && self.rows() > 0, |d| d.child(self.search_footer(&p)))
            .when(self.rows() == 0, |d| {
                if self.mode == PaletteMode::Search {
                    return d.child(self.search_empty(&p));
                }
                let none = match self.mode {
                    PaletteMode::Commands { .. } => crate::t!("Eşleşen komut yok"),
                    PaletteMode::Folders if self.folders.is_empty() => crate::t!("Henüz gezilen klasör yok"),
                    PaletteMode::Folders => crate::t!("Eşleşen klasör yok"),
                    PaletteMode::Tabs => crate::t!("Eşleşen sekme yok"),
                    PaletteMode::Search => unreachable!(),
                };
                d.child(div().p_3().text_sm().text_color(p.text_secondary).child(none))
            });
        let body: AnyElement = if preview_open {
            let preview: AnyElement = if self.folder_preview.path.is_some() {
                self.render_folder_preview(&p)
            } else {
                self.preview.clone().expect("preview_open requires a preview entity").into_any_element()
            };
            h_flex()
                .w_full()
                .gap_3()
                .items_start()
                .child(left)
                .child(
                    div()
                        .w(px(preview_w))
                        .h(px(preview_h))
                        .flex_shrink_0()
                        .rounded(theme::RADIUS_SM)
                        .border_1()
                        .border_color(p.divider)
                        .bg(p.content_bg)
                        .overflow_hidden()
                        .child(preview),
                )
                .into_any_element()
        } else {
            left.into_any_element()
        };
        // scrim + card
        div()
            .id("palette-scrim")
            .absolute()
            .top_0()
            .left_0()
            .size_full()
            .bg(hsla(0., 0., 0., 0.25))
            // (the wheel over the palette is the palette's: at the end of its list it went on to the folder behind)
            .occlude()
            .on_mouse_down(MouseButton::Left, cx.listener(|_, _, _, cx| cx.emit(PaletteEvent::Dismiss)))
            .child(
                v_flex()
                    .id("palette")
                    .absolute()
                    .top(px(72.))
                    .left(relative(0.5))
                    .ml(px(-card_w / 2.))
                    .w(px(card_w))
                    .p_2()
                    .gap_2()
                    .rounded(theme::RADIUS)
                    .bg(p.card_bg)
                    .border_1()
                    .border_color(p.border)
                    .shadow_lg()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .capture_key_down(cx.listener(|this, ev: &KeyDownEvent, _, cx| {
                        let n = this.rows();
                        match ev.keystroke.key.as_str() {
                            "space"
                                if is_preview_shortcut(&ev.keystroke) && this.mode == PaletteMode::Search =>
                            {
                                cx.stop_propagation();
                                this.toggle_preview(cx);
                            }
                            "down" if n > 0 => {
                                this.selected = (this.selected + 1) % n;
                                this.scroll_selected();
                                this.refresh_preview(cx);
                                cx.stop_propagation();
                                cx.notify();
                            }
                            "up" if n > 0 => {
                                this.selected = (this.selected + n - 1) % n;
                                this.scroll_selected();
                                this.refresh_preview(cx);
                                cx.stop_propagation();
                                cx.notify();
                            }
                            "escape" => {
                                cx.stop_propagation();
                                cx.emit(PaletteEvent::Dismiss);
                            }
                            _ => {}
                        }
                    }))
                    .child(body),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::{PaletteMode, Row, as_path, commands, filter, offered, score, tab_score};

    /// The tab search lists every tab that matches; commands and folders keep to what shows at once (issue 79).
    #[test]
    fn the_tab_search_lists_every_tab() {
        use super::{VISIBLE, listed};
        assert_eq!(listed(PaletteMode::Tabs, 40), 40);
        assert_eq!(listed(PaletteMode::Tabs, 3), 3);
        assert_eq!(listed(PaletteMode::Search, 40), 40);
        assert_eq!(listed(PaletteMode::Folders, 40), VISIBLE);
        assert_eq!(listed(PaletteMode::Commands { with_folders: true }, 40), VISIBLE);
    }

    #[test]
    fn the_search_mode_strips_its_visible_prefix_and_the_f1_command_is_there() {
        use super::{is_preview_shortcut, search_query_text};
        use gpui_kit::{Keystroke, OperatingSystem};
        assert_eq!(search_query_text("search report"), "report");
        assert_eq!(search_query_text("SEARCH   folder: local  type:image"), "folder: local  type:image");
        assert_eq!(search_query_text("search"), "");
        assert_eq!(search_query_text("report"), "report");
        assert_eq!(search_query_text("ğğğğ"), "ğğğğ", "a non-ASCII query never slices inside a character");
        let key = |s: &str| Keystroke::parse_with_os(s, OperatingSystem::Windows).unwrap();
        assert!(is_preview_shortcut(&key("ctrl-space")));
        assert!(!is_preview_shortcut(&key("space")));
        assert!(!is_preview_shortcut(&key("ctrl-shift-space")));
        assert!(!is_preview_shortcut(&key("ctrl-alt-space")));
        let list = commands();
        assert!(list.iter().any(|c| c.label == crate::i18n::t("Search files…") && c.keys == "Ctrl+Shift+E" && c.special == super::CmdSpecial::EnterSearch));

        let mut entries = vec![
            rf_core::Entry::new("zeta.txt", rf_core::EntryKind::File, 10, 0, 0, 0),
            rf_core::Entry::new("beta", rf_core::EntryKind::Dir, 0, 0, 0, 0),
            rf_core::Entry::new("Alpha.txt", rf_core::EntryKind::File, 10, 0, 0, 0),
            rf_core::Entry::new("alpha", rf_core::EntryKind::Dir, 0, 0, 0, 0),
        ];
        super::sort_folder_entries(&mut entries);
        let order: Vec<&str> = entries.iter().map(rf_core::Entry::shown).collect();
        assert_eq!(order, ["alpha", "beta", "Alpha.txt", "zeta.txt"]);
    }

    #[test]
    fn the_tab_search_finds_a_tab_by_its_name_or_place_open_ones_first() {
        use super::{TabEntry, filter_tabs};
        let t = |label: &str, detail: &str, closed: bool, id: usize| TabEntry { label: label.into(), detail: detail.into(), closed, id };
        let tabs = vec![t("Downloads", "C:/Users/u/Downloads", false, 0), t("Projects", "D:/Work/Projects", false, 1), t("Downloads", "E:/Old/Downloads", true, 0)];
        assert_eq!(filter_tabs(&tabs, ""), vec![Row::Tab(0), Row::Tab(1), Row::Tab(2)], "all, open ones first");
        assert_eq!(filter_tabs(&tabs, "down"), vec![Row::Tab(0), Row::Tab(2)], "the open one before the closed one of the same name");
        assert_eq!(filter_tabs(&tabs, "work"), vec![Row::Tab(1)], "by its place too");
        assert!(filter_tabs(&tabs, "zzz").is_empty());
    }
    use crate::folder_history::Visit;
    use std::path::PathBuf;

    fn visits() -> Vec<Visit> {
        [r"D:\Projeler\rustyfiles", r"C:\Users\me\Downloads", r"C:\Windows"]
            .iter()
            .enumerate()
            .map(|(i, p)| Visit { path: PathBuf::from(p), last_ms: 10 - i as i64, count: 1 })
            .collect()
    }

    fn folders(rows: &[Row]) -> Vec<String> {
        rows.iter().filter_map(|r| if let Row::Folder(p) = r { Some(p.to_string_lossy().into_owned()) } else { None }).collect()
    }

    #[test]
    fn the_terminal_commands_are_offered_only_where_a_terminal_can_start() {
        let all = commands().len();
        assert_eq!(offered(commands(), true).len(), all);
        let without = offered(commands(), false);
        assert_eq!(without.len(), all - 2);
        for key in ["Terminalde aç", "Terminalde yönetici olarak aç"] {
            assert!(without.iter().all(|c| c.label != crate::i18n::t(key)));
        }
    }

    #[test]
    fn folders_join_the_commands_only_once_typed_and_only_when_allowed() {
        let (cmds, v) = (commands(), visits());
        let on = PaletteMode::Commands { with_folders: true };
        assert!(folders(&filter(on, &cmds, &v, "")).is_empty(), "nothing typed: the commands as before");
        assert_eq!(folders(&filter(on, &cmds, &v, "downl")), [r"C:\Users\me\Downloads"]);
        assert!(folders(&filter(PaletteMode::Commands { with_folders: false }, &cmds, &v, "downl")).is_empty());
    }

    #[test]
    fn folder_mode_lists_past_folders_only_most_recent_first() {
        let (cmds, v) = (commands(), visits());
        let all = filter(PaletteMode::Folders, &cmds, &v, "");
        assert_eq!(folders(&all), [r"D:\Projeler\rustyfiles", r"C:\Users\me\Downloads", r"C:\Windows"]);
        assert_eq!(all.len(), 3, "no commands");
        assert_eq!(folders(&filter(PaletteMode::Folders, &cmds, &v, "rusty")), [r"D:\Projeler\rustyfiles"]);
    }

    /// Discussion 1101: words separated by spaces each have to match the tab's name or its path, in any order.
    #[test]
    fn a_tab_is_found_by_several_words_in_any_order() {
        let path = r"D:\rustyfiles\Hello World";
        assert!(tab_score("Hello World", path, "llo rld tyf").is_some());
        assert!(tab_score("Hello World", path, "tyf llo").is_some(), "any order");
        assert!(tab_score("Hello World", path, "llo xyz").is_none(), "every word must match");
        assert_eq!(tab_score("Downloads", r"C:\Users\me\Downloads", "down"), Some(score("Downloads", "down").unwrap() + 10), "one word as before");
    }

    #[test]
    fn fuzzy() {
        assert!(score("Yeni klasör", "klas").unwrap() > score("Yeni klasör", "ykl").unwrap());
        assert!(score("Yeni klasör", "xyz").is_none());
        assert_eq!(as_path(r"C:\Windows"), Some(PathBuf::from(r"C:\Windows")));
        assert!(as_path("yeni").is_none());
    }
}
