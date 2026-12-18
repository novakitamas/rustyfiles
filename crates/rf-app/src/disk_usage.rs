//! Disk usage page (Location::DiskUsage): where the space under a folder or drive goes.
//! The walk is [`rf_win::diskusage`] (below-normal priority, closing the tab stops it); this
//! file draws the result: the current folder's children as a list, biggest first, and as a
//! squarified treemap (folders show their children inside them as deep as their rectangles allow, WizTree-like). A second tab finds duplicate files under the
//! folder shown (`disk_dupes`, issue 1378).

use std::path::PathBuf;
use std::sync::Arc;

use gpui_kit::assets::IconName as L;
use gpui_kit::component::{Icon, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use rf_core::format;
use rf_core::treemap::{Rect, squarify};
use rf_win::diskusage::{DiskScan, DiskTree, Metric};

use crate::fluent_menu::{self, Item, Menu, MenuIcon};
use crate::icons;
use crate::t;
use crate::theme::{self, Palette};

/// Rows in the list (the biggest ones; the treemap shows the rest by area).
const LIST_MAX: usize = 400;
/// Rectangles smaller than this (either side) are not drawn.
const MIN_RECT: f32 = 3.;
/// Height of a folder's name strip inside the treemap.
const HEAD_H: f32 = 17.;
/// A folder rectangle shows its children when it is at least this big.
const NEST_MIN: (f32, f32) = (48., 30.);
/// Cells stop growing here, so one huge folder cannot make redrawing the page cost without bound.
const MAX_CELLS: usize = 6000;
/// Deepest nesting drawn at once; deeper folders are reached by opening them.
const MAX_DEPTH: usize = 24;
/// A folder smaller than this is not split into its children without a title strip.
const MIN_SPLIT: (f32, f32) = (18., 18.);

/// Tab and breadcrumb title: "Disk kullanımı — Windows".
pub fn title(root: &std::path::Path) -> String {
    format!("{} — {}", t!("Disk kullanımı"), rf_core::history::display_name(root))
}

pub enum DiskEvent {
    /// Open this path's folder in a normal view with the item selected.
    ShowInFolder(PathBuf),
    /// Open this folder in a new tab, and leave this tab on the analysis (issue 35: "investigating a large subfolder ruins your
    /// current analysis progress because you lose the broader disk usage view and have to trigger a rescan all over again").
    OpenInNewTab(PathBuf),
    /// Delete this item, asked about as in a folder (issue 2985).
    Delete(PathBuf),
}

impl EventEmitter<DiskEvent> for DiskUsageView {}

/// The page's two tabs: where the space goes, and the files that are there twice (issue 1378).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Usage,
    Duplicates,
}

/// One drawn rectangle of the treemap.
struct Cell {
    id: u32,
    rect: Rect,
    /// A folder's name strip (its children are separate cells inside it).
    head: bool,
    nested: bool,
}

pub struct DiskUsageView {
    root: PathBuf,
    scan: Option<DiskScan>,
    /// (entries, bytes) while walking.
    progress: (u64, u64),
    /// (shared: the Duplicates tab's search reads it on its own thread)
    tree: Option<Arc<DiskTree>>,
    tab: Tab,
    dupes: Option<Entity<crate::disk_dupes::DupesView>>,
    _dupes_sub: Option<Subscription>,
    cur: u32,
    metric: Metric,
    /// Children of `cur`, biggest first.
    kids: Vec<u32>,
    selected: Option<u32>,
    hover: Option<u32>,
    /// Size of the treemap area, measured while drawing.
    area: Size<Pixels>,
    cells: Option<((u32, Metric, i32, i32), Vec<Cell>)>,
    started: std::time::Instant,
    /// The folders the mouse's Back button came up from, the last one first: its Forward button goes down them again (issue 1495).
    ahead: Vec<u32>,
    /// The folder that was shown when F5 started a new scan: shown again when the new tree arrives (issue 2172).
    reopen: Option<PathBuf>,
    _poll: Option<Task<()>>,
}

impl DiskUsageView {
    pub fn new(root: PathBuf, cx: &mut Context<Self>) -> Self {
        let mut this = Self {
            // on a fixed local NTFS disk with the administrator switch on, the file table comes first (#1155); the walk is the fallback
            scan: Some(DiskScan::start_with(root.clone(), crate::admin_helper::fast_tree)),
            root,
            progress: (0, 0),
            tree: None,
            tab: Tab::Usage,
            dupes: None,
            _dupes_sub: None,
            cur: 0,
            metric: Metric::Logical,
            kids: Vec::new(),
            selected: None,
            hover: None,
            area: size(px(600.), px(400.)),
            cells: None,
            started: std::time::Instant::now(),
            ahead: Vec::new(),
            reopen: None,
            _poll: None,
        };
        this.poll(cx);
        this
    }

    /// F5 in the analysis: the folder is measured again (issue 2172: F5 did nothing here), and the folder on screen is shown again
    /// once the new tree is there. A scan still running is dropped, which stops it.
    pub fn rescan(&mut self, cx: &mut Context<Self>) {
        if self.scan.is_some() {
            return;
        }
        self.reopen = self.tree.as_ref().map(|t| t.path(self.cur));
        self.scan = Some(DiskScan::start_with(self.root.clone(), crate::admin_helper::fast_tree));
        self.tree = None;
        self.progress = (0, 0);
        self.cur = 0;
        self.kids.clear();
        self.selected = None;
        self.hover = None;
        self.cells = None;
        self.ahead.clear();
        self.started = std::time::Instant::now();
        self.poll(cx);
        cx.notify();
    }

    pub fn root(&self) -> &std::path::Path {
        &self.root
    }

    /// Watches the walk: the counters 20 times a second (they are atomics: reading them costs nothing, and four updates a second
    /// looked stuck next to the copy cards, a Discord report), the finished tree when it arrives.
    fn poll(&mut self, cx: &mut Context<Self>) {
        self._poll = Some(cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(std::time::Duration::from_millis(50)).await;
                let Ok(done) = this.update(cx, |v, cx| {
                    let Some(scan) = &v.scan else { return true };
                    v.progress = scan.progress();
                    if let Some(t) = scan.take() {
                        // (after F5, the folder that was on screen, if it is still there)
                        v.cur = v.reopen.take().and_then(|p| t.find(&p)).unwrap_or(0);
                        v.tree = Some(Arc::new(t));
                        v.scan = None;
                        v.refresh_kids();
                        cx.notify();
                        return true;
                    }
                    cx.notify();
                    false
                }) else {
                    return;
                };
                if done {
                    return;
                }
            }
        }));
    }

    /// What the Duplicates tab searches: the tree, the folder shown, and its path.
    pub(crate) fn search_target(&self) -> Option<(Arc<DiskTree>, u32, PathBuf)> {
        let t = self.tree.as_ref()?;
        Some((t.clone(), self.cur, t.path(self.cur)))
    }

    fn set_tab(&mut self, tab: Tab, cx: &mut Context<Self>) {
        if tab == Tab::Duplicates && self.dupes.is_none() {
            let me = cx.entity().downgrade();
            let view = cx.new(|_| crate::disk_dupes::DupesView::new(me));
            self._dupes_sub = Some(cx.subscribe(&view, |_, _, ev: &DiskEvent, cx| match ev {
                DiskEvent::ShowInFolder(p) => cx.emit(DiskEvent::ShowInFolder(p.clone())),
                DiskEvent::OpenInNewTab(p) => cx.emit(DiskEvent::OpenInNewTab(p.clone())),
                DiskEvent::Delete(p) => cx.emit(DiskEvent::Delete(p.clone())),
            }));
            self.dupes = Some(view);
        }
        self.tab = tab;
        cx.notify();
    }

    fn refresh_kids(&mut self) {
        self.cells = None;
        self.kids = self.tree.as_ref().map(|t| t.sorted_children(self.cur, self.metric)).unwrap_or_default();
    }

    fn go(&mut self, id: u32, cx: &mut Context<Self>) {
        // a folder picked by hand: the way Back came up no longer leads anywhere
        self.ahead.clear();
        self.cur = id;
        self.selected = None;
        self.refresh_kids();
        cx.notify();
    }

    fn up(&mut self, cx: &mut Context<Self>) {
        if let Some(p) = self.tree.as_ref().and_then(|t| t.parent(self.cur)) {
            let from = self.cur;
            self.go(p, cx);
            self.selected = Some(from);
        }
    }

    /// The mouse's Back button: up one folder, as the Up button (issue 1495: it did nothing here, while it goes back in a folder view).
    fn back(&mut self, cx: &mut Context<Self>) {
        let from = self.cur;
        let mut ahead = std::mem::take(&mut self.ahead);
        self.up(cx);
        if self.cur != from {
            ahead.push(from);
        }
        self.ahead = ahead;
    }

    /// The mouse's Forward button: down again into the folder Back came up from.
    fn forward(&mut self, cx: &mut Context<Self>) {
        let Some(&next) = self.ahead.last() else { return };
        if self.tree.as_ref().and_then(|t| t.parent(next)) != Some(self.cur) {
            self.ahead.clear();
            return;
        }
        let mut ahead = std::mem::take(&mut self.ahead);
        ahead.pop();
        self.go(next, cx);
        self.ahead = ahead;
    }

    fn set_metric(&mut self, m: Metric, cx: &mut Context<Self>) {
        if self.metric != m {
            self.metric = m;
            self.refresh_kids();
            cx.notify();
        }
    }

    /// Click on a row or rectangle: folders open, files get selected; a double click on a
    /// file opens it.
    fn activate(&mut self, id: u32, clicks: usize, cx: &mut Context<Self>) {
        let Some(t) = &self.tree else { return };
        if t.is_dir(id) {
            self.go(id, cx);
        } else if clicks >= 2 {
            crate::folder_view::open_in_background(t.path(id), cx);
        } else {
            self.selected = Some(id);
            cx.notify();
        }
    }

    fn show_in_folder(&mut self, id: u32, cx: &mut Context<Self>) {
        if let Some(t) = &self.tree {
            cx.emit(DiskEvent::ShowInFolder(t.path(id)));
        }
    }

    /// A folder of the analysis in a tab of its own: from its menu, or a middle click on its row or rectangle. A file has no tab to
    /// open; its folder is what "show in folder" is for.
    fn open_in_new_tab(&mut self, id: u32, cx: &mut Context<Self>) {
        if let Some(t) = &self.tree
            && t.is_dir(id)
        {
            cx.emit(DiskEvent::OpenInNewTab(t.path(id)));
        }
    }

    /// What Del deletes here: the selected item, while the tab that shows it is in front.
    pub(crate) fn selected_path(&self) -> Option<PathBuf> {
        let t = self.tree.as_ref().filter(|_| self.tab == Tab::Usage)?;
        self.selected.map(|id| t.path(id))
    }

    /// These are gone from the disk: they leave the analysis, and their sizes the folders above them, without a new scan.
    fn drop_gone(&mut self, gone: &[PathBuf], cx: &mut Context<Self>) {
        let Some(tree) = self.tree.as_mut() else { return };
        let ids: Vec<u32> = gone.iter().filter_map(|p| tree.find(p)).filter(|&id| id != 0).collect();
        if ids.is_empty() {
            return;
        }
        let t = Arc::make_mut(tree);
        for id in ids {
            if t.lies_in(self.cur, id) {
                self.cur = t.parent(id).unwrap_or(0);
            }
            t.remove(id);
        }
        self.ahead.clear();
        self.selected = None;
        self.hover = None;
        self.refresh_kids();
        cx.notify();
    }

    fn context_menu(&mut self, id: u32, window: &mut Window, cx: &mut Context<Self>) {
        let Some(t) = &self.tree else { return };
        let is_dir = t.is_dir(id);
        self.selected = Some(id);
        cx.notify();
        let me = cx.entity().downgrade();
        let mut items = Vec::new();
        {
            let me = me.clone();
            let label = if is_dir { t!("Bu klasöre git") } else { t!("Aç") };
            items.push(Item::action(label, MenuIcon::Lucide(if is_dir { L::FolderOpen } else { L::SquareArrowOutUpRight }), move |_, cx| {
                let _ = me.update(cx, |v, cx| v.activate(id, 2, cx));
            }));
        }
        if is_dir {
            let me = me.clone();
            items.push(Item::action(t!("Yeni sekmede aç"), MenuIcon::Lucide(L::SquarePlus), move |_, cx| {
                let _ = me.update(cx, |v, cx| v.open_in_new_tab(id, cx));
            }));
        }
        let path = t.path(id);
        items.push(Item::action(t!("Klasörde göster"), MenuIcon::Lucide(L::FolderSearch), {
            let me = me.clone();
            move |_, cx| {
                let _ = me.update(cx, |v, cx| v.show_in_folder(id, cx));
            }
        }));
        items.push(Item::Separator);
        let delete = Item::action(t!("Sil"), MenuIcon::Lucide(L::Trash), move |_, cx| {
            let _ = me.update(cx, |_, cx| cx.emit(DiskEvent::Delete(path.clone())));
        });
        items.push(delete.hint("Del"));
        fluent_menu::show(Menu { quick: Vec::new(), items }, window.mouse_position(), window, cx);
    }

    // ---------- treemap layout

    /// Rectangles for the current folder inside `w` x `h`.
    fn layout(&mut self, w: f32, h: f32) -> &[Cell] {
        let key = (self.cur, self.metric, w as i32, h as i32);
        if self.cells.as_ref().is_none_or(|(k, _)| *k != key) {
            let cells = self.tree.as_ref().map(|t| build_cells(t, self.metric, &self.kids, w, h)).unwrap_or_default();
            self.cells = Some((key, cells));
        }
        self.cells.as_ref().map(|(_, c)| c.as_slice()).unwrap_or(&[])
    }
}

/// After a deletion of ours: what is really gone (looked at off this thread) leaves the analyses that are open, which would count
/// it until F5 (issue 2985).
pub(crate) fn forget_deleted(cx: &mut App, paths: Vec<PathBuf>) {
    let open = crate::workspace::open_analyses(cx);
    if open.is_empty() {
        return;
    }
    cx.spawn(async move |cx| {
        let gone: Vec<PathBuf> =
            cx.background_spawn(async move { paths.into_iter().filter(|p| std::fs::symlink_metadata(p).is_err()).collect() }).await;
        for view in open {
            let _ = view.update(cx, |v, cx| v.drop_gone(&gone, cx));
        }
    })
    .detach();
}

/// Lays `ids` out in `bounds` and subdivides every folder big enough for its children, a few levels deep like the
/// treemap of a disk-usage tool, up to the cell and depth limits.
fn place_cells(t: &DiskTree, m: Metric, ids: &[u32], bounds: Rect, nested: bool, depth: usize, out: &mut Vec<Cell>) {
    if ids.is_empty() || out.len() >= MAX_CELLS {
        return;
    }
    let weights: Vec<u64> = ids.iter().map(|&k| t.weight(k, m)).collect();
    for (&id, rect) in ids.iter().zip(squarify(&weights, bounds)) {
        if out.len() >= MAX_CELLS {
            return;
        }
        if rect.w < MIN_RECT || rect.h < MIN_RECT {
            continue;
        }
        let r = rect.inset(1.);
        if r.w < MIN_RECT || r.h < MIN_RECT {
            continue;
        }
        out.push(Cell { id, rect: r, head: false, nested });
        if !t.is_dir(id) {
            continue;
        }
        let (inner, recurse) = if r.w >= NEST_MIN.0 && r.h >= NEST_MIN.1 {
            // the folder's name strip, then its children inside the rest
            out.push(Cell { id, rect: Rect::new(r.x, r.y, r.w, HEAD_H), head: true, nested: false });
            (Rect::new(r.x + 3., r.y + HEAD_H, (r.w - 6.).max(0.), (r.h - HEAD_H - 3.).max(0.)), true)
        } else if r.w >= MIN_SPLIT.0 && r.h >= MIN_SPLIT.1 {
            // too small for its own title strip, but still shows what fills it
            (r, true)
        } else {
            (r, false)
        };
        if !recurse || depth + 1 >= MAX_DEPTH {
            continue;
        }
        let sub = t.sorted_children(id, m);
        place_cells(t, m, &sub, inner, true, depth + 1, out);
    }
}

fn build_cells(t: &DiskTree, m: Metric, kids: &[u32], w: f32, h: f32) -> Vec<Cell> {
    let mut out = Vec::new();
    place_cells(t, m, kids, Rect::new(0., 0., w, h), false, 0, &mut out);
    out
}

fn category_of(t: &DiskTree, id: u32) -> icons::Category {
    if t.is_dir(id) {
        return icons::Category::Folder;
    }
    let name = t.name(id);
    name.rsplit_once('.').map_or(icons::Category::Other, |(_, e)| icons::category_for_ext(&e.to_ascii_lowercase()))
}

/// WizTree-like tile colors: saturated file tiles on charcoal folder blocks.
const WIZ_PALETTE: [u32; 16] = [
    0xC9B62C, // gold
    0x98A12B, // olive
    0x3DAE36, // green
    0x55C83C, // bright green
    0xD9791F, // orange
    0xE3A02C, // amber
    0xC8512B, // red-orange
    0xA93A36, // brick
    0xD62E82, // magenta
    0xB541AA, // pink-purple
    0x7B32B8, // purple
    0x5D3DA0, // violet
    0x2F7FD3, // blue
    0x249BC6, // cyan-blue
    0x22B4B0, // cyan
    0x8C929B, // steel grey
];

/// Title of a tile like WizTree writes it: folders end in a backslash, files do not.
fn wiz_name(name: &str, is_dir: bool) -> String {
    if is_dir {
        format!("{name}\\")
    } else {
        name.to_string()
    }
}

/// The fixed ` (size)` part of a title; flex ellipsis cuts only the name before it.
fn wiz_size(weight: u64) -> String {
    format!(" ({})", format::size(weight))
}

/// WizTree-like color of a file tile: stable per extension, with the large system files and common media kinds in their
/// familiar hues.
fn wiz_color_for(name: &str, dark: bool) -> gpui_kit::Hsla {
    let lower = name.to_ascii_lowercase();
    let hex = if lower == "pagefile.sys" {
        0x2F86D6
    } else if lower == "hiberfil.sys" {
        0x28BCD0
    } else {
        let ext = lower.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
        let slot = match ext {
            "pak" => 0,
            "vpk" => 10,
            "" => 15,
            _ => {
                use icons::Category::*;
                match icons::category_for_ext(ext) {
                    Video => 10,
                    Image => 8,
                    Audio => 4,
                    Archive => 6,
                    Document | Spreadsheet | Pdf => 0,
                    Code => 13,
                    Executable => if ext == "sys" { 12 } else if ext == "dll" { 4 } else { 2 },
                    Text => 1,
                    Other => {
                        let mut h = 2166136261u32;
                        for b in ext.bytes() {
                            h ^= b as u32;
                            h = h.wrapping_mul(16777619);
                        }
                        (h as usize) % WIZ_PALETTE.len()
                    }
                    Folder => 15,
                }
            }
        };
        WIZ_PALETTE[slot]
    };
    let mut c: gpui_kit::Hsla = gpui::rgb(hex).into();
    if !dark {
        c.l *= 0.88;
    }
    c
}

fn wiz_shade(mut c: gpui_kit::Hsla, delta_l: f32) -> gpui_kit::Hsla {
    c.l = (c.l + delta_l).clamp(0.0, 1.0);
    c
}

fn count(n: u64) -> String {
    crate::bench_view::count(n)
}

impl Render for DiskUsageView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = Palette::for_window(window);
        let Some(t) = self.tree.as_ref() else {
            return self.render_scanning(&p).into_any_element();
        };
        let metric = self.metric;
        let cur = self.cur;
        let total = t.weight(cur, metric).max(1);

        // ---- header: up button, path, size, metric switch
        let mut crumbs = Vec::new();
        let mut c = cur;
        loop {
            crumbs.push(c);
            match t.parent(c) {
                Some(par) => c = par,
                None => break,
            }
        }
        crumbs.reverse();
        let root_name = {
            let n = rf_core::history::display_name(&self.root);
            if n.is_empty() { self.root.to_string_lossy().into_owned() } else { n }
        };
        let mut path_row = h_flex().gap_1().items_center().min_w_0().overflow_hidden();
        for (i, &c) in crumbs.iter().enumerate() {
            let label = if i == 0 { root_name.clone() } else { t.name(c).to_string() };
            let last = i + 1 == crumbs.len();
            if i > 0 {
                path_row = path_row.child(Icon::new(L::ChevronRight).size(px(12.)).text_color(p.text_tertiary));
            }
            path_row = path_row.child(
                div()
                    .id(("crumb", i))
                    .px_1p5()
                    .py_0p5()
                    .rounded(theme::RADIUS_SM)
                    .text_sm()
                    .whitespace_nowrap()
                    .when(last, |d| d.font_weight(FontWeight::SEMIBOLD).text_color(p.text))
                    .when(!last, |d| d.text_color(p.text_secondary).cursor_pointer().hover(|s| s.bg(p.hover)).on_click(cx.listener(move |v, _, _, cx| v.go(c, cx))))
                    .child(label),
            );
        }
        let can_up = t.parent(cur).is_some();
        let up_btn = div()
            .id("du-up")
            .size(px(28.))
            .flex()
            .items_center()
            .justify_center()
            .rounded(theme::RADIUS_SM)
            .when(can_up, |d| d.cursor_pointer().hover(|s| s.bg(p.hover)).on_click(cx.listener(|v, _, _, cx| v.up(cx))))
            .child(Icon::new(L::ArrowUp).size(px(16.)).text_color(if can_up { p.text } else { p.text_tertiary }));
        let seg = |id: &'static str, label: &'static str, m: Metric| {
            let on = metric == m;
            div()
                .id(id)
                .px_2()
                .py_0p5()
                .rounded(theme::RADIUS_SM)
                .text_xs()
                .cursor_pointer()
                .when(on, |d| d.bg(p.selection).text_color(p.text))
                .when(!on, |d| d.text_color(p.text_secondary).hover(|s| s.bg(p.hover)))
                .on_click(cx.listener(move |v, _, _, cx| v.set_metric(m, cx)))
                .child(label)
        };
        let tab = self.tab;
        let tab_seg = |id: &'static str, label: &'static str, which: Tab| {
            let on = tab == which;
            div()
                .id(id)
                .px_2()
                .py_0p5()
                .rounded(theme::RADIUS_SM)
                .text_xs()
                .cursor_pointer()
                .when(on, |d| d.bg(p.selection).text_color(p.text))
                .when(!on, |d| d.text_color(p.text_secondary).hover(|s| s.bg(p.hover)))
                .on_click(cx.listener(move |v, _, _, cx| v.set_tab(which, cx)))
                .child(label)
        };
        let tabs = h_flex()
            .gap_0p5()
            .p_0p5()
            .rounded(theme::RADIUS_SM)
            .bg(p.pressed)
            .child(tab_seg("t-usage", t!("Kullanım"), Tab::Usage))
            .child(tab_seg("t-dupes", t!("Kopyalar"), Tab::Duplicates));
        let summary = format!(
            "{} · {}",
            format::size(t.weight(cur, metric)),
            format!("{} {}", count(t.files(cur) as u64), t!("dosya"))
        );
        let header = h_flex()
            .px_3()
            .py_2()
            .gap_2()
            .items_center()
            .border_b_1()
            .border_color(p.divider)
            .child(tabs)
            .child(up_btn)
            .child(div().flex_1().min_w_0().child(path_row))
            .child(div().text_xs().text_color(p.text_secondary).whitespace_nowrap().child(summary))
            .when(tab == Tab::Usage, |d| d.child(
                h_flex()
                    .gap_0p5()
                    .p_0p5()
                    .rounded(theme::RADIUS_SM)
                    .bg(p.pressed)
                    .child(seg("m-logical", t!("Boyut"), Metric::Logical))
                    .child(seg("m-disk", t!("Diskteki boyut"), Metric::OnDisk)),
            ));
        // the Duplicates tab: the same header (its path is the folder searched), the tab's own view below
        if tab == Tab::Duplicates
            && let Some(d) = self.dupes.clone()
        {
            return v_flex()
                .size_full()
                .on_mouse_down(MouseButton::Navigate(NavigationDirection::Back), cx.listener(|v, _: &MouseDownEvent, _, cx| v.back(cx)))
                .on_mouse_down(MouseButton::Navigate(NavigationDirection::Forward), cx.listener(|v, _: &MouseDownEvent, _, cx| v.forward(cx)))
                .child(header)
                .child(div().flex_1().min_h_0().child(d))
                .into_any_element();
        }

        // ---- list
        let mut list = v_flex().id("du-list").flex_1().min_h_0().overflow_y_scroll().p_1();
        for (i, &id) in self.kids.iter().take(LIST_MAX).enumerate() {
            let w = t.weight(id, metric);
            let frac = w as f32 / total as f32;
            let cat = category_of(t, id);
            let is_dir = t.is_dir(id);
            let sel = self.selected == Some(id);
            let hov = self.hover == Some(id);
            list = list.child(
                h_flex()
                    .id(("du-row", i))
                    .relative()
                    .h(theme::ROW_H)
                    .px_2()
                    .gap_2()
                    .items_center()
                    .flex_shrink_0()
                    .rounded(theme::RADIUS_SM)
                    .text_sm()
                    .cursor_pointer()
                    .when(sel, |d| d.bg(p.selection).child(theme::selection_pill(&p)))
                    .when(!sel && hov, |d| d.bg(p.hover))
                    .on_hover(cx.listener(move |v, on: &bool, _, cx| {
                        let want = on.then_some(id);
                        if *on && v.hover != want || !*on && v.hover == Some(id) {
                            v.hover = want;
                            cx.notify();
                        }
                    }))
                    .on_click(cx.listener(move |v, ev: &ClickEvent, _, cx| v.activate(id, ev.click_count(), cx)))
                    .on_mouse_down(MouseButton::Right, cx.listener(move |v, _, window, cx| v.context_menu(id, window, cx)))
                    .on_mouse_down(MouseButton::Middle, cx.listener(move |v, _, _, cx| v.open_in_new_tab(id, cx)))
                    .child(Icon::new(icons::icon_for(cat)).size(px(16.)).text_color(theme::kind_color(cat, p.dark)))
                    .child(div().flex_1().min_w_0().overflow_hidden().text_ellipsis().whitespace_nowrap().child(t.name(id).to_string()))
                    .child(div().w(px(76.)).flex_shrink_0().text_right().text_color(p.text_secondary).child(format::size(w)))
                    .child(
                        div()
                            .w(px(64.))
                            .flex_shrink_0()
                            .flex()
                            .items_center()
                            .gap_1()
                            .child(div().h(px(4.)).flex_1().rounded_full().bg(p.pressed).child(div().h_full().rounded_full().bg(p.accent).w(relative(frac.clamp(0.0, 1.0)))))
                            .child(div().w(px(34.)).text_xs().text_right().text_color(p.text_tertiary).child(crate::i18n::pct(frac * 100.))),
                    )
                    .child(div().w(px(54.)).flex_shrink_0().text_xs().text_right().text_color(p.text_tertiary).when(is_dir, |d| d.child(count(t.files(id) as u64)))),
            );
        }
        let hidden = self.kids.len().saturating_sub(LIST_MAX);
        if hidden > 0 {
            list = list.child(div().px_2().py_1().text_xs().text_color(p.text_tertiary).child(format!("+{} {}", count(hidden as u64), t!("öğe daha"))));
        }
        if self.kids.is_empty() {
            list = list.child(div().p_4().text_sm().text_color(p.text_tertiary).child(t!("Bu klasör boş")));
        }

        // ---- treemap
        let (aw, ah) = (f32::from(self.area.width), f32::from(self.area.height));
        let hover = self.hover;
        let selected = self.selected;
        let dark = p.dark;
        let cells: Vec<(u32, Rect, bool, bool)> = self.layout(aw, ah).iter().map(|c| (c.id, c.rect, c.head, c.nested)).collect();
        let t = self.tree.as_ref().expect("tree");
        let map_bg = if dark { hsla(210. / 360., 0.08, 0.06, 1.) } else { p.content_bg };
        let mut map = div().relative().size_full().overflow_hidden().bg(map_bg);
        for (i, &(id, r, head, _)) in cells.iter().enumerate() {
            let is_dir = t.is_dir(id);
            let lit = hover == Some(id) || selected == Some(id);
            let weight = t.weight(id, metric);
            let bg = if is_dir {
                let (top, bottom) = if head {
                    if dark {
                        (hsla(210. / 360., 0.07, 0.25, 1.), hsla(210. / 360., 0.07, 0.17, 1.))
                    } else {
                        (hsla(210. / 360., 0.08, 0.88, 1.), hsla(210. / 360., 0.08, 0.82, 1.))
                    }
                } else if dark {
                    (hsla(210. / 360., 0.07, 0.18, 1.), hsla(210. / 360., 0.07, 0.11, 1.))
                } else {
                    (hsla(210. / 360., 0.08, 0.94, 1.), hsla(210. / 360., 0.08, 0.88, 1.))
                };
                linear_gradient(180., linear_color_stop(top, 0.), linear_color_stop(bottom, 1.))
            } else {
                let base = wiz_color_for(t.name(id), dark);
                let (top, bottom) = if lit {
                    (wiz_shade(base, 0.06), wiz_shade(base, -0.05))
                } else {
                    (wiz_shade(base, 0.10), wiz_shade(base, -0.12))
                };
                linear_gradient(135., linear_color_stop(top, 0.), linear_color_stop(bottom, 1.))
            };
            let mut cell = div()
                .id(("du-cell", i))
                .absolute()
                .left(px(r.x))
                .top(px(r.y))
                .w(px(r.w))
                .h(px(r.h))
                .rounded(px(if r.w > 14. && r.h > 14. { 2. } else { 0. }))
                .overflow_hidden()
                .bg(bg)
                // every tile has its 1 px border, clear when it shows none: one added only under the pointer moved the text by a pixel
                // (a Discord report)
                .when(!head, |d| {
                    d.border_1().border_color(if lit {
                        gpui::white()
                    } else {
                        hsla(0., 0., 0., if dark { 0.55 } else { 0.32 })
                    })
                })
                .cursor_pointer()
                .on_hover(cx.listener(move |v, on: &bool, _, cx| {
                    let want = on.then_some(id);
                    if *on && v.hover != want || !*on && v.hover == Some(id) {
                        v.hover = want;
                        cx.notify();
                    }
                }))
                .on_click(cx.listener(move |v, ev: &ClickEvent, _, cx| v.activate(id, ev.click_count(), cx)))
                .on_mouse_down(MouseButton::Right, cx.listener(move |v, _, window, cx| v.context_menu(id, window, cx)))
                .on_mouse_down(MouseButton::Middle, cx.listener(move |v, _, _, cx| v.open_in_new_tab(id, cx)));
            // a folder's body sits behind its children: only its strip and the empty part take
            // clicks, which is the same folder either way
            let label_color = if is_dir { if dark { gpui::white() } else { p.text } } else { gpui::white() };
            let share = t.parent(id).map(|up| t.weight(up, metric)).and_then(|whole| share_text(weight, whole));
            let title = wiz_name(t.name(id), is_dir);
            let tail = wiz_size(weight);
            let has_head = !head && cells.get(i + 1).is_some_and(|&(next_id, _, next_head, _)| next_id == id && next_head);
            if head {
                cell = cell
                    .px_1()
                    .flex()
                    .items_center()
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(label_color)
                    .whitespace_nowrap()
                    .child(div().flex_1().min_w_0().overflow_hidden().text_ellipsis().child(title))
                    .child(div().flex_shrink_0().child(tail));
            } else if !is_dir && r.w > 44. && r.h > 20. {
                cell = cell
                    .px_1()
                    .pt_0p5()
                    .flex()
                    .items_start()
                    .text_xs()
                    .text_color(label_color)
                    .whitespace_nowrap()
                    .child(div().flex_1().min_w_0().overflow_hidden().text_ellipsis().child(title))
                    .child(div().flex_shrink_0().child(tail));
            } else if is_dir && !head && !has_head && r.w > 36. && r.h > 14. {
                cell = cell
                    .px_1()
                    .pt_0p5()
                    .flex()
                    .items_start()
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(label_color)
                    .whitespace_nowrap()
                    .child(div().flex_1().min_w_0().overflow_hidden().text_ellipsis().child(title))
                    .child(div().flex_shrink_0().child(tail));
            }
            // every tile tells its name, size and share of its folder under the pointer, however small it is (issue 1217)
            let tip = match share {
                Some(share) => format!("{}\n{}  ·  {share}", t.name(id), format::size(weight)),
                None => format!("{}\n{}", t.name(id), format::size(weight)),
            };
            cell = cell.tooltip(move |w, cx| gpui_kit::component::tooltip::Tooltip::new(tip.clone()).build(w, cx));
            map = map.child(cell);
        }
        let this = cx.entity();
        let probe = canvas(
            move |bounds, window, cx| {
                let changed = this.update(cx, |v, cx| {
                    let ch = v.area != bounds.size;
                    if ch {
                        v.area = bounds.size;
                        cx.notify();
                    }
                    ch
                });
                if changed {
                    window.request_animation_frame();
                }
            },
            |_, _, _, _| {},
        )
        .absolute()
        .size_full();

        // ---- footer: what is under the pointer
        let focus = hover.or(selected).unwrap_or(cur);
        let foot = {
            let path = t.path(focus);
            let mut s = format!("{}  ·  {}", path.to_string_lossy(), format::size(t.weight(focus, metric)));
            if t.is_dir(focus) {
                s.push_str(&format!("  ·  {}", format!("{} {}", count(t.files(focus) as u64), t!("dosya"))));
            }
            if t.skipped() > 0 && focus == 0 {
                s.push_str(&format!("  ·  {} {}", t.skipped(), t!("klasör okunamadı")));
            }
            s
        };

        v_flex()
            .size_full()
            .on_mouse_down(MouseButton::Navigate(NavigationDirection::Back), cx.listener(|v, _: &MouseDownEvent, _, cx| v.back(cx)))
            .on_mouse_down(MouseButton::Navigate(NavigationDirection::Forward), cx.listener(|v, _: &MouseDownEvent, _, cx| v.forward(cx)))
            .child(header)
            .child(
                h_flex()
                    .flex_1()
                    .min_h_0()
                    .child(v_flex().w(px(430.)).flex_shrink_0().h_full().border_r_1().border_color(p.divider).child(list))
                    .child(div().relative().flex_1().min_w_0().h_full().p_2().child(div().relative().size_full().child(probe).child(map))),
            )
            .child(
                div()
                    .px_3()
                    .py_1p5()
                    .border_t_1()
                    .border_color(p.divider)
                    .text_xs()
                    .text_color(p.text_secondary)
                    .overflow_hidden()
                    .text_ellipsis()
                    .whitespace_nowrap()
                    .child(foot),
            )
            .into_any_element()
    }
}

impl DiskUsageView {
    fn render_scanning(&self, p: &Palette) -> impl IntoElement {
        let (entries, bytes) = self.progress;
        let secs = self.started.elapsed().as_secs();
        let detail = if entries == 0 && bytes == 0 {
            format!("{} · {} s", t!("Dosya tablosu okunuyor…"), secs)
        } else {
            format!("{} {} · {} · {} s", count(entries), t!("öğe"), format::size(bytes), secs)
        };
        v_flex()
            .size_full()
            .items_center()
            .justify_center()
            .gap_2()
            .child(Icon::new(L::ChartPie).size(px(40.)).text_color(p.accent))
            .child(div().text_color(p.text).child(t!("Disk kullanımı hesaplanıyor…")))
            .child(div().text_sm().text_color(p.text_secondary).child(detail))
            .child(div().text_xs().text_color(p.text_tertiary).child(t!("Sekmeyi kapatmak taramayı durdurur")))
    }
}

/// The share `part` has of `whole`, for a tile's tooltip: whole percents written as the list beside writes them (`i18n::pct`), and
/// "<1%" for a sliver that would read 0%.
fn share_text(part: u64, whole: u64) -> Option<String> {
    if whole == 0 {
        return None;
    }
    let pct = part as f64 * 100.0 / whole as f64;
    Some(if part > 0 && pct < 1.0 { format!("<{}", crate::i18n::pct(1.0)) } else { crate::i18n::pct(pct.round() as f32) })
}

#[cfg(test)]
mod share_tests {
    #[test]
    fn a_tile_share_is_in_whole_percents_and_a_sliver_is_not_zero() {
        use super::share_text;
        use crate::i18n::pct;
        assert_eq!(share_text(9, 100), Some(pct(9.0)));
        assert_eq!(share_text(1, 1000), Some(format!("<{}", pct(1.0))));
        assert_eq!(share_text(0, 1000), Some(pct(0.0)));
        assert_eq!(share_text(5, 5), Some(pct(100.0)));
        assert_eq!(share_text(994, 1000), Some(pct(99.0)), "rounded, not cut");
        assert_eq!(share_text(5, 0), None);
    }

    #[test]
    fn wiztree_titles_mark_folders_and_keep_the_size_after_the_name() {
        use super::{wiz_name, wiz_size};
        assert_eq!(wiz_name("Users", true), "Users\\");
        assert_eq!(wiz_name("pagefile.sys", false), "pagefile.sys");
        assert_eq!(wiz_size(500), format!(" ({})", super::format::size(500)));
    }

    #[test]
    fn wiztree_colors_follow_the_extension_and_keep_big_system_files_distinct() {
        use super::wiz_color_for;
        assert_eq!(wiz_color_for("a.pak", true), wiz_color_for("b.pak", true));
        assert_ne!(wiz_color_for("a.pak", true), wiz_color_for("b.vpk", true));
        assert_ne!(wiz_color_for("pagefile.sys", true), wiz_color_for("hiberfil.sys", true));
        assert_ne!(wiz_color_for("a.vpk", true), wiz_color_for("a.vpk", false), "light theme darkens the tile");
    }

    #[test]
    fn the_treemap_reaches_deep_folders_and_stays_inside_its_area() {
        use super::{build_cells, DiskTree, Metric};
        let root = std::env::temp_dir().join(format!("rf-disk-usage-layout-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("a/b/c")).unwrap();
        std::fs::write(root.join("a/b/c/leaf.bin"), vec![1u8; 1000]).unwrap();
        let tree = DiskTree::build(&root, &std::sync::atomic::AtomicBool::new(false), &Default::default());
        let kids = tree.sorted_children(0, Metric::Logical);
        let cells = build_cells(&tree, Metric::Logical, &kids, 900., 600.);
        let leaf = tree.find(&root.join("a/b/c/leaf.bin")).unwrap();
        assert!(cells.iter().any(|c| c.id == leaf && !c.head), "the leaf three levels down is drawn");
        assert!(cells.iter().any(|c| tree.name(c.id) == "c" && c.head), "its folder strip is drawn");
        for c in &cells {
            assert!(c.rect.x >= -0.01 && c.rect.y >= -0.01);
            assert!(c.rect.x + c.rect.w <= 900.01 && c.rect.y + c.rect.h <= 600.01);
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}
