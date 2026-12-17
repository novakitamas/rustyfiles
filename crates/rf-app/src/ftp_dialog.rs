//! "Add FTP server…" (and, in the network locations later, edit), drawn as the app's own dialog: host, port, user,
//! password, anonymous, Passive/Active, Remember and FTPS. A remembered password goes to Windows Credential Manager through
//! `rf_win::ftp::remember_password`; the settings file keeps only the site choices (never a password).

use std::cell::RefCell;
use std::rc::Rc;

use gpui_kit::assets::IconName as L;
use gpui_kit::component::input::{InputEvent, InputState};
use gpui_kit::component::{Icon, h_flex, v_flex};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;
use rf_win::ftp::{FtpMode, Question};

use crate::folder_view::FolderView;
use crate::prompt::{Body, Button, Kind, segmented, text_box};
use crate::settings::FtpSite;
use crate::t;
use crate::theme::{self, Palette};

type Submit = Rc<dyn Fn(&mut Window, &mut App)>;
type Saved = Rc<dyn Fn(String, &mut Window, &mut App)>;
type FormSlot = Rc<RefCell<Option<WeakEntity<Form>>>>;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Field {
    Name,
    Host,
    Port,
    User,
    Password,
}

/// The check boxes, which the keyboard reaches too.
#[derive(Clone, Copy, PartialEq)]
enum Tick {
    Anonymous,
    Remember,
    Tls,
}

/// A place Tab stops at.
enum Stop {
    Text(Entity<InputState>),
    Tick(Tick),
    Mode,
}

/// What the dialog was given, for [`check`].
struct Answers<'a> {
    name: &'a str,
    host: &'a str,
    port: &'a str,
    user: &'a str,
    password: &'a str,
    anonymous: bool,
    remember: bool,
    mode: FtpMode,
    tls: bool,
    /// Editing a saved site: an empty password box leaves the saved password alone.
    keep_password: bool,
    /// Editing a site that has a saved password (Remember was ticked).
    had_password: bool,
}

struct Plan {
    site: FtpSite,
    password: Option<String>,
    remember: bool,
}

/// The site the answers describe, or the wrong field and why.
fn check(a: &Answers) -> Result<Plan, (Field, &'static str)> {
    let host = a.host.trim();
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    if host.is_empty()
        || host.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\' | '@'))
        || (host.contains(':') && host.parse::<std::net::Ipv6Addr>().is_err())
    {
        return Err((Field::Host, t!("Enter a host name")));
    }
    let port: u16 = a
        .port
        .trim()
        .parse()
        .ok()
        .filter(|p| *p != 0)
        .ok_or((Field::Port, t!("Enter a port from 1 to 65535")))?;
    let user = a.user.trim();
    if !a.anonymous && user.is_empty() {
        return Err((Field::User, t!("Enter a user name, or tick Anonymous")));
    }
    if !a.anonymous && user.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, ':' | '/' | '\\' | '@')) {
        return Err((Field::User, t!("A user name cannot contain : / \\ @ or spaces")));
    }
    if !a.anonymous && a.password.is_empty() && (!a.keep_password || (a.remember && !a.had_password)) {
        return Err((Field::Password, t!("Enter a password")));
    }
    if !a.anonymous && a.remember && a.password.len() > rf_win::ftp::MAX_REMEMBERED_PASSWORD {
        return Err((Field::Password, t!("The password is too long to remember")));
    }
    let remember = !a.anonymous && a.remember;
    let name = a.name.trim();
    let site = FtpSite {
        name: (!name.is_empty()).then(|| name.to_string()),
        host: host.to_string(),
        port,
        user: if a.anonymous { None } else { Some(user.to_string()) },
        anonymous: a.anonymous,
        mode: a.mode,
        tls: a.tls,
        remember,
    };
    let password = if a.anonymous || a.password.is_empty() { None } else { Some(a.password.to_string()) };
    Ok(Plan { site, password, remember })
}

struct Form {
    name: Entity<InputState>,
    host: Entity<InputState>,
    port: Entity<InputState>,
    user: Entity<InputState>,
    password: Entity<InputState>,
    anonymous_key: FocusHandle,
    remember_key: FocusHandle,
    tls_key: FocusHandle,
    mode_key: FocusHandle,
    keyed: Option<Tick>,
    anonymous: bool,
    remember: bool,
    tls: bool,
    mode: FtpMode,
    keep_password: bool,
    had_password: bool,
    error: Option<(Field, &'static str)>,
    submit: Submit,
    _subs: Vec<Subscription>,
}

impl Form {
    #[allow(clippy::too_many_arguments)]
    fn new(
        initial: Option<FtpSite>,
        keep_password: bool,
        initial_remember: bool,
        had_password: bool,
        submit: Submit,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let name_text = initial.as_ref().and_then(|s| s.name.clone()).unwrap_or_default();
        let host_text = initial.as_ref().map(|s| s.host.clone()).unwrap_or_default();
        let port_text = initial.as_ref().map(|s| s.port.to_string()).unwrap_or_else(|| "21".to_string());
        let user_text = initial.as_ref().and_then(|s| s.user.clone()).unwrap_or_default();
        let name = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder(t!("Display name"));
            s.set_value(name_text, window, cx);
            s
        });
        let host = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder("example.com");
            s.set_value(host_text, window, cx);
            s
        });
        let port = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder("21");
            s.set_value(port_text, window, cx);
            s
        });
        let user = cx.new(|cx| {
            let mut s = InputState::new(window, cx).placeholder(t!("Username"));
            s.set_value(user_text, window, cx);
            s
        });
        let password = cx.new(|cx| InputState::new(window, cx).placeholder(t!("Password")).masked(true));
        let subs = [&name, &host, &port, &user, &password]
            .into_iter()
            .map(|i| {
                cx.subscribe_in(i, window, |this: &mut Form, _, ev: &InputEvent, window, cx| match ev {
                    InputEvent::PressEnter { .. } => (this.submit.clone())(window, cx),
                    InputEvent::Change if this.error.take().is_some() => cx.notify(),
                    _ => {}
                })
            })
            .collect();
        let (anonymous, mode, tls) = initial.as_ref().map_or((false, FtpMode::Passive, false), |s| (s.anonymous, s.mode, s.tls));
        Self {
            name,
            host,
            port,
            user,
            password,
            anonymous_key: cx.focus_handle(),
            remember_key: cx.focus_handle(),
            tls_key: cx.focus_handle(),
            mode_key: cx.focus_handle(),
            keyed: None,
            anonymous,
            remember: initial_remember,
            tls,
            mode,
            keep_password,
            had_password,
            error: None,
            submit,
            _subs: subs,
        }
    }

    fn plan(&mut self, cx: &mut Context<Self>) -> Option<Plan> {
        let name = self.name.read(cx).value();
        let host = self.host.read(cx).value();
        let port = self.port.read(cx).value();
        let user = self.user.read(cx).value();
        let password = self.password.read(cx).value();
        let answers = Answers {
            name: &name,
            host: &host,
            port: &port,
            user: &user,
            password: &password,
            anonymous: self.anonymous,
            remember: self.remember,
            mode: self.mode,
            tls: self.tls,
            keep_password: self.keep_password,
            had_password: self.had_password,
        };
        match check(&answers) {
            Ok(plan) => Some(plan),
            Err(e) => {
                self.error = Some(e);
                cx.notify();
                None
            }
        }
    }

    fn tick_key(&self, tick: Tick) -> &FocusHandle {
        match tick {
            Tick::Anonymous => &self.anonymous_key,
            Tick::Remember => &self.remember_key,
            Tick::Tls => &self.tls_key,
        }
    }

    fn stops(&self) -> Vec<Stop> {
        let mut v = vec![
            Stop::Text(self.name.clone()),
            Stop::Text(self.host.clone()),
            Stop::Text(self.port.clone()),
            Stop::Text(self.user.clone()),
            Stop::Text(self.password.clone()),
            Stop::Mode,
            Stop::Tick(Tick::Anonymous),
        ];
        if !self.anonymous {
            v.push(Stop::Tick(Tick::Remember));
        }
        v.push(Stop::Tick(Tick::Tls));
        v
    }

    fn holds(&self, stop: &Stop, window: &Window, cx: &App) -> bool {
        match stop {
            Stop::Text(i) => i.read(cx).focus_handle(cx).is_focused(window),
            Stop::Tick(t) => self.tick_key(*t).is_focused(window),
            Stop::Mode => self.mode_key.is_focused(window),
        }
    }

    fn go(&mut self, stop: &Stop, window: &mut Window, cx: &mut Context<Self>) {
        match stop {
            Stop::Text(i) => {
                self.keyed = None;
                i.update(cx, |s, cx| s.focus(window, cx));
            }
            Stop::Tick(t) => {
                self.keyed = Some(*t);
                window.focus(self.tick_key(*t), cx);
            }
            Stop::Mode => {
                self.keyed = None;
                window.focus(&self.mode_key, cx);
            }
        }
        cx.notify();
    }

    fn has_keys(&self, window: &Window, cx: &App) -> bool {
        [&self.name, &self.host, &self.port, &self.user, &self.password].iter().any(|i| i.read(cx).focus_handle(cx).is_focused(window))
            || self.anonymous_key.is_focused(window)
            || self.remember_key.is_focused(window)
            || self.tls_key.is_focused(window)
            || self.mode_key.is_focused(window)
    }

    fn enter(&mut self, first: bool, window: &mut Window, cx: &mut Context<Self>) {
        let stops = self.stops();
        if let Some(s) = if first { stops.first() } else { stops.last() } {
            self.go(s, window, cx);
        }
    }

    fn tab(&mut self, step: isize, window: &mut Window, cx: &mut Context<Self>) {
        let stops = self.stops();
        let at = stops.iter().position(|s| self.holds(s, window, cx));
        match at.and_then(|i| i.checked_add_signed(step)).filter(|&n| n < stops.len()) {
            Some(n) => self.go(&stops[n], window, cx),
            None => cx.propagate(),
        }
    }

    fn toggle(&mut self, tick: Tick, window: &mut Window, cx: &mut Context<Self>) {
        self.error = None;
        match tick {
            Tick::Anonymous => self.anonymous = !self.anonymous,
            Tick::Remember => self.remember = !self.remember,
            Tick::Tls => self.tls = !self.tls,
        }
        self.keyed = Some(tick);
        window.focus(self.tick_key(tick), cx);
        cx.notify();
    }

    #[allow(clippy::too_many_arguments)]
    fn tick_row(&self, tick: Tick, label: &'static str, on: bool, usable: bool, p: &Palette, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let key = self.tick_key(tick).clone();
        let ringed = usable && self.keyed == Some(tick) && key.is_focused(window);
        let shown = on && usable;
        let mark = div()
            .size(px(16.))
            .flex_shrink_0()
            .rounded(px(4.))
            .border_1()
            .border_color(if shown { p.accent } else { p.text_tertiary })
            .when(shown, |d| d.bg(p.accent).flex().items_center().justify_center().child(Icon::new(L::Check).size(px(12.)).text_color(p.accent_text)));
        let row = h_flex()
            .id(match tick {
                Tick::Anonymous => "ftp-anon",
                Tick::Remember => "ftp-remember",
                Tick::Tls => "ftp-tls",
            })
            .flex_shrink_0()
            .h(px(28.))
            .px_1()
            .gap_2()
            .items_center()
            .rounded(theme::RADIUS_SM)
            .border_1()
            .border_color(if ringed { p.text } else { hsla(0., 0., 0., 0.) })
            .child(mark)
            .child(div().text_sm().whitespace_nowrap().child(label));
        if !usable {
            return row.opacity(0.45).into_any_element();
        }
        let submit = self.submit.clone();
        row.track_focus(&key)
            .cursor_pointer()
            .on_click(cx.listener(move |this, ev: &ClickEvent, window, cx| match ev {
                ClickEvent::Keyboard(KeyboardClickEvent { button: KeyboardButton::Enter, .. }) => submit(window, cx),
                _ => {
                    if !ev.is_keyboard() {
                        this.keyed = None;
                    }
                    this.toggle(tick, window, cx);
                }
            }))
            .into_any_element()
    }
}

impl Render for Form {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = Palette::for_window(window);
        let wrong = |field: Field| self.error.filter(|(w, _)| *w == field).map(|(_, e)| e);
        let border = |i: &Entity<InputState>, field: Field, cx: &App| {
            if wrong(field).is_some() {
                p.danger
            } else if i.read(cx).focus_handle(cx).is_focused(window) {
                p.accent
            } else {
                p.border
            }
        };
        let label = |text: &'static str| div().text_xs().text_color(p.text_secondary).child(text);
        let fault = |text: &'static str| div().text_xs().text_color(p.danger).child(text);

        let name = v_flex()
            .gap_1()
            .child(label(t!("Display name")))
            .child(text_box(&self.name, false, None, border(&self.name, Field::Name, cx), &p))
            .child(div().text_xs().text_color(p.text_secondary).child(t!("Shown on Home and the sidebar; leave empty to use the address.")));
        let host = v_flex()
            .gap_1()
            .child(label(t!("Host")))
            .child(text_box(&self.host, false, None, border(&self.host, Field::Host, cx), &p))
            .children(wrong(Field::Host).map(fault));
        let port = v_flex()
            .gap_1()
            .child(label(t!("Port")))
            .child(div().w(px(100.)).child(text_box(&self.port, false, None, border(&self.port, Field::Port, cx), &p)))
            .children(wrong(Field::Port).map(fault));
        let user = v_flex()
            .gap_1()
            .child(label(t!("Username")))
            .child(text_box(&self.user, false, None, border(&self.user, Field::User, cx), &p))
            .children(wrong(Field::User).map(fault));
        let password = v_flex()
            .gap_1()
            .child(label(t!("Password")))
            .child(text_box(&self.password, true, None, border(&self.password, Field::Password, cx), &p))
            .children(wrong(Field::Password).map(fault));

        let options: Vec<SharedString> = vec![t!("Passive").into(), t!("Active").into()];
        let selected = usize::from(self.mode == FtpMode::Active);
        let pick = cx.listener(|this, i: &usize, _, cx| {
            this.mode = if *i == 0 { FtpMode::Passive } else { FtpMode::Active };
            cx.notify();
        });
        let mode_focused = self.mode_key.is_focused(window);
        let mode = v_flex()
            .gap_1()
            .p(px(2.))
            .rounded(theme::RADIUS_SM)
            .border_1()
            .border_color(if mode_focused { p.accent } else { hsla(0., 0., 0., 0.) })
            .child(label(t!("Data connection")))
            .child(segmented("ftp-mode", &options, selected, &p, move |i, window, cx| pick(&i, window, cx)))
            .child(div().text_xs().text_color(p.text_secondary).child(t!("Passive is the default.")))
            .track_focus(&self.mode_key)
            .on_key_down(cx.listener(|this, ev: &KeyDownEvent, _, cx| {
                let next = match ev.keystroke.key.as_str() {
                    "left" | "up" => Some(FtpMode::Passive),
                    "right" | "down" => Some(FtpMode::Active),
                    "space" | "enter" => Some(if this.mode == FtpMode::Passive { FtpMode::Active } else { FtpMode::Passive }),
                    _ => None,
                };
                if let Some(m) = next {
                    this.mode = m;
                    cx.notify();
                    cx.stop_propagation();
                }
            }));

        v_flex()
            .id("ftp-form")
            .gap_3()
            .on_action(cx.listener(|this, _: &crate::actions::DialogNext, window, cx| this.tab(1, window, cx)))
            .on_action(cx.listener(|this, _: &crate::actions::DialogPrev, window, cx| this.tab(-1, window, cx)))
            .child(name)
            .child(host)
            .child(port)
            .child(user)
            .child(password)
            .child(mode)
            .child(
                v_flex()
                    .gap_1()
                    .child(self.tick_row(Tick::Anonymous, t!("Anonymous"), self.anonymous, true, &p, window, cx))
                    .child(self.tick_row(Tick::Remember, t!("Remember password"), self.remember, !self.anonymous, &p, window, cx))
                    .child(self.tick_row(Tick::Tls, t!("Use FTPS (explicit TLS)"), self.tls, true, &p, window, cx)),
            )
    }
}

/// Opens the "Add FTP server…" dialog. On save the site is kept in the settings, the password (when Remember is ticked)
/// in Windows Credential Manager, and `on_saved` is called with the address to open.
pub fn show_add(window: &mut Window, cx: &mut App, on_saved: impl Fn(String, &mut Window, &mut App) + 'static) {
    show_with(None, false, false, window, cx, Rc::new(on_saved));
}

/// Opens the dialog to change the saved site at `index`; `on_saved` receives the (possibly new) address. Whether a
/// password is saved is read off the interface thread first, so Remember reflects the vault rather than a stale flag.
pub fn show_edit(index: usize, site: FtpSite, window: &mut Window, cx: &mut App, on_saved: impl Fn(String, &mut Window, &mut App) + 'static) {
    let target = rf_win::ftp::FtpUrl::parse(&site.url()).map(|u| u.target());
    let editing = Some((index, site));
    let on_saved = Rc::new(on_saved);
    window
        .spawn(cx, async move |cx| {
            let (saved, session) = cx
                .background_spawn(async move {
                    let saved = target.as_deref().is_some_and(rf_win::ftp::has_saved_password);
                    let session = target.as_deref().is_some_and(rf_win::ftp::has_session_password);
                    (saved, session)
                })
                .await;
            let _ = cx.update(move |window, cx| {
                show_with(editing.clone(), saved, saved || session, window, cx, on_saved.clone());
            });
        })
        .detach();
}

fn forget_saved_in_background(target: String) {
    std::thread::spawn(move || {
        if let Err(e) = rf_win::ftp::forget_saved_password(&target) {
            log::warn!("ftp: forgetting a saved password: {e}");
        }
    });
}

fn show_with(editing: Option<(usize, FtpSite)>, initial_remember: bool, had_password: bool, window: &mut Window, cx: &mut App, on_saved: Saved) {
    let form: FormSlot = Rc::default();
    let made = form.clone();
    let initial_site = editing.as_ref().map(|(_, s)| s.clone());
    let keep_password = editing.is_some();
    let body: crate::prompt::MakeBody = Box::new(move |submit, window, cx| {
        let view = cx.new(|cx| Form::new(initial_site.clone(), keep_password, initial_remember, had_password, submit, window, cx));
        *made.borrow_mut() = Some(view.downgrade());
        let (keys, enter) = (view.clone(), view.clone());
        Body {
            view: view.into(),
            has_keys: Rc::new(move |window, cx| keys.read(cx).has_keys(window, cx)),
            enter: Rc::new(move |first, window, cx| enter.update(cx, |f, cx| f.enter(first, window, cx))),
        }
    });
    let editing_for_btn = editing.clone();
    let save = Button::new(t!("Connect"), Kind::Primary, move |_, window, cx| {
        let Some(view) = form.borrow().as_ref().and_then(WeakEntity::upgrade) else { return Ok(()) };
        let Some(plan) = view.update(cx, |f, cx| f.plan(cx)) else { return Err(String::new()) };
        let url = plan.site.url();
        let target = rf_win::ftp::FtpUrl::parse(&url)
            .map(|u| u.target())
            .unwrap_or_else(|| format!("anonymous@{}:{}", plan.site.host, plan.site.port));
        let old_target = editing_for_btn.as_ref().and_then(|(_, old)| rf_win::ftp::FtpUrl::parse(&old.url()).map(|u| u.target()));
        let old = old_target.as_ref().filter(|o| *o != &target).cloned();
        // (a password left blank stays with the same server; moved to another address it has to be typed again)
        if editing_for_btn.is_some() && old.is_some() && !plan.site.anonymous && plan.password.is_none() {
            return Err(t!("Enter a password").to_string());
        }
        match (&plan.password, plan.remember) {
            (Some(pw), true) => {
                // (the old address's saved password is forgotten only once this login succeeds)
                rf_win::ftp::set_password_remembered(&target, pw.clone(), true, old)
                    .map_err(|e| format!("{}: {e}", t!("Could not save the password")))?;
            }
            (Some(pw), false) => {
                forget_saved_in_background(target.clone());
                rf_win::ftp::set_password_remembered(&target, pw.clone(), false, old)
                    .map_err(|e| format!("{}: {e}", t!("Could not save the password")))?;
            }
            (None, true) => {
                // (a password only in memory for this run can be promoted to the vault on its next sign-in)
                let _ = rf_win::ftp::remember_session_password(&target);
            }
            (None, false) => {
                if editing_for_btn.is_some() {
                    if initial_remember {
                        forget_saved_in_background(target.clone());
                    }
                    if let Some(old) = old {
                        forget_saved_in_background(old);
                    }
                }
            }
        }
        let site = plan.site.clone();
        let edit = editing_for_btn.clone();
        crate::settings::update(cx, move |s| {
            let new_url = site.url();
            if let Some((ix, _)) = &edit {
                let ix = *ix;
                if ix < s.ftp_sites.len() {
                    s.ftp_sites[ix] = site.clone();
                } else {
                    s.ftp_sites.push(site.clone());
                }
                let keep_ix = ix.min(s.ftp_sites.len().saturating_sub(1));
                let mut i = 0;
                s.ftp_sites.retain(|x| {
                    let keep = i == keep_ix || x.url() != new_url;
                    i += 1;
                    keep
                });
            } else if let Some(existing) = s.ftp_sites.iter_mut().find(|x| x.url() == new_url) {
                *existing = site.clone();
            } else {
                s.ftp_sites.push(site.clone());
            }
        });
        on_saved(url, window, cx);
        Ok(())
    });
    let title = if editing.is_some() { t!("Edit FTP server…") } else { t!("Add FTP server…") };
    crate::prompt::show_form(title, None, body, vec![save, Button::cancel()], window, cx);
}

/// What an FTP server's listing waits on: a password for `target`, asked in the app's own dialog, then the folder is
/// listed again. The password stays in memory for this session (the Remember box of the Add dialog saves it for later).
pub fn ask(q: Question, view: WeakEntity<FolderView>, window: &mut Window, cx: &mut App) {
    let Question::Password { target, wrong } = q;
    let msg = if wrong {
        t!("The password was not accepted. Try again.")
    } else {
        t!("The password is used for this session only and is not saved.")
    };
    let (tx, rx) = futures::channel::oneshot::channel::<()>();
    let tx = Rc::new(std::cell::Cell::new(Some(tx)));
    let on_ok = view.clone();
    crate::prompt::show_secret(
        format!("{} — {target}", t!("Parola")),
        Some(msg.to_string()),
        t!("Parola").to_string(),
        vec![
            Button::new(t!("Tamam"), Kind::Primary, move |text, _, cx| {
                let pw = text.unwrap_or_default();
                if pw.is_empty() {
                    return Err(t!("Parola boş olamaz").to_string());
                }
                if let Some(tx) = tx.take() {
                    let _ = tx.send(());
                }
                rf_win::ftp::set_password(&target, pw);
                let _ = on_ok.update(cx, |v, cx| v.refresh(cx));
                Ok(())
            }),
            Button::cancel(),
        ],
        window,
        cx,
    );
    cx.spawn(async move |cx| {
        if rx.await.is_err() {
            let _ = view.update(cx, |v, cx| v.show_error(t!("Sign-in cancelled. Refresh to try again.").to_string(), cx));
        }
    })
    .detach();
}

#[cfg(test)]
mod tests {
    // named one by one: `super::*` would bring in GPUI's `test` attribute
    use super::{Answers, FtpMode, check};

    fn answers() -> Answers<'static> {
        Answers {
            name: "My FTP",
            host: "example.com",
            port: "21",
            user: "me",
            password: "secret",
            anonymous: false,
            remember: true,
            mode: FtpMode::Passive,
            tls: false,
            keep_password: false,
            had_password: false,
        }
    }

    #[test]
    fn host_port_and_user_are_checked_before_a_site_is_saved() {
        assert!(check(&Answers { host: "  ", ..answers() }).is_err());
        assert!(check(&Answers { host: "a/b", ..answers() }).is_err());
        assert!(check(&Answers { host: "a b", ..answers() }).is_err());
        assert!(check(&Answers { host: "example.com:2121", ..answers() }).is_err());
        assert!(check(&Answers { host: "::1", ..answers() }).is_ok());
        assert!(check(&Answers { port: "0", ..answers() }).is_err());
        assert!(check(&Answers { port: "70000", ..answers() }).is_err());
        assert!(check(&Answers { port: "abc", ..answers() }).is_err());
        assert!(check(&Answers { user: "", ..answers() }).is_err());
        for bad in ["a:b", "a/b", "a\\b", "a@b", "a b"] {
            assert!(check(&Answers { user: bad, ..answers() }).is_err(), "{bad}");
        }
        assert!(check(&Answers { password: "", ..answers() }).is_err());
    }

    #[test]
    fn an_edited_site_can_keep_its_saved_password_when_remember_stays_on() {
        let kept = Answers { password: "", keep_password: true, had_password: true, remember: true, ..answers() };
        let p = check(&kept).unwrap();
        assert_eq!(p.password, None);
        assert!(p.remember);
        assert!(check(&Answers { password: "", keep_password: true, had_password: false, remember: true, ..answers() }).is_err());
        assert!(check(&Answers { password: "", keep_password: true, had_password: true, remember: false, ..answers() }).is_ok());
    }

    #[test]
    fn an_anonymous_site_ignores_the_user_and_password() {
        let a = Answers { user: "", password: "", anonymous: true, remember: false, ..answers() };
        let p = check(&a).unwrap();
        assert!(p.site.anonymous && p.site.user.is_none());
        assert_eq!(p.password, None);
        assert!(!p.remember);
        assert_eq!(p.site.url(), "ftp://example.com/");
    }

    #[test]
    fn a_remembered_password_is_returned_and_tls_sets_its_scheme() {
        let p = check(&Answers { mode: FtpMode::Active, tls: true, port: "2121", ..answers() }).unwrap();
        assert_eq!(p.password.as_deref(), Some("secret"));
        assert!(p.remember);
        assert_eq!(p.site.url(), "ftps://me@example.com:2121/");
        assert_eq!(p.site.display_name(), "My FTP");
        assert_eq!(p.site.mode, FtpMode::Active);
        let no_remember = check(&Answers { remember: false, ..answers() }).unwrap();
        assert!(!no_remember.remember);
        let unnamed = check(&Answers { name: "  ", ..answers() }).unwrap();
        assert_eq!(unnamed.site.display_name(), "ftp://me@example.com");
    }
}
