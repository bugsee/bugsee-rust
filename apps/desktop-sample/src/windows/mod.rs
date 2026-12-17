//
//  mod.rs
//  bugsee-desktop-sample
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! Opening windows. Every window except the main one can be opened any number of
//! times, on any display, and dragged anywhere afterwards.

mod actions;
mod console_window;
mod main_window;
mod playground;

use std::sync::atomic::{AtomicUsize, Ordering};

use gpui::{
    point, px, size, App, AppContext as _, Bounds, DisplayId, Global, Pixels, Size,
    TitlebarOptions, WindowBounds, WindowOptions,
};

pub use main_window::open_main;

/// The kinds of window you can open from the main window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Actions,
    Playground,
    Console,
}

impl Kind {
    pub const ALL: [Kind; 3] = [Kind::Actions, Kind::Playground, Kind::Console];

    pub fn label(self) -> &'static str {
        match self {
            Kind::Actions => "SDK actions",
            Kind::Playground => "UI playground",
            Kind::Console => "Console",
        }
    }

    fn default_size(self) -> Size<Pixels> {
        match self {
            Kind::Actions => size(px(720.), px(640.)),
            Kind::Playground => size(px(620.), px(600.)),
            Kind::Console => size(px(680.), px(420.)),
        }
    }

    fn min_size(self) -> Size<Pixels> {
        size(px(360.), px(240.))
    }
}

/// The windows that are open, with the title each was given, so the main window
/// can list them.
#[derive(Default)]
pub struct Registry {
    pub windows: Vec<(u64, String)>,
}

impl Global for Registry {}

static OPENED: AtomicUsize = AtomicUsize::new(0);

/// Open a window of `kind`. With `display` it opens on that display, otherwise on
/// the primary one. Each new window is offset from the last so they do not stack
/// exactly on top of each other.
pub fn open(kind: Kind, display: Option<DisplayId>, cx: &mut App) {
    let serial = OPENED.fetch_add(1, Ordering::Relaxed) + 1;
    let target = display
        .and_then(|id| cx.find_display(id))
        .or_else(|| cx.primary_display());

    let mut options = WindowOptions::default().window_min_size(kind.min_size());
    if let Some(target) = &target {
        let area = target.visible_bounds();
        let cascade = px(28.) * ((serial % 8) as f32);
        let desired = kind.default_size();
        let window_size = size(
            desired.width.min(area.size.width),
            desired.height.min(area.size.height),
        );
        let origin = point(
            area.origin.x + px(60.) + cascade,
            area.origin.y + px(60.) + cascade,
        );
        options = options.window_bounds(WindowBounds::Windowed(Bounds::new(origin, window_size)));
        options.display_id = Some(target.id());
    }
    let title = format!("{} #{serial}", kind.label());
    options = options.titlebar(Some(TitlebarOptions {
        title: Some(title.clone().into()),
        ..Default::default()
    }));

    let result = match kind {
        Kind::Actions => cx
            .open_window(options, |window, cx| {
                cx.new(|cx| actions::Actions::new(window, cx))
            })
            .map(|h| h.window_id()),
        Kind::Playground => cx
            .open_window(options, |window, cx| {
                cx.new(|cx| playground::Playground::new(window, cx))
            })
            .map(|h| h.window_id()),
        Kind::Console => cx
            .open_window(options, |window, cx| {
                cx.new(|cx| console_window::ConsoleWindow::new(window, cx))
            })
            .map(|h| h.window_id()),
    };
    match result {
        Ok(id) => {
            cx.default_global::<Registry>()
                .windows
                .push((id.as_u64(), title.clone()));
            crate::console::action(format!("opened {title}"));
        }
        Err(e) => crate::console::error(format!("could not open {title}: {e}")),
    }
}
