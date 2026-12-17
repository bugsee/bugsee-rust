//
//  main.rs
//  bugsee-desktop-sample
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! A desktop sample app for trying the Bugsee Rust SDK by hand. It is not part of
//! the SDK and is never built with it; see the README next to this crate.

mod config;
mod console;
mod crash;
mod net;
mod sdk;
mod ui;
mod values;
mod windows;

use gpui::{App, QuitMode};
use gpui_ce_elements::editable_text::actions::{default_bindings, DEFAULT_INPUT_CONTEXT};

fn main() {
    net::install_tls_provider();
    sdk::install_logging();

    let config = config::LaunchConfig::from_env();
    if config.is_launchable() {
        match sdk::launch(&config) {
            Ok(()) => {}
            Err(e) => console::error(e),
        }
    } else {
        console::warn(format!(
            "SDK not launched: set {} (and optionally {}) or fill in the launch form",
            config::TOKEN_ENV,
            config::ENDPOINT_ENV
        ));
    }

    gpui_platform::application()
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(move |cx: &mut App| {
            cx.bind_keys(default_bindings().as_keybindings(Some(DEFAULT_INPUT_CONTEXT)));
            // Closing the last window quits, and on some platforms `run` never
            // returns, so end the SDK session here: a quit is a clean stop, not a
            // crash to report on the next launch. This blocks for up to the flush
            // timeout plus the SDK's own stop bounds (a few seconds in the worst
            // case); gpui cannot cut it short, which is fine for a sample.
            cx.on_app_quit(|_| async { sdk::shutdown_for_quit(sdk::QUIT_TIMEOUT) })
                .detach();
            // Open the first window from a task, not from this callback: in
            // gpui-ce 0.3.0 the macOS backend holds its state lock while it runs
            // the callback, so opening a window here deadlocks.
            cx.spawn(async move |cx| {
                cx.update(|cx| {
                    windows::open_main(config, cx);
                    cx.activate(true);
                });
            })
            .detach();
        });
}
