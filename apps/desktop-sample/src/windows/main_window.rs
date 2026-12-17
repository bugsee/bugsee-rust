//
//  main_window.rs
//  bugsee-desktop-sample
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The main window: launch options, SDK status and session controls, and the
//! launcher for every other window (on any display).

use std::time::Duration;

use gpui::{
    colors::Colors, div, prelude::*, px, size, App, Bounds, Context, DisplayId, FontWeight,
    TitlebarOptions, Window, WindowBounds, WindowOptions,
};

use super::{Kind, Registry};
use crate::config::LaunchConfig;
use crate::{console, sdk, ui};

pub struct Main {
    config: LaunchConfig,
    token: ui::Input,
    endpoint: ui::Input,
    data_dir: ui::Input,
    /// The outcome of the last launch attempt: `(ok, message)`.
    outcome: Option<(bool, String)>,
    /// A launch is running; further clicks are ignored so the SDK always ends up
    /// with the configuration of the click that started it.
    launching: bool,
}

impl Main {
    fn new(config: LaunchConfig, cx: &mut Context<Self>) -> Self {
        // The SDK state changes on its own threads; redraw once a second.
        cx.spawn(async move |this, cx| loop {
            cx.background_executor().timer(Duration::from_secs(1)).await;
            if this.update(cx, |_, cx| cx.notify()).is_err() {
                break;
            }
        })
        .detach();
        Main {
            token: ui::new_input(cx, &config.token),
            endpoint: ui::new_input(cx, &config.endpoint),
            data_dir: ui::new_input(cx, &config.data_dir),
            config,
            outcome: None,
            launching: false,
        }
    }

    /// Launch on a background thread: stopping the previous instance can take
    /// seconds, and the UI must stay responsive meanwhile.
    fn launch(&mut self, cx: &mut Context<Self>) {
        if self.launching {
            console::warn("a launch is already in progress");
            return;
        }
        self.launching = true;
        self.config.token = ui::value(&self.token, cx);
        self.config.endpoint = ui::value(&self.endpoint, cx);
        self.config.data_dir = ui::value(&self.data_dir, cx);
        self.outcome = Some((true, "launching...".to_string()));
        let config = self.config.clone();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_spawn(async move { sdk::launch(&config) })
                .await;
            this.update(cx, |this, cx| {
                this.launching = false;
                this.outcome = Some(match result {
                    Ok(()) => (true, "launched".to_string()),
                    Err(e) => {
                        console::error(e.clone());
                        (false, e)
                    }
                });
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn toggle(
        &self,
        colors: &Colors,
        id: &'static str,
        label: &'static str,
        checked: bool,
        cx: &mut Context<Self>,
        flip: fn(&mut LaunchConfig),
    ) -> gpui::Stateful<gpui::Div> {
        ui::checkbox(colors, id, label, checked).on_click(cx.listener(move |this, _, _, cx| {
            flip(&mut this.config);
            cx.notify();
        }))
    }
}

/// `(DisplayId, "name", bounds text)` for every attached display.
fn displays(cx: &App) -> Vec<(DisplayId, String)> {
    let primary = cx.primary_display().map(|d| d.id());
    cx.displays()
        .into_iter()
        .map(|d| {
            let b = d.bounds();
            let text = format!(
                "{:?}{}: {:.0} x {:.0} at ({:.0}, {:.0})",
                d.id(),
                if Some(d.id()) == primary {
                    " (primary)"
                } else {
                    ""
                },
                f32::from(b.size.width),
                f32::from(b.size.height),
                f32::from(b.origin.x),
                f32::from(b.origin.y),
            );
            (d.id(), text)
        })
        .collect()
}

impl Render for Main {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let colors = Colors::for_appearance(window);
        let own_display = window.display(cx).map(|d| d.id());
        let displays = displays(cx);

        // Launch options.
        let c = self.config.clone();
        let launch = ui::card(&colors, "Launch options")
            .child(ui::hint(
                &colors,
                format!(
                    "Defaults come from {} and {}. These fields are not saved.",
                    crate::config::TOKEN_ENV,
                    crate::config::ENDPOINT_ENV
                ),
            ))
            .child(ui::labeled(
                &colors,
                "App token",
                ui::field("token", &self.token, "app token", &colors),
            ))
            .child(ui::labeled(
                &colors,
                "Endpoint (empty = SDK default)",
                ui::field("endpoint", &self.endpoint, "https://...", &colors),
            ))
            .child(ui::labeled(
                &colors,
                "Data directory (empty = automatic, honours BUGSEE_DATA_DIR)",
                ui::field("data-dir", &self.data_dir, "/path/to/dir", &colors),
            ))
            .child(
                ui::row()
                    .gap_4()
                    .child(self.toggle(
                        &colors,
                        "o-native",
                        "native crash capture",
                        c.native_crash_capture,
                        cx,
                        |c| c.native_crash_capture = !c.native_crash_capture,
                    ))
                    .child(self.toggle(
                        &colors,
                        "o-hook",
                        "report panics from hook",
                        c.report_panics_from_hook,
                        cx,
                        |c| c.report_panics_from_hook = !c.report_panics_from_hook,
                    ))
                    .child(self.toggle(
                        &colors,
                        "o-telemetry",
                        "system telemetry",
                        c.system_telemetry,
                        cx,
                        |c| c.system_telemetry = !c.system_telemetry,
                    ))
                    .child(self.toggle(
                        &colors,
                        "o-health",
                        "release health",
                        c.release_health,
                        cx,
                        |c| c.release_health = !c.release_health,
                    ))
                    .child(
                        self.toggle(&colors, "o-scrub", "scrubbing", c.scrubbing, cx, |c| {
                            c.scrubbing = !c.scrubbing
                        }),
                    )
                    .child(self.toggle(
                        &colors,
                        "o-rate",
                        "rate limiting",
                        c.rate_limiting,
                        cx,
                        |c| c.rate_limiting = !c.rate_limiting,
                    )),
            )
            .child(
                ui::row()
                    .child(ui::button(&colors, "launch", "Launch / relaunch").on_click(
                        cx.listener(|this, _, _, cx| {
                            this.launch(cx);
                            cx.notify();
                        }),
                    ))
                    .children(self.outcome.as_ref().map(|(ok, msg)| {
                        div()
                            .text_sm()
                            .text_color(if *ok {
                                gpui::rgb(0x27ae60)
                            } else {
                                ui::danger()
                            })
                            .child(msg.clone())
                    })),
            );

        // Status and session controls.
        let launched = bugsee::Bugsee::is_launched();
        let status = ui::card(&colors, "SDK status")
            .children(sdk::status_lines().into_iter().map(|(name, value)| {
                div()
                    .flex()
                    .gap_2()
                    .text_sm()
                    .child(
                        div()
                            .w(px(130.))
                            .flex_none()
                            .text_color(colors.disabled)
                            .child(name),
                    )
                    .child(div().flex_1().min_w_0().child(value))
            }))
            .child(
                ui::row()
                    .child(ui::button(&colors, "pause", "Pause").on_click(|_, _, _| {
                        bugsee::Bugsee::pause();
                        console::action("Bugsee::pause()");
                    }))
                    .child(ui::button(&colors, "resume", "Resume").on_click(|_, _, _| {
                        bugsee::Bugsee::resume();
                        console::action("Bugsee::resume()");
                    }))
                    .child(ui::button(&colors, "flush", "Flush").on_click(|_, _, _| {
                        // Flushing waits, so keep the UI thread free.
                        let _ = std::thread::spawn(sdk::flush);
                    }))
                    .child(if launched {
                        ui::button(&colors, "shutdown", "Shutdown").on_click(|_, _, _| {
                            let _ = std::thread::spawn(|| sdk::shutdown(sdk::FLUSH_TIMEOUT));
                        })
                    } else {
                        ui::disabled_button(&colors, "shutdown", "Shutdown")
                    }),
            );

        // Window launcher.
        let open_here = ui::row().children(Kind::ALL.iter().map(|kind| {
            let kind = *kind;
            ui::button(
                &colors,
                ("open", kind as usize),
                format!("Open {}", kind.label()),
            )
            .on_click(move |_, window, cx| {
                super::open(kind, window.display(cx).map(|d| d.id()), cx)
            })
        }));
        let per_display = displays.iter().enumerate().map(|(row, (id, text))| {
            let id = *id;
            let colors = colors.clone();
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(div().text_sm().child(format!(
                    "{text}{}",
                    if Some(id) == own_display {
                        " - this window"
                    } else {
                        ""
                    }
                )))
                .child(ui::row().children(Kind::ALL.iter().map(move |kind| {
                    let kind = *kind;
                    ui::button(&colors, ("open-on", row * 10 + kind as usize), kind.label())
                        .on_click(move |_, _, cx| super::open(kind, Some(id), cx))
                })))
        });
        let launcher = ui::card(&colors, "Windows")
            .child(ui::hint(
                &colors,
                "Each window can be opened as many times as you like and dragged to any display.",
            ))
            .child(open_here)
            .child(
                div()
                    .text_sm()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(format!("Displays ({})", displays.len())),
            )
            .children(per_display.collect::<Vec<_>>());

        // Open windows.
        let this_window = window.window_handle();
        let open: Vec<u64> = cx
            .windows()
            .iter()
            .map(|h| h.window_id().as_u64())
            .collect();
        let registry = cx.default_global::<Registry>();
        // Forget windows that have been closed.
        registry.windows.retain(|(id, _)| open.contains(id));
        let titles = registry.windows.clone();
        let rows = cx.windows().into_iter().map(|handle| {
            let id = handle.window_id().as_u64();
            let title = titles
                .iter()
                .find(|(wid, _)| *wid == id)
                .map(|(_, t)| t.clone())
                .unwrap_or_else(|| "Main window".to_string());
            let row = div()
                .flex()
                .items_center()
                .justify_between()
                .text_sm()
                .child(title);
            if handle == this_window {
                row.child(ui::hint(&colors, "this window"))
            } else {
                row.child(
                    ui::button(&colors, ("close", id as usize), "Close").on_click(
                        move |_, _, cx| {
                            handle
                                .update(cx, |_, window, _| window.remove_window())
                                .ok();
                        },
                    ),
                )
            }
        });
        let open_windows = ui::card(&colors, "Open windows").children(rows);

        ui::window_root(&colors).child(
            div()
                .id("main-body")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .p_3()
                .flex()
                .flex_col()
                .gap_3()
                .child(div().text_xl().font_weight(FontWeight::SEMIBOLD).child("Bugsee desktop sample"))
                .child(ui::hint(
                    &colors,
                    "A playground for the SDK. It is not part of the SDK and is never built with it.",
                ))
                .child(launch)
                .child(status)
                .child(launcher)
                .child(open_windows),
        )
    }
}

/// Open the main window.
pub fn open_main(config: LaunchConfig, cx: &mut App) {
    let bounds = Bounds::centered(None, size(px(640.), px(720.)), cx);
    let result = cx.open_window(
        WindowOptions::default()
            .window_bounds(WindowBounds::Windowed(bounds))
            .window_min_size(size(px(420.), px(320.)))
            .titlebar(Some(TitlebarOptions {
                title: Some("Bugsee desktop sample".into()),
                ..Default::default()
            })),
        |_window, cx| cx.new(|cx| Main::new(config, cx)),
    );
    if let Err(e) = result {
        // Without a window there is nothing to see the console in, and the app
        // would otherwise run on with no way to close it.
        eprintln!("could not open the main window: {e}");
        cx.quit();
    }
}
