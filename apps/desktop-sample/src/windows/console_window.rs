//
//  console_window.rs
//  bugsee-desktop-sample
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The console: everything the sample did and everything the SDK called back about.

use std::time::Duration;

use gpui::{
    colors::Colors, div, prelude::*, px, uniform_list, Context, FontWeight, Rgba, ScrollStrategy,
    Subscription, UniformListScrollHandle, Window,
};

use crate::console::{self, Kind, Line};
use crate::ui;

const POLL: Duration = Duration::from_millis(250);

pub struct ConsoleWindow {
    /// The store version the cached lines were taken at.
    seen: u64,
    lines: Vec<Line>,
    shown: [bool; 4],
    follow: bool,
    filter: ui::Input,
    scroll: UniformListScrollHandle,
    _subscription: Subscription,
}

impl ConsoleWindow {
    pub fn new(_window: &mut Window, cx: &mut Context<Self>) -> Self {
        // The store is written from any thread, so poll it instead of observing.
        cx.spawn(async move |this, cx| loop {
            cx.background_executor().timer(POLL).await;
            if this
                .update(cx, |this, cx| {
                    if console::version() != this.seen {
                        this.refresh(cx);
                    }
                })
                .is_err()
            {
                break;
            }
        })
        .detach();
        let filter = ui::new_input(cx, "");
        let subscription = ui::observe_input(&filter, cx);
        let mut this = ConsoleWindow {
            seen: u64::MAX,
            lines: Vec::new(),
            shown: [true; 4],
            follow: true,
            filter,
            scroll: UniformListScrollHandle::new(),
            _subscription: subscription,
        };
        this.refresh(cx);
        this
    }

    fn refresh(&mut self, cx: &mut Context<Self>) {
        self.seen = console::version();
        self.lines = console::lines();
        cx.notify();
    }

    /// The lines that pass the kind toggles and the text filter.
    fn visible(&self, needle: &str) -> Vec<Line> {
        let needle = needle.to_lowercase();
        self.lines
            .iter()
            .filter(|l| self.shown[Kind::ALL.iter().position(|k| *k == l.kind).unwrap_or(0)])
            .filter(|l| needle.is_empty() || l.text.to_lowercase().contains(&needle))
            .cloned()
            .collect()
    }
}

fn kind_color(kind: Kind, colors: &Colors) -> Rgba {
    match kind {
        Kind::Action => colors.text,
        Kind::Sdk => gpui::rgb(0x2e86de),
        Kind::Warning => gpui::rgb(0xd68910),
        Kind::Error => gpui::rgb(0xc0392b),
    }
}

impl Render for ConsoleWindow {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let colors = Colors::for_appearance(window);
        let needle = ui::value(&self.filter, cx);
        let visible = self.visible(&needle);
        let count = visible.len();
        let total = self.lines.len();
        // Follow the newest line of what is shown (after the filters), on every
        // redraw: new lines, a changed filter and a toggled kind all redraw.
        if self.follow && count > 0 {
            self.scroll
                .scroll_to_item(count - 1, ScrollStrategy::Bottom);
        }

        let toggles = Kind::ALL.iter().enumerate().map(|(ix, kind)| {
            ui::checkbox(&colors, ("show", ix), kind.label(), self.shown[ix]).on_click(cx.listener(
                move |this, _, _, cx| {
                    this.shown[ix] = !this.shown[ix];
                    cx.notify();
                },
            ))
        });

        let row_colors = colors.clone();
        let rows = uniform_list("console-lines", count, move |range, _window, _cx| {
            range
                .map(|ix| {
                    let line = &visible[ix];
                    div()
                        .id(ix)
                        .flex()
                        .gap_2()
                        .px_2()
                        .text_xs()
                        .child(
                            div()
                                .flex_none()
                                .text_color(row_colors.disabled)
                                .child(line.time.clone()),
                        )
                        .child(
                            div()
                                .w(px(44.))
                                .flex_none()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(kind_color(line.kind, &row_colors))
                                .child(line.kind.label()),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .whitespace_nowrap()
                                .child(line.text.clone()),
                        )
                })
                .collect()
        })
        .track_scroll(&self.scroll)
        .size_full();

        ui::window_root(&colors)
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_3()
                    .p_2()
                    .child(div().w(px(200.)).child(ui::field(
                        "filter",
                        &self.filter,
                        "filter text",
                        &colors,
                    )))
                    .children(toggles)
                    .child(
                        ui::checkbox(&colors, "follow", "follow", self.follow).on_click(
                            cx.listener(|this, _, _, cx| {
                                this.follow = !this.follow;
                                this.refresh(cx);
                            }),
                        ),
                    )
                    .child(ui::button(&colors, "clear", "Clear").on_click(cx.listener(
                        |this, _, _, cx| {
                            console::clear();
                            this.refresh(cx);
                        },
                    )))
                    .child(ui::hint(&colors, format!("{count} of {total} lines"))),
            )
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .mx_2()
                    .mb_2()
                    .rounded_md()
                    .border_1()
                    .border_color(colors.border)
                    .overflow_hidden()
                    .child(rows),
            )
    }
}
