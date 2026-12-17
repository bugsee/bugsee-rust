//
//  playground.rs
//  bugsee-desktop-sample
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! A playground of UI elements: nothing here touches the SDK. It is a place to
//! click around, move the window between displays, and give the screen something
//! to look at in a report.

use std::time::Duration;

use gpui::{
    colors::Colors, div, prelude::*, px, uniform_list, Context, Div, FontWeight, ScrollStrategy,
    Task, UniformListScrollHandle, Window,
};

use crate::{console, ui};

const ITEMS: usize = 5_000;
const WORDS: [&str; 8] = [
    "alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel",
];
const SWATCHES: [(&str, u32); 6] = [
    ("red", 0xe74c3c),
    ("orange", 0xe67e22),
    ("green", 0x27ae60),
    ("teal", 0x16a085),
    ("blue", 0x2980b9),
    ("purple", 0x8e44ad),
];
const SIZES: [&str; 3] = ["small", "medium", "large"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Controls,
    Text,
    Lists,
    Scrolling,
}

const TABS: [(Tab, &str); 4] = [
    (Tab::Controls, "Controls"),
    (Tab::Text, "Text"),
    (Tab::Lists, "Lists"),
    (Tab::Scrolling, "Scrolling"),
];

fn item(ix: usize) -> String {
    format!(
        "{:04} {} {}",
        ix + 1,
        WORDS[ix % WORDS.len()],
        WORDS[(ix / WORDS.len()) % WORDS.len()]
    )
}

/// The indices of the items whose text contains `needle` (case-insensitive).
fn matching(needle: &str) -> Vec<usize> {
    let needle = needle.trim().to_lowercase();
    (0..ITEMS)
        .filter(|&ix| needle.is_empty() || item(ix).contains(&needle))
        .collect()
}

pub struct Playground {
    tab: Tab,
    clicks: u32,
    checks: [bool; 3],
    switch: bool,
    size: usize,
    level: usize,
    swatch: usize,
    progress: f32,
    running: Option<Task<()>>,
    single: ui::Input,
    multi: ui::Input,
    filter: ui::Input,
    selected: Option<usize>,
    scroll: UniformListScrollHandle,
    _subscriptions: Vec<gpui::Subscription>,
}

impl Playground {
    pub fn new(_window: &mut Window, cx: &mut Context<Self>) -> Self {
        // Re-render twice a second so the window info follows the window when it
        // is dragged to another display.
        cx.spawn(async move |this, cx| loop {
            cx.background_executor()
                .timer(Duration::from_millis(500))
                .await;
            if this.update(cx, |_, cx| cx.notify()).is_err() {
                break;
            }
        })
        .detach();
        let single = ui::new_input(cx, "");
        let multi = ui::new_input(cx, "Type here.\nSecond line.");
        let filter = ui::new_input(cx, "");
        let subscriptions = vec![
            ui::observe_input(&single, cx),
            ui::observe_input(&multi, cx),
            ui::observe_input(&filter, cx),
        ];
        Playground {
            tab: Tab::Controls,
            clicks: 0,
            checks: [true, false, false],
            switch: false,
            size: 1,
            level: 3,
            swatch: 4,
            progress: 0.0,
            running: None,
            single,
            multi,
            filter,
            selected: None,
            scroll: UniformListScrollHandle::new(),
            _subscriptions: subscriptions,
        }
    }

    fn start_progress(&mut self, cx: &mut Context<Self>) {
        self.progress = 0.0;
        self.running = Some(cx.spawn(async move |this, cx| loop {
            cx.background_executor()
                .timer(Duration::from_millis(40))
                .await;
            let done = this
                .update(cx, |this, cx| {
                    this.progress = (this.progress + 0.01).min(1.0);
                    cx.notify();
                    this.progress >= 1.0
                })
                .unwrap_or(true);
            if done {
                break;
            }
        }));
    }

    fn controls(&mut self, colors: &Colors, cx: &mut Context<Self>) -> Div {
        let counter = ui::card(colors, "Buttons").child(
            ui::row()
                .child(
                    ui::button(colors, "minus", "-").on_click(cx.listener(|this, _, _, cx| {
                        this.clicks = this.clicks.saturating_sub(1);
                        cx.notify();
                    })),
                )
                .child(
                    div()
                        .w(px(48.))
                        .flex()
                        .justify_center()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(self.clicks.to_string()),
                )
                .child(
                    ui::button(colors, "plus", "+").on_click(cx.listener(|this, _, _, cx| {
                        this.clicks += 1;
                        cx.notify();
                    })),
                )
                .child(ui::button(colors, "reset", "Reset").on_click(cx.listener(
                    |this, _, _, cx| {
                        this.clicks = 0;
                        cx.notify();
                    },
                )))
                .child(ui::disabled_button(colors, "disabled", "Disabled")),
        );

        let checks = ui::card(colors, "Checkboxes and a switch")
            .children(
                ["Email me", "Send crash reports", "Dark mode (cosmetic)"]
                    .iter()
                    .enumerate()
                    .map(|(ix, label)| {
                        ui::checkbox(colors, ("check", ix), *label, self.checks[ix]).on_click(
                            cx.listener(move |this, _, _, cx| {
                                this.checks[ix] = !this.checks[ix];
                                cx.notify();
                            }),
                        )
                    }),
            )
            .child(
                div()
                    .id("switch")
                    .flex()
                    .items_center()
                    .gap_2()
                    .text_sm()
                    .cursor_pointer()
                    .child(
                        div()
                            .w_10()
                            .h_5()
                            .p_0p5()
                            .rounded_full()
                            .flex()
                            .bg(if self.switch {
                                colors.selected
                            } else {
                                colors.border
                            })
                            .when(self.switch, |d| d.justify_end())
                            .child(div().size_4().rounded_full().bg(gpui::white())),
                    )
                    .child(if self.switch {
                        "Switch: on"
                    } else {
                        "Switch: off"
                    })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.switch = !this.switch;
                        cx.notify();
                    })),
            );

        let choices = ui::card(colors, "Single choice")
            .child(
                ui::row().children(SIZES.iter().enumerate().map(|(ix, label)| {
                    ui::chip(colors, ("size", ix), label, self.size == ix).on_click(cx.listener(
                        move |this, _, _, cx| {
                            this.size = ix;
                            cx.notify();
                        },
                    ))
                })),
            )
            .child(ui::row().children((0..10).map(|ix| {
                div()
                    .id(("level", ix))
                    .w_5()
                    .h_5()
                    .rounded_sm()
                    .cursor_pointer()
                    .bg(if ix < self.level {
                        colors.selected
                    } else {
                        colors.border
                    })
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.level = ix + 1;
                        cx.notify();
                    }))
            })))
            .child(ui::hint(
                colors,
                format!("size: {}, level: {}/10", SIZES[self.size], self.level),
            ));

        let swatches = ui::card(colors, "Colors").child(ui::row().children(
            SWATCHES.iter().enumerate().map(|(ix, (name, rgb))| {
                div()
                    .id(("swatch", ix))
                    .size_8()
                    .rounded_md()
                    .cursor_pointer()
                    .bg(gpui::rgb(*rgb))
                    .border_2()
                    .border_color(if ix == self.swatch {
                        colors.text
                    } else {
                        colors.container
                    })
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.swatch = ix;
                        console::action(format!("playground: picked {name}"));
                        cx.notify();
                    }))
            }),
        ));

        let progress = ui::card(colors, "Progress")
            .child(
                div()
                    .h_3()
                    .w_full()
                    .rounded_full()
                    .bg(colors.border)
                    .overflow_hidden()
                    .child(
                        div()
                            .h_full()
                            .w(gpui::relative(self.progress))
                            .bg(gpui::rgb(SWATCHES[self.swatch].1)),
                    ),
            )
            .child(
                ui::row()
                    .child(ui::button(colors, "run", "Run").on_click(cx.listener(
                        |this, _, _, cx| {
                            this.start_progress(cx);
                        },
                    )))
                    .child(ui::hint(colors, format!("{:.0}%", self.progress * 100.0))),
            );

        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(counter)
            .child(checks)
            .child(choices)
            .child(swatches)
            .child(progress)
    }

    fn text(&mut self, colors: &Colors, cx: &mut Context<Self>) -> Div {
        let typed = ui::value(&self.single, cx);
        let multi = ui::value(&self.multi, cx);
        let lines = multi.lines().count();
        let words = multi.split_whitespace().count();
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                ui::card(colors, "Single line")
                    .child(ui::field("single", &self.single, "type something", colors))
                    .child(ui::hint(colors, format!("You typed: {typed:?}")))
                    .child(
                        ui::button(colors, "single-clear", "Clear").on_click(cx.listener(
                            |this, _, _, cx| ui::set_value(&this.single, "", cx),
                        )),
                    ),
            )
            .child(
                ui::card(colors, "Multi line")
                    .child(ui::area("multi", &self.multi, "write a few lines", 120.0, colors))
                    .child(ui::hint(
                        colors,
                        format!("{} characters, {words} words, {lines} lines", multi.chars().count()),
                    )),
            )
            .child(
                ui::card(colors, "Type styles")
                    .child(div().text_2xl().font_weight(FontWeight::BOLD).child("Heading"))
                    .child(div().text_base().child("Body text in the default weight."))
                    .child(div().text_sm().italic().child("Small and italic."))
                    .child(div().text_sm().underline().child("Underlined."))
                    .child(div().text_sm().child("Unicode: \u{e9}\u{e8}\u{fc} \u{3b1}\u{3b2}\u{3b3} \u{65e5}\u{672c}\u{8a9e} \u{2713}")),
            )
    }

    fn lists(&mut self, colors: &Colors, cx: &mut Context<Self>) -> Div {
        let needle = ui::value(&self.filter, cx);
        let shown = matching(&needle);
        let count = shown.len();
        let selected = self.selected;
        let colors = colors.clone();
        let this = cx.weak_entity();
        let rows = uniform_list("playground-items", count, move |range, _window, _cx| {
            range
                .map(|row| {
                    let ix = shown[row];
                    let this = this.clone();
                    let base = div()
                        .id(row)
                        .px_3()
                        .py_1()
                        .text_sm()
                        .cursor_pointer()
                        .on_click(move |_, _, cx| {
                            this.update(cx, |this, cx| {
                                this.selected = Some(ix);
                                cx.notify();
                            })
                            .ok();
                        });
                    if selected == Some(ix) {
                        base.bg(colors.selected).text_color(colors.selected_text)
                    } else {
                        base.hover(move |s| s.bg(colors.container))
                    }
                    .child(item(ix))
                })
                .collect()
        })
        .track_scroll(&self.scroll)
        .size_full();

        div()
            .flex()
            .flex_col()
            .gap_2()
            .h_full()
            .child(ui::field(
                "filter",
                &self.filter,
                "filter the list",
                &colors,
            ))
            .child(
                ui::row()
                    .child(ui::hint(
                        &colors,
                        format!(
                            "{count} of {ITEMS} items, selected: {}",
                            selected.map(item).unwrap_or_else(|| "none".into())
                        ),
                    ))
                    .child(ui::button(&colors, "to-top", "Top").on_click(cx.listener(
                        |this, _, _, _| this.scroll.scroll_to_item(0, ScrollStrategy::Top),
                    ))),
            )
            .child(
                div()
                    .h(px(360.))
                    .rounded_md()
                    .border_1()
                    .border_color(colors.border)
                    .overflow_hidden()
                    .child(rows),
            )
    }

    fn scrolling(&mut self, colors: &Colors, window: &Window, cx: &mut Context<Self>) -> Div {
        let bounds = window.bounds();
        let display = window
            .display(cx)
            .map(|d| format!("display {:?}", d.id()))
            .unwrap_or_else(|| "no display".into());
        let info = ui::card(colors, "This window")
            .child(ui::hint(
                colors,
                format!(
                    "origin ({:.0}, {:.0}), size {:.0} x {:.0}, on {display}",
                    f32::from(bounds.origin.x),
                    f32::from(bounds.origin.y),
                    f32::from(bounds.size.width),
                    f32::from(bounds.size.height),
                ),
            ))
            .child(ui::hint(
                colors,
                "Drag the title bar to another display and watch this change.",
            ));
        let _ = cx;

        let long_text = ui::card(colors, "Vertical scroll").child(
            div()
                .id("long-text")
                .h(px(140.))
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap_1()
                .children((1..=60).map(|n| {
                    div()
                        .text_sm()
                        .child(format!("Line {n} of a long scrolling block"))
                })),
        );
        let strip = ui::card(colors, "Horizontal scroll").child(
            div()
                .id("strip")
                .w_full()
                .overflow_x_scroll()
                .flex()
                .gap_2()
                .children((1..=30).map(|n| {
                    div()
                        .flex_none()
                        .size_16()
                        .rounded_md()
                        .flex()
                        .items_center()
                        .justify_center()
                        .bg(gpui::rgb(SWATCHES[n % SWATCHES.len()].1))
                        .text_color(gpui::white())
                        .child(n.to_string())
                })),
        );
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(info)
            .child(long_text)
            .child(strip)
    }
}

impl Render for Playground {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let colors = Colors::for_appearance(window);
        let tabs = TABS
            .iter()
            .map(|(tab, label)| {
                let tab = *tab;
                ui::tab(&colors, *label, label, self.tab == tab).on_click(cx.listener(
                    move |this, _, _, cx| {
                        this.tab = tab;
                        cx.notify();
                    },
                ))
            })
            .collect::<Vec<_>>();
        let body = match self.tab {
            Tab::Controls => self.controls(&colors, cx),
            Tab::Text => self.text(&colors, cx),
            Tab::Lists => self.lists(&colors, cx),
            Tab::Scrolling => self.scrolling(&colors, window, cx),
        };
        ui::window_root(&colors)
            .child(div().flex().flex_wrap().px_2().pt_2().children(tabs))
            .child(
                div()
                    .id("playground-body")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .p_3()
                    .child(body),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_filter_matches_everything() {
        assert_eq!(matching("  ").len(), ITEMS);
    }

    #[test]
    fn filter_is_case_insensitive_and_narrows() {
        let hits = matching("FOXTROT");
        assert!(!hits.is_empty() && hits.len() < ITEMS);
        assert!(hits.iter().all(|&ix| item(ix).contains("foxtrot")));
    }

    #[test]
    fn no_match_is_empty() {
        assert!(matching("zzzz").is_empty());
    }
}
