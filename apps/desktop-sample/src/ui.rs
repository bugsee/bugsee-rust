//
//  ui.rs
//  bugsee-desktop-sample
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! Small widget helpers shared by every window, so the window code reads as a list
//! of sections rather than a pile of styling.

use gpui::{
    colors::Colors, div, prelude::*, px, ElementId, Entity, FontWeight, Rgba, SharedString,
    Stateful,
};
use gpui::{App, Context, Div};
use gpui_ce_elements::editable_text::{
    text_area, text_input, EditableTextElement, EditableTextState, StringStorage, TextChanged,
};

/// A text field's state. Read it with [`value`], write it with [`set_value`].
pub type Input = Entity<EditableTextState>;

pub fn new_input<T: 'static>(cx: &mut Context<T>, initial: &str) -> Input {
    let initial = initial.to_string();
    cx.new(|cx| {
        let mut state = EditableTextState::new(StringStorage::default(), cx);
        if !initial.is_empty() {
            state.emplace(&initial, cx);
        }
        state
    })
}

pub fn value(input: &Input, cx: &App) -> String {
    input.read(cx).as_str().to_string()
}

pub fn set_value(input: &Input, text: &str, cx: &mut App) {
    input.update(cx, |state, cx| state.emplace(text, cx));
}

/// Re-render `view` whenever `input` changes.
pub fn observe_input<T: 'static>(input: &Input, cx: &mut Context<T>) -> gpui::Subscription {
    cx.subscribe(input, |_, _, _: &TextChanged, cx| cx.notify())
}

fn style_field(element: EditableTextElement, colors: &Colors) -> EditableTextElement {
    element
        .placeholder_color(colors.disabled)
        .caret_color(gpui::rgb_to_hsla(colors.text))
        .caret_blink_interval_500ms()
        .w_full()
        .px_2()
        .py_1()
        .rounded_md()
        .border_1()
        .border_color(colors.border)
        .bg(colors.container)
}

/// A single-line text field.
pub fn field(
    id: impl Into<ElementId>,
    input: &Input,
    placeholder: &'static str,
    colors: &Colors,
) -> EditableTextElement {
    style_field(
        text_input(id)
            .state(input.downgrade())
            .placeholder(placeholder),
        colors,
    )
    .min_h_auto()
    .max_h_auto()
    .whitespace_nowrap()
}

/// A multi-line text area of fixed `height`.
pub fn area(
    id: impl Into<ElementId>,
    input: &Input,
    placeholder: &'static str,
    height: f32,
    colors: &Colors,
) -> EditableTextElement {
    style_field(
        text_area(id)
            .state(input.downgrade())
            .placeholder(placeholder),
        colors,
    )
    .h(px(height))
    .whitespace_normal()
    .overflow_y_scroll()
}

/// The red used for anything that ends the process.
pub fn danger() -> Rgba {
    gpui::rgb(0xc0392b)
}

pub fn button(
    colors: &Colors,
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
) -> Stateful<Div> {
    let hover = colors.border;
    div()
        .id(id)
        .self_start()
        .px_3()
        .py_1()
        .rounded_md()
        .text_sm()
        .text_color(colors.selected_text)
        .bg(colors.selected)
        .cursor_pointer()
        .hover(move |style| style.bg(hover))
        .child(label.into())
}

/// A button that kills the process. Disabled (and so inert) unless `armed`.
pub fn danger_button(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    armed: bool,
) -> Stateful<Div> {
    let base = div()
        .id(id)
        .self_start()
        .px_3()
        .py_1()
        .rounded_md()
        .text_sm()
        .text_color(gpui::white())
        .bg(danger())
        .child(label.into());
    if armed {
        base.cursor_pointer().hover(|style| style.opacity(0.85))
    } else {
        base.opacity(0.35)
    }
}

pub fn disabled_button(
    colors: &Colors,
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
) -> Stateful<Div> {
    div()
        .id(id)
        .self_start()
        .px_3()
        .py_1()
        .rounded_md()
        .text_sm()
        .text_color(colors.disabled)
        .bg(colors.container)
        .child(label.into())
}

/// A checkbox with a label. The caller attaches `on_click` to flip its state.
pub fn checkbox(
    colors: &Colors,
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    checked: bool,
) -> Stateful<Div> {
    let mark = div()
        .size_4()
        .flex_none()
        .flex()
        .items_center()
        .justify_center()
        .rounded_sm()
        .border_1()
        .border_color(colors.border)
        .text_xs()
        .when(checked, |d| {
            d.bg(colors.selected)
                .text_color(colors.selected_text)
                .child("x")
        });
    div()
        .id(id)
        .flex()
        .items_center()
        .gap_2()
        .text_sm()
        .cursor_pointer()
        .child(mark)
        .child(label.into())
}

/// A tab header. The caller attaches `on_click` to select it.
pub fn tab(
    colors: &Colors,
    id: impl Into<ElementId>,
    label: &'static str,
    active: bool,
) -> Stateful<Div> {
    let hover = colors.container;
    div()
        .id(id)
        .px_3()
        .py_1()
        .text_sm()
        .cursor_pointer()
        .border_b_2()
        .border_color(if active {
            colors.selected
        } else {
            colors.background
        })
        .when(active, |d| d.font_weight(FontWeight::SEMIBOLD))
        .hover(move |style| style.bg(hover))
        .child(label)
}

/// A titled card that groups related controls.
pub fn card(colors: &Colors, title: &'static str) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_2()
        .p_3()
        .rounded_lg()
        .border_1()
        .border_color(colors.border)
        .bg(colors.container)
        .child(
            div()
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .child(title),
        )
}

/// A caption above a control.
pub fn labeled(colors: &Colors, label: &'static str, control: impl IntoElement) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(div().text_xs().text_color(colors.disabled).child(label))
        .child(control)
}

pub fn hint(colors: &Colors, text: impl Into<SharedString>) -> Div {
    div()
        .text_xs()
        .text_color(colors.disabled)
        .child(text.into())
}

pub fn row() -> Div {
    div().flex().flex_wrap().items_center().gap_2()
}

/// The root of every window: full size and themed.
pub fn window_root(colors: &Colors) -> Div {
    div()
        .size_full()
        .flex()
        .flex_col()
        .bg(colors.background)
        .text_color(colors.text)
}

/// One option of a single-choice group. The caller attaches `on_click`.
pub fn chip(
    colors: &Colors,
    id: impl Into<ElementId>,
    label: &'static str,
    selected: bool,
) -> Stateful<Div> {
    let hover = colors.border;
    div()
        .id(id)
        .px_2()
        .py_0p5()
        .rounded_full()
        .text_xs()
        .border_1()
        .border_color(colors.border)
        .cursor_pointer()
        .when(selected, |d| {
            d.bg(colors.selected).text_color(colors.selected_text)
        })
        .when(!selected, |d| d.hover(move |style| style.bg(hover)))
        .child(label)
}
