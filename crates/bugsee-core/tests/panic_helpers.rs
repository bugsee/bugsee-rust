//
//  panic_helpers.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The first visible frame of a real panic is the application's own line, for
//! the panics the standard library reports from inside the function the
//! application called (`unwrap`, `expect`, indexing, slicing, `RefCell`, `Vec`
//! preconditions and so on) as well as for plain `panic!`, `assert!` and
//! arithmetic. Uses the symbol names of the toolchain running the test, in
//! whichever mangling scheme and platform naming it has.

// Debug builds only: arithmetic panics need overflow checks, and an optimized
// build inlines the standard library frames this test looks at.
#![cfg(debug_assertions)]
// The panics are the point: the code is written to hit the library paths.
#![allow(clippy::useless_vec, clippy::unnecessary_literal_unwrap)]

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use bugsee_core::model::crash::{
    hide_panic_origin_frames, is_internal_frame, symbol_display, Frame, FrameData,
};

/// An application type, to index collections of.
#[allow(dead_code)]
#[derive(Clone)]
struct Order(u32);

/// An application key type and an application iterator.
#[derive(PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Key(u32);
#[allow(dead_code)]
struct Count(u32);
impl Iterator for Count {
    type Item = u32;
    fn next(&mut self) -> Option<u32> {
        None
    }
}

static STACK: Mutex<Vec<Frame>> = Mutex::new(Vec::new());
/// The panic hook is process-wide: one test at a time.
static SERIAL: Mutex<()> = Mutex::new(());

/// Capture the stack the way the panic observer does.
fn hook(_: &std::panic::PanicHookInfo<'_>) {
    let bt = backtrace::Backtrace::new();
    let mut frames = Vec::new();
    for f in bt.frames() {
        for s in f.symbols() {
            let Some(n) = s.name() else { continue };
            let name = symbol_display(&n);
            let file = s.filename().map(|p| p.to_string_lossy().into_owned());
            frames.push(Frame {
                trace: name.clone(),
                hidden: is_internal_frame(&name),
                data: FrameData {
                    source: file,
                    member_class: None,
                    member: Some(name),
                    line: s.lineno().map(i64::from).unwrap_or(-1),
                },
            });
        }
    }
    // The frames above the panic runtime are the test's own hook and the
    // backtrace machinery, standing in for the SDK's (hidden by crate name):
    // hide them and everything up to the runtime's entry, as the SDK's are.
    // Found by the runtime's name, which survives inlining and any debuginfo.
    // (`panic_any` does not go through the entry; its last hook frame does.)
    let entry = ["rust_begin_unwind", "panic_with_hook"]
        .iter()
        .find_map(|n| frames.iter().rposition(|f| f.trace.contains(n)));
    if let Some(at) = entry {
        for f in &mut frames[..=at] {
            f.hidden = true;
        }
    }
    hide_panic_origin_frames(&mut frames);
    *STACK.lock().unwrap_or_else(|e| e.into_inner()) = frames;
}

/// 0 and 1 the optimizer cannot see.
fn nz() -> usize {
    std::hint::black_box(0)
}
fn one() -> usize {
    std::hint::black_box(1)
}
fn big() -> usize {
    1000 + nz()
}

macro_rules! cases {
    ($($name:ident => $body:expr;)*) => {
        $( #[inline(never)] fn $name() { let _ = $body; } )*

        #[test]
        fn first_visible_frame_is_the_applications_line() {
            let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
            std::panic::set_hook(Box::new(hook));
            let mut bad = Vec::new();
            $(
                STACK.lock().unwrap_or_else(|e| e.into_inner()).clear();
                if std::panic::catch_unwind($name).is_ok() {
                    bad.push(format!("{}: did not panic", stringify!($name)));
                } else {
                    let frames = STACK.lock().unwrap_or_else(|e| e.into_inner());
                    let first = frames.iter().find(|f| !f.hidden);
                    let name = first.and_then(|f| f.data.member.as_deref()).unwrap_or("");
                    // (Line tables alone name the function without its module.)
                    if !name.contains(stringify!($name)) {
                        let shown: Vec<String> = frames
                            .iter()
                            .take_while(|f| f.data.member.as_deref().is_none_or(|n| !n.contains(stringify!($name))))
                            .map(|f| format!("    {} {}", if f.hidden { "H" } else { "V" }, f.trace))
                            .collect();
                        bad.push(format!(
                            "{}: first visible frame is {:?}\n{}",
                            stringify!($name), name, shown.join("\n")
                        ));
                    }
                }
            )*
            let _ = std::panic::take_hook();
            assert!(bad.is_empty(), "\n{}", bad.join("\n"));
        }
    };
}

cases! {
    c_opt_unwrap => { let o: Option<u32> = if nz() == 0 { None } else { Some(1) }; o.unwrap() };
    c_opt_expect => { let o: Option<u32> = if nz() == 0 { None } else { Some(1) }; o.expect("msg") };
    c_res_unwrap => { let r: Result<u32, String> = if nz() == 0 { Err("e".into()) } else { Ok(1) }; r.unwrap() };
    c_res_expect => { let r: Result<u32, String> = if nz() == 0 { Err("e".into()) } else { Ok(1) }; r.expect("msg") };
    c_res_unwrap_err => { let r: Result<u32, String> = if nz() == 0 { Ok(1) } else { Err("e".into()) }; r.unwrap_err() };
    c_res_expect_err => { let r: Result<u32, String> = if nz() == 0 { Ok(1) } else { Err("e".into()) }; r.expect_err("m") };
    c_vec_index => { let v = vec![1, 2, 3]; v[big()] };
    c_vec_index_local => { let v = vec![Order(1)]; v[big()].0 };
    c_slice_range_local => { let v = vec![Order(1)]; v[1..big()].len() };
    c_vec_remove_local => { let mut v = vec![Order(1)]; v.remove(big()).0 };
    c_hashmap_index_local => { let m: HashMap<Key, i32> = HashMap::new(); m[&Key(1)] };
    c_btreemap_index_local => { let m: std::collections::BTreeMap<Key, i32> = Default::default(); m[&Key(1)] };
    c_step_by_local => { Count(0).step_by(nz()).count() };
    c_hashmap_capacity => { let m: HashMap<u32, u32> = HashMap::with_capacity(usize::MAX - nz()); m.len() };
    c_hashmap_disjoint => { let mut m: HashMap<u32, u32> = HashMap::new(); m.insert(1, 1); let [a, _b] = m.get_disjoint_mut([&1, &1]); a.map(|x| *x) };
    c_arr_index => { let v = [1, 2, 3]; v[big()] };
    c_slice_range => { let v = vec![1, 2, 3]; v[1..big()].len() };
    c_slice_range_order => { let v = vec![1, 2, 3]; v[big().min(2) + 1..2].len() };
    c_slice_from => { let v = vec![1, 2, 3]; v[big()..].len() };
    c_slice_to => { let v = vec![1, 2, 3]; v[..big()].len() };
    c_str_range => { let s = String::from("héllo"); s[0..big()].len() };
    c_str_boundary => { let s = String::from("héllo"); s[0..2].len() };
    c_add_overflow => { let x: u8 = 200 + nz() as u8; x + (100 + nz() as u8) };
    c_sub_overflow => { let x: u32 = nz() as u32; x - 1 };
    c_mul_overflow => { let x: i32 = i32::MAX - nz() as i32; x * 2 };
    c_neg_overflow => { let x: i32 = i32::MIN + nz() as i32; -x };
    c_shl_overflow => { let x: u32 = 1; x << (32 + nz() as u32) };
    c_div_zero => { 10 / nz() };
    c_rem_zero => { 10 % nz() };
    c_div_overflow => { let x = i32::MIN + nz() as i32; x / -(one() as i32) };
    c_refcell_borrow_mut => { let c = RefCell::new(1); let _a = c.borrow_mut(); let _b = c.borrow_mut(); };
    c_refcell_borrow => { let c = RefCell::new(1); let _a = c.borrow_mut(); let _b = c.borrow(); };
    c_assert => { assert!(nz() == 1); };
    c_assert_msg => { assert!(nz() == 1, "bad {}", 1); };
    c_assert_eq => { assert_eq!(nz(), 1); };
    c_assert_ne => { assert_ne!(nz(), 0); };
    c_unreachable => { if nz() == 0 { unreachable!() } };
    c_todo => { if nz() == 0 { todo!() } };
    c_unimplemented => { if nz() == 0 { unimplemented!() } };
    c_panic_any => { if nz() == 0 { std::panic::panic_any(5u32) } };
    c_panic_str => { if nz() == 0 { panic!("literal") } };
    c_panic_fmt => { if nz() == 0 { panic!("fmt {}", nz()) } };
    c_hashmap_index => { let m: HashMap<&str, i32> = HashMap::new(); m["k"] };
    c_vec_remove => { let mut v = vec![1]; v.remove(big()) };
    c_vec_insert => { let mut v = vec![1]; v.insert(big(), 1) };
    c_vec_swap_remove => { let mut v = vec![1]; v.swap_remove(big()) };
    c_vec_drain => { let mut v = vec![1]; v.drain(big()..).count() };
    c_vec_split_off => { let mut v = vec![1]; v.split_off(big()).len() };
    c_slice_swap => { let mut v = vec![1, 2]; v.swap(0, big()) };
    c_split_at => { let v = vec![1, 2, 3]; v.split_at(big()).0.len() };
    c_copy_from_slice => { let mut a = [0u8; 4]; let b = vec![1u8; big()]; a.copy_from_slice(&b) };
    c_clone_from_slice => { let mut a = [0u8; 4]; let b = vec![1u8; big()]; a.clone_from_slice(&b) };
    c_chunks_zero => { let v = vec![1]; v.chunks(nz()).count() };
    c_windows_zero => { let v = vec![1]; v.windows(nz()).count() };
    c_step_by_zero => { (0..3).step_by(nz()).count() };
    c_vecdeque_index => { let d: VecDeque<i32> = VecDeque::new(); d[big()] };
    c_try_into_unwrap => { let x: u8 = u8::try_from(big()).unwrap(); x };
    c_from_utf8_unwrap => { String::from_utf8(vec![0xff, nz() as u8]).unwrap() };
    c_duration_sub => { let a = std::time::Duration::from_secs(nz() as u64); a - std::time::Duration::from_secs(1) };
    c_char_from_digit => { char::from_digit(1, 40 + nz() as u32) };
    c_rc_unwrap => { let a = std::rc::Rc::new(1); let _b = a.clone(); std::rc::Rc::try_unwrap(a).unwrap() };
    c_array_try_into => { let v = vec![1u8, 2]; let a: [u8; 4] = v.try_into().unwrap(); a };
    c_get_unwrap => { let v = vec![1]; *v.get(big()).unwrap() };
    c_str_parse_unwrap => { "x".parse::<i32>().unwrap() };
    c_pow_overflow => { 10u32.pow(20 + nz() as u32) };
    c_abs_overflow => { (i32::MIN + nz() as i32).abs() };
    c_slice_get_range_expect => { let v = vec![1]; v.get(0..big()).expect("r").len() };
    c_borrow_mut_in_fn => { let c = RefCell::new(vec![1]); let b = c.borrow(); c.borrow_mut().push(1); b.len() };
    c_once_cell => { let c = std::cell::OnceCell::new(); c.set(1).unwrap(); c.set(2).unwrap() };
    c_str_split_at => { let s = "abc"; s.split_at(big()).0.len() };
    c_box_dyn_error_unwrap => { let r: Result<u32, Box<dyn std::error::Error>> = Err("x".into()); r.unwrap() };
}

/// A panic inside an application closure that the standard library calls: the
/// closure is the first visible frame, and the library function that called it
/// (real work, not the panic's raiser) stays visible below it.
#[inline(never)]
fn sort_with_panicking_closure() {
    let mut v = vec![3, 1, 2];
    v.sort_by(|_, _| panic!("in closure"));
}

#[test]
fn library_work_below_the_applications_frame_stays_visible() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    std::panic::set_hook(Box::new(hook));
    STACK.lock().unwrap_or_else(|e| e.into_inner()).clear();
    assert!(std::panic::catch_unwind(sort_with_panicking_closure).is_err());
    let _ = std::panic::take_hook();
    let frames = STACK.lock().unwrap_or_else(|e| e.into_inner());
    let visible: Vec<&str> = frames
        .iter()
        .filter(|f| !f.hidden)
        .filter_map(|f| f.data.member.as_deref())
        .collect();
    assert!(
        visible[0].contains("sort_with_panicking_closure"),
        "visible: {visible:#?}"
    );
    assert!(
        visible.iter().any(|n| n.contains("sort_by")),
        "the sort_by frame must stay visible: {visible:#?}"
    );
}
