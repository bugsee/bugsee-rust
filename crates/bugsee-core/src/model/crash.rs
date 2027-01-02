//
//  crash.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! `crash.json` — the exception payload. This is the managed-runtime variant
//! used for Rust panics and handled errors (`exception` + `frames`, optional
//! `cause` chain). The thin native variant (signal + minidump reference) is
//! added in Phase 3. See report-bundle spec §4.14.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};

use crate::model::environment::{source_arch, source_platform};

/// Structured frame metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrameData {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member_class: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub member: Option<String>,
    /// Source line; `-1` unknown, `-2` native.
    pub line: i64,
}

/// One stack frame.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Frame {
    /// `crate::module::function (file:line)` display form.
    pub trace: String,
    /// `true` marks leading SDK-internal frames.
    pub hidden: bool,
    pub data: FrameData,
}

/// The one rendering of a resolved symbol name used in every report.
///
/// The alternate form (`{:#}`) drops the compiler's disambiguation hash under
/// both mangling schemes: the legacy `::h<hash>` suffix and the `crate[hash]`
/// crate markers of v0 (the default on recent toolchains). Both vary from build
/// to build, so leaving either in would make the same call site read
/// differently after every rebuild and would defeat [`is_internal_frame`], which
/// matches on crate names.
#[doc(hidden)]
pub fn symbol_display(name: &backtrace::SymbolName<'_>) -> String {
    format!("{name:#}")
}

/// Remove v0 crate-disambiguator markers: `std[d28d9deb04fda6f8]::panicking`
/// becomes `std::panicking`. Names rendered by [`symbol_display`] carry none;
/// this covers names that did not come through it.
///
/// Only a bracket directly after an identifier character, holding 1 to 16
/// lowercase hex digits and followed by `::`, is a marker, so a slice type such
/// as `<[f32]>::len` is left alone.
pub(crate) fn strip_crate_hashes(name: &str) -> Cow<'_, str> {
    if !name.contains('[') {
        return Cow::Borrowed(name);
    }
    let bytes = name.as_bytes();
    let mut out = String::with_capacity(name.len());
    let mut copied = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'['
            && i > 0
            && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_')
        {
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() && matches!(bytes[j], b'0'..=b'9' | b'a'..=b'f') {
                j += 1;
            }
            if (1..=16).contains(&(j - start)) && name[j..].starts_with("]::") {
                out.push_str(&name[copied..i]);
                copied = j + 1;
                i = j + 1;
                continue;
            }
        }
        i += 1;
    }
    if copied == 0 {
        return Cow::Borrowed(name);
    }
    out.push_str(&name[copied..]);
    Cow::Owned(out)
}

/// Our own crates (package names with `-` written as `_`), matched on the FULL
/// first path segment. Must list every crate of the workspace; a test keeps it
/// in step.
///
/// A bare `starts_with("bugsee")` also swallows an application crate named
/// e.g. `bugsee_e2e_app` or `bugsee_integration`, hiding the very frame we
/// exist to report. Comparing whole segments matches only our crates.
pub(crate) const OUR_CRATES: &[&str] = &[
    "bugsee",
    "bugsee_core",
    "bugsee_evidence",
    "bugsee_panic",
    "bugsee_native_api",
    "bugsee_native",
    "bugsee_monitor",
    "bugsee_ffi",
    "bugsee_capi",
    "bugsee_reqwest",
    "bugsee_tracing",
    "bugsee_log",
];

/// Whether a resolved symbol belongs to the SDK or the Rust panic/unwind
/// runtime rather than to application code.
///
/// Such frames are marked `hidden` so that SDK and runtime frames do not stand
/// in for the **user's crash site**, both for the displayed location and for
/// grouping. Getting this wrong is not cosmetic: an unhidden runtime frame
/// makes every panic in a binary look like it crashed in the same place (the
/// panic machinery), collapsing distinct bugs into one group.
///
/// Names are accepted as `symbol_display` renders them and also with the
/// compiler's hashes still in (`::h<hash>` or `crate[hash]`).
///
/// Deliberately conservative — it matches only unambiguous SDK/runtime paths, so
/// it can never hide the application frame we are trying to surface. Shared by
/// the panic observer and the handled-error capture path so the two cannot drift.
pub fn is_internal_frame(name: &str) -> bool {
    let name = strip_crate_hashes(name);
    match split_impl(&name) {
        // `<Self as Trait>::method`. The call trampolines are runtime, unless
        // they wrap an application type (see `is_call_trampoline`). Any other
        // trait impl lives in the crate of the type or of the trait, so it is
        // hidden when the SDK or the runtime owns the type and the trait is not
        // an application's. An application's trait implemented for a std type
        // (`<std::backtrace::Backtrace as app::Describe>::describe`) is the
        // application's own code.
        Some((self_ty, Some(tr))) => {
            let (self_ty, tr) = (path_root(self_ty), path_root(tr));
            is_call_trampoline(self_ty, tr)
                || (is_internal_path(self_ty)
                    && !is_application_path(look_through_box(self_ty))
                    && is_trait_of_sdk_or_toolchain(tr)
                    // `<bugsee::Severity as From<app::Level>>`: an application
                    // may implement a std or SDK trait over its own type
                    // argument for an SDK type.
                    //
                    // A std self type takes the exception for any trait
                    // (`<std::backtrace::Backtrace as tracing_subscriber::Layer<app::S>>`):
                    // the SDK writes no impls over the library's types.
                    && !((is_std_family(tr) || OUR_CRATES.contains(&first_segment(tr)))
                        && mentions_application(tr)
                        && !mentions_application(self_ty))
                    && !(is_std_family(look_through_box(self_ty))
                        && !names_sdk_crate(self_ty)
                        && mentions_application(trait_arguments(tr))
                        && !mentions_application(self_ty)))
                // By the orphan rule an impl of our trait for a type that is not
                // the application's (`<Result<(), app::E> as bugsee::ResultExt<..>>`)
                // is in the SDK.
                || (OUR_CRATES.contains(&first_segment(tr))
                    && !is_application_path(look_through_box(self_ty))
                    // `<u8 as bugsee::Trait<app::A>>`: a local type argument lets
                    // the application implement the trait for a foreign type.
                    // The SDK implements its extension trait for `Result` only, so
                    // `<Vec<app::V> as bugsee::ResultExt<app::V, app::E>>` is the
                    // application's even though the self type names its types too.
                    && !(mentions_application(tr)
                        && (!mentions_application(self_ty) || !is_result_type(self_ty))))
        }
        // `<Type>::method`, an inherent impl.
        Some((self_ty, None)) => is_internal_path(path_root(self_ty)),
        None => is_internal_path(path_root(&name)),
    }
}

/// Whether a type names one of the SDK's crates anywhere in it
/// (`Box<Option<bugsee_tracing::Layer>>`).
fn names_sdk_crate(ty: &str) -> bool {
    ty.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == ':'))
        .any(|tok| OUR_CRATES.contains(&first_segment(tok)))
}

/// The generic arguments of a trait path (`Layer<app::S>` gives `app::S>`), so
/// that the trait's own crate is not taken for an application's.
fn trait_arguments(tr: &str) -> &str {
    tr.split_once('<').map_or("", |(_, args)| args)
}

/// `core::result::Result<..>`, as `symbol_display` renders it (and `enum2$<..>` on
/// Windows).
fn is_result_type(ty: &str) -> bool {
    ty.starts_with("core::result::Result<") || ty.starts_with("enum2$<core::result::Result<")
}

/// `<Type as core::ops::function::FnOnce<..>>::call_once` and its siblings,
/// including `<fn() as ..>`, `<&dyn Fn() as ..>` and `<Box<F> as ..>`. Not when
/// `Type` is an application path (a closure `app::main::{closure#0}`): with
/// inlining that shim can be the only frame left that names the application.
fn is_call_trampoline(self_ty: &str, tr: &str) -> bool {
    tr.starts_with("core::ops::function::") && !is_application_path(look_through_box(self_ty))
}

/// A path that starts in a crate which is neither the SDK's nor the toolchain's.
/// A function-pointer type names no crate: only a function item
/// (`fn() {app::worker}`) belongs to the application.
fn is_application_path(path: &str) -> bool {
    if path.starts_with("fn(") || path.starts_with("unsafe ") || path.starts_with("extern ") {
        return path
            .split_once(" {")
            .is_some_and(|(_, item)| is_application_path(item.trim_end_matches('}')));
    }
    path.contains("::") && !is_toolchain_or_sdk_path(path)
}

/// Whether a type or trait with its generic arguments names an application
/// path anywhere (`Result<(), app::E>`, `Trait<app::A>`).
fn mentions_application(ty: &str) -> bool {
    ty.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == ':' || c == '$'))
        .any(|tok| tok.contains("::") && !tok.starts_with("::") && is_application_path(tok))
}

/// `Box<T>` and `Pin<T>` are fundamental: an application may implement an SDK
/// trait for `Box<AppType>`, so judge the inner type. `AssertUnwindSafe<T>` is
/// the wrapper every `catch_unwind` call goes through.
fn look_through_box(mut ty: &str) -> &str {
    while let Some(rest) = ty
        .strip_prefix("alloc::boxed::Box<")
        .or_else(|| ty.strip_prefix("core::pin::Pin<"))
        .or_else(|| ty.strip_prefix("core::panic::unwind_safe::AssertUnwindSafe<"))
    {
        ty = path_root(rest);
    }
    ty
}

fn first_segment(path: &str) -> &str {
    path.split("::").next().unwrap_or("")
}

/// Windows-style trampoline name that wraps an application type:
/// `core::ops::function::FnOnce::call_once<app::main::closure$0,tuple$<> >`.
/// Any of the generic arguments may be the application's (the order differs
/// between impls). Legacy `...::<impl .. for &F>::call` names carry no such
/// arguments.
fn trampoline_wraps_application(root: &str) -> bool {
    trampoline_arg_matches(root, is_application_path)
}

/// Whether any generic argument of a Windows-style trampoline name satisfies
/// `pred`, after looking through the debuginfo wrappers, `Box` and `Pin`.
fn trampoline_arg_matches(root: &str, pred: impl Fn(&str) -> bool) -> bool {
    if !(root.starts_with("core::ops::function::") || root.starts_with("alloc::boxed::impl$"))
        || root.contains("::<impl ")
    {
        return false;
    }
    let Some((_, args)) = root.split_once('<') else {
        return false;
    };
    let mut depth = 0usize;
    let mut start = 0;
    // An argument tuple holds the call's arguments, and a function pointer names
    // no item: neither is the callable's owner.
    let arg_is_app = |arg: &str| {
        !arg.trim_start().starts_with("tuple$<")
            && !arg.split('<').next().unwrap_or("").contains("(*)")
            && pred(unwrap_type(arg))
    };
    for (i, b) in args.bytes().enumerate() {
        match b {
            b'<' | b'(' => depth += 1,
            b'>' | b')' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                if arg_is_app(&args[start..i]) {
                    return true;
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    arg_is_app(&args[start..])
}

/// The innermost type of an argument: debuginfo wrappers, `Box` and `Pin`
/// removed until nothing changes.
fn unwrap_type(mut arg: &str) -> &str {
    loop {
        let inner = look_through_box(path_root(strip_debuginfo_wrappers(arg)));
        if inner.len() == arg.len() {
            return inner;
        }
        arg = inner;
    }
}

/// Windows debuginfo wraps types as `ref$<T>`, `tuple$<..>`, `dyn$<..>` and so
/// on; look through to the type. A function pointer (`void (*)(..)`) names no
/// crate.
fn strip_debuginfo_wrappers(mut arg: &str) -> &str {
    const WRAPPERS: [&str; 10] = [
        "core::panic::unwind_safe::AssertUnwindSafe<",
        "array$<",
        "slice2$<",
        "ref$<",
        "ref_mut$<",
        "ptr_const$<",
        "ptr_mut$<",
        "dyn$<",
        "enum2$<",
        "tuple$<",
    ];
    // A function pointer, `void (*)(..)`, outside any generic arguments.
    let mut depth = 0usize;
    for (i, b) in arg.bytes().enumerate() {
        match b {
            b'<' => depth += 1,
            b'>' => depth = depth.saturating_sub(1),
            b'(' if depth == 0 && arg[i..].starts_with("(*)") => return "",
            _ => {}
        }
    }
    while let Some(rest) = WRAPPERS.iter().find_map(|w| arg.strip_prefix(w)) {
        arg = rest;
    }
    arg
}

/// Hide everything above the panic runtime's entry in a panic stack: the
/// capture code's own frames and the hook that called it.
///
/// Those are the SDK's, and `is_internal_frame` hides them by their crate names.
/// A build with only line tables (`debug = "line-tables-only"`) names the frames
/// of its own crates without a module path (`trace`, `new`, `capture_frames`,
/// `{closure#0}`), so no name check can tell them from the
/// application's and every report would lead with the capture library's own
/// `trace`. The runtime's entry (`rust_begin_unwind`; `panic_with_hook` where
/// there is none, as for `panic_any` and on Windows) is a symbol and keeps its
/// full name whatever the debuginfo is, and everything above it is ours. The
/// frame is looked for by its last path segment and its module, so an
/// application's function of any other name, `trace` included, is not
/// affected; with no entry in the stack nothing is changed.
///
/// `frames` has the innermost frame first and each frame's name is its
/// `data.member`.
pub fn hide_frames_above_panic_entry(frames: &mut [Frame]) {
    // `rust_begin_unwind` is the deeper of the two in a `panic!`; a `panic_any`
    // has no such frame and ends at `panic_with_hook`. A genuine
    // `rust_begin_unwind` is called by `core::panicking`, which an application
    // function that merely carries that name (unqualified in a line-tables-only
    // build) is not.
    //
    // This runs inside the panic hook, so nothing here may panic: frames are
    // read with `get`, and a missing next frame (the entry is the last one of a
    // truncated stack) means the entry is not confirmed.
    let name = |i: usize| frames.get(i).and_then(|f| f.data.member.as_deref());
    let begin_unwind = (0..frames.len()).find(|&i| {
        name(i).is_some_and(|n| panic_runtime_entry(n) == Some(PanicEntry::BeginUnwind))
            && name(i + 1).is_some_and(|n| strip_crate_hashes(n).starts_with("core::panicking::"))
    });
    let entry = begin_unwind.or_else(|| {
        (0..frames.len()).find(|&i| {
            name(i).is_some_and(|n| panic_runtime_entry(n) == Some(PanicEntry::WithHook))
        })
    });
    // A stack is never emptied: with nothing visible below the entry (a
    // truncated stack ending at it) the frames are left as they were.
    if let Some(at) = entry.filter(|&at| frames[at + 1..].iter().any(|f| !f.hidden)) {
        for f in &mut frames[..=at] {
            f.hidden = true;
        }
    }
}

/// Hide the capture code's own frames at the top of a handled error's stack.
///
/// A handled error has no panic entry to cut at, and in a build with only line
/// tables the names of the capture library's and the SDK's frames carry no
/// module path (`trace`, `new`, `capture`), so they are found by their source
/// files, which line tables keep. `sdk_sources` are the `file!()`s of the SDK's
/// files a captured stack can go through, **the one that takes the backtrace
/// first**. The cut starts at the innermost frame from that file (everything
/// above it is the capture library's) and reaches the outermost SDK frame that
/// is joined to it by SDK, hidden, standard library or compiler shim frames
/// only. The first other frame is the application's (or an adapter's host) and
/// ends the search, whatever the functions are called, so an application's own
/// `trace` keeps its frame, and so do SDK frames further down the stack (a
/// capture inside [`guard`](https://docs.rs/bugsee), say). The standard
/// library's call shims directly below the cut go with it when their names are
/// unqualified: they stand between the SDK and the code that calls a capture
/// function passed as a callback. A shim that names an application's closure
/// stays: the closure's own frame may be optimized away. A qualified shim name
/// is left to [`is_internal_frame`].
///
/// Source files are compared by their last three components, so an application
/// file at `…/bugsee/src/api.rs` that calls a capture function directly would
/// be taken for the SDK's.
///
/// When nothing below the SDK is visible (a host whose frames have no names),
/// the outermost SDK frame stays visible and everything above it is hidden.
///
/// With no frame from the first file (no debuginfo, so no source files: only
/// [`is_internal_frame`]'s name checks apply then) nothing changes, and a stack
/// never loses its last visible frame.
///
/// `frames` has the innermost frame first, with `data.source` the frame's file.
pub fn hide_frames_above_capture(frames: &mut [Frame], sdk_sources: &[&str]) {
    let from = |f: &Frame, file: &str| {
        f.data
            .source
            .as_deref()
            .is_some_and(|s| is_source_file(s, file))
    };
    let Some(&capture) = sdk_sources.first() else {
        return;
    };
    let Some(start) = frames.iter().position(|f| from(f, capture)) else {
        return;
    };
    let mut cut = start;
    for (i, f) in frames.iter().enumerate().skip(start + 1) {
        if sdk_sources.iter().any(|file| from(f, file)) {
            cut = i;
        } else if !(f.hidden
            || in_toolchain_source(f.data.source.as_deref())
            || is_compiler_shim(f))
        {
            break;
        }
    }
    // The first frame left as it is. `cut` is a valid index, so this and every
    // slice below are in bounds.
    let mut end = cut + 1;
    while frames
        .get(end)
        .is_some_and(|f| f.hidden || is_unqualified_call_shim(f))
    {
        end += 1;
    }
    if !frames[end..].iter().any(|f| !f.hidden) {
        end = cut;
    }
    // A stack is never emptied.
    if frames[end..].iter().any(|f| !f.hidden) {
        for f in &mut frames[..end] {
            f.hidden = true;
        }
    }
}

/// A frame in the standard library's `FnOnce`/`Fn`/`FnMut` or `Box` call shims,
/// judged by its file because its name has no path (`call_once<..>`). The name
/// is read from `trace`: `member` is split inside generic arguments.
fn is_unqualified_call_shim(frame: &Frame) -> bool {
    let head = frame.trace.split(['<', ' ']).next().unwrap_or("");
    let source = frame.data.source.as_deref();
    !head.is_empty()
        && !head.contains("::")
        && !mentions_application_closure(&frame.trace)
        && in_toolchain_source(source)
        && source.is_some_and(|f| {
            let f = f.replace('\\', "/");
            f.ends_with("/library/core/src/ops/function.rs")
                || f.ends_with("/library/alloc/src/boxed.rs")
        })
}

/// Whether a name's generic arguments hold a closure of the application's
/// (`call_once<app::main::{closure_env#0}, ()>`, `closure_env$0` on Windows).
fn mentions_application_closure(name: &str) -> bool {
    strip_crate_hashes(name)
        .split(['<', '>', ',', ' ', '(', ')', '&'])
        .any(|tok| {
            (tok.contains("{closure") || tok.contains("::closure")) && is_application_path(tok)
        })
}

/// `__rust_try`, the compiler's `catch_unwind` shim, which has no source file.
fn is_compiler_shim(frame: &Frame) -> bool {
    frame.data.source.is_none()
        && frame
            .data
            .member
            .as_deref()
            // macOS symbols carry one more leading underscore.
            .is_some_and(|n| n.trim_start_matches('_') == "rust_try")
}

/// Whether a frame's source path is the file `file!()` named, judged by the
/// last three components (the package's directory, `src`, the file): what
/// comes before them differs between the two when only one is remapped
/// (`--remap-path-scope`). Either kind of separator, and on Windows any letter
/// case.
fn is_source_file(source: &str, file: &str) -> bool {
    let tail = |p: &str| {
        let p = p.replace('\\', "/");
        let p = if cfg!(windows) {
            p.to_ascii_lowercase()
        } else {
            p
        };
        let mut last: Vec<&str> = p.rsplit('/').take(3).collect();
        last.reverse();
        last.join("/")
    };
    let file = tail(file);
    // A shorter `file` (never one of ours) must still match whole components.
    let source = tail(source);
    source
        .strip_suffix(&file)
        .is_some_and(|dir| dir.is_empty() || dir.ends_with('/'))
}

#[derive(PartialEq, Clone, Copy)]
enum PanicEntry {
    BeginUnwind,
    WithHook,
}

/// `__rustc::rust_begin_unwind` and `std::panicking::panic_with_hook` (also
/// `rust_panic_with_hook` before 1.90), with or without generics or a crate hash.
fn panic_runtime_entry(name: &str) -> Option<PanicEntry> {
    let name = strip_crate_hashes(name);
    if name.starts_with('<') {
        return None;
    }
    let path = name.split('<').next().unwrap_or("").trim_end_matches("::");
    let (module, last) = path.rsplit_once("::").unwrap_or(("", path));
    match last {
        // The module is `__rustc` (v0 and legacy alike) or, on some targets, none.
        "rust_begin_unwind" if module.is_empty() || module.starts_with("__rustc") => {
            Some(PanicEntry::BeginUnwind)
        }
        "panic_with_hook" | "rust_panic_with_hook" if module == "std::panicking" => {
            Some(PanicEntry::WithHook)
        }
        _ => None,
    }
}

/// Hide the standard library's frames that sit directly above the
/// application's code in a panic stack, so the first visible frame is the
/// application's line that called into the standard library.
///
/// A panic raised by `Option::unwrap`, `Result::expect`, an out-of-range index
/// or slice, `RefCell::borrow_mut`, `Vec::remove` and the like is reported by
/// the standard library from inside the function the application called:
/// `core::option::unwrap_failed`, then `Option::unwrap`, then the application.
/// Those frames sit in the leading run of the stack once the panic machinery is
/// hidden (see [`is_internal_frame`]). They name no application code, and which
/// ones appear (and under which names) differs between compiler versions, so
/// left visible they make unrelated panics look alike and their file paths and
/// lines change from one compiler to the next.
///
/// Only the contiguous run of standard-library frames that ends at the first
/// application frame is hidden. Standard-library frames further down, between
/// application frames (`sort_by`, an iterator adapter, a thread's entry point,
/// a `join` that is not itself the failing call) are never touched, and a panic
/// raised inside an application closure is already led by that closure. When no
/// application frame follows the run (a stack of standard-library and foreign
/// frames only), nothing is hidden: a report never loses all of its frames.
///
/// `frames` is a stack with the innermost frame first and `hidden` already set
/// by [`is_internal_frame`]; each frame's name is its `data.member`.
pub fn hide_panic_origin_frames(frames: &mut [Frame]) {
    let Some(start) = frames.iter().position(|f| !f.hidden) else {
        return;
    };
    let hashbrown_is_std = hashbrown_sits_under_std_map(&frames[start..]);
    let mut run = Vec::new();
    for (i, frame) in frames.iter().enumerate().skip(start) {
        let Some(name) = frame.data.member.as_deref() else {
            return;
        };
        if frame.hidden {
            // The runtime's own shims between the helpers (a call trampoline)
            // are skipped. The SDK's frame means the failing call was the SDK's,
            // not the application's: leave the stack as it is.
            if is_toolchain_frame(name) {
                continue;
            }
            return;
        }
        if is_std_owned_frame(name)
            || (in_toolchain_source(frame.data.source.as_deref())
                // A plain application path (`app::checkout::pay`) is the
                // application's whatever the line table says: an inlined
                // library call can leave the library's file on it.
                && !is_application_owned_name(name))
            || (hashbrown_is_std && is_hashbrown_frame(name))
        {
            run.push(i);
        } else if is_application_frame(name, frame.data.source.as_deref()) {
            for i in run {
                frames[i].hidden = true;
            }
            return;
        } else {
            // A foreign frame (libc, an FFI host) before any application frame.
            return;
        }
    }
}

/// `hashbrown::raw::RawTable<..>::reserve_rehash`, `<hashbrown::map::HashMap<..>>::get`:
/// the table the standard library's `HashMap` and `HashSet` are built on.
fn is_hashbrown_frame(name: &str) -> bool {
    first_segment(path_root(name)) == "hashbrown"
}

/// Whether the leading frames of a stack are `hashbrown`'s with the standard
/// library's `HashMap`/`HashSet` as their caller: then they are the library's
/// (a failed capacity reservation, `get_disjoint_mut` with a repeated key). An
/// application that depends on `hashbrown` itself has no such frame between.
fn hashbrown_sits_under_std_map(frames: &[Frame]) -> bool {
    let mut seen_hashbrown = false;
    for frame in frames {
        let Some(name) = frame.data.member.as_deref() else {
            return false;
        };
        if frame.hidden {
            continue;
        }
        if is_hashbrown_frame(name) {
            seen_hashbrown = true;
        } else if is_std_owned_frame(name) {
            if seen_hashbrown && strip_crate_hashes(name).contains("std::collections::hash::") {
                return true;
            }
        } else {
            return false;
        }
    }
    false
}

/// A name only the application can have written: a path in its crate, an
/// inherent method of its type, or an impl of a trait that is not the library's
/// for its type. An impl of a library trait over an application type
/// (`Into`, `Index`, a provided method) is not: the library's code can carry
/// that name, so there the source file decides.
fn is_application_owned_name(name: &str) -> bool {
    let name = strip_crate_hashes(name);
    match split_impl(&name) {
        // The path before the generics: `unwrap<u32, core::num::ParseIntError>` is an
        // unqualified name, whatever its arguments say.
        None => match windows_self_type(&name) {
            // `enum2$<app::Shape>::area`: judge the type inside the marker.
            Some(inner) => is_application_path(path_root(inner)),
            None => {
                let head = name.split('<').next().unwrap_or(&name);
                if head.ends_with('$') {
                    // A marker we do not unwrap (`closure_env$<app::X>`): the whole
                    // name decides, as it did before generics were cut off.
                    is_application_path(path_root(&name))
                } else {
                    is_application_path(path_root(head))
                }
            }
        },
        Some((self_ty, None)) => is_application_path(look_through_box(path_root(self_ty))),
        Some((self_ty, Some(tr))) => {
            !is_std_family(path_root(tr))
                && is_application_path(look_through_box(path_root(self_ty)))
        }
    }
}

/// Whether a frame's source file is the standard library's own. Whatever its
/// name says (a trait's provided method on an application type, an impl whose
/// name carries an application key type), the code in it is the library's.
fn in_toolchain_source(source: Option<&str>) -> bool {
    source.is_some_and(|f| {
        let f = f.replace('\\', "/");
        // The prebuilt library's files are remapped to `/rustc/<commit>/library/`;
        // a `rust-src` or `build-std` build reads them from the sysroot.
        let remapped = f.strip_prefix("/rustc/").or_else(|| {
            // `C:\rustc\...` and the like: a drive or a prefix before `rustc/`.
            f.find("/rustc/").map(|at| &f[at + "/rustc/".len()..])
        });
        let in_remapped = remapped.is_some_and(|rest| {
            rest.split_once('/').is_some_and(|(commit, tail)| {
                commit.len() >= 7
                    && commit.bytes().all(|b| b.is_ascii_hexdigit())
                    && ["library/core/", "library/alloc/", "library/std/"]
                        .iter()
                        .any(|d| tail.starts_with(d))
            })
        });
        in_remapped
            || ["core", "alloc", "std"]
                .iter()
                .any(|c| f.contains(&format!("/lib/rustlib/src/rust/library/{c}/")))
    })
}

/// A Rust frame that belongs to neither the toolchain nor the SDK.
fn is_application_frame(name: &str, source: Option<&str>) -> bool {
    // A name with no module path still counts when it comes from a Rust file
    // that is not the toolchain's own (an inlined `unwrap` names its function
    // only, and its file is under the toolchain's `library` directory).
    let rust_file = source.is_some_and(|f| f.ends_with(".rs")) && !in_toolchain_source(source);
    (name.contains("::") || rust_file) && !is_std_owned_frame(name) && !is_internal_frame(name)
}

/// Whether the implementation behind a frame is the standard library's: a
/// function of `std`, `core` or `alloc`, an inherent method or trait impl of
/// one of their types, or of a primitive type (`<[T]>::swap`,
/// `<usize as SliceIndex<[T]>>::index`, `<char>::from_digit`). A trait impl
/// is the application's when its trait names an application type
/// (`<Vec<i32> as Index<app::Slot>>`), whatever the implementing type is.
fn is_std_owned_frame(name: &str) -> bool {
    let name = strip_crate_hashes(name);
    match split_impl(&name) {
        Some((self_ty, Some(tr))) => {
            let (self_ty, tr) = (path_root(self_ty), path_root(tr));
            is_std_family(tr)
                && !could_be_the_applications_impl(self_ty, tr)
                && (is_primitive_type(self_ty)
                    || (is_std_family(look_through_box(self_ty))
                        && !is_application_path(look_through_box(self_ty))))
        }
        Some((self_ty, None)) => {
            let self_ty = path_root(self_ty);
            is_primitive_type(self_ty) || is_std_family(self_ty)
        }
        // Slices, arrays and tuples are primitives: only std has methods on them.
        None if ["slice2$<", "array$<", "tuple$<"]
            .iter()
            .any(|w| name.starts_with(w))
            && windows_self_type(&name).is_some() =>
        {
            true
        }
        None => match windows_self_type(&name) {
            // `enum2$<core::option::Option<u32> >::unwrap`: a method of a type
            // that MSVC-style names wrap in a marker.
            Some(inner) => {
                let inner = path_root(inner);
                is_primitive_type(inner) || (is_std_family(inner) && !is_application_path(inner))
            }
            None => is_std_family(path_root(&name)) && !trampoline_wraps_application(&name),
        },
    }
}

/// The type inside a Windows-style `enum2$<T>::method`, `slice2$<T>::method`,
/// `array$<T, N>::method`, `ref$<T>::method` and the like.
fn windows_self_type(name: &str) -> Option<&str> {
    const WRAPPERS: [&str; 9] = [
        "dyn$<",
        "enum2$<",
        "slice2$<",
        "array$<",
        "ref$<",
        "ref_mut$<",
        "ptr_const$<",
        "ptr_mut$<",
        "tuple$<",
    ];
    let rest = WRAPPERS.iter().find_map(|w| name.strip_prefix(w))?;
    let mut depth = 1;
    for (i, c) in rest.char_indices() {
        match c {
            '<' => depth += 1,
            '>' => {
                depth -= 1;
                if depth == 0 {
                    // Only the wrapper's own `>::method`, not a longer path.
                    return rest[i + 1..].starts_with("::").then(|| rest[..i].trim());
                }
            }
            _ => {}
        }
    }
    None
}

/// Whether the application could have written `impl Trait<..> for Type` for a
/// trait of the toolchain: by the orphan rule, only when one of the types is
/// the application's own and not merely inside another type. `[app::Order]`,
/// `Vec<app::Order>` and `Range<app::Order>` are the standard library's types
/// (so `<usize as SliceIndex<[app::Order]>>::index` is std's code); `app::Order`,
/// `&app::Order`, `Box<app::Order>` and `dyn app::Plugin` are the application's.
fn could_be_the_applications_impl(self_ty: &str, tr: &str) -> bool {
    if is_local_type(self_ty) {
        return true;
    }
    let Some((_, args)) = tr.split_once('<') else {
        return false;
    };
    let mut depth = 0usize;
    let mut start = 0;
    for (i, b) in args.bytes().enumerate() {
        match b {
            b'<' | b'(' | b'[' => depth += 1,
            b'>' | b')' | b']' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                if is_local_type(&args[start..i]) {
                    return true;
                }
                start = i + 1;
            }
            _ => {}
        }
    }
    is_local_type(args[start..].trim_end_matches('>'))
}

/// A type the application defines, seen through the references and the
/// fundamental wrappers the orphan rule looks through.
fn is_local_type(ty: &str) -> bool {
    let mut ty = ty.trim();
    loop {
        let stripped = ty
            .strip_prefix('&')
            .map(|t| t.strip_prefix("mut ").unwrap_or(t).trim_start())
            .or_else(|| ty.strip_prefix("dyn "))
            .map(|t| t.trim_start());
        let Some(inner) = stripped else { break };
        ty = inner;
    }
    let ty = look_through_box(ty);
    if ty.starts_with(['[', '(']) {
        return false;
    }
    is_application_path(path_root(ty))
}

/// `usize`, `str`, `[T]`, `[T; N]`, `(A, B)`, `fn(..)` and the like: types an
/// application cannot add inherent methods to.
fn is_primitive_type(ty: &str) -> bool {
    const PRIMITIVES: [&str; 19] = [
        "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize",
        "f16", "f32", "f64", "f128", "bool", "char", "str",
    ];
    if ty.starts_with(['[', '(']) || ty.starts_with("fn(") {
        return true;
    }
    let word: String = ty
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    PRIMITIVES.contains(&word.as_str()) && !ty[word.len()..].starts_with("::")
}

/// Whether a frame is the toolchain's own (std, core, alloc and compiler shims,
/// not the SDK's), by the same ownership rules as [`is_internal_frame`]. Used to
/// tell the SDK's frames from the runtime's.
pub(crate) fn is_toolchain_frame(name: &str) -> bool {
    const ROOTS: [&str; 6] = [
        "std::",
        "core::",
        "alloc::",
        "__rust",
        "_Unwind_",
        "rust_begin_",
    ];
    let is_root = |p: &str| ROOTS.iter().any(|r| p.starts_with(r));
    let name = strip_crate_hashes(name);
    match split_impl(&name) {
        Some((self_ty, Some(tr))) => {
            let (self_ty, tr) = (path_root(self_ty), path_root(tr));
            // The SDK's own closures behind a call shim are the SDK's frames.
            !OUR_CRATES.contains(&first_segment(look_through_box(self_ty)))
                && (is_call_trampoline(self_ty, tr)
                    || (is_root(self_ty)
                        && !is_application_path(look_through_box(self_ty))
                        && is_std_family(tr)
                        // `<&std::backtrace::Backtrace as From<app::Trace>>`: the
                        // application's impl, as in `is_internal_frame`.
                        && !(mentions_application(tr) && !mentions_application(self_ty))))
        }
        Some((self_ty, None)) => is_root(path_root(self_ty)),
        None => {
            let root = path_root(&name);
            is_root(root)
                && !trampoline_wraps_application(root)
                // The SDK's own closure behind a Windows call shim.
                && !trampoline_arg_matches(root, |a| OUR_CRATES.contains(&first_segment(a)))
        }
    }
}

/// Split `<Self as Trait>::m` into `(Self, Some(Trait))` and `<Type>::m` into
/// `(Type, None)`; `None` for a name that does not start with `<`.
fn split_impl(name: &str) -> Option<(&str, Option<&str>)> {
    let inner = name.strip_prefix('<')?;
    let bytes = inner.as_bytes();
    let mut depth = 0usize;
    let mut as_at = None;
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'<' => depth += 1,
            // The `>` of `->` in a fn type closes nothing.
            b'>' if i > 0 && bytes[i - 1] == b'-' => {}
            b'>' if depth == 0 => {
                return Some(match as_at {
                    Some(at) => (&inner[..at], Some(&inner[at + 4..i])),
                    None => (&inner[..i], None),
                });
            }
            b'>' => depth -= 1,
            b' ' if depth == 0 && as_at.is_none() && inner[i..].starts_with(" as ") => {
                as_at = Some(i);
            }
            _ => {}
        }
    }
    // Unbalanced: fall back to treating the whole name as a path.
    None
}

/// A type or trait path without its reference, pointer and `dyn` decoration.
fn path_root(mut p: &str) -> &str {
    loop {
        let q = p
            .trim_start_matches(['&', '*'])
            .trim_start_matches("mut ")
            .trim_start_matches("const ")
            .trim_start_matches("dyn ")
            .trim_start_matches('<');
        // A higher-ranked binder: `for<'a, 'b> core::ops::function::Fn<..>`.
        let q = match q.strip_prefix("for<").and_then(|r| r.split_once("> ")) {
            Some((_, rest)) => rest,
            None => q,
        };
        if q.len() == p.len() {
            return p;
        }
        p = q;
    }
}

/// A path in the toolchain's crates (`std`, `core`, `alloc`, `backtrace`).
fn is_std_family(root: &str) -> bool {
    matches!(first_segment(root), "std" | "core" | "alloc" | "backtrace")
}

/// A path in the SDK's crates or the toolchain's, as opposed to an
/// application's.
fn is_toolchain_or_sdk_path(root: &str) -> bool {
    let first = first_segment(root);
    OUR_CRATES.contains(&first)
        || first.starts_with("__rustc")
        || matches!(first, "std" | "core" | "alloc" | "backtrace")
}

/// Traits the SDK's adapters implement for its own types: the toolchain's and
/// the SDK's, and those of the logging, tracing and HTTP crates it plugs into.
fn is_trait_of_sdk_or_toolchain(root: &str) -> bool {
    let first = first_segment(root);
    is_toolchain_or_sdk_path(root)
        || matches!(
            first,
            "log"
                | "tracing"
                | "tracing_core"
                | "tracing_subscriber"
                | "reqwest_middleware"
                | "reqwest"
                | "serde"
        )
}

/// Whether a path (as `crate::module::item`) is the SDK's or the runtime's.
fn is_internal_path(root: &str) -> bool {
    let first_segment = root.split("::").next().unwrap_or("");
    if OUR_CRATES.contains(&first_segment) {
        return true;
    }

    // Compiler-internal shims live in a namespace that may carry a hash, e.g.
    // `__rustc[16f1505adc47261a]::rust_begin_unwind` — the frame the panic
    // runtime actually unwinds through on current toolchains. Match the segment
    // so the hash (which varies per build) is irrelevant.
    if first_segment.starts_with("__rustc") {
        return true;
    }

    // The symbolication machinery.
    if root.starts_with("backtrace::") || root.starts_with("std::backtrace") {
        return true;
    }

    // The panic/unwind runtime. `std::panicking` / `core::panicking` are matched
    // by the `std::panic` / `core::panic` prefixes.
    if root.starts_with("std::panic")
        || root.starts_with("core::panic")
        || root.starts_with("std::rt::")
        || root.starts_with("std::sys::backtrace")
        || root.starts_with("rust_begin_unwind")
        || root.starts_with("__rust_")
        || root.starts_with("_Unwind_")
    {
        return true;
    }

    // The hook/closure dispatch trampolines the panic runtime goes through, e.g.
    // `<alloc::boxed::Box<F,A> as core::ops::function::Fn<Args>>::call` — this is
    // how the installed panic hook is invoked, and it sits directly above the
    // application frame, so leaving it visible hides the real crash site. On
    // Windows the debugger-style names read `alloc::boxed::impl$47::call<..>`.
    if root.starts_with("alloc::boxed::Box<")
        || root.starts_with("alloc::boxed::impl$")
        || root.starts_with("core::ops::function::")
    {
        return !trampoline_wraps_application(root);
    }

    false
}

/// A single exception in the (possibly nested) exception chain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExceptionInfo {
    pub name: String,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    pub frames: Vec<Frame>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cause: Option<Box<ExceptionInfo>>,
}

/// The `crash.json` document (managed variant).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashReport {
    /// Which SDK produced this crash document — always [`SOURCE_SDK`].
    ///
    /// Makes `crash.json` **self-describing**. The SDK was previously identified
    /// only by `request.json`'s `environment.sdk.type`, but the two documents do
    /// not always travel together.
    ///
    /// Consumers treat this as authoritative and fall back to
    /// `environment.sdk.type` when absent, so documents from SDKs that do not
    /// yet emit it keep working unchanged.
    pub source_sdk: String,
    /// Platform the crash originated on — `linux` / `windows` / `macos` /
    /// `android` / `ios`. Mirrors `environment.platform.type` (same source of
    /// truth) but travels *with* the crash document, so it does not depend
    /// on the separately-stored environment.
    pub source_platform: String,
    /// CPU architecture the crash originated on (`arm64`, `x86_64`, …), in the
    /// same vocabulary the symbol pipeline uses — so a crash's arch matches the
    /// arch recorded on its own symbols. Mirrors `environment.hardware.arch`.
    pub source_arch: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uuid: Option<String>,
    pub timestamp: i64,
    /// `false` = uncaught; `true` = logged/handled.
    pub handled: bool,
    /// Whether app symbols are obfuscated (affects server symbolication).
    pub obfuscated: bool,
    #[serde(rename = "ndkCrash")]
    pub ndk_crash: bool,
    /// `"exception"` | `"error"` | `"throwable"` for managed variants.
    pub exception_type: String,
    /// 0 or 1 lowercase SHA-1 hex dedup signature.
    pub signatures: Vec<String>,
    pub exception: ExceptionInfo,
}

/// The value every `crash.json` this SDK writes carries in `source_sdk`.
/// Deliberately the same identifier as `environment.sdk.type` (see
/// [`crate::model::environment::SDK_TYPE`]) so the two can never disagree.
pub const SOURCE_SDK: &str = crate::model::environment::SDK_TYPE;

impl CrashReport {
    /// Build a handled-error crash payload (`handled=true`, managed variant).
    pub fn handled_error(
        name: impl Into<String>,
        reason: impl Into<String>,
        frames: Vec<Frame>,
        signature: Option<String>,
        timestamp: i64,
    ) -> Self {
        CrashReport {
            source_sdk: SOURCE_SDK.to_string(),
            source_platform: source_platform().to_string(),
            source_arch: source_arch().to_string(),
            uuid: None,
            timestamp,
            handled: true,
            obfuscated: false,
            ndk_crash: false,
            exception_type: "error".into(),
            signatures: signature.into_iter().collect(),
            exception: ExceptionInfo {
                name: name.into(),
                reason: reason.into(),
                domain: None,
                frames,
                cause: None,
            },
        }
    }

    /// Serialize to `crash.json` bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn hides_the_panic_runtime_and_hook_trampolines() {
        // The exact frame that was once reported as the crash site instead of
        // the user's code: the panic hook is invoked through a boxed-closure
        // call, which sits directly above app code.
        assert!(is_internal_frame(
            "<alloc::boxed::Box<F,A> as core::ops::function::Fn<Args>>::call::h21e5ac2990050c81"
        ));
        for name in [
            "std::panicking::begin_panic",
            "std::panicking::rust_panic_with_hook",
            "core::panicking::panic_fmt",
            "rust_begin_unwind",
            // The hashed compiler-shim namespace on current toolchains — this
            // exact frame was the one leaking through as the "crash site".
            "__rustc[16f1505adc47261a]::rust_begin_unwind",
            "__rustc::rust_begin_unwind",
            "__rust_start_panic",
            "_Unwind_RaiseException",
            "std::sys::backtrace::__rust_begin_short_backtrace",
            "std::rt::lang_start_internal",
            "core::ops::function::FnOnce::call_once",
            "bugsee_panic::capture_frames",
            "bugsee::frames::capture",
            "backtrace::backtrace::trace",
        ] {
            assert!(is_internal_frame(name), "{name} must be hidden");
        }
    }

    #[test]
    fn keeps_application_frames_visible() {
        // Conservative by design — it must never hide the frame we exist to report.
        for name in [
            "bugsee_e2e_app::main",
            "myapp::checkout::pay",
            "my_crate::handler::process_request",
            // A user type whose path merely resembles a runtime one.
            "corelib::panic_button::press",
            "alloc_tracker::record",
            "std_helper::run",
            // An application crate whose name merely BEGINS with "bugsee" — a
            // bare prefix match would hide the user's own crash site.
            "bugsee_integration::checkout",
            "bugseeclient::run",
        ] {
            assert!(!is_internal_frame(name), "{name} must stay visible");
        }
    }

    #[test]
    fn hides_runtime_frames_whatever_the_mangling() {
        for name in [
            // Recent toolchains: the crate hash printed inside the name.
            "bugsee_panic[af5d33702fc4d59f]::capture_frames",
            "std[d28d9deb04fda6f8]::panicking::panic_with_hook",
            "backtrace[fa298b5dd6b5f29c]::backtrace::libunwind::trace",
            "core[7c9a2465c9c3076e]::panicking::panic_fmt",
            "std[fc2dc0e29bad0514]::sys::backtrace::__rust_end_short_backtrace::<std[fc2dc0e29bad0514]::panicking::panic_handler::{closure#0}, !>",
            "<backtrace[8369888caf634e5f]::capture::Backtrace>::create",
            "<backtrace::capture::Backtrace>::new",
            "<alloc[ed648bc639c1e43f]::boxed::Box<dyn for<'a, 'b> core[7c9a2465c9c3076e]::ops::function::Fn<(&'a std[fc2dc0e29bad0514]::panic::PanicHookInfo<'b>,), Output = ()>> as core[7c9a2465c9c3076e]::ops::function::Fn<(&std[fc2dc0e29bad0514]::panic::PanicHookInfo,)>>::call",
            "<fn() as core[7c9a2465c9c3076e]::ops::function::FnOnce<()>>::call_once",
            "<fn() as core::ops::function::FnOnce<()>>::call_once",
            "<&dyn core::ops::function::Fn<(), Output = i32> as core::ops::function::FnOnce<()>>::call_once",
            "<&mut bugsee_core::Writer as std::io::Write>::write",
            "core::ops::function::impls::<impl core::ops::function::FnMut<A> for &mut F>::call_mut",
            "core::ops::function::FnOnce::call_once<array$<ref$<std::panic::PanicHookInfo>,1>,tuple$<> >",
            "core::ops::function::impls::<impl core::ops::function::FnOnce<A> for &F>::call_once::h0e5d8f83949ffa8a",
            "core::ops::function::Fn::call<void (*)(ref$<std::panic::PanicHookInfo>),tuple$<ref$<std::panic::PanicHookInfo> > >",
            "core::ops::function::FnOnce::call_once<enum2$<core::result::Result<tuple$<>,alloc::boxed::Box<dyn$<core::error::Error> > > > (*)(),tuple$<> >",
            "core::ops::function::FnOnce::call_once<ref$<dyn$<core::ops::function::Fn<tuple$<>,assoc$<Output,i32> > > >,tuple$<> >",
            "<core::result::Result<(), app::E> as bugsee::api::ResultExt<(), app::E>>::capture",
            "<fn() -> core::result::Result<(), alloc::boxed::Box<dyn core::error::Error>> as core::ops::function::FnOnce<()>>::call_once",
            "<fn(&std::panic::PanicHookInfo) as core::ops::function::Fn<(&std::panic::PanicHookInfo,)>>::call",
            "<bugsee_core::model::crash::Frame as serde::ser::Serialize>::serialize",
            "<bugsee_log::BugseeLogger as log::Log>::log",
            "<bugsee_tracing::BugseeLayer as tracing_subscriber::layer::Layer<S>>::on_event",
            // Truncated or unbalanced: still the SDK's.
            "<bugsee_core::Writer",
            "<&bugsee::Foo as bugsee::Trait>::run",
            "<core::panic::unwind_safe::AssertUnwindSafe<F> as core::ops::function::FnOnce<()>>::call_once",
            "<fn() -> i32 as core::ops::function::FnOnce<()>>::call_once",
            // Windows symbol form of the boxed panic-hook call.
            "alloc::boxed::impl$47::call<tuple$<ref$<std::panic::PanicHookInfo> >,dyn$<core::ops::function::Fn<tuple$<ref$<std::panic::PanicHookInfo> >,assoc$<Output,tuple$<> > > > >",
            "bugsee_evidence[1df05a9441ef429]::capture",
            "bugsee_monitor::engine::run",
            "bugsee_native_api::Event::new",
            // Older toolchains: the legacy hash suffix.
            "bugsee_panic::capture_frames::h9e98e19d8b47577e",
            "std::panicking::rust_panic_with_hook::hdd8ceeeb04975c2b",
            "backtrace::backtrace::libunwind::trace::h51cb62d77e2facf8",
            "<fn() as core::ops::function::FnOnce<()>>::call_once::h0e5d8f83949ffa8a",
        ] {
            assert!(is_internal_frame(name), "{name} must be hidden");
        }
    }

    #[test]
    fn keeps_application_frames_visible_whatever_the_mangling() {
        for name in [
            "app[1df05a9441ef429]::main",
            "app::main::h9e98e19d8b47577e",
            "bugsee_e2e_app[1df05a9441ef429]::main",
            "bugsee_e2e_app::main::h9e98e19d8b47577e",
            "bugsee_evidence_app::run",
            "bugsee_monitor_ui[af5d33702fc4d59f]::draw",
            "bugsee_native_api_demo::main",
            "<app[1df05a9441ef429]::Order as app[1df05a9441ef429]::Pay>::pay",
            "<bugsee_e2e_app[1df05a9441ef429]::Job as core[7c9a2465c9c3076e]::ops::drop::Drop>::drop",
            "<[f32]>::len",
            "app[1df05a9441ef429]::run::<[f32]>",
            // An application's trait on a runtime or SDK type is application code.
            "<std::backtrace::Backtrace as app::ErrorExt>::summarize",
            "<core::panic::location::Location as app::Describe>::describe",
            "<std::panic::PanicHookInfo as app::Describe>::describe",
            "<backtrace::Backtrace as app::Show>::show",
            "<alloc::boxed::Box<app::Foo> as app::Run>::run",
            "<bugsee::Options as app::Configure>::apply",
            "core::ops::function::FnOnce::call_once<app::main::closure$0,tuple$<> >",
            "core::ops::function::FnOnce::call_once<app::main::closure_env$0<void (*)(i32)>,tuple$<> >",
            "core::ops::function::FnOnce::call_once<alloc::boxed::Box<app::main::closure_env$0,alloc::alloc::Global>,tuple$<> >",
            "core::ops::function::impls::impl$2::call_mut<tuple$<>,ref_mut$<alloc::boxed::Box<app::main::closure_env$0,alloc::alloc::Global> > >",
            "<fn() {app::worker} as core::ops::function::FnOnce<()>>::call_once",
            "core::ops::function::FnOnce::call_once<app::main::closure$0,tuple$<> >",
            "core::ops::function::impls::impl$2::call_mut<tuple$<>,app::main::closure$0>",
            "<alloc::boxed::Box<app::Foo> as bugsee::Trait>::run",
            "<u8 as bugsee::api::ResultExt<app::Value,app::Error>>::capture",
            "<bugsee::Severity as core::convert::From<app::Level>>::from",
            "<bugsee::Client as bugsee::Capture<app::Ev>>::capture",
            "<alloc::boxed::Box<app::main::{closure#0}> as core::ops::function::FnOnce<()>>::call_once",
            "<core::panic::unwind_safe::AssertUnwindSafe<app::main::{closure#0}> as core::ops::function::FnOnce<()>>::call_once",
            "core::ops::function::FnOnce::call_once<core::panic::unwind_safe::AssertUnwindSafe<app::main::closure_env$0>,tuple$<> >",
            "alloc::boxed::impl$48::call_once<tuple$<>,app::main::closure_env$0,alloc::alloc::Global>",
            "<&mut bugsee_core::Writer as app::Sink>::put",
            // An application closure's call shim can be the only frame left
            // naming the application when its body is inlined.
            "<app[1df05a9441ef429]::main::{closure#0} as core[7c9a2465c9c3076e]::ops::function::FnOnce<()>>::call_once",
            "<app::main::{closure#0} as core::ops::function::FnOnce<()>>::call_once{shim:vtable#0}",
        ] {
            assert!(!is_internal_frame(name), "{name} must stay visible");
        }
    }

    #[test]
    fn crate_hash_markers_are_removed_and_nothing_else() {
        let cases = [
            ("std[d28d9deb04fda6f8]::panicking", "std::panicking"),
            ("a[1]::b[ff]::c", "a::b::c"),
            (
                "<fn() as core[7c9a2465c9c3076e]::ops::function::FnOnce<()>>::call_once",
                "<fn() as core::ops::function::FnOnce<()>>::call_once",
            ),
            // Not markers: a slice type, an array length, a too long or non-hex body.
            ("<[f32]>::len", "<[f32]>::len"),
            ("a::<[u8; 4]>::f", "a::<[u8; 4]>::f"),
            ("a[0123456789abcdef0]::f", "a[0123456789abcdef0]::f"),
            ("a[xyz]::f", "a[xyz]::f"),
            ("a[]::f", "a[]::f"),
            ("a[ab]", "a[ab]"),
            ("[ab]::f", "[ab]::f"),
            ("", ""),
        ];
        for (input, want) in cases {
            assert_eq!(strip_crate_hashes(input), want, "input {input:?}");
        }
    }

    /// The package names of the workspace members, read from the manifests, so a
    /// crate added to the workspace cannot be forgotten in the lists that name
    /// the SDK's crates.
    ///
    /// `None` outside the repository (a packaged copy of the crate has no
    /// workspace around it), where there is nothing to compare with.
    pub(crate) fn workspace_package_names() -> Option<Vec<String>> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let manifest = std::fs::read_to_string(root.join("Cargo.toml")).ok()?;
        if !manifest.contains("[workspace]") || !root.join("crates/bugsee-core").is_dir() {
            return None;
        }
        let members = manifest
            .split("members = [")
            .nth(1)
            .and_then(|rest| rest.split(']').next())
            .expect("workspace members");
        let mut names = Vec::new();
        for dir in members.split('"').skip(1).step_by(2) {
            let toml = std::fs::read_to_string(root.join(dir).join("Cargo.toml")).unwrap();
            let name = toml
                .lines()
                .map(str::trim)
                .find_map(|l| l.strip_prefix("name = \""))
                .and_then(|l| l.strip_suffix('"'))
                .unwrap_or_else(|| panic!("no package name in {dir}"));
            names.push(name.to_string());
        }
        assert!(names.len() >= 11, "workspace members not read: {names:?}");
        Some(names)
    }

    fn frame(name: &str, hidden: bool, source: Option<&str>) -> Frame {
        Frame {
            trace: name.to_string(),
            hidden,
            data: FrameData {
                source: source.map(str::to_string),
                member_class: None,
                member: Some(name.to_string()),
                line: 1,
            },
        }
    }

    /// A stack as the observer builds it (innermost first, `hidden` from
    /// `is_internal_frame`), after `hide_panic_origin_frames`: the names that
    /// are still visible.
    fn visible_after(names: &[&str]) -> Vec<String> {
        let mut frames: Vec<Frame> = names
            .iter()
            .map(|n| frame(n, is_internal_frame(n), None))
            .collect();
        hide_panic_origin_frames(&mut frames);
        frames
            .iter()
            .filter(|f| !f.hidden)
            .map(|f| f.trace.clone())
            .collect()
    }

    #[test]
    fn std_frames_above_the_applications_call_are_hidden() {
        let machinery = [
            "std[1]::panicking::panic_with_hook",
            "__rustc[2]::rust_begin_unwind",
            "core[3]::panicking::panic_fmt",
        ];
        let chains: &[&[&str]] = &[
            // v0, 1.97 and later.
            &[
                "core::option::unwrap_failed",
                "<core::option::Option<u32>>::unwrap",
            ],
            &[
                "<usize as core::slice::index::SliceIndex<[i32]>>::index",
                "<[i32] as core::ops::index::Index<usize>>::index",
                "<alloc::vec::Vec<i32> as core::ops::index::Index<usize>>::index",
            ],
            &[
                "<alloc::vec::Vec<_, _>>::remove::assert_failed",
                "<alloc::vec::Vec<i32>>::remove",
            ],
            &[
                "core::cell::panic_already_borrowed",
                "<core::cell::RefCell<app::Cache>>::borrow_mut",
            ],
            &["<char>::from_digit"],
            // Legacy names, 1.89.
            &[
                "core::result::unwrap_failed",
                "core::result::Result<T,E>::expect",
            ],
            &[
                "core::fmt::rt::<impl core::fmt::Arguments>::new_v1",
                "alloc::vec::Vec<T,A>::remove::assert_failed",
                "alloc::vec::Vec<T,A>::remove",
            ],
            &["core::slice::<impl [T]>::swap"],
            &["core::str::<impl str>::split_at"],
            // Windows names.
            &[
                "core::result::unwrap_failed",
                "core::result::impl$0::unwrap<u32,alloc::string::String>",
            ],
            &[
                "core::slice::index::impl$4::index<i32>",
                "alloc::vec::impl$14::index<i32,usize,alloc::alloc::Global>",
            ],
        ];
        for chain in chains {
            let mut stack: Vec<&str> = machinery.to_vec();
            stack.extend_from_slice(chain);
            stack.extend(["app[9]::checkout::pay", "app[9]::main"]);
            assert_eq!(
                visible_after(&stack),
                ["app[9]::checkout::pay", "app[9]::main"],
                "{chain:?}"
            );
        }
    }

    #[test]
    fn frames_that_are_not_the_standard_librarys_are_kept() {
        let top = ["__rustc::rust_begin_unwind", "core::panicking::panic_fmt"];
        // An application's own implementation is the application's frame.
        let app_impls = [
            "<app::Slots as core::ops::index::Index<usize>>::index",
            "<alloc::vec::Vec<i32> as core::ops::index::Index<app::Slot>>::index",
            "<[i32] as core::ops::index::Index<app::Slot>>::index",
            "<app::Money as core::ops::arith::Add>::add",
        ];
        for imp in app_impls {
            let mut stack = top.to_vec();
            stack.extend([
                "core::option::unwrap_failed",
                "<core::option::Option<u32>>::unwrap",
                imp,
                "app::main",
            ]);
            assert_eq!(visible_after(&stack), [imp, "app::main"], "{imp}");
        }
        // The application's closure leads: nothing to hide, and the library
        // function that called it, below, stays.
        let mut stack = top.to_vec();
        stack.extend([
            "app::sort::{closure#0}",
            "core::slice::sort::shared::smallsort::insertion_sort_shift_left",
            "<[i32]>::sort_by",
            "app::sort",
        ]);
        assert_eq!(visible_after(&stack).len(), 4);
        // A std function called for real work between application frames.
        let mut stack = top.to_vec();
        stack.extend([
            "core::option::unwrap_failed",
            "<core::option::Option<i32>>::unwrap",
            "app::parse::{closure#0}",
            "<core::iter::adapters::map::Map<I,F> as core::iter::traits::iterator::Iterator>::fold",
            "app::parse",
        ]);
        assert_eq!(visible_after(&stack).len(), 3);
    }

    #[test]
    fn windows_method_names_of_std_types_are_std_and_the_applications_are_not() {
        let top = [
            "std::panicking::panic_handler",
            "core::panicking::panic_fmt",
        ];
        for chain in [
            &[
                "core::option::unwrap_failed",
                "enum2$<core::option::Option<u32> >::unwrap",
            ][..],
            &[
                "core::result::unwrap_failed",
                "enum2$<core::result::Result<u32,alloc::string::String> >::expect<u32,alloc::string::String>",
            ][..],
            &[
                "core::option::expect_failed",
                "enum2$<core::option::Option<ref$<slice2$<i32> > > >::expect<ref$<slice2$<i32> > >",
                "core::time::impl$3::sub",
            ][..],
            &[
                "core::result::unwrap_failed",
                "enum2$<core::result::Result<array$<u8,4>,alloc::vec::Vec<u8,alloc::alloc::Global> > >::unwrap",
            ][..],
        ] {
            let mut stack = top.to_vec();
            stack.extend_from_slice(chain);
            stack.extend(["app::pay", "app::main"]);
            assert_eq!(visible_after(&stack), ["app::pay", "app::main"], "{chain:?}");
        }
        // An application's own enum and its methods stay.
        let own = "enum2$<app::Order>::total";
        let mut stack = top.to_vec();
        stack.extend([
            "core::option::unwrap_failed",
            "enum2$<core::option::Option<u32> >::unwrap",
            own,
            "app::main",
        ]);
        assert_eq!(visible_after(&stack), [own, "app::main"]);
    }

    #[test]
    fn std_impls_over_application_element_types_are_std() {
        let top = ["__rustc::rust_begin_unwind", "core::panicking::panic_fmt"];
        for chain in [
            &[
                "<usize as core::slice::index::SliceIndex<[app::Order]>>::index",
                "<[app::Order] as core::ops::index::Index<usize>>::index",
                "<alloc::vec::Vec<app::Order> as core::ops::index::Index<usize>>::index",
            ][..],
            &[
                "core::slice::index::slice_index_fail",
                "<core::ops::range::Range<usize> as core::slice::index::SliceIndex<[app::Order]>>::index",
                "<alloc::vec::Vec<app::Order> as core::ops::index::Index<core::ops::range::Range<usize>>>::index",
            ][..],
        ] {
            let mut stack = top.to_vec();
            stack.extend_from_slice(chain);
            stack.extend(["app::pay", "app::main"]);
            assert_eq!(visible_after(&stack), ["app::pay", "app::main"], "{chain:?}");
        }
        // The application's own impls over its types, the orphan rule's way.
        for own in [
            "<alloc::vec::Vec<i32> as core::ops::index::Index<app::Slot>>::index",
            "<alloc::vec::Vec<i32> as core::ops::index::Index<&app::Slot>>::index",
            "<app::Grid as core::ops::index::Index<usize>>::index",
            "<alloc::boxed::Box<app::Grid> as core::ops::index::Index<usize>>::index",
            "<dyn app::Plugin as core::fmt::Debug>::fmt",
        ] {
            let mut stack = top.to_vec();
            stack.extend(["core::slice::index::slice_index_fail", own, "app::main"]);
            assert_eq!(visible_after(&stack), [own, "app::main"], "{own}");
        }
    }

    #[test]
    fn a_toolchain_source_file_makes_a_frame_the_librarys() {
        let lib = "/rustc/0123abcdef0123abcdef0123abcdef0123abcdef/library/std/src/collections/hash/map.rs";
        let mut frames = vec![
            frame("core::option::expect_failed", false, Some(lib)),
            frame(
                "<std::collections::hash::map::HashMap<app::Order, i32> as core::ops::index::Index<&app::Order>>::index",
                false,
                Some(lib),
            ),
            frame("app::pay", false, Some("/work/app/src/pay.rs")),
        ];
        hide_panic_origin_frames(&mut frames);
        assert_eq!(
            frames
                .iter()
                .filter(|f| !f.hidden)
                .map(|f| f.trace.as_str())
                .collect::<Vec<_>>(),
            ["app::pay"]
        );
        // The same name from the application's own file is the application's.
        let mut frames = vec![
            frame("core::option::expect_failed", false, None),
            frame(
                "<app::Grid as core::ops::index::Index<&app::Cell>>::index",
                false,
                Some("/work/app/src/grid.rs"),
            ),
            frame("app::pay", false, Some("/work/app/src/pay.rs")),
        ];
        hide_panic_origin_frames(&mut frames);
        assert_eq!(frames.iter().filter(|f| !f.hidden).count(), 2);
    }

    #[test]
    fn windows_slice_array_and_tuple_methods_are_std() {
        let stack = [
            "core::panicking::panic_fmt",
            "core::slice::impl$0::swap",
            "slice2$<app::Order>::swap<app::Order>",
            "app::pay",
        ];
        assert_eq!(visible_after(&stack), ["app::pay"]);
    }

    #[test]
    fn an_application_directory_named_library_is_not_the_toolchains() {
        for src in [
            "/work/proj/library/core/src/parse.rs",
            "C:\\work\\proj\\library\\std\\src\\parse.rs",
            "/rustc/notacommit/library/core/src/parse.rs",
        ] {
            let mut frames = vec![
                frame("core::option::unwrap_failed", false, None),
                frame("<core::option::Option<u32>>::unwrap", false, None),
                frame("mylib::parse::read", false, Some(src)),
                frame("app::main", false, Some("/work/proj/app/src/main.rs")),
            ];
            hide_panic_origin_frames(&mut frames);
            assert_eq!(
                frames
                    .iter()
                    .filter(|f| !f.hidden)
                    .map(|f| f.trace.as_str())
                    .collect::<Vec<_>>(),
                ["mylib::parse::read", "app::main"],
                "{src}"
            );
        }
        let sysroot =
            "/home/u/.rustup/toolchains/nightly/lib/rustlib/src/rust/library/core/src/option.rs";
        assert!(in_toolchain_source(Some(sysroot)));
    }

    #[test]
    fn hashbrown_frames_under_a_std_map_are_the_librarys() {
        let top = ["core::panicking::panic_fmt"];
        let mut stack = top.to_vec();
        stack.extend([
            "<hashbrown::raw::Fallibility>::capacity_overflow",
            "<hashbrown::raw::RawTable<(u32, u32)>>::reserve_rehash",
            "<std::collections::hash::map::HashMap<u32, u32>>::reserve",
            "app::pay",
        ]);
        assert_eq!(visible_after(&stack), ["app::pay"]);
        // An application that uses hashbrown itself: its frames are not std's.
        let mut stack = top.to_vec();
        stack.extend([
            "<hashbrown::raw::Fallibility>::capacity_overflow",
            "<hashbrown::map::HashMap<u32, u32>>::reserve",
            "app::pay",
        ]);
        assert_eq!(visible_after(&stack).len(), 3);
    }

    #[test]
    fn rare_application_impls_stay_visible() {
        for own in [
            "<std::backtrace::Backtrace as tracing_subscriber::layer::Layer<app::Subscriber>>::on_event",
            "<alloc::vec::Vec<app::Value> as bugsee::api::ResultExt<app::Value,app::Error>>::capture",
            "<&std::backtrace::Backtrace as core::convert::From<app::Trace>>::from",
        ] {
            assert!(!is_internal_frame(own), "{own}");
            assert!(!is_toolchain_frame(own), "{own}");
        }
        // The SDK's own impls stay hidden, boxed or not.
        for ours in [
            "<alloc::boxed::Box<bugsee_tracing::BugseeLayer> as tracing_subscriber::layer::Layer<tracing_subscriber::registry::sharded::Registry>>::on_event",
            "<alloc::boxed::Box<bugsee_log::BugseeLogger> as log::Log>::log",
            "<alloc::boxed::Box<bugsee_reqwest::BugseeMiddleware> as reqwest_middleware::Middleware>::handle",
            "<alloc::boxed::Box<bugsee_core::Foo> as serde::ser::Serialize>::serialize",
            "<core::result::Result<app::Value,app::Error> as bugsee::api::ResultExt<app::Value,app::Error>>::capture",
            "<bugsee_tracing::BugseeLayer as tracing_subscriber::layer::Layer<app::Subscriber>>::on_event",
        ] {
            assert!(is_internal_frame(ours), "{ours}");
        }
        // Function pointers and argument tuples are not the callable's owner.
        for shim in [
            "core::ops::function::FnOnce::call_once<void (*)(ref$<app::Arg>),tuple$<ref$<app::Arg> > >",
            "core::ops::function::FnOnce::call_once<void (*)(),tuple$<app::Arg> >",
        ] {
            assert!(is_internal_frame(shim), "{shim}");
        }
        // An application closure behind the shim still is.
        assert!(!is_internal_frame(
            "core::ops::function::FnOnce::call_once<app::main::closure$0,tuple$<> >"
        ));
    }

    #[test]
    fn boxed_sdk_layers_over_std_wrappers_stay_hidden() {
        for ours in [
            "<alloc::boxed::Box<core::option::Option<bugsee_tracing::BugseeLayer>> as tracing_subscriber::layer::Layer<tracing_subscriber::registry::sharded::Registry>>::on_event",
            "<alloc::boxed::Box<alloc::vec::Vec<bugsee_tracing::BugseeLayer>> as tracing_subscriber::layer::Layer<app::Subscriber>>::on_event",
            "<alloc::boxed::Box<alloc::sync::Arc<bugsee_log::BugseeLogger>> as log::Log>::log",
        ] {
            assert!(is_internal_frame(ours), "{ours}");
        }
    }

    #[test]
    fn a_plain_application_path_is_not_hidden_by_its_source_file() {
        let lib = "/rustc/0123abcdef0123abcdef0123abcdef0123abcdef/library/core/src/option.rs";
        let mut frames = vec![
            frame("core::option::unwrap_failed", false, Some(lib)),
            frame("app::checkout::pay", false, Some(lib)),
            frame("app::main", false, Some("/work/app/src/main.rs")),
        ];
        hide_panic_origin_frames(&mut frames);
        assert_eq!(
            frames
                .iter()
                .filter(|f| !f.hidden)
                .map(|f| f.trace.as_str())
                .collect::<Vec<_>>(),
            ["app::checkout::pay", "app::main"]
        );
    }

    #[test]
    fn application_names_in_impl_form_are_not_hidden_by_their_source_file() {
        let lib = "/rustc/0123abcdef0123abcdef0123abcdef0123abcdef/library/core/src/option.rs";
        for own in [
            "<app::Grid>::cell",
            "<app::Grid<u32>>::cell",
            "<&app::Grid>::cell",
            "<app::Grid as app::Lookup>::find",
            "app::Grid::cell",
            "enum2$<app::Shape>::area",
            "enum2$<app::Shape>::area<u32>",
            "dyn$<app::Plugin>::run",
            "dyn$<app::Plugin + core::marker::Send>::run",
        ] {
            let mut frames = vec![
                frame("core::option::unwrap_failed", false, Some(lib)),
                frame(own, false, Some(lib)),
                frame("app::main", false, Some("/work/app/src/main.rs")),
            ];
            hide_panic_origin_frames(&mut frames);
            assert_eq!(frames.iter().filter(|f| !f.hidden).count(), 2, "{own}");
        }
        // A library trait over an application type: the source decides.
        let mut frames = vec![
            frame("core::option::unwrap_failed", false, Some(lib)),
            frame(
                "<app::Grid as core::ops::index::Index<usize>>::index",
                false,
                Some(lib),
            ),
            frame("app::main", false, Some("/work/app/src/main.rs")),
        ];
        hide_panic_origin_frames(&mut frames);
        assert_eq!(frames.iter().filter(|f| !f.hidden).count(), 1);
    }

    /// The names still visible after hiding everything above the panic entry.
    fn visible_after_entry(names: &[&str]) -> Vec<String> {
        let mut frames: Vec<Frame> = names.iter().map(|n| frame(n, false, None)).collect();
        hide_frames_above_panic_entry(&mut frames);
        frames
            .iter()
            .filter(|f| !f.hidden)
            .map(|f| f.trace.clone())
            .collect()
    }

    #[test]
    fn everything_above_the_panic_entry_is_hidden_whatever_the_names() {
        // Line tables only: the capture library's inlined frames carry no module path.
        let line_tables = [
            "trace",
            "trace_unsynchronized<backtrace::capture::{impl#4}::create::{closure_env#0}>",
            "new",
            "capture_frames",
            "{closure#0}",
            "std::panicking::panic_with_hook",
            "std::panicking::panic_handler::{closure#0}",
            "__rustc::rust_begin_unwind",
            "core::panicking::panic_fmt",
            "checkout_total",
            "main",
        ];
        assert_eq!(
            visible_after_entry(&line_tables),
            ["core::panicking::panic_fmt", "checkout_total", "main"]
        );
        // v0 with a crate hash, legacy, and Windows names of the same entry.
        for entry in [
            "__rustc[d28d9deb04fda6f8]::rust_begin_unwind",
            "rust_begin_unwind",
            "std::panicking::panic_with_hook",
            "std::panicking::rust_panic_with_hook",
            "std[d28d9deb04fda6f8]::panicking::panic_with_hook",
            "std::panicking::panic_with_hook<core::fmt::Arguments>",
        ] {
            let stack = [
                "trace",
                "new",
                entry,
                "core::panicking::panic_fmt",
                "app::pay",
                "app::main",
            ];
            assert_eq!(
                visible_after_entry(&stack),
                ["core::panicking::panic_fmt", "app::pay", "app::main"],
                "{entry}"
            );
        }
    }

    #[test]
    fn an_application_function_named_like_the_entry_does_not_move_the_cut() {
        // A `panic_any` has no real `rust_begin_unwind`; the application's caller
        // that carries the name (unqualified in a line-tables-only build) is not
        // called by `core::panicking`.
        let stack = [
            "trace",
            "std::panicking::panic_with_hook",
            "std::panic::panic_any<alloc::string::String>",
            "reject_order",
            "rust_begin_unwind",
            "app::main",
        ];
        assert_eq!(
            visible_after_entry(&stack),
            [
                "std::panic::panic_any<alloc::string::String>",
                "reject_order",
                "rust_begin_unwind",
                "app::main"
            ]
        );
    }

    #[test]
    fn an_application_function_named_like_a_capture_frame_is_kept() {
        let stack = [
            "trace",
            "__rustc::rust_begin_unwind",
            "core::panicking::panic_fmt",
            "trace",
            "new",
            "main",
        ];
        // Only what is above the entry goes; the application's `trace` below stays.
        assert_eq!(
            visible_after_entry(&stack),
            ["core::panicking::panic_fmt", "trace", "new", "main"]
        );
        // Application functions that share the entry's name are not the entry.
        for own in [
            "app::rust_begin_unwind",
            "<app::Hook>::panic_with_hook",
            "app::panicking::panic_with_hook",
            "rust_begin_unwind_not",
        ] {
            let stack = ["trace", own, "main"];
            assert_eq!(visible_after_entry(&stack).len(), 3, "{own}");
        }
    }

    #[test]
    fn a_truncated_stack_does_not_panic_and_keeps_a_visible_frame() {
        // The entry is the last frame, or the only one: there is nothing below it
        // to confirm it by or to show, and the hook must not panic.
        for stack in [
            &["trace", "new", "__rustc::rust_begin_unwind"][..],
            &["__rustc::rust_begin_unwind"],
            &["trace", "std::panicking::panic_with_hook"],
            &["std::panicking::panic_with_hook"],
            &["trace", "rust_begin_unwind"],
        ] {
            let mut frames: Vec<Frame> = stack.iter().map(|n| frame(n, false, None)).collect();
            hide_frames_above_panic_entry(&mut frames);
            assert!(frames.iter().any(|f| !f.hidden), "{stack:?} was emptied");
            assert!(frames.iter().all(|f| !f.hidden), "{stack:?} was changed");
        }
        // An empty stack, frames with no names at all, and only SDK frames.
        hide_frames_above_panic_entry(&mut []);
        let mut unnamed: Vec<Frame> = (0..3).map(|_| frame_without_name()).collect();
        hide_frames_above_panic_entry(&mut unnamed);
        assert!(unnamed.iter().all(|f| !f.hidden));
        let sdk = ["bugsee_panic::capture_frames", "bugsee::frames::capture"];
        assert_eq!(visible_after_entry(&sdk), sdk);
        // The entry with a frame below it that is already hidden: nothing is left
        // to show, so the stack is left as it was.
        let mut frames = vec![
            frame("trace", false, None),
            frame("std::panicking::panic_with_hook", false, None),
            frame("core::panicking::panic_fmt", true, None),
        ];
        hide_frames_above_panic_entry(&mut frames);
        assert!(!frames[0].hidden && !frames[1].hidden);
    }

    /// A frame as the handled-error capture builds it.
    fn at(member: &str, source: &str) -> Frame {
        frame(member, false, Some(source).filter(|s| !s.is_empty()))
    }

    const FRAMES_RS: &str = "crates/bugsee/src/frames.rs";
    const API_RS: &str = "crates/bugsee/src/api.rs";
    const ADAPTER_RS: &str = "crates/bugsee-ffi/src/lib.rs";
    const GUARD_RS: &str = "crates/bugsee-panic/src/lib.rs";
    const LIBRARY_RS: &str = "/rustc/0123abcdef/library/std/src/panicking.rs";
    const SDK: [&str; 4] = [FRAMES_RS, API_RS, ADAPTER_RS, GUARD_RS];

    fn visible_after_capture(stack: &[(&str, &str)]) -> Vec<String> {
        let mut frames: Vec<Frame> = stack.iter().map(|(m, s)| at(m, s)).collect();
        hide_frames_above_capture(&mut frames, &SDK);
        frames
            .iter()
            .filter(|f| !f.hidden)
            .map(|f| f.data.member.clone().unwrap())
            .collect()
    }

    #[test]
    fn a_handled_error_stack_is_cut_at_the_sdks_outermost_source_frame() {
        let stack = [
            ("trace", "/c/backtrace-0.3/src/backtrace/libunwind.rs"),
            ("new", "/c/backtrace-0.3/src/capture.rs"),
            ("capture", "/w/crates/bugsee/src/frames.rs"),
            ("capture_error<app::E>", "/w/crates/bugsee/src/api.rs"),
            ("trace", "/w/app/src/main.rs"),
            ("main", "/w/app/src/main.rs"),
        ];
        // The application's own `trace` keeps its frame.
        assert_eq!(visible_after_capture(&stack), ["trace", "main"]);
    }

    #[test]
    fn library_and_shim_frames_between_sdk_frames_are_cut_with_them() {
        let stack = [
            ("capture", "/w/crates/bugsee/src/frames.rs"),
            ("capture_message", "/w/crates/bugsee/src/api.rs"),
            ("{closure#0}", "/w/crates/bugsee-ffi/src/lib.rs"),
            ("do_call", LIBRARY_RS),
            ("___rust_try", ""),
            ("{closure#0}", "/w/crates/bugsee-panic/src/lib.rs"),
            (
                "bugsee_capture_exception",
                "/w/crates/bugsee-ffi/src/lib.rs",
            ),
            ("host_report", ""),
            ("main", "/w/host/main.c"),
        ];
        assert_eq!(visible_after_capture(&stack), ["host_report", "main"]);
    }

    #[test]
    fn sdk_frames_below_the_application_do_not_move_the_cut() {
        // A capture inside a guard; library frames after the last SDK frame stay.
        let stack = [
            ("capture", "/w/crates/bugsee/src/frames.rs"),
            ("capture_error", "/w/crates/bugsee/src/api.rs"),
            ("for_each", LIBRARY_RS),
            ("{closure#0}", "/w/app/src/main.rs"),
            ("{closure#0}", "/w/crates/bugsee-panic/src/lib.rs"),
        ];
        assert_eq!(
            visible_after_capture(&stack),
            ["for_each", "{closure#0}", "{closure#0}"]
        );
        // A frame with no source and an ordinary name is not skipped either.
        let stack = [
            ("capture", "/w/crates/bugsee/src/frames.rs"),
            ("rust_worker", ""),
            ("{closure#0}", "/w/crates/bugsee-panic/src/lib.rs"),
        ];
        assert_eq!(
            visible_after_capture(&stack),
            ["rust_worker", "{closure#0}"]
        );
    }

    #[test]
    fn call_shims_below_the_cut_are_hidden_with_it() {
        let function = "/rustc/0123abcdef/library/core/src/ops/function.rs";
        let boxed =
            r"C:\Users\u\.rustup\toolchains\t\lib\rustlib\src\rust\library\alloc\src\boxed.rs";
        let stack = [
            ("capture", "/w/crates/bugsee/src/frames.rs"),
            ("capture_error", "/w/crates/bugsee/src/api.rs"),
            ("call_once", function),
            ("call", boxed),
            ("callback", "/w/app/src/main.rs"),
            ("call_once", function),
        ];
        assert_eq!(visible_after_capture(&stack), ["callback", "call_once"]);
        // An application's file of the same name is not the library's.
        let stack = [
            ("capture", "/w/crates/bugsee/src/frames.rs"),
            ("apply", "/w/app/src/ops/function.rs"),
        ];
        assert_eq!(visible_after_capture(&stack), ["apply"]);
    }

    #[test]
    fn a_qualified_shim_that_names_the_applications_closure_is_kept() {
        // Full debuginfo, the closure's own frame optimized away.
        let function = "/rustc/0123abcdef/library/core/src/ops/function.rs";
        for shim in [
            "<app::main::{closure#0} as core::ops::function::FnOnce<()>>::call_once",
            "core::ops::function::FnOnce::call_once<app::main::closure$0,tuple$<> >",
        ] {
            let stack = [
                ("capture", "/w/crates/bugsee/src/frames.rs"),
                ("capture_error", "/w/crates/bugsee/src/api.rs"),
                (shim, function),
                ("app::run_job", "/w/app/src/main.rs"),
            ];
            assert_eq!(visible_after_capture(&stack), [shim, "app::run_job"]);
        }
    }

    #[test]
    fn an_unqualified_shim_that_names_the_applications_closure_is_kept() {
        // Line tables only, the closure's own frame optimized away.
        let function = "/rustc/0123abcdef/library/core/src/ops/function.rs";
        for shim in [
            "call_once<app::main::{closure_env#0}, ()>",
            "call_once<app::main::closure_env$0,tuple$<> >",
        ] {
            let stack = [
                ("capture", "/w/crates/bugsee/src/frames.rs"),
                ("capture_error", "/w/crates/bugsee/src/api.rs"),
                (shim, function),
                ("run_job", "/w/app/src/main.rs"),
            ];
            assert_eq!(visible_after_capture(&stack), [shim, "run_job"]);
        }
        // A capture function passed as a callback names the application's types
        // only, and a standard library closure is not the application's.
        for shim in [
            "call_mut<fn(&app::Failed), (&app::Failed)>",
            "call_once<std::rt::lang_start::{closure_env#0}<()>, ()>",
        ] {
            let stack = [
                ("capture", "/w/crates/bugsee/src/frames.rs"),
                (shim, function),
                ("run_job", "/w/app/src/main.rs"),
            ];
            assert_eq!(visible_after_capture(&stack), ["run_job"], "{shim}");
        }
    }

    #[test]
    fn a_handled_error_stack_keeps_a_visible_frame() {
        // Nothing below the SDK's frames: the outermost of them stays.
        let stack = [
            ("trace", "/c/backtrace.rs"),
            ("capture", "/w/crates/bugsee/src/frames.rs"),
            (
                "bugsee_capture_exception",
                "/w/crates/bugsee-ffi/src/lib.rs",
            ),
        ];
        assert_eq!(visible_after_capture(&stack), ["bugsee_capture_exception"]);
        // One SDK frame only, no SDK frame, no source at all.
        for stack in [
            &[("capture", "/w/crates/bugsee/src/frames.rs")][..],
            &[
                ("capture_error", "/w/crates/bugsee/src/api.rs"),
                ("main", ""),
            ],
            &[("trace", ""), ("main", "")],
        ] {
            assert_eq!(visible_after_capture(stack).len(), stack.len(), "{stack:?}");
        }
        hide_frames_above_capture(&mut [], &SDK);
        let mut frames = vec![at("a", "/w/crates/bugsee/src/frames.rs"), at("b", "")];
        hide_frames_above_capture(&mut frames, &[]);
        assert!(frames.iter().all(|f| !f.hidden));
    }

    #[test]
    fn a_source_file_is_matched_on_whole_path_components() {
        assert!(is_source_file("/w/crates/bugsee/src/api.rs", API_RS));
        assert!(is_source_file(API_RS, API_RS));
        assert!(is_source_file(
            r"C:\w\crates\bugsee\src\api.rs",
            r"crates\bugsee\src\api.rs"
        ));
        assert!(!is_source_file("/w/crates/mybugsee/src/api.rs", API_RS));
        assert!(!is_source_file("/w/crates/bugsee/src/myapi.rs", API_RS));
        assert!(!is_source_file("/w/app/src/api.rs", API_RS));
        // Only one of the two remapped: the package directory still agrees.
        assert!(is_source_file(
            "/w/crates/bugsee/src/api.rs",
            "/x/bugsee/src/api.rs"
        ));
        assert!(is_source_file(
            "/x/bugsee-0.1.0/src/api.rs",
            "/r/bugsee-0.1.0/src/api.rs"
        ));
        assert_eq!(
            is_source_file("C:/W/Crates/Bugsee/src/API.rs", API_RS),
            cfg!(windows)
        );
    }

    fn frame_without_name() -> Frame {
        Frame {
            trace: String::new(),
            hidden: false,
            data: FrameData {
                source: None,
                member_class: None,
                member: None,
                line: 0,
            },
        }
    }

    #[test]
    fn no_short_stack_panics_or_loses_its_last_visible_frame() {
        // Every stack of up to four frames over names that matter to the code
        // (the entries, the frame that confirms one, SDK and application frames,
        // odd strings, no name at all).
        let pool: [Option<&str>; 11] = [
            None,
            Some(""),
            Some("trace"),
            Some("__rustc::rust_begin_unwind"),
            Some("rust_begin_unwind"),
            Some("std::panicking::panic_with_hook"),
            Some("core::panicking::panic_fmt"),
            Some("bugsee_panic::capture_frames"),
            Some("app::pay"),
            Some("\u{1F980}[0123]::\u{e9}<\u{1F980}"),
            Some("std[d28d9deb04fda6f8]::panicking::panic_with_hook<"),
        ];
        let make = |picks: &[usize]| -> Vec<Frame> {
            picks
                .iter()
                .map(|&p| match pool[p] {
                    Some(n) => frame(n, false, None),
                    None => frame_without_name(),
                })
                .collect()
        };
        let mut picks: Vec<usize> = Vec::new();
        let mut checked = 0;
        // Odometer over lengths 0..=4.
        for len in 0..=4usize {
            picks.clear();
            picks.resize(len, 0);
            loop {
                let mut frames = make(&picks);
                let had_visible = frames.iter().any(|f| !f.hidden);
                hide_frames_above_panic_entry(&mut frames);
                assert_eq!(frames.iter().any(|f| !f.hidden), had_visible, "{picks:?}");
                checked += 1;
                let mut k = len;
                while k > 0 && picks[k - 1] == pool.len() - 1 {
                    picks[k - 1] = 0;
                    k -= 1;
                }
                if k == 0 {
                    break;
                }
                picks[k - 1] += 1;
            }
        }
        assert!(checked > 10_000);
    }

    #[test]
    fn a_stack_with_no_panic_entry_is_unchanged() {
        let stack = ["app::pay", "app::main"];
        assert_eq!(visible_after_entry(&stack), ["app::pay", "app::main"]);
        assert!(visible_after_entry(&[]).is_empty());
    }

    #[test]
    fn an_unqualified_library_frame_with_generic_arguments_is_the_librarys() {
        // Line tables only: `unwrap<u32, core::num::error::ParseIntError>` names its
        // function without a path; its arguments are not a path.
        let lib = "/rustc/0123abcdef0123abcdef0123abcdef0123abcdef/library/core/src/result.rs";
        let mut frames = vec![
            frame("core::result::unwrap_failed", false, Some(lib)),
            frame(
                "unwrap<u32, core::num::error::ParseIntError>",
                false,
                Some(lib),
            ),
            frame("parse_amount", false, Some("/work/app/src/main.rs")),
            frame("main", false, Some("/work/app/src/main.rs")),
        ];
        hide_panic_origin_frames(&mut frames);
        assert_eq!(
            frames
                .iter()
                .filter(|f| !f.hidden)
                .map(|f| f.trace.as_str())
                .collect::<Vec<_>>(),
            ["parse_amount", "main"]
        );
    }

    #[test]
    fn call_shims_of_application_code_are_kept() {
        let top = ["__rustc::rust_begin_unwind", "core::panicking::panic_fmt"];
        for shim in [
            "<fn() {app::worker} as core::ops::function::FnOnce<()>>::call_once",
            "<fn(&str) -> u32 {app::parse_one} as core::ops::function::FnMut<(&str,)>>::call_mut",
            "<app::main::{closure#0} as core::ops::function::FnOnce<()>>::call_once",
            "core::ops::function::FnOnce::call_once<app::main::closure$0,tuple$<> >",
            "core::ops::function::FnMut::call_mut<ref_mut$<app::parse::closure$0>,tuple$<ref$<str$> > >",
        ] {
            let mut stack = top.to_vec();
            stack.extend(["core::option::unwrap_failed", "<core::option::Option<u32>>::unwrap", shim, "app::run"]);
            assert_eq!(visible_after(&stack), [shim, "app::run"], "{shim}");
        }
    }

    #[test]
    fn a_failing_call_made_by_the_sdk_is_left_as_it_is() {
        let stack = [
            "core::panicking::panic_fmt",
            "core::option::unwrap_failed",
            "<core::option::Option<u32>>::unwrap",
            "bugsee_core::capture::emit",
            "app::main",
        ];
        assert_eq!(
            visible_after(&stack),
            [
                "core::option::unwrap_failed",
                "<core::option::Option<u32>>::unwrap",
                "app::main"
            ]
        );
    }

    #[test]
    fn an_unqualified_name_from_a_toolchain_source_is_the_librarys() {
        for src in [
            "/rustc/0123abcdef0123abcdef0123abcdef0123abcdef/library/core/src/option.rs",
            "C:\\rustc\\0123abcdef0123abcdef0123abcdef0123abcdef\\library\\alloc\\src\\vec\\mod.rs",
        ] {
            let mut frames = vec![
                frame("unwrap", false, Some(src)),
                frame("remove", false, Some(src)),
                frame("pay", false, Some("/work/app/src/pay.rs")),
            ];
            hide_panic_origin_frames(&mut frames);
            // A short name from the toolchain's own file is the library's: the
            // two helpers go, the application's `pay` stays.
            assert_eq!(frames.iter().filter(|f| !f.hidden).count(), 1, "{src}");
        }
    }

    #[test]
    fn a_stack_is_never_emptied() {
        // Nothing but the standard library: leave it as it is.
        let stack = [
            "core::panicking::panic_fmt",
            "core::option::unwrap_failed",
            "<core::option::Option<u32>>::unwrap",
            "std::io::stdio::_print",
        ];
        assert_eq!(visible_after(&stack).len(), 3);
        // A foreign frame (libc, an FFI host) before any application frame.
        let stack = [
            "core::panicking::panic_fmt",
            "core::result::unwrap_failed",
            "<core::result::Result<u32, E>>::unwrap",
            "_pthread_start",
            "app::main",
        ];
        assert_eq!(visible_after(&stack).len(), 4);
        // No frames at all, and only hidden ones.
        assert!(visible_after(&[]).is_empty());
        assert!(visible_after(&["core::panicking::panic_fmt"]).is_empty());
    }

    #[test]
    fn an_unqualified_application_frame_with_a_rust_source_counts() {
        // A `line-tables-only` build names no module path.
        let mut frames = vec![
            frame(
                "core::option::unwrap_failed",
                false,
                Some("/rustc/x/library/core/src/option.rs"),
            ),
            frame(
                "<core::option::Option<u32>>::unwrap",
                false,
                Some("/rustc/x/library/core/src/option.rs"),
            ),
            frame("pay", false, Some("/work/app/src/pay.rs")),
        ];
        hide_panic_origin_frames(&mut frames);
        assert_eq!(frames.iter().filter(|f| !f.hidden).count(), 1);
    }

    #[test]
    fn our_crates_match_the_workspace() {
        let Some(members) = workspace_package_names() else {
            return;
        };
        let mut want: Vec<String> = members.iter().map(|n| n.replace('-', "_")).collect();
        want.sort();
        let mut have: Vec<String> = OUR_CRATES.iter().map(|s| s.to_string()).collect();
        have.sort();
        assert_eq!(
            have, want,
            "OUR_CRATES must list exactly the workspace's crates"
        );
    }
}
