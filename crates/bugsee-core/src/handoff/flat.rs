//
//  flat.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! The strict reader of the older flat document,
//! `{name, reason, causes[{name, reason}], frames[{function, module, file,
//! line, in_app}]}`: a wrongly typed field refuses the document.

use serde_json::{Map, Value};

use crate::errors::Cause;
use crate::model::crash::{Frame, FrameData};

/// Frames kept from a host error (the innermost are kept).
pub const MAX_FRAMES: usize = 512;
/// Cause-chain links kept from a host error.
pub const MAX_CAUSES: usize = 32;

/// An optional string field: `None` when absent or null, an error when mistyped.
fn str_field(obj: &Map<String, Value>, key: &str) -> Result<Option<String>, String> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("`{key}` must be a string")),
    }
}

/// Map one host frame object to a core `Frame`.
fn parse_frame(value: &Value, index: usize) -> Result<Frame, String> {
    let ctx = |e: String| format!("frames[{index}]: {e}");
    let obj = value
        .as_object()
        .ok_or_else(|| format!("frames[{index}] must be an object"))?;
    let function = str_field(obj, "function")
        .map_err(ctx)?
        .ok_or_else(|| format!("frames[{index}] needs a `function`"))?;
    let module = str_field(obj, "module").map_err(ctx)?;
    let file = str_field(obj, "file").map_err(ctx)?;
    let line = match obj.get("line") {
        None | Some(Value::Null) => -1,
        Some(v) => v
            .as_i64()
            .ok_or_else(|| format!("frames[{index}]: `line` must be an integer"))?,
    };
    // The model reserves -1 (unknown) and -2 (native); anything lower is unknown.
    let line = if line < -2 { -1 } else { line };
    let in_app = match obj.get("in_app") {
        None | Some(Value::Null) => true,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(format!("frames[{index}]: `in_app` must be a boolean")),
    };
    let qualified = match &module {
        Some(m) if !m.is_empty() => format!("{m}::{function}"),
        _ => function.clone(),
    };
    let trace = match (&file, line) {
        (Some(f), l) if l >= 0 => format!("{qualified} ({f}:{l})"),
        (Some(f), _) => format!("{qualified} ({f})"),
        (None, _) => qualified,
    };
    Ok(Frame {
        trace,
        // Frames the host marks as not application code are hidden, so grouping
        // and the displayed crash site use the first in-app frame.
        hidden: !in_app,
        data: FrameData {
            source: file,
            member_class: module,
            member: Some(function),
            line,
        },
    })
}

/// A parsed document.
pub struct HostError {
    pub name: String,
    pub reason: String,
    pub causes: Vec<Cause>,
    pub frames: Vec<Frame>,
}

/// Parse and validate a flat document.
pub fn parse(json: &str) -> Result<HostError, String> {
    let value: Value = serde_json::from_str(json).map_err(|e| format!("not valid JSON: {e}"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| "the document must be a JSON object".to_string())?;
    match obj.get("handled") {
        None | Some(Value::Null) | Some(Value::Bool(true)) => {}
        Some(Value::Bool(false)) => return Err(
            "`handled: false` (an unhandled exception) is not supported by this entry point yet"
                .to_string(),
        ),
        Some(_) => return Err("`handled` must be a boolean".to_string()),
    }
    let name = str_field(obj, "name")?.unwrap_or_else(|| "Exception".to_string());
    let reason = str_field(obj, "reason")?.unwrap_or_default();

    let mut causes = Vec::new();
    match obj.get("causes") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            for (i, item) in items.iter().enumerate() {
                let c = item
                    .as_object()
                    .ok_or_else(|| format!("causes[{i}] must be an object"))?;
                let ctx = |e: String| format!("causes[{i}]: {e}");
                let name = str_field(c, "name")
                    .map_err(ctx)?
                    .unwrap_or_else(|| "Error".to_string());
                let reason = str_field(c, "reason").map_err(ctx)?.unwrap_or_default();
                if causes.len() < MAX_CAUSES {
                    causes.push(Cause { name, reason });
                }
            }
        }
        Some(_) => return Err("`causes` must be an array".to_string()),
    }

    let mut frames = Vec::new();
    match obj.get("frames") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            for (i, item) in items.iter().enumerate() {
                let frame = parse_frame(item, i)?;
                if frames.len() < MAX_FRAMES {
                    frames.push(frame);
                }
            }
        }
        Some(_) => return Err("`frames` must be an array".to_string()),
    }
    Ok(HostError {
        name,
        reason,
        causes,
        frames,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_error_maps_frames_and_causes() {
        let e = parse(
            r#"{"name":"RuntimeError","reason":"boom",
                "causes":[{"name":"IOError","reason":"disk full"},{}],
                "frames":[
                  {"function":"run","module":"App.Job","file":"job.php","line":42},
                  {"function":"vendor_call","in_app":false},
                  {"function":"main","file":"main.php"}]}"#,
        )
        .unwrap();
        assert_eq!(e.name, "RuntimeError");
        assert_eq!(e.causes.len(), 2);
        assert_eq!(e.causes[1].name, "Error");
        assert_eq!(e.frames.len(), 3);
        assert_eq!(e.frames[0].trace, "App.Job::run (job.php:42)");
        assert!(!e.frames[0].hidden);
        assert_eq!(e.frames[0].data.line, 42);
        assert_eq!(e.frames[0].data.member_class.as_deref(), Some("App.Job"));
        assert!(e.frames[1].hidden);
        assert_eq!(e.frames[1].trace, "vendor_call");
        assert_eq!(e.frames[1].data.line, -1);
        assert_eq!(e.frames[2].trace, "main (main.php)");
    }

    #[test]
    fn host_error_caps_frames_and_causes() {
        let frames: Vec<String> = (0..600)
            .map(|i| format!(r#"{{"function":"f{i}"}}"#))
            .collect();
        let causes: Vec<&str> = (0..40).map(|_| "{}").collect();
        let json = format!(
            r#"{{"frames":[{}],"causes":[{}]}}"#,
            frames.join(","),
            causes.join(",")
        );
        let e = parse(&json).unwrap();
        assert_eq!(e.frames.len(), MAX_FRAMES);
        assert_eq!(e.causes.len(), MAX_CAUSES);
        assert_eq!(e.frames[0].data.member.as_deref(), Some("f0"));
    }
}
