//
//  values.rs
//  bugsee-desktop-sample
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! Parsing of what the user types into the forms. Kept free of UI types so it can
//! be unit tested.

use serde_json::{Map, Value};

/// Interpret attribute / parameter text the way a developer expects: valid JSON
/// scalars (`42`, `true`, `1.5`, `"quoted"`, `null`) and structured JSON keep their
/// type, anything else is a plain string.
pub fn parse_value(text: &str) -> Value {
    serde_json::from_str(text.trim()).unwrap_or_else(|_| Value::String(text.to_string()))
}

/// Parse `key=value` pairs, one per line (or separated by `;`), into a JSON
/// object. Blank lines and lines without `=` are skipped. A value cannot contain
/// `;` or a newline, because those end the pair.
pub fn parse_params(text: &str) -> Map<String, Value> {
    text.split(['\n', ';'])
        .filter_map(|part| {
            let (key, value) = part.split_once('=')?;
            let key = key.trim();
            (!key.is_empty()).then(|| (key.to_string(), parse_value(value.trim())))
        })
        .collect()
}

/// Split a comma-separated list, trimming blanks away.
pub fn parse_list(text: &str) -> Vec<String> {
    text.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn scalars_keep_their_type() {
        assert_eq!(parse_value("42"), json!(42));
        assert_eq!(parse_value(" 1.5 "), json!(1.5));
        assert_eq!(parse_value("true"), json!(true));
        assert_eq!(parse_value("null"), Value::Null);
        assert_eq!(parse_value("\"7\""), json!("7"));
    }

    #[test]
    fn anything_else_is_a_string_untouched() {
        assert_eq!(parse_value("hello world"), json!("hello world"));
        assert_eq!(parse_value("  padded "), json!("  padded "));
        assert_eq!(parse_value(""), json!(""));
    }

    #[test]
    fn structured_json_is_accepted() {
        assert_eq!(parse_value("{\"a\": [1, 2]}"), json!({"a": [1, 2]}));
    }

    #[test]
    fn params_split_on_lines_and_semicolons() {
        let params = parse_params("screen=home\ncount = 3 ; ok=true;novalue;=x\n\n");
        assert_eq!(params.len(), 3);
        assert_eq!(params["screen"], json!("home"));
        assert_eq!(params["count"], json!(3));
        assert_eq!(params["ok"], json!(true));
    }

    #[test]
    fn param_values_are_trimmed() {
        assert_eq!(parse_params("screen = home ")["screen"], json!("home"));
    }

    #[test]
    fn a_value_may_contain_equals() {
        let params = parse_params("q=a=b");
        assert_eq!(params["q"], json!("a=b"));
    }

    #[test]
    fn lists_trim_and_drop_blanks() {
        assert_eq!(parse_list(" a, b ,,c "), ["a", "b", "c"]);
        assert!(parse_list("  ").is_empty());
    }
}
