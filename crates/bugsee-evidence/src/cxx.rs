//! The names of C++ exception types as the MSVC runtime spells them.
//!
//! The crash handler records the type name verbatim (a `TypeDescriptor`'s
//! decorated name, `.?AVruntime_error@std@@`); turning it into the name a person
//! reads is class N work, done at recovery.

/// The readable form of a decorated MSVC type name, as found in an exception's
/// `TypeDescriptor`.
///
/// Handles what is thrown in practice: classes and structs in any namespaces
/// (`.?AVruntime_error@std@@` is `std::runtime_error`) and the fundamental types,
/// C strings and `std::string` (`.H` is `int`, `.PEBD` is `const char *`). A name this does not
/// understand (a template instance, an anonymous namespace, a type it has no entry
/// for) is returned unchanged: the raw name is honest and a reader can still
/// demangle it, where a half-parsed one would be wrong.
pub fn msvc_type_name(raw: &str) -> String {
    let raw = raw.trim();
    if let Some(known) = known_name(raw) {
        return known.to_string();
    }
    if let Some(rest) = ["V", "U"]
        .iter()
        .find_map(|c| raw.strip_prefix(".?A").and_then(|r| r.strip_prefix(c)))
    {
        if let Some(path) = rest.strip_suffix("@@") {
            let parts: Vec<&str> = path.split('@').collect();
            if parts.iter().all(|p| is_identifier(p)) {
                return parts.iter().rev().copied().collect::<Vec<_>>().join("::");
            }
        }
    }
    raw.to_string()
}

/// The names with an entry of their own.
fn known_name(raw: &str) -> Option<&'static str> {
    Some(match raw {
        ".?AV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@" => "std::string",
        ".?AV?$basic_string@_WU?$char_traits@_W@std@@V?$allocator@_W@2@@std@@" => "std::wstring",
        ".H" => "int",
        ".I" => "unsigned int",
        ".J" => "long",
        ".K" => "unsigned long",
        ".F" => "short",
        ".G" => "unsigned short",
        ".D" => "char",
        ".E" => "unsigned char",
        ".C" => "signed char",
        ".M" => "float",
        ".N" => "double",
        "._N" => "bool",
        "._J" => "__int64",
        "._K" => "unsigned __int64",
        "._W" => "wchar_t",
        ".PEBD" | ".PBD" => "const char *",
        ".PEAD" | ".PAD" => "char *",
        ".PEB_W" | ".PB_W" => "const wchar_t *",
        ".PEA_W" | ".PA_W" => "wchar_t *",
        _ => return None,
    })
}

fn is_identifier(s: &str) -> bool {
    // A leading digit is a back-reference in the decorated form, not a name.
    s.bytes().next().is_some_and(|b| !b.is_ascii_digit())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes_and_structs_in_namespaces() {
        for (raw, want) in [
            (".?AVruntime_error@std@@", "std::runtime_error"),
            (".?AVbad_alloc@std@@", "std::bad_alloc"),
            (".?AVMyError@@", "MyError"),
            (".?AUPlain@app@@", "app::Plain"),
            (".?AVInner@Outer@app@@", "app::Outer::Inner"),
        ] {
            assert_eq!(msvc_type_name(raw), want, "{raw}");
        }
    }

    #[test]
    fn fundamentals_and_c_strings() {
        assert_eq!(msvc_type_name(".H"), "int");
        assert_eq!(msvc_type_name("._N"), "bool");
        assert_eq!(msvc_type_name(".PEBD"), "const char *");
        assert_eq!(msvc_type_name(".PBD"), "const char *");
        assert_eq!(
            msvc_type_name(".?AV?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@"),
            "std::string"
        );
    }

    #[test]
    fn what_it_does_not_understand_stays_as_recorded() {
        for raw in [
            ".?AV?$vector@H@std@@",
            ".?AV<lambda_1>@@",
            ".?AV?A0x1234@@",
            ".?AVNoTerminator",
            ".?AV@@",
            ".?AVa@@b@@",
            ".?AVX@a@0b@@",
            ".PEAUs@@",
            "garbage",
            "",
        ] {
            assert_eq!(msvc_type_name(raw), raw, "{raw}");
        }
    }
}
