//
//  json.rs
//  bugsee-core
//
//  Copyright © 2026 Bugsee. All rights reserved.
//

//! A pull reader of JSON over bytes, for documents a host hands over.
//!
//! [`is_object`] checks the whole grammar without recursion; [`Cursor`] then
//! walks a document that passed it and copies out only what is asked for, up to
//! the limits asked for. Unlike a tree parser it has no nesting limit, builds
//! nothing for what it skips, and repairs what is not Unicode: an ill-formed
//! byte sequence, a lone surrogate escape and a NUL in a string become U+FFFD.

/// A limit on the text copied out of one string. Text is cut between code points.
#[derive(Clone, Copy, Debug)]
pub(super) enum Cap {
    Chars(usize),
    Bytes(usize),
}

/// A bounded string under construction.
struct Text {
    out: String,
    left: usize,
    cap: Cap,
    cut: bool,
}

impl Text {
    fn new(cap: Cap) -> Self {
        let left = match cap {
            Cap::Chars(n) | Cap::Bytes(n) => n,
        };
        Text {
            out: String::new(),
            left,
            cap,
            cut: false,
        }
    }

    fn push(&mut self, c: char) {
        let c = if c == '\0' { '\u{fffd}' } else { c };
        let cost = match self.cap {
            Cap::Chars(_) => 1,
            Cap::Bytes(_) => c.len_utf8(),
        };
        if self.cut || cost > self.left {
            self.cut = true;
        } else {
            self.left -= cost;
            self.out.push(c);
        }
    }

    /// Bytes that should be UTF-8, converted by the lossy rule.
    fn push_bytes(&mut self, bytes: &[u8]) {
        for chunk in bytes.utf8_chunks() {
            if self.cut {
                return;
            }
            chunk.valid().chars().for_each(|c| self.push(c));
            if !chunk.invalid().is_empty() {
                self.push('\u{fffd}');
            }
        }
    }
}

/// Text that is not JSON (a fallback), converted and capped. With `cut_short`
/// the input is the head of something longer, and a code point it ends inside is
/// dropped rather than replaced. The flag says the cap cut it.
pub(super) fn lossy_text(mut bytes: &[u8], cap: Cap, cut_short: bool) -> (String, bool) {
    if cut_short {
        bytes = without_partial_tail(bytes);
    }
    let mut text = Text::new(cap);
    text.push_bytes(bytes);
    (text.out, text.cut)
}

fn without_partial_tail(bytes: &[u8]) -> &[u8] {
    let start = bytes.len().saturating_sub(3);
    for at in (start..bytes.len()).rev() {
        let width = match bytes[at] {
            0x80..=0xbf => continue,
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => return bytes,
        };
        return if width > bytes.len() - at {
            &bytes[..at]
        } else {
            bytes
        };
    }
    bytes
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Object,
    Array,
    String,
    Number,
    Bool,
    Null,
}

/// A position in a document. Every method consumes what it names, stays in
/// bounds and returns on any input, but gives meaningful results only for one
/// that passed [`is_object`].
#[derive(Clone)]
pub(super) struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Cursor { bytes, at: 0 }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.at += 1;
        Some(b)
    }

    fn eat(&mut self, b: u8) -> bool {
        let found = self.peek() == Some(b);
        if found {
            self.at += 1;
        }
        found
    }

    fn space(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.at += 1;
        }
    }

    /// The kind of the value that starts here.
    pub fn kind(&mut self) -> Kind {
        self.space();
        match self.peek() {
            Some(b'{') => Kind::Object,
            Some(b'[') => Kind::Array,
            Some(b'"') => Kind::String,
            Some(b't' | b'f') => Kind::Bool,
            Some(b'n') | None => Kind::Null,
            Some(_) => Kind::Number,
        }
    }

    /// Walk the object that starts here. `member` must consume the value.
    /// A key too long to be one the SDK knows arrives empty.
    pub fn object(&mut self, mut member: impl FnMut(&mut Self, &str)) {
        self.members(Cap::Bytes(64), |c, key, cut| {
            member(c, if cut { "" } else { key })
        });
    }

    /// [`Cursor::object`] with keys up to `cap`; the flag says one was cut.
    pub fn members(&mut self, cap: Cap, mut member: impl FnMut(&mut Self, &str, bool)) {
        self.space();
        if !self.eat(b'{') {
            return self.skip();
        }
        loop {
            self.space();
            if self.eat(b'}') || self.peek().is_none() {
                return;
            }
            let start = self.at;
            let (key, cut) = self.string(cap);
            self.space();
            self.eat(b':');
            self.space();
            member(self, &key, cut);
            self.space();
            self.eat(b',');
            // Only what is not JSON leaves the position where it was.
            if self.at == start {
                return;
            }
        }
    }

    /// Walk the array that starts here. `element` must consume the value.
    pub fn array(&mut self, mut element: impl FnMut(&mut Self)) {
        self.space();
        if !self.eat(b'[') {
            return self.skip();
        }
        loop {
            self.space();
            if self.eat(b']') || self.peek().is_none() {
                return;
            }
            let start = self.at;
            element(self);
            self.space();
            self.eat(b',');
            if self.at == start {
                return;
            }
        }
    }

    /// Decode the string that starts here. The flag says `cap` cut it.
    pub fn string(&mut self, cap: Cap) -> (String, bool) {
        self.space();
        let mut text = Text::new(cap);
        if !self.eat(b'"') {
            self.skip();
            return (text.out, false);
        }
        loop {
            let run = self.at;
            while !matches!(self.peek(), Some(b'"' | b'\\') | None) {
                self.at += 1;
            }
            text.push_bytes(&self.bytes[run..self.at]);
            if self.bump() != Some(b'\\') {
                break;
            }
            match self.bump() {
                Some(b'b') => text.push('\u{8}'),
                Some(b'f') => text.push('\u{c}'),
                Some(b'n') => text.push('\n'),
                Some(b'r') => text.push('\r'),
                Some(b't') => text.push('\t'),
                Some(b'u') => {
                    let c = self.code_point();
                    text.push(c);
                }
                Some(b) => text.push(char::from(b)),
                None => break,
            }
        }
        (text.out, text.cut)
    }

    fn hex4(&mut self) -> Option<u32> {
        let digits = self.bytes.get(self.at..self.at + 4)?;
        let mut value = 0;
        for d in digits {
            value = value * 16 + char::from(*d).to_digit(16)?;
        }
        self.at += 4;
        Some(value)
    }

    /// The character a `\u` escape names, its pair included.
    fn code_point(&mut self) -> char {
        let Some(first) = self.hex4() else {
            return '\u{fffd}';
        };
        if !(0xd800..0xdc00).contains(&first) {
            return char::from_u32(first).unwrap_or('\u{fffd}');
        }
        let after = self.at;
        if self.eat(b'\\') && self.eat(b'u') {
            if let Some(low @ 0xdc00..=0xdfff) = self.hex4() {
                let c = 0x1_0000 + ((first - 0xd800) << 10) + (low - 0xdc00);
                return char::from_u32(c).unwrap_or('\u{fffd}');
            }
        }
        // A lone high surrogate: what follows is read on its own.
        self.at = after;
        '\u{fffd}'
    }

    /// The raw bytes of the value that starts here.
    pub fn raw(&mut self) -> &'a [u8] {
        self.space();
        let start = self.at;
        self.skip();
        &self.bytes[start..self.at]
    }

    fn skip_string(&mut self) {
        self.eat(b'"');
        while let Some(b) = self.bump() {
            match b {
                b'"' => return,
                b'\\' => {
                    self.bump();
                }
                _ => {}
            }
        }
    }

    /// Pass over the value that starts here, however deep it is.
    pub fn skip(&mut self) {
        self.space();
        let mut depth = 0usize;
        loop {
            match self.peek() {
                Some(b'"') => self.skip_string(),
                Some(b'{' | b'[') => {
                    depth += 1;
                    self.at += 1;
                    continue;
                }
                Some(b'}' | b']') if depth > 0 => {
                    depth -= 1;
                    self.at += 1;
                }
                // A number or a literal.
                Some(_) if depth == 0 => {
                    while !matches!(
                        self.peek(),
                        Some(b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n') | None
                    ) {
                        self.at += 1;
                    }
                }
                Some(_) => {
                    self.at += 1;
                    continue;
                }
                None => return,
            }
            if depth == 0 {
                return;
            }
        }
    }

    // The grammar check.

    fn check_string(&mut self) -> bool {
        if !self.eat(b'"') {
            return false;
        }
        loop {
            match self.bump() {
                Some(b'"') => return true,
                Some(b'\\') => match self.bump() {
                    Some(b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't') => {}
                    Some(b'u') => {
                        if self.hex4().is_none() {
                            return false;
                        }
                    }
                    _ => return false,
                },
                Some(0..=0x1f) | None => return false,
                Some(_) => {}
            }
        }
    }

    fn digits(&mut self) -> bool {
        let start = self.at;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.at += 1;
        }
        self.at > start
    }

    fn check_scalar(&mut self) -> bool {
        match self.peek() {
            Some(b'"') => self.check_string(),
            Some(b't') => self.check_word(b"true"),
            Some(b'f') => self.check_word(b"false"),
            Some(b'n') => self.check_word(b"null"),
            _ => {
                self.eat(b'-');
                if !self.eat(b'0') && !self.digits() {
                    return false;
                }
                if self.eat(b'.') && !self.digits() {
                    return false;
                }
                if self.eat(b'e') || self.eat(b'E') {
                    let _ = self.eat(b'+') || self.eat(b'-');
                    return self.digits();
                }
                true
            }
        }
    }

    fn check_word(&mut self, word: &[u8]) -> bool {
        let found = self.bytes[self.at..].starts_with(word);
        if found {
            self.at += word.len();
        }
        found
    }

    fn check_key(&mut self) -> bool {
        self.space();
        if !self.check_string() {
            return false;
        }
        self.space();
        self.eat(b':')
    }
}

/// Whether `bytes` are one JSON object and nothing but white space around it.
/// Bytes that are not UTF-8 are accepted inside strings only.
pub(super) fn is_object(bytes: &[u8]) -> bool {
    let mut c = Cursor::new(bytes);
    c.space();
    if c.peek() != Some(b'{') {
        return false;
    }
    // The closing byte of every container that is open.
    let mut open = Vec::new();
    loop {
        // A value.
        c.space();
        if c.eat(b'{') {
            c.space();
            if !c.eat(b'}') {
                open.push(b'}');
                if !c.check_key() {
                    return false;
                }
                continue;
            }
        } else if c.eat(b'[') {
            c.space();
            if !c.eat(b']') {
                open.push(b']');
                continue;
            }
        } else if !c.check_scalar() {
            return false;
        }
        // What follows a value.
        loop {
            c.space();
            let Some(&close) = open.last() else {
                return c.at == bytes.len();
            };
            if c.eat(b',') {
                if close == b'}' && !c.check_key() {
                    return false;
                }
                break;
            }
            if !c.eat(close) {
                return false;
            }
            open.pop();
        }
    }
}
