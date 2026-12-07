//! ANSI SGR parsing for console output.
//!
//! Besides real ESC (`\x1b[`) sequences, the literal text forms the Python app
//! printed raw (`\033[`, `\x1b[`, `\e[`, `\u001b[`) are recognised. Sequences
//! split across chunks are held back by [`AnsiParser`] until complete.
//! Non-SGR CSI sequences (cursor movement, erase, ...) are dropped.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnsiColor {
    Black,
    Red,
    Green,
    Yellow,
    Blue,
    Magenta,
    Cyan,
    White,
    BrightBlack,
    BrightRed,
    BrightGreen,
    BrightYellow,
    BrightBlue,
    BrightMagenta,
    BrightCyan,
    BrightWhite,
}

impl AnsiColor {
    const ALL: [AnsiColor; 16] = [
        Self::Black,
        Self::Red,
        Self::Green,
        Self::Yellow,
        Self::Blue,
        Self::Magenta,
        Self::Cyan,
        Self::White,
        Self::BrightBlack,
        Self::BrightRed,
        Self::BrightGreen,
        Self::BrightYellow,
        Self::BrightBlue,
        Self::BrightMagenta,
        Self::BrightCyan,
        Self::BrightWhite,
    ];

    /// Standard 16-color palette index (0-15).
    pub fn from_index(i: u16) -> Option<Self> {
        Self::ALL.get(usize::from(i)).copied()
    }
}

/// A run of text sharing one style.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Span {
    pub text: String,
    pub fg: Option<AnsiColor>,
    pub bold: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Style {
    fg: Option<AnsiColor>,
    bold: bool,
}

/// Escape introducers, each followed by `[`.
const INTROS: [&str; 7] = [
    "\x1b", "\\033", "\\x1b", "\\x1B", "\\e", "\\u001b", "\\u001B",
];
/// Longest CSI body (params + final byte) accepted before the sequence is deemed garbage.
const MAX_CSI_LEN: usize = 64;

enum Intro {
    /// Complete introducer including the `[`; payload is its byte length.
    Csi(usize),
    /// Input ends mid-introducer; wait for more.
    Partial,
    /// Raw ESC `]`: an OSC (title, hyperlink, ...) string, dropped up to its terminator.
    Osc,
    /// Raw ESC not followed by `[` or `]`: drop just the ESC.
    StrayEsc,
    NotAnEscape,
}

/// Appends `s` without C0 control characters (and DEL) other than `\n` and `\t`;
/// `\r`, backspace, BEL and friends would otherwise corrupt a plain text view.
fn push_clean(out: &mut String, s: &str) {
    out.extend(
        s.chars()
            .filter(|&c| !(c.is_ascii_control() && c != '\n' && c != '\t')),
    );
}

fn match_intro(s: &str) -> Intro {
    for intro in INTROS {
        if let Some(rest) = s.strip_prefix(intro) {
            if rest.is_empty() {
                return Intro::Partial;
            }
            if rest.starts_with('[') {
                return Intro::Csi(intro.len() + 1);
            }
            if intro == "\x1b" {
                return if rest.starts_with(']') {
                    Intro::Osc
                } else {
                    Intro::StrayEsc
                };
            }
        } else if intro.starts_with(s) {
            return Intro::Partial;
        }
    }
    Intro::NotAnEscape
}

enum Csi<'a> {
    Done {
        len: usize,
        params: &'a str,
        fin: u8,
    },
    Partial,
    Malformed,
}

fn parse_csi(s: &str) -> Csi<'_> {
    for (i, b) in s.bytes().enumerate() {
        if i >= MAX_CSI_LEN {
            return Csi::Malformed;
        }
        match b {
            0x20..=0x3F => {}
            0x40..=0x7E => {
                return Csi::Done {
                    len: i + 1,
                    params: &s[..i],
                    fin: b,
                };
            }
            _ => return Csi::Malformed,
        }
    }
    Csi::Partial
}

fn apply_sgr(style: &mut Style, params: &str) {
    let mut codes = params.split([';', ':']).map(|p| {
        if p.is_empty() {
            Some(0)
        } else {
            p.parse::<u16>().ok()
        }
    });
    while let Some(code) = codes.next() {
        match code {
            Some(0) => *style = Style::default(),
            Some(1) => style.bold = true,
            Some(22) => style.bold = false,
            Some(c @ 30..=37) => style.fg = AnsiColor::from_index(c - 30),
            Some(c @ 90..=97) => style.fg = AnsiColor::from_index(c - 90 + 8),
            Some(39) => style.fg = None,
            // Extended color: 38;5;n (palette) or 38;2;r;g;b. Only palette 0-15 is kept.
            Some(38 | 48) => {
                let is_fg = code == Some(38);
                match codes.next() {
                    Some(Some(5)) => {
                        let idx = codes.next().flatten();
                        if let (true, Some(i)) = (is_fg, idx) {
                            style.fg = AnsiColor::from_index(i);
                        }
                    }
                    Some(Some(2)) => {
                        codes.nth(2);
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

/// Stateful ANSI parser for streamed console chunks.
#[derive(Debug, Default)]
pub struct AnsiParser {
    style: Style,
    /// Unfinished escape sequence from the previous chunk.
    pending: String,
    /// Inside an OSC string: everything is dropped (nothing is buffered, so a hostile
    /// unterminated one costs no memory) until BEL, ESC, or a newline.
    in_osc: bool,
}

impl AnsiParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Consumes one chunk and returns the completed spans. Style carries over between chunks.
    pub fn feed(&mut self, chunk: &str) -> Vec<Span> {
        let input = std::mem::take(&mut self.pending) + chunk;
        let mut spans = Vec::new();
        let mut text = String::new();
        let mut i = 0;
        while i < input.len() {
            if self.in_osc {
                let Some(off) = input[i..].find(['\x07', '\x1b', '\n']) else {
                    break; // all of it belongs to the OSC string
                };
                i += off;
                match input.as_bytes()[i] {
                    0x07 => {
                        self.in_osc = false;
                        i += 1;
                    }
                    // A newline never occurs in a real OSC string: give up, keep the newline.
                    b'\n' => self.in_osc = false,
                    _ => {
                        let rest = &input[i + 1..];
                        if rest.is_empty() {
                            self.pending = "\x1b".to_owned(); // maybe ESC `\` (ST)
                            break;
                        }
                        self.in_osc = false;
                        if rest.starts_with('\\') {
                            i += 2;
                        } // else the ESC starts a new sequence, parsed next
                    }
                }
                continue;
            }
            let Some(off) = input[i..].find(['\x1b', '\\']) else {
                push_clean(&mut text, &input[i..]);
                break;
            };
            push_clean(&mut text, &input[i..i + off]);
            i += off;
            match match_intro(&input[i..]) {
                Intro::NotAnEscape => {
                    text.push(char::from(input.as_bytes()[i])); // ASCII `\`
                    i += 1;
                }
                Intro::StrayEsc => i += 1,
                Intro::Osc => {
                    self.in_osc = true;
                    i += 2;
                }
                Intro::Partial => {
                    self.pending = input[i..].to_owned();
                    break;
                }
                Intro::Csi(n) => match parse_csi(&input[i + n..]) {
                    Csi::Done { len, params, fin } => {
                        if fin == b'm' {
                            let mut new = self.style;
                            apply_sgr(&mut new, params);
                            if new != self.style {
                                self.flush(&mut text, &mut spans);
                                self.style = new;
                            }
                        }
                        i += n + len;
                    }
                    Csi::Partial => {
                        self.pending = input[i..].to_owned();
                        break;
                    }
                    Csi::Malformed => i += n,
                },
            }
        }
        self.flush(&mut text, &mut spans);
        spans
    }

    /// Ends the stream. A dangling escape is dropped; a lone `\` or similar is returned as text.
    pub fn finish(&mut self) -> Vec<Span> {
        let rest = std::mem::take(&mut self.pending);
        if std::mem::take(&mut self.in_osc) || rest.contains('[') || rest == "\x1b" {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut text = rest;
        self.flush(&mut text, &mut out);
        out
    }

    fn flush(&self, text: &mut String, spans: &mut Vec<Span>) {
        if !text.is_empty() {
            spans.push(Span {
                text: std::mem::take(text),
                fg: self.style.fg,
                bold: self.style.bold,
            });
        }
    }
}

/// Removes all ANSI escapes (real and literal-text forms), keeping the text.
pub fn strip_ansi(s: &str) -> String {
    let mut p = AnsiParser::new();
    let mut spans = p.feed(s);
    spans.extend(p.finish());
    spans.into_iter().map(|s| s.text).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn span(text: &str, fg: Option<AnsiColor>, bold: bool) -> Span {
        Span {
            text: text.into(),
            fg,
            bold,
        }
    }
    fn parse_all(s: &str) -> Vec<Span> {
        let mut p = AnsiParser::new();
        let mut v = p.feed(s);
        v.extend(p.finish());
        v
    }
    /// Feeds `s` in chunks of `n` chars and merges adjacent same-style spans.
    fn parse_chunked(s: &str, n: usize) -> Vec<Span> {
        let chars: Vec<char> = s.chars().collect();
        let mut p = AnsiParser::new();
        let mut all = Vec::new();
        for c in chars.chunks(n) {
            all.extend(p.feed(&c.iter().collect::<String>()));
        }
        all.extend(p.finish());
        let mut merged: Vec<Span> = Vec::new();
        for sp in all {
            match merged.last_mut() {
                Some(l) if l.fg == sp.fg && l.bold == sp.bold => l.text.push_str(&sp.text),
                _ => merged.push(sp),
            }
        }
        merged
    }

    #[test]
    fn colors_bold_and_reset() {
        let got = parse_all("a\x1b[1;31mred\x1b[0m b\x1b[32mgreen\x1b[39m!");
        assert_eq!(
            got,
            [
                span("a", None, false),
                span("red", Some(AnsiColor::Red), true),
                span(" b", None, false),
                span("green", Some(AnsiColor::Green), false),
                span("!", None, false),
            ]
        );
    }

    #[test]
    fn bright_and_palette_and_truecolor() {
        let got = parse_all("\x1b[92mA\x1b[38;5;1mB\x1b[38;2;1;2;3mC\x1b[1;22mD");
        // B, C, D share one style, so they come out as one span
        assert_eq!(
            got,
            [
                span("A", Some(AnsiColor::BrightGreen), false),
                // truecolor params are consumed, not misread as codes 1/2/3
                span("BCD", Some(AnsiColor::Red), false),
            ]
        );
    }

    #[test]
    fn literal_text_forms() {
        for esc in ["\\033", "\\x1b", "\\x1B", "\\e", "\\u001b"] {
            let got = parse_all(&format!("{esc}[1m{esc}[31mhi{esc}[0m"));
            assert_eq!(got, [span("hi", Some(AnsiColor::Red), true)], "{esc}");
            assert_eq!(strip_ansi(&format!("{esc}[31mhi{esc}[0m")), "hi");
        }
    }

    #[test]
    fn strip() {
        assert_eq!(strip_ansi("\x1b[31mred\x1b[0m"), "red");
        assert_eq!(strip_ansi("plain"), "plain");
        assert_eq!(strip_ansi(""), "");
        // non-SGR CSI (erase line, cursor) removed; bare "m" reset
        assert_eq!(strip_ansi("a\x1b[2Kb\x1b[1;1Hc\x1b[md"), "abcd");
        // ordinary backslashes survive
        assert_eq!(strip_ansi(r"C:\temp\ext \n"), r"C:\temp\ext \n");
    }

    #[test]
    fn malformed_does_not_panic_or_swallow_text() {
        assert_eq!(strip_ansi("a\x1bb"), "ab"); // stray ESC
        assert_eq!(strip_ansi("a\x1b[\x01b"), "ab"); // bad byte inside CSI, then C0 stripped
        assert_eq!(strip_ansi("tail\x1b[31"), "tail"); // truncated sequence dropped
        assert_eq!(strip_ansi("tail\x1b"), "tail");
        assert_eq!(strip_ansi("end\\"), "end\\"); // lone backslash kept
        assert_eq!(strip_ansi("\\03"), "\\03");
        let long = format!("x\x1b[{}my", "1;".repeat(100));
        assert!(strip_ansi(&long).starts_with('x')); // overlong body: no hang
        assert_eq!(strip_ansi("é\x1b[31mü"), "éü");
    }

    #[test]
    fn style_persists_across_chunks() {
        let mut p = AnsiParser::new();
        assert_eq!(
            p.feed("\x1b[33mone"),
            [span("one", Some(AnsiColor::Yellow), false)]
        );
        assert_eq!(p.feed("two"), [span("two", Some(AnsiColor::Yellow), false)]);
    }

    #[test]
    fn sequence_split_across_chunks() {
        let mut p = AnsiParser::new();
        assert_eq!(p.feed("ok\x1b"), [span("ok", None, false)]);
        assert!(p.feed("[3").is_empty());
        assert_eq!(p.feed("1mred"), [span("red", Some(AnsiColor::Red), false)]);

        // literal form split inside the introducer and inside the params
        let mut p = AnsiParser::new();
        assert_eq!(p.feed("a\\0"), [span("a", None, false)]);
        assert!(p.feed("33[1;").is_empty());
        assert_eq!(p.feed("32mgo"), [span("go", Some(AnsiColor::Green), true)]);
        assert!(p.finish().is_empty());
    }

    #[test]
    fn backslash_that_is_not_an_escape_is_released() {
        let mut p = AnsiParser::new();
        assert_eq!(p.feed("a\\"), [span("a", None, false)]);
        assert_eq!(p.feed("n b"), [span("\\n b", None, false)]);
    }

    #[test]
    fn every_chunk_size_gives_the_same_result() {
        let src = "[*] \x1b[1m\x1b[34mStarted\x1b[0m handler\n\\033[1m\\033[31mfail\\033[0m \x1b[2K\
                   é\\x1b[92mok\\e[0m \\no\n\x1b]0;title\x07T\x1b]8;;http://x\x1b\\link\x1b]2;a\x1bb\
                   r\r\nc\rd\x08e\x00f\ttab\x1b]9;cut\nz\n";
        let whole = parse_chunked(src, src.chars().count());
        assert!(whole.len() > 3);
        for n in 1..16 {
            assert_eq!(parse_chunked(src, n), whole, "chunk size {n}");
        }
        let all: String = whole.iter().map(|s| s.text.as_str()).collect();
        assert!(!all.contains(['\x1b', '\x07', '\r', '\x08', '\x00']));
        assert!(!all.contains("033") && !all.contains("title") && !all.contains("http"));
        assert!(all.ends_with("Tlinkbr\ncdef\ttab\nz\n"), "{all:?}");
    }

    #[test]
    fn osc_sequences_are_dropped_entirely() {
        assert_eq!(strip_ansi("a\x1b]0;title\x07b"), "ab"); // BEL terminated
        assert_eq!(strip_ansi("a\x1b]0;title\x1b\\b"), "ab"); // ST terminated
        assert_eq!(strip_ansi("a\x1b]8;;u\x1b\\link\x1b]8;;\x1b\\"), "alink");
        assert_eq!(strip_ansi("a\x1b]0;unterminated"), "a"); // dangling at end
        assert_eq!(strip_ansi("a\x1b]0;broken\nb"), "a\nb"); // newline aborts it
        assert_eq!(strip_ansi("a\x1b]0;x\x1b[31mb"), "ab"); // ESC starts a new sequence
        // split between ESC and `\` of the terminator, and between ESC and `]`
        let mut p = AnsiParser::new();
        assert_eq!(p.feed("a\x1b"), [span("a", None, false)]);
        assert!(p.feed("]0;t\x1b").is_empty());
        assert_eq!(p.feed("\\b"), [span("b", None, false)]);
        assert!(p.finish().is_empty());
    }

    #[test]
    fn control_characters_are_stripped_except_newline_and_tab() {
        assert_eq!(
            strip_ansi("a\r\nb\rc\x08d\x07e\x00f\x7fg\th\n"),
            "a\nbcdefg\th\n"
        );
        // CRLF split across chunks gives the same result
        let mut p = AnsiParser::new();
        let mut got = p.feed("a\r");
        got.extend(p.feed("\nb"));
        let all: String = got.iter().map(|s| s.text.as_str()).collect();
        assert_eq!(all, "a\nb");
    }

    #[test]
    fn hostile_unterminated_osc_does_not_grow_memory() {
        let mut p = AnsiParser::new();
        assert!(p.feed("x\x1b]0;").len() == 1);
        for _ in 0..1000 {
            assert!(p.feed(&"A".repeat(10_000)).is_empty());
            assert!(p.pending.len() <= 1 && p.pending.capacity() <= 64);
        }
        // the stream recovers at the next newline
        assert_eq!(p.feed("\nok"), [span("\nok", None, false)]);
        // same for a flood of unterminated CSI introducers
        let flood = "\x1b[1;".repeat(100_000);
        assert!(!strip_ansi(&flood).contains('\x1b')); // no hang, no escapes left
    }
}
