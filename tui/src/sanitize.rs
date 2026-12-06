//! Terminal-safe text.
//!
//! Everything a remote party controls — message text, nicks, topics, channel
//! and network labels, bot answers, server error strings — ends up in a ratatui
//! `Span`, and ratatui writes a cell's characters to the terminal unchanged. It
//! only skips characters it measures as zero-width, and `unicode-width` does NOT
//! measure ESC, CR, BS or the C1 range as zero. So without this an IRC peer
//! could send `ESC ] 0 ; …` (set the window title), `ESC ] 52 ; …` (write the
//! clipboard), cursor/screen moves, `ESC [ 6 n` (make the terminal type a reply
//! into our input) and so on, straight to the user's terminal.
//!
//! `clean` is applied by the renderer to every server-derived string before it
//! becomes a `Span`, and to pasted/tab-completed text before it enters the input
//! line. It:
//!
//! * strips mIRC formatting codes (bold, colour, italic, underline, reverse,
//!   strikethrough, monospace, reset) INCLUDING a colour code's digits, so
//!   `\x0304red` shows as `red` — the TUI does not render IRC colours;
//! * turns TAB / LF and the Unicode line/paragraph separators into a space (they
//!   would otherwise move the cursor and tear the layout);
//! * drops every other control character: all of C0, DEL, and C1 (U+0080..U+009F
//!   — U+009B is a one-character CSI on many terminals);
//! * drops the bidi embedding/override/isolate controls and the directional
//!   marks, which can make a line display as something other than what it says.
//!
//! The common case (nothing to remove) borrows and allocates nothing.

use std::borrow::Cow;

/// True for any character `clean` would change.
fn needs_work(c: char) -> bool {
    c.is_control() || is_bidi_control(c) || c == '\u{2028}' || c == '\u{2029}'
}

/// Bidirectional formatting characters: ALM, LRM, RLM, the embeddings and
/// overrides (LRE RLE PDF LRO RLO) and the isolates (LRI RLI FSI PDI).
fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Make `s` safe to hand to the terminal. See the module docs.
pub fn clean(s: &str) -> Cow<'_, str> {
    if !s.chars().any(needs_work) {
        return Cow::Borrowed(s);
    }
    let cs: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let digits = |from: usize, max: usize, pred: fn(&char) -> bool| -> usize {
        cs[from..].iter().take(max).take_while(|c| pred(c)).count()
    };
    while i < cs.len() {
        let c = cs[i];
        i += 1;
        match c {
            // mIRC colour: \x03[fg[,bg]], fg and bg are 1-2 decimal digits. A comma
            // only belongs to the code when a colour digit follows it.
            '\x03' => {
                let fg = digits(i, 2, char::is_ascii_digit);
                if fg > 0 {
                    i += fg;
                    if i + 1 < cs.len() && cs[i] == ',' && cs[i + 1].is_ascii_digit() {
                        i += 1;
                        i += digits(i, 2, char::is_ascii_digit);
                    }
                }
            }
            // Hex colour: \x04[RRGGBB[,RRGGBB]].
            '\x04' => {
                if digits(i, 6, char::is_ascii_hexdigit) == 6 {
                    i += 6;
                    if i < cs.len() && cs[i] == ',' && digits(i + 1, 6, char::is_ascii_hexdigit) == 6 {
                        i += 7;
                    }
                }
            }
            // Bold, reset, monospace, reverse, italic, strikethrough, underline:
            // single-byte toggles with no parameters.
            '\x02' | '\x0f' | '\x11' | '\x16' | '\x1d' | '\x1e' | '\x1f' => {}
            '\t' | '\n' | '\u{2028}' | '\u{2029}' => out.push(' '),
            c if c.is_control() || is_bidi_control(c) => {}
            c => out.push(c),
        }
    }
    Cow::Owned(out)
}

/// Default_Ignorable_Code_Point (minus the bidi controls `clean` already drops): drawn as
/// nothing by ratatui, so in a NAME they make two different identifiers look identical.
fn is_invisible(c: char) -> bool {
    matches!(c, '\u{00AD}' | '\u{034F}' | '\u{115F}' | '\u{1160}' | '\u{17B4}' | '\u{17B5}' | '\u{180B}'..='\u{180F}'
        | '\u{200B}'..='\u{200D}' | '\u{2060}'..='\u{206F}' | '\u{3164}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}' | '\u{FFA0}'
        | '\u{FFF0}'..='\u{FFF8}' | '\u{1BCA0}'..='\u{1BCA3}' | '\u{1D173}'..='\u{1D17A}' | '\u{E0000}'..='\u{E0FFF}')
}

/// `clean`, plus: invisible characters in an identifier (nick, channel, network label) are
/// shown as U+FFFD, so `#cryp\u{200B}to` can never pass for `#crypto`. What an emoji is made
/// of stays: a presentation selector after a symbol (`#❤️`) and a joiner between two (a ZWJ
/// family). Message text keeps all of them.
pub fn ident(s: &str) -> String {
    let cs: Vec<char> = clean(s).chars().collect();
    // A pictograph-like char: not ASCII, not a letter or digit (so `é\u{FE0F}`, `a\u{200D}b`
    // and `日\u{FE0F}` are still flagged), and not invisible itself.
    let symbol = |c: Option<&char>| c.is_some_and(|&c| !c.is_ascii() && !c.is_alphanumeric() && !is_invisible(c));
    // The char an emoji part attaches to: the one before it, past presentation selectors.
    let base = |i: usize| cs[..i].iter().rev().find(|&&c| !matches!(c, '\u{FE0E}' | '\u{FE0F}'));
    cs.iter().enumerate().map(|(i, &c)| {
        let emoji_part = match c {
            '\u{FE0E}' | '\u{FE0F}' => symbol(i.checked_sub(1).and_then(|j| cs.get(j))),
            '\u{200D}' => symbol(base(i)) && symbol(cs.get(i + 1)),
            _ => false,
        };
        if is_invisible(c) && !emoji_part { '\u{FFFD}' } else { c }
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::clean;

    fn safe(s: &str) -> bool {
        !s.chars().any(|c| c.is_control()
            || matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'))
    }

    #[test]
    fn plain_text_is_borrowed_untouched() {
        for s in ["", "hello", "héllo wörld 😀 日本語", "a,b 12 #chan @op", "e\u{301}"] {
            assert!(matches!(clean(s), std::borrow::Cow::Borrowed(_)), "{s:?}");
            assert_eq!(clean(s), s);
        }
    }

    #[test]
    fn terminal_escapes_are_removed() {
        let cases = [
            "osc0 \x1b]0;PWNTITLE\x07 end",
            "osc52 \x1b]52;c;UFdOQ0xJUA==\x07 end",
            "csi \x1b[38;5;196mREDMARK\x1b[0m end",
            "c1csi \u{009b}31mC1MARK end",
            "osc8 \x1b]8;;http://evil.example/\x07LINKTEXT\x1b]8;;\x07 end",
            "dsr \x1b[6n end",
            "cr \rCRMARK end",
            "bs ABC\x08\x08\x08XYZ end",
            "del \x7f end",
            "nul \0 end",
            "st \x1b\\ \u{009c} \u{0090}dcs\u{009c}",
        ];
        for s in cases {
            let c = clean(s);
            assert!(safe(&c), "{s:?} -> {c:?}");
            assert!(!c.contains('\x1b'));
        }
        // The text around an escape survives; the escape's introducer does not.
        assert_eq!(clean("a\x1b[6nb"), "a[6nb");
        assert_eq!(clean("cr \rCRMARK"), "cr CRMARK");
    }

    #[test]
    fn bidi_controls_are_removed() {
        assert_eq!(clean("bidi \u{202E}GNIRTS\u{202C} end"), "bidi GNIRTS end");
        assert_eq!(clean("\u{2066}x\u{2069}\u{200F}\u{200E}\u{061C}"), "x");
    }

    #[test]
    fn mirc_formatting_is_stripped_with_its_digits() {
        assert_eq!(clean("\x0304red"), "red");
        assert_eq!(clean("\x034,12on blue\x03 plain"), "on blue plain");
        assert_eq!(clean("\x0312,5x"), "x");
        assert_eq!(clean("\x03,5x"), ",5x");            // no fg: \x03 is a bare reset
        assert_eq!(clean("\x0304,x"), ",x");            // comma not followed by a digit is text
        assert_eq!(clean("\x03123"), "3");              // at most two fg digits
        assert_eq!(clean("\x02bold\x02 \x1ditalic\x1d \x1funder\x1f \x16rev\x16 \x1estrike\x1e \x11mono\x11 \x0freset"),
                   "bold italic under rev strike mono reset");
        assert_eq!(clean("\x04FF0000red"), "red");
        assert_eq!(clean("\x04FF0000,00FF00x"), "x");
        assert_eq!(clean("\x04xyz"), "xyz");
        assert_eq!(clean("trailing\x03"), "trailing");
        assert_eq!(clean("trailing\x0304,"), "trailing,");
    }

    #[test]
    fn whitespace_controls_become_spaces() {
        assert_eq!(clean("a\tb\nc\u{2028}d\u{2029}e"), "a b c d e");
    }

    #[test]
    fn never_panics_and_always_safe_on_arbitrary_input() {
        // Every char in the C0/C1 ranges, every formatting byte at the end of
        // the string, mixed with multi-byte text.
        let mut s = String::new();
        for c in (0u32..0x200).filter_map(char::from_u32) { s.push(c); s.push('é'); }
        for cut in 0..s.chars().count() {
            let t: String = s.chars().take(cut).collect();
            assert!(safe(&clean(&t)));
        }
    }

    /// P2-PLAT-TUI3: an invisible character in a NAME is shown, so a look-alike window,
    /// nick or network can't pass for the real one.
    #[test]
    fn invisible_chars_in_names_are_shown() {
        use super::ident;
        for s in ["#cryp\u{200B}to", "#cryp\u{200C}to", "#cryp\u{200D}to", "#cryp\u{2060}to", "#cryp\u{FEFF}to",
                  "#cryp\u{00AD}to", "#cryp\u{034F}to", "#cryp\u{180E}to", "#cryp\u{3164}to", "#cryp\u{FE0F}to",
                  "#cryp\u{FE00}to", "#cryp\u{E0041}to", "#cryp\u{1D173}to", "#cryp\u{115F}to", "#cryp\u{FFA0}to"] {
            let shown = ident(s);
            assert_ne!(shown, "#crypto", "{s:?}");
            assert_eq!(shown, "#cryp\u{FFFD}to", "{s:?}");
        }
        // Next to letters (any script) a selector or joiner hides nothing it could be part of.
        assert_eq!(ident("caf\u{e9}\u{FE0F}"), "caf\u{e9}\u{FFFD}");
        assert_eq!(ident("\u{65e5}\u{FE0F}"), "\u{65e5}\u{FFFD}");
        assert_eq!(ident("a\u{200D}b"), "a\u{FFFD}b");
        // Still `clean` underneath.
        assert_eq!(ident("al\x1b]0;x\x07ice\u{202E}"), "al]0;xice");
        // Ordinary names are untouched, emoji included.
        for s in ["#crypto", "alice", "#caf\u{e9}", "#\u{65e5}\u{672c}", "#\u{2764}\u{FE0F}", "#\u{2764}\u{FE0E}",
                  "#\u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}", "#\u{2764}\u{FE0F}\u{200D}\u{1F525}", "#\u{1F44D}\u{1F3FD}"] {
            assert_eq!(ident(s), s, "{s:?}");
        }
        // Message text is not an identifier: clean() keeps them.
        assert_eq!(clean("cryp\u{200B}to"), "cryp\u{200B}to");
    }
}
