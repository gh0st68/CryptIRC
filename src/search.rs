//! search.rs — structured search filters ("from:bob has:link after:7d"), applied to history
//! lines while the server scans a chat's log (logs::Logger::search_history).
//!
//! The browser parses what was typed (app.js _srchParse) and sends the result as a
//! `SearchFilterWire`; this file only checks and applies it. app.js carries a twin of
//! `matches` for end-to-end encrypted chats, which are searched on the device: both are run
//! against scripts/fixtures/search-filter-cases.json (here in `tests`, in the browser by
//! scripts/test-search.mjs), so the two can't drift apart.
//!
//! Rules (the same in app.js):
//!  - text / not_text: case-insensitive substrings of the message (`to_lowercase`).
//!  - from / not_from: the sender's nick, using the network's IRC case rules.
//!  - mentions: the nick as a whole word in the message (nick characters around it don't count).
//!  - has: any of link / image / video / file, read from the links in the message.
//!  - domains: any link whose host is that domain or under it (`www.` ignored).
//!  - since (inclusive) / until (exclusive): the line's time, Unix seconds.
//! Lists of one kind are "any of"; different kinds must all hold.

use cryptirc::ircproto::CaseMapping;
use serde::{Deserialize, Serialize};

/// Most entries in any one list of a filter, and the longest entry (bytes).
pub const MAX_FILTER_TERMS: usize = 16;
pub const MAX_TERM_BYTES: usize = 200;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct SearchFilterWire {
    #[serde(default)] pub text: Vec<String>,
    #[serde(default)] pub not_text: Vec<String>,
    #[serde(default)] pub from: Vec<String>,
    #[serde(default)] pub not_from: Vec<String>,
    #[serde(default)] pub mentions: Vec<String>,
    #[serde(default)] pub has: Vec<String>,
    #[serde(default)] pub domains: Vec<String>,
    #[serde(default)] pub since: Option<i64>,
    #[serde(default)] pub until: Option<i64>,
    #[serde(default)] pub in_chat: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Has { Link, Image, Video, File }

/// A checked filter, ready to apply (everything already folded for comparison).
#[derive(Debug, Clone, Default)]
pub struct SearchFilter {
    text: Vec<String>,
    not_text: Vec<String>,
    nicks: [NickFilter; 3],
    has: Vec<Has>,
    domains: Vec<String>,
    pub since: Option<i64>,
    pub until: Option<i64>,
}

const IMAGE_EXT: &[&str] = &["jpg", "jpeg", "png", "gif", "webp", "avif", "bmp", "svg", "heic", "heif", "tif", "tiff", "ico", "jfif"];
const VIDEO_EXT: &[&str] = &["mp4", "webm", "mov", "m4v", "mkv", "avi", "ogv", "3gp"];
const FILE_EXT: &[&str] = &[
    "pdf", "zip", "7z", "rar", "tar", "gz", "tgz", "bz2", "xz", "zst", "txt", "log", "md", "csv", "json", "xml",
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp", "rtf", "epub",
    "mp3", "flac", "wav", "ogg", "opus", "m4a", "aac",
    "apk", "exe", "msi", "dmg", "deb", "rpm", "appimage", "iso", "img", "bin",
];

#[derive(Debug, Clone, Default)]
struct NickFilter { from: Vec<String>, not_from: Vec<String>, mentions: Vec<String> }

fn is_nick_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '{' | '}' | '|' | '^' | '`' | '[' | ']' | '\\')
}

/// The visible message without IRC formatting codes (bold, colours, …).
pub fn strip_formatting(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\x03' => {
                // \x03[fg[,bg]] — up to two digits each.
                let mut n = 0;
                while n < 2 && it.peek().is_some_and(|d| d.is_ascii_digit()) { it.next(); n += 1; }
                if n > 0 && it.peek() == Some(&',') {
                    let mut look = it.clone();
                    look.next();
                    if look.peek().is_some_and(|d| d.is_ascii_digit()) {
                        it.next();
                        let mut m = 0;
                        while m < 2 && it.peek().is_some_and(|d| d.is_ascii_digit()) { it.next(); m += 1; }
                    }
                }
            }
            '\x04' => {
                // \x04[RRGGBB[,RRGGBB]] — hex colours.
                let mut n = 0;
                while n < 6 && it.peek().is_some_and(|d| d.is_ascii_hexdigit()) { it.next(); n += 1; }
                if n == 6 && it.peek() == Some(&',') {
                    let mut look = it.clone();
                    look.next();
                    if look.peek().is_some_and(|d| d.is_ascii_hexdigit()) {
                        it.next();
                        let mut m = 0;
                        while m < 6 && it.peek().is_some_and(|d| d.is_ascii_hexdigit()) { it.next(); m += 1; }
                    }
                }
            }
            '\x02' | '\x0f' | '\x11' | '\x16' | '\x1d' | '\x1e' | '\x1f' => {}
            _ => out.push(c),
        }
    }
    out
}

/// One link found in a message: its host (lowercase, no `www.`, no port) and its path's
/// file extension (lowercase, "" when none).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundLink { pub host: String, pub path: String, pub ext: String }

fn ends_link(c: char) -> bool {
    c.is_whitespace() || c.is_ascii_control() || matches!(c, '<' | '>' | '"' | '\'' | '`' | '\\')
}

fn link_host(authority: &str) -> Option<String> {
    let host_port = authority.rsplit('@').next()?;
    let (host, port) = if let Some(ip) = host_port.strip_prefix('[') {
        let (host, rest) = ip.split_once(']')?;
        if host.parse::<std::net::Ipv6Addr>().is_err() { return None; }
        let port = if rest.is_empty() { None } else { Some(rest.strip_prefix(':')?) };
        (&host_port[..host.len() + 2], port)
    } else {
        let (h, port) = host_port.split_once(':').map_or((host_port, None), |(h, p)| (h, Some(p)));
        if h.chars().any(|c| ends_link(c) || matches!(c, '[' | ']' | '%')) { return None; }
        (h, port)
    };
    if port.is_some_and(|p| !p.is_empty() && (!p.bytes().all(|b| b.is_ascii_digit()) || p.parse::<u16>().is_err())) { return None; }
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let host = host.strip_prefix("www.").unwrap_or(&host);
    if host.is_empty() { None } else { Some(host.to_owned()) }
}

/// The links in a message: `http://`, `https://` (any case) or a word starting `www.`.
pub fn find_links(text: &str) -> Vec<FoundLink> {
    let plain = strip_formatting(text);
    let lower = plain.to_ascii_lowercase();
    let chars: Vec<(usize, char)> = plain.char_indices().collect();
    let mut out = Vec::new();
    let mut i = 0usize; // index into `chars`
    while i < chars.len() {
        let (bi, _) = chars[i];
        let at_word_start = i == 0 || !chars[i - 1].1.is_alphanumeric();
        let rest = &lower[bi..];
        let scheme = if rest.starts_with("https://") { 8 } else if rest.starts_with("http://") { 7 } else { 0 };
        let www = scheme == 0 && at_word_start && rest.starts_with("www.");
        if (scheme > 0 && at_word_start) || www {
            // The link runs to whitespace or a quote/bracket that can't be in it.
            let mut j = i;
            while j < chars.len() && !ends_link(chars[j].1) { j += 1; }
            let end_b = if j < chars.len() { chars[j].0 } else { plain.len() };
            let mut link = &plain[bi..end_b];
            // Keep closing brackets that balance an opening bracket in the URL.
            let mut parens = link.bytes().filter(|&b| b == b'(').count() as isize
                - link.bytes().filter(|&b| b == b')').count() as isize;
            let mut brackets = link.bytes().filter(|&b| b == b'[').count() as isize
                - link.bytes().filter(|&b| b == b']').count() as isize;
            loop {
                match link.as_bytes().last() {
                    Some(b')') if parens < 0 => parens += 1,
                    Some(b']') if brackets < 0 => brackets += 1,
                    Some(b'.' | b',' | b';' | b':' | b'!' | b'?' | b'}') => {}
                    _ => break,
                }
                link = &link[..link.len() - 1];
            }
            let body = &link[if www { 0 } else { scheme }..];
            let host_end = body.find(['/', '?', '#']).unwrap_or(body.len());
            let host = link_host(&body[..host_end]).filter(|_| !www || body[..host_end].trim_end_matches('.').contains('.'));
            let path_all = &body[host_end..];
            let path_end = path_all.find(['?', '#']).unwrap_or(path_all.len());
            let path = path_all[..path_end].to_ascii_lowercase();
            let last_seg = path.rsplit('/').next().unwrap_or("");
            let ext = match last_seg.rfind('.') { Some(d) if d + 1 < last_seg.len() => last_seg[d + 1..].to_string(), _ => String::new() };
            if let Some(host) = host { out.push(FoundLink { host, path, ext }); }
            i = j.max(i + 1);
            continue;
        }
        i += 1;
    }
    out
}

fn link_is(l: &FoundLink, kind: Has) -> bool {
    match kind {
        Has::Link => true,
        Has::Image => IMAGE_EXT.contains(&l.ext.as_str()),
        Has::Video => VIDEO_EXT.contains(&l.ext.as_str())
            || ((l.host == "youtube.com" || l.host == "m.youtube.com" || l.host == "music.youtube.com")
                && (l.path == "/watch" || l.path.starts_with("/shorts/") || l.path.starts_with("/live/")))
            || l.host == "youtu.be"
            || (l.host == "vimeo.com" && l.path.len() > 1 && l.path[1..].chars().next().is_some_and(|c| c.is_ascii_digit())),
        // A file shared with CryptIRC's uploads (…/pub/<name>) or a link to a document,
        // archive, sound or program.
        Has::File => l.path.contains("/pub/") || FILE_EXT.contains(&l.ext.as_str()),
    }
}

fn domain_matches(host: &str, domain: &str) -> bool {
    host == domain || (host.len() > domain.len() && host.ends_with(domain) && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

/// Whether `nick` (folded) appears in `text_folded` as a whole word.
fn mentions(text_folded: &str, nick: &str) -> bool {
    if nick.is_empty() { return false; }
    let mut from = 0usize;
    while let Some(pos) = text_folded[from..].find(nick) {
        let s = from + pos;
        let e = s + nick.len();
        let before = text_folded[..s].chars().next_back();
        let after = text_folded[e..].chars().next();
        if !before.is_some_and(is_nick_char) && !after.is_some_and(is_nick_char) { return true; }
        from = s + text_folded[s..].chars().next().map_or(1, |c| c.len_utf8());
    }
    false
}

fn clean_list(v: Vec<String>, fold: impl Fn(&str) -> String) -> Result<Vec<String>, String> {
    if v.len() > MAX_FILTER_TERMS { return Err(format!("too many search terms (at most {MAX_FILTER_TERMS} of a kind)")); }
    let mut out: Vec<String> = Vec::new();
    for s in v {
        let t = s.trim();
        if t.is_empty() { continue; }
        if t.len() > MAX_TERM_BYTES { return Err(format!("a search term is too long (at most {MAX_TERM_BYTES} bytes)")); }
        let f = fold(t);
        if !out.contains(&f) { out.push(f); }
    }
    Ok(out)
}

impl SearchFilter {
    /// Check what a browser sent. Refused: oversized lists, unknown `has:` kinds, and a
    /// filter that asks for nothing (every line would match — the old 2-character minimum).
    pub fn from_wire(w: SearchFilterWire) -> Result<Self, String> {
        let text = clean_list(w.text, |s| s.to_lowercase())?;
        let not_text = clean_list(w.not_text, |s| s.to_lowercase())?;
        let from = clean_list(w.from, str::to_owned)?;
        let not_from = clean_list(w.not_from, str::to_owned)?;
        let mentions = clean_list(w.mentions, str::to_owned)?;
        let nicks = [CaseMapping::Rfc1459, CaseMapping::StrictRfc1459, CaseMapping::Ascii].map(|cm| NickFilter {
            from: from.iter().map(|s| cm.fold(s)).collect(),
            not_from: not_from.iter().map(|s| cm.fold(s)).collect(),
            mentions: mentions.iter().map(|s| cm.fold(s)).collect(),
        });
        let mut has = Vec::new();
        for h in clean_list(w.has, |s| s.to_ascii_lowercase())? {
            let k = match h.as_str() { "link" => Has::Link, "image" => Has::Image, "video" => Has::Video, "file" => Has::File, _ => return Err(format!("unknown has: kind {h}")) };
            if !has.contains(&k) { has.push(k); }
        }
        let domains = clean_list(w.domains, |s| {
            let d = s.to_ascii_lowercase();
            let d = d.trim_start_matches("https://").trim_start_matches("http://");
            link_host(d.split(['/', '?', '#']).next().unwrap_or("")).unwrap_or_default()
        })?.into_iter().filter(|d| !d.is_empty()).collect::<Vec<_>>();
        if let (Some(a), Some(b)) = (w.since, w.until) { if a >= b { return Err("the dates leave no time to search".into()); } }
        let text_len: usize = text.iter().map(|t| t.chars().count()).sum();
        let asks = text_len >= 2 || !from.is_empty() || !mentions.is_empty() || !has.is_empty() || !domains.is_empty()
            || w.since.is_some() || w.until.is_some() || w.in_chat;
        if !asks { return Err("type at least 2 characters or a filter".into()); }
        Ok(Self { text, not_text, nicks, has, domains, since: w.since, until: w.until })
    }

    /// Whether a line's time is inside since/until.
    pub fn time_ok(&self, ts: i64) -> bool {
        self.since.is_none_or(|s| ts >= s) && self.until.is_none_or(|u| ts < u)
    }

    /// Whether any part of the UTC day starting at `day_start` is inside since/until.
    pub fn day_ok(&self, day_start: i64) -> bool {
        self.since.is_none_or(|s| day_start + 86_400 > s) && self.until.is_none_or(|u| day_start < u)
    }

    pub fn matches(&self, from: &str, text: &str, ts: i64, cm: CaseMapping) -> bool {
        if !self.time_ok(ts) { return false; }
        let nick = &self.nicks[match cm { CaseMapping::Rfc1459 => 0, CaseMapping::StrictRfc1459 => 1, CaseMapping::Ascii => 2 }];
        if !nick.from.is_empty() || !nick.not_from.is_empty() {
            let f = cm.fold(from);
            if !nick.from.is_empty() && !nick.from.contains(&f) { return false; }
            if nick.not_from.contains(&f) { return false; }
        }
        let plain;
        let text = if text.bytes().any(|b| b < 32) {
            plain = strip_formatting(text); plain.as_str()
        } else { text };
        if !self.text.is_empty() || !self.not_text.is_empty() {
            let low = text.to_lowercase();
            if !self.text.iter().all(|t| low.contains(t.as_str())) { return false; }
            if self.not_text.iter().any(|t| low.contains(t.as_str())) { return false; }
        }
        if !nick.mentions.is_empty() {
            let folded = cm.fold(text);
            if !nick.mentions.iter().any(|n| mentions(&folded, n)) { return false; }
        }
        if !self.has.is_empty() || !self.domains.is_empty() {
            let links = find_links(text);
            if !self.has.is_empty() && !self.has.iter().any(|&k| links.iter().any(|l| link_is(l, k))) { return false; }
            if !self.domains.is_empty() && !links.iter().any(|l| self.domains.iter().any(|d| domain_matches(&l.host, d))) { return false; }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Deserialize)]
    struct Case { name: String, filter: SearchFilterWire, from: String, text: String, #[serde(default)] ts: i64, mapping: Option<String>, expect: bool }
    #[derive(Deserialize)]
    struct LinkCase { text: String, links: Vec<(String, String)> }
    #[derive(Deserialize)]
    struct Refuse { name: String, filter: serde_json::Value }
    #[derive(Deserialize)]
    struct Fixture { cases: Vec<Case>, links: Vec<LinkCase>, refused: Vec<Refuse> }

    fn fixture() -> Fixture {
        serde_json::from_str(include_str!("../scripts/fixtures/search-filter-cases.json")).expect("fixture parses")
    }

    #[test]
    fn shared_cases_match_the_browser() {
        let fx = fixture();
        assert!(fx.cases.len() >= 40, "fixture too small");
        for c in fx.cases {
            let f = SearchFilter::from_wire(c.filter.clone()).unwrap_or_else(|e| panic!("{}: refused: {e}", c.name));
            assert_eq!(f.matches(&c.from, &c.text, c.ts, c.mapping.as_deref().map(CaseMapping::from_token).unwrap_or_default()), c.expect, "case {}", c.name);
        }
    }

    #[test]
    fn shared_link_cases() {
        for c in fixture().links {
            let got: Vec<(String, String)> = find_links(&c.text).into_iter().map(|l| (l.host, l.ext)).collect();
            assert_eq!(got, c.links, "links of {:?}", c.text);
        }
    }

    #[test]
    fn shared_refusals() {
        for c in fixture().refused {
            assert!(serde_json::from_value(c.filter).ok().and_then(|w| SearchFilter::from_wire(w).ok()).is_none(),
                "{} should be refused", c.name);
        }
    }

    #[test]
    fn limits() {
        let w = SearchFilterWire { text: vec!["x".repeat(MAX_TERM_BYTES + 1)], ..Default::default() };
        assert!(SearchFilter::from_wire(w).is_err());
        let w = SearchFilterWire { from: (0..=MAX_FILTER_TERMS).map(|i| format!("n{i}")).collect(), ..Default::default() };
        assert!(SearchFilter::from_wire(w).is_err());
        let f = SearchFilter::from_wire(SearchFilterWire { since: Some(86_400 * 3), until: Some(86_400 * 4), ..Default::default() }).unwrap();
        assert!(!f.day_ok(86_400 * 2) && f.day_ok(86_400 * 3) && !f.day_ok(86_400 * 4));
    }
}
