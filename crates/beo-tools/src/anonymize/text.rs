//! Byte-level finder for text identifiers, shared by the rewriter and the audit.
//!
//! Both sides call [`find_hits`] on the same payload bytes, so what the anonymizer learns and
//! rewrites is exactly what the audit looks for. Every scanner works on byte slices with
//! explicit bounds checks and never panics on malformed input. Identifiers are matched inside
//! DNS labels as well as in plain text: the digits of a serial label are bounded by the label's
//! length byte and the next label's length byte, which are not ASCII digits, so a bounded digit
//! run finds `Beosound-<Word>-<serial>` and the wire-encoded `<serial>._speakerlink` label alike.

use std::ops::Range;

/// The JID domain.
pub(super) const JID_DOMAIN: &[u8] = b"@products.bang-olufsen.com";

/// What a serial hit was found next to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum SerialSource {
    /// `Beosound-<Word>-<serial>` inside a label or text.
    Label,
    /// A wire-encoded serial label (length byte 0x08 + 8 digits) or `<serial>._speakerlink`.
    Wire,
    /// The value of a TXT `sn=` or `hn=` string.
    Txt,
}

/// The class of a text hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Kind {
    /// `model.item.serial` of a JID (the span stops before `@products...`).
    Jid,
    /// An 8-digit serial number (a TXT `sn=` hit spans the whole value, whatever its length).
    Serial(SerialSource),
    /// A 7-digit item number (a TXT `in=` hit spans the whole value).
    Item,
    /// A hardware address in 17-character text form.
    Mac,
    /// A dotted-quad IPv4 address.
    Ipv4,
    /// A 32-hex token, a UUID, or a TXT `id`, `cd`, `rm` or `bs` value.
    Token,
    /// A TXT `pt=` provisioning timestamp (the whole value).
    Timestamp,
    /// A friendly name (the whole value).
    Name,
}

impl Kind {
    fn rank(self) -> u8 {
        match self {
            Kind::Jid => 0,
            Kind::Serial(_) => 1,
            Kind::Item => 2,
            Kind::Mac => 3,
            Kind::Ipv4 => 4,
            Kind::Token => 5,
            Kind::Timestamp => 6,
            Kind::Name => 7,
        }
    }
}

/// One text identifier found in a payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Hit {
    pub start: usize,
    pub end: usize,
    pub kind: Kind,
    /// Model number known for the hit: the JID model, or the `tn=` of the same TXT record.
    pub model: Option<[u8; 4]>,
}

impl Hit {
    fn new(start: usize, end: usize, kind: Kind) -> Hit {
        Hit {
            start,
            end,
            kind,
            model: None,
        }
    }
}

pub(super) fn is_digit(b: u8) -> bool {
    b.is_ascii_digit()
}

fn is_alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

fn all_digits(b: &[u8]) -> bool {
    !b.is_empty() && b.iter().all(|c| c.is_ascii_digit())
}

fn all_hex(b: &[u8]) -> bool {
    !b.is_empty() && b.iter().all(|c| c.is_ascii_hexdigit())
}

fn find_from(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from >= hay.len() || hay.len() - from < needle.len() {
        return None;
    }
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

/// Every text identifier of a payload. `txt` lists the byte ranges of TXT record data (relative
/// to the payload), which are parsed as length-prefixed `key=value` strings.
pub(super) fn find_hits(p: &[u8], txt: &[Range<usize>]) -> Vec<Hit> {
    let mut hits = Vec::new();
    find_jids(p, &mut hits);
    find_serial_labels(p, &mut hits);
    find_wire_serials(p, &mut hits);
    for r in txt {
        if r.end <= p.len() && r.start <= r.end {
            find_txt(p, r.clone(), &mut hits);
        }
    }
    find_name_attrs(p, &mut hits);
    find_macs(p, &mut hits);
    find_ipv4(p, &mut hits);
    find_tokens(p, &mut hits);
    hits.sort_by_key(|h| (h.start, h.end, h.kind.rank()));
    hits.dedup_by_key(|h| (h.start, h.end, h.kind.rank()));
    hits
}

// ── JIDs and serials ──────────────────────────────────────────────────────────

const JID_FRIENDLY: &[u8] = b"</jid><friendlyName>";

fn find_jids(p: &[u8], hits: &mut Vec<Hit>) {
    let mut from = 0;
    while let Some(pos) = find_from(p, JID_DOMAIN, from) {
        from = pos + 1;
        if pos < 21 {
            continue;
        }
        let s = pos - 21;
        let c = &p[s..pos];
        let shape = all_digits(&c[0..4])
            && c[4] == b'.'
            && all_digits(&c[5..12])
            && c[12] == b'.'
            && all_digits(&c[13..21]);
        if !shape || (s > 0 && is_digit(p[s - 1])) {
            continue;
        }
        let mut model = [0u8; 4];
        model.copy_from_slice(&c[0..4]);
        let mut hit = Hit::new(s, pos, Kind::Jid);
        hit.model = Some(model);
        hits.push(hit);
        // The friendly name of the product that directly follows its JID element.
        let after = pos + JID_DOMAIN.len();
        if p.len() >= after && p[after..].starts_with(JID_FRIENDLY) {
            let name_start = after + JID_FRIENDLY.len();
            let window = &p[name_start..p.len().min(name_start + 65)];
            if let Some(len) = window.iter().position(|&b| b == b'<') {
                if len > 0 {
                    hits.push(Hit::new(name_start, name_start + len, Kind::Name));
                }
            }
        }
    }
}

fn find_serial_labels(p: &[u8], hits: &mut Vec<Hit>) {
    const PREFIX: &[u8] = b"beosound-";
    let mut i = 0;
    while i + PREFIX.len() < p.len() {
        if !p[i..i + PREFIX.len()].eq_ignore_ascii_case(PREFIX) {
            i += 1;
            continue;
        }
        let mut j = i + PREFIX.len();
        let word_start = j;
        while j < p.len() && p[j].is_ascii_alphabetic() {
            j += 1;
        }
        let word_len = j - word_start;
        if (1..=16).contains(&word_len) && p.get(j) == Some(&b'-') {
            let k = j + 1;
            if k + 8 <= p.len()
                && all_digits(&p[k..k + 8])
                && p.get(k + 8).is_none_or(|b| !is_alnum(*b))
            {
                hits.push(Hit::new(k, k + 8, Kind::Serial(SerialSource::Label)));
            }
        }
        i += PREFIX.len();
    }
}

/// Bounded digit runs of exactly eight digits that follow the length byte 0x08 of a DNS label
/// or precede `._speakerlink`.
fn find_wire_serials(p: &[u8], hits: &mut Vec<Hit>) {
    let mut i = 0;
    while i < p.len() {
        if !is_digit(p[i]) || (i > 0 && is_digit(p[i - 1])) {
            i += 1;
            continue;
        }
        let mut e = i;
        while e < p.len() && is_digit(p[e]) {
            e += 1;
        }
        if e - i == 8 {
            let prev_is_len = i > 0 && p[i - 1] == 0x08;
            let next_ok = p.get(e).is_none_or(|b| !is_alnum(*b));
            if (prev_is_len && next_ok) || p[e..].starts_with(b"._speakerlink") {
                hits.push(Hit::new(i, e, Kind::Serial(SerialSource::Wire)));
            }
        }
        i = e;
    }
}

// ── TXT strings ───────────────────────────────────────────────────────────────

fn find_txt(p: &[u8], r: Range<usize>, hits: &mut Vec<Hit>) {
    let mut entries: Vec<(Vec<u8>, Range<usize>)> = Vec::new();
    let mut pos = r.start;
    while pos < r.end {
        let len = usize::from(p[pos]);
        let s = pos + 1;
        let e = s + len;
        if e > r.end {
            break;
        }
        if let Some(eq) = p[s..e].iter().position(|&b| b == b'=') {
            entries.push((p[s..s + eq].to_ascii_lowercase(), s + eq + 1..e));
        }
        pos = e;
    }
    let model = entries
        .iter()
        .find(|(k, v)| k == b"tn" && v.len() == 4 && all_digits(&p[v.clone()]))
        .map(|(_, v)| {
            let mut m = [0u8; 4];
            m.copy_from_slice(&p[v.clone()]);
            m
        });
    for (key, v) in entries {
        if v.is_empty() {
            continue;
        }
        let value = &p[v.clone()];
        match key.as_slice() {
            b"sn" => {
                let mut hit = Hit::new(v.start, v.end, Kind::Serial(SerialSource::Txt));
                hit.model = model;
                hits.push(hit);
            }
            b"in" => hits.push(Hit::new(v.start, v.end, Kind::Item)),
            b"hn" => {
                let mut i = 0;
                while i < value.len() {
                    if !is_digit(value[i]) || (i > 0 && is_digit(value[i - 1])) {
                        i += 1;
                        continue;
                    }
                    let mut e = i;
                    while e < value.len() && is_digit(value[e]) {
                        e += 1;
                    }
                    if e - i == 8 {
                        let mut hit =
                            Hit::new(v.start + i, v.start + e, Kind::Serial(SerialSource::Txt));
                        hit.model = model;
                        hits.push(hit);
                    }
                    i = e;
                }
            }
            b"id" | b"cd" if value.len() == 32 && all_hex(value) => {
                hits.push(Hit::new(v.start, v.end, Kind::Token));
            }
            b"rm" if value.len() == 16 && all_hex(value) => {
                hits.push(Hit::new(v.start, v.end, Kind::Token));
            }
            b"bs" if value.len() == 12 && all_hex(value) => {
                hits.push(Hit::new(v.start, v.end, Kind::Token));
            }
            b"pt" => hits.push(Hit::new(v.start, v.end, Kind::Timestamp)),
            b"fn" | b"pn" | b"name" => hits.push(Hit::new(v.start, v.end, Kind::Name)),
            _ => {}
        }
    }
}

/// `name="value"` and `name='value'` attributes (XMPP stanzas).
fn find_name_attrs(p: &[u8], hits: &mut Vec<Hit>) {
    let mut from = 0;
    while let Some(pos) = find_from(p, b"name=", from) {
        from = pos + 1;
        if pos > 0 && !p[pos - 1].is_ascii_whitespace() {
            continue;
        }
        let q = pos + 5;
        let Some(&quote) = p.get(q) else { continue };
        if quote != b'"' && quote != b'\'' {
            continue;
        }
        let start = q + 1;
        let window = &p[start..p.len().min(start + 65)];
        if let Some(len) = window.iter().position(|&b| b == quote) {
            let value = &window[..len];
            if len > 0 && !value.iter().any(|&b| b == b'<' || b == b'>') {
                hits.push(Hit::new(start, start + len, Kind::Name));
            }
        }
    }
}

// ── MAC, IPv4 and token text ──────────────────────────────────────────────────

/// Hardware addresses written as six hex pairs joined by `:` or `-`.
fn find_macs(p: &[u8], hits: &mut Vec<Hit>) {
    let mut i = 0;
    while i + 17 <= p.len() {
        let w = &p[i..i + 17];
        let sep = w[2];
        let shape = (sep == b':' || sep == b'-')
            && (0..6).all(|g| w[g * 3].is_ascii_hexdigit() && w[g * 3 + 1].is_ascii_hexdigit())
            && (0..5).all(|g| w[g * 3 + 2] == sep);
        if shape {
            let prev_ok = i == 0
                || (!is_alnum(p[i - 1])
                    && !(p[i - 1] == sep && i >= 2 && p[i - 2].is_ascii_hexdigit()));
            // A longer group chain (an EUI-64 text form) is not a hardware address.
            let next_ok = match p.get(i + 17) {
                None => true,
                Some(&b) if is_alnum(b) => false,
                Some(&b) if b == sep => !p.get(i + 18).is_some_and(|c| c.is_ascii_hexdigit()),
                Some(_) => true,
            };
            if prev_ok && next_ok {
                hits.push(Hit::new(i, i + 17, Kind::Mac));
                i += 17;
                continue;
            }
        }
        i += 1;
    }
}

/// Parse the six bytes of a hit found by [`find_macs`].
pub(super) fn parse_mac(text: &[u8]) -> Option<[u8; 6]> {
    if text.len() != 17 {
        return None;
    }
    let mut m = [0u8; 6];
    for (g, byte) in m.iter_mut().enumerate() {
        let hi = (text[g * 3] as char).to_digit(16)?;
        let lo = (text[g * 3 + 1] as char).to_digit(16)?;
        *byte = (hi * 16 + lo) as u8;
    }
    Some(m)
}

/// Dotted-quad IPv4 addresses in canonical form (no leading zeros).
fn find_ipv4(p: &[u8], hits: &mut Vec<Hit>) {
    let mut i = 0;
    while i < p.len() {
        let starts_run = is_digit(p[i])
            && (i == 0
                || !(is_digit(p[i - 1]) || (p[i - 1] == b'.' && i >= 2 && is_digit(p[i - 2]))));
        if !starts_run {
            i += 1;
            continue;
        }
        if let Some(end) = ipv4_end(p, i) {
            hits.push(Hit::new(i, end, Kind::Ipv4));
            i = end;
        } else {
            i += 1;
        }
    }
}

fn ipv4_end(p: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;
    for group in 0..4 {
        let g0 = pos;
        while pos < p.len() && is_digit(p[pos]) && pos - g0 < 4 {
            pos += 1;
        }
        let len = pos - g0;
        if len == 0 || len > 3 {
            return None;
        }
        let value = p[g0..pos]
            .iter()
            .fold(0u32, |a, &b| a * 10 + u32::from(b - b'0'));
        if value > 255 || (len > 1 && p[g0] == b'0') {
            return None;
        }
        if group < 3 {
            if p.get(pos) != Some(&b'.') {
                return None;
            }
            pos += 1;
        }
    }
    // Not the head of a longer number or dotted chain.
    match (p.get(pos), p.get(pos + 1)) {
        (Some(&b), _) if is_digit(b) => None,
        (Some(b'.'), Some(&n)) if is_digit(n) => None,
        _ => Some(pos),
    }
}

/// Parse the four bytes of a hit found by [`find_ipv4`].
pub(super) fn parse_ipv4(text: &[u8]) -> Option<[u8; 4]> {
    let s = std::str::from_utf8(text).ok()?;
    s.parse::<std::net::Ipv4Addr>().ok().map(|a| a.octets())
}

/// 32-hex tokens and 8-4-4-4-12 UUIDs, bounded by non-alphanumeric bytes.
fn find_tokens(p: &[u8], hits: &mut Vec<Hit>) {
    // UUID form.
    const DASHES: [usize; 4] = [8, 13, 18, 23];
    let mut i = 0;
    while i + 36 <= p.len() {
        let w = &p[i..i + 36];
        let shape = (0..36).all(|k| {
            if DASHES.contains(&k) {
                w[k] == b'-'
            } else {
                w[k].is_ascii_hexdigit()
            }
        });
        if shape && (i == 0 || !is_alnum(p[i - 1])) && p.get(i + 36).is_none_or(|b| !is_alnum(*b)) {
            hits.push(Hit::new(i, i + 36, Kind::Token));
            i += 36;
        } else {
            i += 1;
        }
    }
    // 32 hex characters as one alphanumeric run.
    let mut i = 0;
    while i < p.len() {
        if !is_alnum(p[i]) || (i > 0 && is_alnum(p[i - 1])) {
            i += 1;
            continue;
        }
        let mut e = i;
        while e < p.len() && is_alnum(p[e]) {
            e += 1;
        }
        if e - i == 32 && all_hex(&p[i..e]) {
            hits.push(Hit::new(i, e, Kind::Token));
        }
        i = e;
    }
}

/// The token's value without dashes, in lower case.
pub(super) fn normalize_token(text: &[u8]) -> String {
    text.iter()
        .filter(|b| **b != b'-')
        .map(|b| b.to_ascii_lowercase() as char)
        .collect()
}

// ── Sweeps for learned values ─────────────────────────────────────────────────

/// Start offsets of `needle` as a bounded digit run (neither neighbour is a digit).
pub(super) fn find_digit_runs(p: &[u8], needle: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(pos) = find_from(p, needle, from) {
        from = pos + 1;
        let end = pos + needle.len();
        if (pos == 0 || !is_digit(p[pos - 1])) && p.get(end).is_none_or(|b| !is_digit(*b)) {
            out.push(pos);
        }
    }
    out
}

/// Start offsets of a lower-case `needle` matched case-insensitively with alphanumeric bounds.
pub(super) fn find_words(p: &[u8], needle_lower: &[u8]) -> Vec<usize> {
    let mut out = Vec::new();
    if needle_lower.is_empty() || p.len() < needle_lower.len() {
        return out;
    }
    let mut i = 0;
    while i + needle_lower.len() <= p.len() {
        let end = i + needle_lower.len();
        if p[i..end].eq_ignore_ascii_case(needle_lower)
            && (i == 0 || !is_alnum(p[i - 1]))
            && p.get(end).is_none_or(|b| !is_alnum(*b))
        {
            out.push(i);
            i = end;
        } else {
            i += 1;
        }
    }
    out
}

/// Ranges where a mapping original (lower case) occurs, case-insensitively. Text forms must not
/// be part of a longer word or dotted number; DNS-label forms (they start with a length byte
/// below 0x20) match raw.
pub(super) fn find_original(p: &[u8], orig_lower: &[u8]) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    if orig_lower.len() < 4 || p.len() < orig_lower.len() {
        return out;
    }
    let raw = orig_lower[0] < 0x20;
    let first_digit = is_digit(orig_lower[0]);
    let last_digit = is_digit(orig_lower[orig_lower.len() - 1]);
    let mut i = 0;
    while i + orig_lower.len() <= p.len() {
        let end = i + orig_lower.len();
        if p[i..end].eq_ignore_ascii_case(orig_lower) {
            let prev_ok = raw
                || i == 0
                || (!is_alnum(p[i - 1])
                    && !(first_digit && p[i - 1] == b'.' && i >= 2 && is_digit(p[i - 2])));
            let next_ok = raw
                || match (p.get(end), p.get(end + 1)) {
                    (None, _) => true,
                    (Some(&b), _) if is_alnum(b) => false,
                    (Some(b'.'), Some(&n)) if last_digit && is_digit(n) => false,
                    _ => true,
                };
            if prev_ok && next_ok {
                out.push(i..end);
                i = end;
                continue;
            }
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(p: &[u8], txt: &[Range<usize>]) -> Vec<Kind> {
        find_hits(p, txt).into_iter().map(|h| h.kind).collect()
    }

    #[test]
    fn bounded_digit_runs_ignore_longer_numbers() {
        let p = b"x12345678y 123456789 a12345678";
        assert_eq!(find_digit_runs(p, b"12345678"), vec![1, 22]);
    }

    #[test]
    fn ipv4_scanner_accepts_canonical_quads_only() {
        for (text, want) in [
            ("a=10.0.0.5;", true),
            ("1.2.3.4.5", false),
            ("01.2.3.4", false),
            ("256.1.1.1", false),
            ("x1.2.3", false),
            ("v1.2.3.4", true),
        ] {
            let found = kinds(text.as_bytes(), &[]).contains(&Kind::Ipv4);
            assert_eq!(found, want, "{text}");
        }
    }

    #[test]
    fn mac_scanner_skips_eui64_text_and_requires_bounds() {
        let ok = b"ba=00:09:a7:00:00:01.";
        assert!(kinds(ok, &[]).contains(&Kind::Mac));
        let eui = b"00:09:a7:ff:fe:00:00:01";
        assert!(!kinds(eui, &[]).contains(&Kind::Mac));
        let glued = b"x00:09:a7:00:00:01";
        assert!(!kinds(glued, &[]).contains(&Kind::Mac));
    }

    #[test]
    fn scanners_never_panic_on_truncated_input() {
        let sample =
            b"\x08\x31\x32\x33\x34\x35\x36\x37\x38\x0c_speakerlink beosound-level-12345678 \
            sn=12345678 name='abc' 00:11:22:33:44:55 1.2.3.4 \
            00000000-0000-4000-8000-000000000001 ";
        for cut in 0..sample.len() {
            let whole = std::iter::once(0..cut).collect::<Vec<_>>();
            let _ = find_hits(&sample[..cut], &whole);
        }
    }

    #[test]
    fn original_search_respects_word_bounds() {
        assert!(find_original(b"a 192.168.1.1 b", b"192.168.1.1").len() == 1);
        assert!(find_original(b"192.168.1.10", b"192.168.1.1").is_empty());
        assert!(find_original(b"x192.168.1.1", b"192.168.1.1").is_empty());
        assert_eq!(find_original(b"..\x04abcd\x01x", b"\x04abcd").len(), 1);
    }
}
