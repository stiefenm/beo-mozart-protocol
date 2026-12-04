//! XMPP/Beocore session stanza builders.
//!
//! This module provides pure string-building functions for the XMPP stanzas
//! the library sends during Beolink Multiroom session establishment
//! (code-derived). Which of these stanzas a speaker needs is not established
//! for every one of them; see the Open Questions of `docs/session-flow.md`.
//! All `build_*` functions are synchronous and have no I/O dependency.
//!
//! The async `start_xmpp_session` function (behind the `tokio` feature) manages
//! the two TCP connections to port 5222, the IQ dispatch state machine, and
//! the bidirectional XMPP handshake (the reverse handshake is sent by default;
//! in live A/B tests on one Beosound Emerge and one Beosound Level the speaker
//! sent its `session-request` without it, see `docs/session-flow.md` section 4).
//! It returns an `XmppSession` handle: both connections
//! stay open and keep answering IQs until the caller calls
//! `XmppSession::close`, which sends one `Disconnect` IQ
//! (`docs/session-flow.md` section 12.1) and closes both streams.
//! `run_xmpp_session` is the older detached form of the same flow.
//!
//! ## Security note
//!
//! JID strings embedded in XML stanzas must not contain XML special characters.
//! The [`validate_jid`] helper rejects XML special characters (`<`, `>`, `&`,
//! `"`, `'`). Most `build_*` functions call this in debug builds via
//! `debug_assert!`; [`build_disconnect`] validates in every build profile and
//! returns an error, because its session id embeds peer-supplied values. The
//! async session runner validates all network-sourced
//! inputs at the point of extraction:
//! - `from_jid`: validated via [`validate_jid`] before any builder call
//! - `speaker_jid` and `our_jid` passed to the session entry points
//!   (`start_xmpp_session`, `run_xmpp_session`): validated via [`validate_jid`] before any
//!   connection is opened
//! - `iq_id`: validated via `validate_xml_attr` in the IQ dispatch loop
//! - `receiverAddress`: validated as a parseable IP address

use crate::BeoMozartError;

// ── Identity constants ────────────────────────────────────────────────────

/// Our SSRC for RTP streams: `"MOZR"` in ASCII hex.
///
/// Value: `0x4D4F5A52` = 1297046098 decimal.
pub const OUR_SSRC: u32 = 0x4D4F5A52;

/// Our display name for XMPP disco#info identity.
pub const OUR_NAME: &str = "beo-mozart";

/// Value the library advertises in the `ver` TXT key of its `_beocore._tcp`
/// mDNS record (code-derived). It is used for that TXT key only (by the `mdns`
/// module and by the avahi publisher of the `beo-stream` tool) and is not part
/// of any disco#info answer.
///
/// The source this constant was taken from records it as seen verbatim in
/// announcements of a Beosound Level and a Beosound Emerge
/// (`docs/session-flow.md` and `docs/mdns-services.md` quote that record). The
/// reference capture holds no `_beocore._tcp` record, so the observation is not
/// traced to a capture.
///
/// The value is not the XEP-0115 hash of the library's own disco#info answer:
/// the identity `client/product//beo-mozart` plus the seven [`DISCO_FEATURES`]
/// give `uBV0RIiOlzY2vA6vrmImE1/A1bY=` (recomputed 2026-12-02,
/// `docs/mdns-services.md`, section "ver Hash Computation (XEP-0115)"). Whether
/// a speaker checks the value is untested. The advertised value is unchanged.
pub const VER: &str = "dSsQBJenapvOryzvtU90IM7SI+o=";

/// The seven Beocore features the library lists in its disco#info answer
/// (code-derived).
///
/// Whether a speaker checks these features, or ends the handshake when one is
/// missing, is untested; see the Open Questions of `docs/session-flow.md`.
pub const DISCO_FEATURES: &[&str] = &[
    "beocore.player.1",
    "beocore.notifications.1",
    "beocore.tunnel.1",
    "beocore.product.1",
    "beocore.configuration.1",
    "beocore.leaderless.1",
    "beocore.player.2",
];

// ── Security helper ───────────────────────────────────────────────────────

/// Validate that a JID string contains only characters safe for embedding in
/// XML attribute values.
///
/// A valid B&O product JID has the form:
/// `{digits}.{digits}.{digits}@products.bang-olufsen.com`
///
/// This function permits alphanumeric characters, dots (`.`), hyphens (`-`),
/// at-signs (`@`), underscores (`_`), and forward slashes (`/`).
/// XML special characters (`<`, `>`, `&`, `"`, `'`) are rejected.
///
/// # Errors
///
/// Returns `BeoMozartError::XmppSession` if the JID is empty or contains
/// XML-unsafe characters.
pub fn validate_jid(jid: &str) -> Result<(), BeoMozartError> {
    if jid.is_empty() {
        return Err(BeoMozartError::XmppSession("JID is empty".into()));
    }
    for ch in jid.chars() {
        if matches!(ch, '<' | '>' | '&' | '"' | '\'') {
            return Err(BeoMozartError::XmppSession(format!(
                "JID contains XML-unsafe character '{}': {}",
                ch, jid
            )));
        }
    }
    Ok(())
}

/// Validate that a string is safe for embedding in an XML attribute value.
///
/// Rejects the same characters as [`validate_jid`] but uses a generic error
/// message suitable for non-JID values (e.g., IQ `id` attributes extracted
/// from network input).
fn validate_xml_attr(value: &str, attr_name: &str) -> Result<(), BeoMozartError> {
    for ch in value.chars() {
        if matches!(ch, '<' | '>' | '&' | '"' | '\'') {
            return Err(BeoMozartError::XmppSession(format!(
                "{} contains XML-unsafe character '{}': {}",
                attr_name, ch, value
            )));
        }
    }
    Ok(())
}

// ── Stanza builders ───────────────────────────────────────────────────────

/// Build the XMPP stream opening tag.
///
/// Attribute order emitted by the library: `xmlns`, `version`, `xmlns:stream`,
/// `from`, `to`.
///
/// # What the library emits
///
/// All of the following is code-derived (`docs/session-flow.md` section 3.2):
///
/// - No XML declaration (`<?xml ...?>`).
/// - No `<stream:features>` element.
/// - No `id` attribute.
/// - The fixed attribute order above (the XML specification does not require
///   an order).
///
/// Speakers proceeded with the handshake after this header in live sessions
/// (2026-12-01). What a speaker does with a deviating header (an XML
/// declaration, an `id` attribute, another attribute order) is untested; no
/// retained capture or dated test shows it. See the Open Questions of
/// `docs/session-flow.md`.
///
/// # Panics
///
/// Panics in debug builds if either JID contains XML-unsafe characters
/// (see [`validate_jid`]).
pub fn build_stream_stream(from_jid: &str, to_jid: &str) -> String {
    debug_assert!(validate_jid(from_jid).is_ok(), "from_jid is not XML-safe");
    debug_assert!(validate_jid(to_jid).is_ok(), "to_jid is not XML-safe");
    format!(
        r#"<stream:stream xmlns="jabber:client" version="1.0" xmlns:stream="http://etherx.jabber.org/streams" from="{}" to="{}">"#,
        from_jid, to_jid
    )
}

/// Build a disco#info response IQ stanza with the seven Beocore features.
///
/// Returns an `<iq type="result">` containing a `<query>` element with the
/// client identity and the seven [`DISCO_FEATURES`] feature elements
/// (code-derived).
///
/// Whether a speaker checks the feature list, or ends the handshake when a
/// feature is missing, is untested; see the Open Questions of
/// `docs/session-flow.md`.
pub fn build_disco_info_result(query_id: &str, from_jid: &str, to_jid: &str) -> String {
    debug_assert!(validate_jid(from_jid).is_ok(), "from_jid is not XML-safe");
    debug_assert!(validate_jid(to_jid).is_ok(), "to_jid is not XML-safe");
    let feats: String = DISCO_FEATURES
        .iter()
        .map(|f| format!(r#"<feature var="{}"></feature>"#, f))
        .collect();

    format!(
        r#"<iq id="{}" to="{}" from="{}" type="result"><query xmlns="http://jabber.org/protocol/disco#info"><identity category="client" name="{}" type="product"></identity>{}</query></iq>"#,
        query_id, to_jid, from_jid, OUR_NAME, feats
    )
}

/// Build the FullStatus `<message>` stanza the library sends when it receives
/// a `<message>` stanza containing a `_notification` element (a notification
/// probe). The answer to an IQ `_notification-subscribe` is
/// [`build_notification_subscribe_result`].
///
/// The stanza carries four `NOTIFICATION` items (code-derived):
/// - `SOURCE` — with `<inUse>1</inUse>`, `<linkable>1</linkable>`,
///   `<state>play</state>`, and a `_capabilities` block including
///   `audioTransport` version 2 and `codecSupport` for LC3plus and LPCM24.
/// - `PROGRESS_INFORMATION` — state=play.
/// - `VOLUME` — level, muted=false, range.
/// - `SOFTWARE_UPDATE_STATE` — state=idle.
///
/// The native FullStatus in the reference capture (frames 188-190,
/// `docs/session-flow.md` section 6.2) also holds a `NOW_PLAYING_NET_RADIO`
/// item for its radio source and no `audioTransport` element. Whether a speaker
/// needs each item or element before it sends `session-request` is untested;
/// see the Open Questions of `docs/session-flow.md`.
pub fn build_full_status(from_jid: &str, to_jid: &str) -> String {
    debug_assert!(validate_jid(from_jid).is_ok(), "from_jid is not XML-safe");
    debug_assert!(validate_jid(to_jid).is_ok(), "to_jid is not XML-safe");

    let now = current_timestamp();
    let source_id = format!("generator:{}", from_jid);

    format!(
        r#"<message to="{to}" from="{from}"><body><_notification xmlns="beocore.notifications.1"><NOTIFICATION><type>SOURCE</type><kind>source</kind><data><primary>{source_id}</primary><primaryJid>{from}</primaryJid><primaryExperience><source><id>{source_id}</id><friendlyName>Tone Generator</friendlyName><sourceType><type>TONE GENERATOR</type></sourceType><category>MUSIC</category><inUse>1</inUse><profile></profile><linkable>1</linkable><recommendedIrMapping></recommendedIrMapping><contentProtection><schemeList><item>NONE</item></schemeList></contentProtection><embeddedBinary><schemeList></schemeList></embeddedBinary><product><jid>{from}</jid><friendlyName>{name}</friendlyName></product></source><lastUsed>{now}</lastUsed><state>play</state><listener></listener><_capabilities><supportedNotifications><item><type>SOURCE</type><kind>source</kind></item><item><type>SOURCE_EXPERIENCE_CHANGED</type><kind>source</kind></item><item><type>PLAY_QUEUE_CHANGED</type><kind>playing</kind></item><item><type>NOW_PLAYING_ENDED</type><kind>playing</kind></item><item><type>STREAMING_STATUS</type><kind>streaming</kind></item><item><type>PROGRESS_INFORMATION</type><kind>playing</kind></item></supportedNotifications><audioTransport version="2"><codecSupport><codec id="lc3plus"><rate>48000</rate></codec><codec id="lpcm24"><rate>48000</rate></codec></codecSupport></audioTransport></_capabilities></primaryExperience></data></NOTIFICATION><NOTIFICATION><type>PROGRESS_INFORMATION</type><kind>playing</kind><data><state>play</state><position>0</position><seekSupported>0</seekSupported></data></NOTIFICATION><NOTIFICATION><type>VOLUME</type><kind>renderer</kind><data><speaker><level>30</level><muted>0</muted><range><minimum>0</minimum><maximum>100</maximum></range></speaker></data></NOTIFICATION><NOTIFICATION><type>SOFTWARE_UPDATE_STATE</type><kind>device</kind><data><state>idle</state></data></NOTIFICATION></_notification></body></message>"#,
        to = to_jid,
        from = from_jid,
        source_id = source_id,
        name = OUR_NAME,
        now = now,
    )
}

/// Build a presence stanza for XMPP unsubscribe.
///
/// Nothing in the library calls this builder outside its unit tests; the
/// current session flow does not send the presence stanza. The reverse
/// handshake sends [`build_unsubscribe_set`] instead.
pub fn build_unsubscribe(from_jid: &str, to_jid: &str) -> String {
    debug_assert!(validate_jid(from_jid).is_ok(), "from_jid is not XML-safe");
    debug_assert!(validate_jid(to_jid).is_ok(), "to_jid is not XML-safe");
    format!(
        r#"<presence type="unsubscribe" from="{}" to="{}"/>"#,
        from_jid, to_jid
    )
}

/// Build a negotiation-request IQ stanza.
///
/// The request lists codec preferences (LC3plus and LPCM24), SPTP support, our
/// IP address and SSRC. Nothing in the library calls this builder outside its
/// unit tests; the reverse handshake sends [`build_negotiation_request_query`]
/// instead, which carries no `ip` or `ssrc` element.
pub fn build_negotiation_request(from_jid: &str, to_jid: &str, our_ip: &str, ssrc: u32) -> String {
    debug_assert!(validate_jid(from_jid).is_ok(), "from_jid is not XML-safe");
    debug_assert!(validate_jid(to_jid).is_ok(), "to_jid is not XML-safe");
    format!(
        r#"<iq id="102" to="{}" from="{}" type="get"><negotiation-request xmlns="beocore.player.2"><fps/><rtp><header>urn:ietf:params:rtp-hdrext:toffset</header><codec id="lc3plus"><rate>48000</rate></codec><codec id="lpcm24"><rate>48000</rate></codec></rtp><sptp/><ip>{}</ip><ssrc>{}</ssrc></negotiation-request></iq>"#,
        to_jid, from_jid, our_ip, ssrc
    )
}

/// Build a negotiation-result IQ stanza in response to the speaker's `negotiation-request`.
///
/// The library answers the speaker's own `negotiation-request` with it
/// (code-derived). The result carries:
/// - Our RTP SSRC (`ssrc`) and port (30000)
/// - Codec payloads: lpcm24 (PT=96) and lc3plus HR (PT=97) at 48 kHz
/// - Our SPTP port (3195)
///
/// The reference capture holds no negotiation exchange. Whether a speaker needs
/// this answer before it sends `session-request` is untested; see
/// `docs/session-flow.md` section 8 and its Open Questions.
///
/// The SSRC value is embedded as a decimal integer (e.g. `1297046098` for
/// `OUR_SSRC = 0x4D4F5A52`).
///
/// # Security
///
/// `from_jid` and `to_jid` are validated via `debug_assert!(validate_jid(...).is_ok())`.
/// The `query_id` must be validated by the caller before passing here (see
/// `validate_xml_attr` at the IQ dispatch loop entry point).
pub fn build_negotiation_result(query_id: &str, from_jid: &str, to_jid: &str, ssrc: u32) -> String {
    debug_assert!(validate_jid(from_jid).is_ok(), "from_jid is not XML-safe");
    debug_assert!(validate_jid(to_jid).is_ok(), "to_jid is not XML-safe");
    format!(
        r#"<iq id="{}" to="{}" from="{}" type="result"><negotiation-result xmlns="beocore.player.2"><streaming-v2><rtp ssrc="{}" port="30000"><header id="1" urn="urn:ietf:params:rtp-hdrext:toffset"/><payload id="96" codec="lpcm24" rate="48000"/><payload id="97" codec="lc3plus" rate="48000"/></rtp><sptp port="3195"/></streaming-v2></negotiation-result></iq>"#,
        query_id, to_jid, from_jid, ssrc
    )
}

/// Build a result IQ stanza acknowledging `_notification-subscribe`.
///
/// Sent after receiving a `_notification-subscribe` IQ from the speaker.
/// The result contains the FullStatus payload.
pub fn build_notification_subscribe_result(query_id: &str, from_jid: &str, to_jid: &str) -> String {
    debug_assert!(validate_jid(from_jid).is_ok(), "from_jid is not XML-safe");
    debug_assert!(validate_jid(to_jid).is_ok(), "to_jid is not XML-safe");
    let now = current_timestamp();
    let source_id = format!("generator:{}", from_jid);

    format!(
        r#"<iq id="{id}" to="{to}" from="{from}" type="result"><_notification-subscribe xmlns="beocore.notifications.1"><FullStatus><status><item><type>SOURCE</type><kind>source</kind><data><primary>{source_id}</primary><primaryJid>{from}</primaryJid><primaryExperience><source><id>{source_id}</id><friendlyName>Tone Generator</friendlyName><sourceType><type>TONE GENERATOR</type></sourceType><category>MUSIC</category><inUse>1</inUse><profile></profile><linkable>1</linkable><recommendedIrMapping></recommendedIrMapping><contentProtection><schemeList><item>NONE</item></schemeList></contentProtection><embeddedBinary><schemeList></schemeList></embeddedBinary><product><jid>{from}</jid><friendlyName>{name}</friendlyName></product></source><lastUsed>{now}</lastUsed><state>play</state><listener></listener><_capabilities><supportedNotifications><item><type>SOURCE</type><kind>source</kind></item><item><type>SOURCE_EXPERIENCE_CHANGED</type><kind>source</kind></item><item><type>PLAY_QUEUE_CHANGED</type><kind>playing</kind></item><item><type>NOW_PLAYING_ENDED</type><kind>playing</kind></item><item><type>STREAMING_STATUS</type><kind>streaming</kind></item><item><type>PROGRESS_INFORMATION</type><kind>playing</kind></item></supportedNotifications><audioTransport version="2"><codecSupport><codec id="lc3plus"><rate>48000</rate></codec><codec id="lpcm24"><rate>48000</rate></codec></codecSupport></audioTransport></_capabilities></primaryExperience></data></item><item><type>PROGRESS_INFORMATION</type><kind>playing</kind><data><state>play</state><position>0</position><seekSupported>0</seekSupported></data></item><item><type>VOLUME</type><kind>renderer</kind><data><speaker><level>30</level><muted>0</muted><range><minimum>0</minimum><maximum>100</maximum></range></speaker></data></item><item><type>SOFTWARE_UPDATE_STATE</type><kind>device</kind><data><state>idle</state></data></item></status></FullStatus></_notification-subscribe></iq>"#,
        id = query_id,
        to = to_jid,
        from = from_jid,
        source_id = source_id,
        name = OUR_NAME,
        now = now,
    )
}

/// XMPP stream end tag, sent when a stream is closed cleanly.
pub const STREAM_CLOSE: &str = "</stream:stream>";

/// Build the `Disconnect` IQ that ends a Beolink session
/// (`docs/session-flow.md` section 12.1).
///
/// The leader sends it on the **inbound** connection (the one the speaker
/// initiated to `leader:5222`); `connection_id` is the session id from the
/// session ack. The output carries no whitespace between elements:
///
/// ```xml
/// <iq id="999" to="{speaker_jid}" from="{leader_jid}" type="set"><Disconnect xmlns="beocore.player.1"><connectionId>{session_id}</connectionId></Disconnect></iq>
/// ```
///
/// # Errors
///
/// Returns `BeoMozartError::XmppSession` if either JID is empty or unsafe, or
/// if `iq_id` or `connection_id` contains an XML-special character. The check
/// runs in release builds too: the session id is built from the
/// peer-supplied JID and IQ id, so it is untrusted input.
pub fn build_disconnect(
    iq_id: &str,
    from_jid: &str,
    to_jid: &str,
    connection_id: &str,
) -> Result<String, BeoMozartError> {
    validate_jid(from_jid)?;
    validate_jid(to_jid)?;
    validate_xml_attr(iq_id, "iq_id")?;
    validate_xml_attr(connection_id, "connection_id")?;
    Ok(format!(
        r#"<iq id="{}" to="{}" from="{}" type="set"><Disconnect xmlns="beocore.player.1"><connectionId>{}</connectionId></Disconnect></iq>"#,
        iq_id, to_jid, from_jid, connection_id
    ))
}

// ── XML parsing helpers ───────────────────────────────────────────────────

/// Extract an XML attribute value by name from a string fragment.
///
/// Uses simple string matching — not a full XML parser. This is intentional:
/// the protocol requires exact byte fidelity in outgoing stanzas, and incoming
/// stanzas are parsed for specific known attributes only.
///
/// Reads double-quoted attributes only (`name="value"`); single-quoted values
/// are not matched. Every captured B&O stanza uses double quotes.
///
/// Returns `None` if the attribute is not found.
pub fn extract_attr(xml: &str, attr_name: &str) -> Option<String> {
    let pattern = format!(r#"{}=""#, attr_name);
    let mut search_from = 0;
    while let Some(pos) = xml[search_from..].find(&pattern) {
        let abs_pos = search_from + pos;
        // Ensure this is a whole attribute name (preceded by space, <, or start of string).
        if abs_pos > 0 {
            let prev = xml.as_bytes()[abs_pos - 1];
            if prev != b' ' && prev != b'<' && prev != b'\t' && prev != b'\n' {
                search_from = abs_pos + 1;
                continue;
            }
        }
        let value_start = abs_pos + pattern.len();
        let rest = &xml[value_start..];
        let end = rest.find('"')?;
        return Some(rest[..end].to_string());
    }
    None
}

// ── Outgoing handshake builders ──────────────────────────────────────────
// The library sends these three queries in the reverse handshake (code-derived).
// The shipped reference capture holds no such exchange: it starts after both
// XMPP connections were already open.

/// Build disco#info GET query (asks speaker for its capabilities).
pub fn build_disco_info_query(iq_id: &str, to_jid: &str, from_jid: &str) -> String {
    format!(
        r#"<iq id="{}" to="{}" from="{}" type="get"><query xmlns="http://jabber.org/protocol/disco#info"></query></iq>"#,
        iq_id, to_jid, from_jid
    )
}

/// Build _notification-unsubscribe SET (clears prior subscription state).
pub fn build_unsubscribe_set(iq_id: &str, to_jid: &str, from_jid: &str) -> String {
    format!(
        r#"<iq id="{}" to="{}" from="{}" type="set"><_notification-unsubscribe xmlns="beocore.notifications.1"></_notification-unsubscribe></iq>"#,
        iq_id, to_jid, from_jid
    )
}

/// Build negotiation-request GET (queries speaker's streaming capabilities).
pub fn build_negotiation_request_query(iq_id: &str, to_jid: &str, from_jid: &str) -> String {
    format!(
        r#"<iq id="{}" to="{}" from="{}" type="get"><negotiation-request xmlns="beocore.player.2"><fps/><rtp><header>urn:ietf:params:rtp-hdrext:toffset</header><codec id="lc3plus"><rate>48000</rate></codec><codec id="lpcm24"><rate>48000</rate></codec></rtp><sptp/></negotiation-request></iq>"#,
        iq_id, to_jid, from_jid
    )
}

// ── Stanza reassembly ─────────────────────────────────────────────────────

/// Upper bound on bytes retained while waiting for a stanza to complete.
///
/// A peer that never finishes a stanza cannot grow memory past this.
pub const MAX_STANZA_BUFFER: usize = 65_536;

/// Reassembles top-level `<iq>` / `<message>` stanzas from TCP reads.
///
/// TCP gives no message boundaries: one read may carry half a stanza or
/// several. Feed every read to [`StanzaBuffer::push`]; it returns each
/// complete stanza exactly once, in order, and keeps any incomplete tail for
/// the next read. Bytes before the first stanza (stream header, stream
/// features, whitespace) are discarded.
#[derive(Debug, Default)]
pub struct StanzaBuffer {
    buf: Vec<u8>,
}

/// Where the next stanza starts in a byte slice.
enum StanzaStart {
    /// A full start-tag name at `index`, with the end-tag name to look for.
    Found(usize, &'static [u8]),
    /// A possible-but-truncated start at `index`; wait for more bytes.
    Partial(usize),
    None,
}

fn is_tag_boundary(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r' | b'>' | b'/')
}

fn find_stanza_start(buf: &[u8]) -> StanzaStart {
    const NAMES: [(&[u8], &[u8]); 2] = [(b"<iq", b"</iq>"), (b"<message", b"</message>")];
    let mut i = 0;
    while i < buf.len() {
        if buf[i] != b'<' {
            i += 1;
            continue;
        }
        let tail = &buf[i..];
        for (name, end) in NAMES {
            if tail.len() > name.len() {
                if tail.starts_with(name) && is_tag_boundary(tail[name.len()]) {
                    return StanzaStart::Found(i, end);
                }
            } else if name.starts_with(tail) {
                // Buffer ends inside (or exactly at) the tag name.
                return StanzaStart::Partial(i);
            }
        }
        i += 1;
    }
    StanzaStart::None
}

/// Index of the `>` that closes the start tag beginning at `start`, ignoring
/// any `>` inside quoted attribute values.
fn find_start_tag_end(buf: &[u8], start: usize) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (off, &b) in buf[start..].iter().enumerate() {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None => match b {
                b'"' | b'\'' => quote = Some(b),
                b'>' => return Some(start + off),
                _ => {}
            },
        }
    }
    None
}

impl StanzaBuffer {
    /// Create an empty buffer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Append `chunk` and return every stanza that is now complete.
    ///
    /// # Errors
    ///
    /// Returns `BeoMozartError::XmppSession` (and clears the buffer) if more
    /// than [`MAX_STANZA_BUFFER`] bytes are retained without completing a
    /// stanza. The caller should end that connection.
    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<String>, BeoMozartError> {
        self.buf.extend_from_slice(chunk);
        let mut out = Vec::new();

        loop {
            let (start, end_tag) = match find_stanza_start(&self.buf) {
                StanzaStart::Found(i, end) => (i, end),
                StanzaStart::Partial(i) => {
                    self.buf.drain(..i);
                    break;
                }
                StanzaStart::None => {
                    self.buf.clear();
                    break;
                }
            };
            // Discard everything before the stanza.
            self.buf.drain(..start);

            let Some(gt) = find_start_tag_end(&self.buf, 0) else {
                break; // start tag incomplete
            };
            let stanza_end = if self.buf[gt - 1] == b'/' {
                // Self-closing start tag: decided by the byte before the first
                // unquoted `>`, never by a `/>` somewhere inside the body.
                gt + 1
            } else {
                match self.buf[gt + 1..]
                    .windows(end_tag.len())
                    .position(|w| w == end_tag)
                {
                    Some(p) => gt + 1 + p + end_tag.len(),
                    None => break, // end tag not yet received
                }
            };
            let stanza: Vec<u8> = self.buf.drain(..stanza_end).collect();
            out.push(String::from_utf8_lossy(&stanza).into_owned());
        }

        if self.buf.len() > MAX_STANZA_BUFFER {
            self.buf.clear();
            return Err(BeoMozartError::XmppSession(format!(
                "stanza exceeds {} bytes without completing",
                MAX_STANZA_BUFFER
            )));
        }
        Ok(out)
    }
}

// ── Session types ─────────────────────────────────────────────────────────

/// Information extracted from the speaker's `session-request` IQ stanza.
///
/// Returned by `run_xmpp_session` (requires `tokio` feature) after a successful bidirectional handshake.
///
/// The struct is `#[non_exhaustive]`: the library creates it, callers read its
/// fields, and a pattern that destructures it needs `..`. Later versions can add
/// fields without a breaking release.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct XmppSessionInfo {
    /// IP address where the speaker wants to receive RTP packets.
    pub receiver_address: String,
    /// UDP port for RTP (typically 30000).
    pub receiver_port: u16,
    /// Session identifier for subsequent Disconnect IQs.
    pub session_id: String,
    /// Negotiated codec name (e.g., `"lc3plus"`, `"lpcm24"`).
    pub codec: String,
    /// Render delay in milliseconds. Currently always `0`: the XMPP session code
    /// sets it to 0 and reads no value from the speaker. Where the value should
    /// come from and whether the leader should apply it are open
    /// (docs/mdns-services.md `renderDelayMs`; docs/rtp-bede.md, Open Questions).
    ///
    /// Deprecated: the native leader in the reference capture adds no render delay
    /// to the BEDE stamp; it stamps about 4 ms behind its own SPTP clock
    /// (docs/rtp-bede.md, Render Delay Compensation). To shift playout time use a
    /// lead instead (`SessionConfig::lead_ms`, `rtp_bede::run_rtp_sender_with_lead`,
    /// `beo-stream --lead-ms`).
    #[deprecated(
        note = "always 0 and never read from the speaker; the native leader adds no render delay to the BEDE stamp; shift playout with a lead instead (SessionConfig::lead_ms, rtp_bede::run_rtp_sender_with_lead, beo-stream --lead-ms)"
    )]
    pub render_delay_ms: u32,
}

// ── Async session runner (tokio feature) ─────────────────────────────────

#[cfg(feature = "tokio")]
pub use tokio_impl::{
    run_xmpp_session, start_xmpp_session, start_xmpp_session_with_reverse_handshake, XmppSession,
};

#[cfg(feature = "tokio")]
mod tokio_impl {
    use super::*;
    use std::future::Future;
    use std::net::{IpAddr, SocketAddr};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};
    use tokio::task::JoinHandle;
    use tracing::{debug, info, warn};

    /// IQ id used for the Disconnect we send (matches `docs/session-flow.md` 12.1).
    const DISCONNECT_IQ_ID: &str = "999";

    /// How long the outbound task waits at shutdown for an inbound target
    /// connection to send the Disconnect before it considers sending it itself.
    const OUTBOUND_DISCONNECT_GRACE: Duration = Duration::from_millis(200);

    /// How long [`XmppSession::close`] waits for connection tasks before aborting them.
    const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

    /// Maximum number of non-target peers held open at once. A peer
    /// beyond the limit is dropped; the speaker retry-flood this was meant to
    /// avoid only matters for the peers we actually serve.
    const NON_TARGET_LIMIT: usize = 32;

    /// A held non-target connection is released after this long without data.
    const NON_TARGET_IDLE: Duration = Duration::from_secs(300);

    /// How long a non-target peer has to send its stream header.
    const NON_TARGET_PREAMBLE_TIMEOUT: Duration = Duration::from_secs(2);

    // ── Shared session state ──────────────────────────────────────────

    /// State shared by the accept loop, the connection tasks and the
    /// [`XmppSession`] handle.
    struct SessionShared {
        /// `false` until the session is closing; connection tasks select on it.
        shutdown_tx: watch::Sender<bool>,
        /// `true` once the target speaker sent a Disconnect.
        left_tx: watch::Sender<bool>,
        /// Session id of the most recent session ack (the Disconnect `connectionId`).
        session_id: Mutex<Option<String>>,
        /// Set (compare-and-swap) by whichever task sends the Disconnect.
        disconnect_sent: AtomicBool,
        /// Number of inbound target connections currently open.
        inbound_open: AtomicUsize,
        /// Number of those whose stream header is addressed (`to=`) to our current JID.
        /// Diagnostic only: a speaker that connects from a cached mDNS entry of an
        /// earlier run addresses that run's JID instead.
        inbound_to_us: AtomicUsize,
        /// Tracked tasks (accept loop, target connections, outbound).
        tasks: Mutex<Vec<JoinHandle<()>>>,
    }

    impl SessionShared {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                shutdown_tx: watch::channel(false).0,
                left_tx: watch::channel(false).0,
                session_id: Mutex::new(None),
                disconnect_sent: AtomicBool::new(false),
                inbound_open: AtomicUsize::new(0),
                inbound_to_us: AtomicUsize::new(0),
                tasks: Mutex::new(Vec::new()),
            })
        }

        fn shutdown_rx(&self) -> watch::Receiver<bool> {
            self.shutdown_tx.subscribe()
        }

        fn begin_shutdown(&self) {
            self.shutdown_tx.send_replace(true);
        }

        fn mark_speaker_left(&self) {
            self.left_tx.send_replace(true);
        }

        fn set_session_id(&self, id: &str) {
            *self.session_id.lock().unwrap_or_else(|e| e.into_inner()) = Some(id.to_string());
        }

        fn session_id(&self) -> Option<String> {
            self.session_id
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        }

        fn inbound_open(&self) -> usize {
            self.inbound_open.load(Ordering::SeqCst)
        }

        fn inbound_addressed_to_us(&self) -> usize {
            self.inbound_to_us.load(Ordering::SeqCst)
        }

        /// Decide whether the caller sends the (single) Disconnect.
        ///
        /// Returns the session id to disconnect when a session exists, the
        /// speaker has not already left, and no other task sent it first.
        fn claim_disconnect(&self) -> Option<String> {
            if *self.left_tx.borrow() {
                return None; // the speaker already ended the session
            }
            let sid = self.session_id()?;
            self.disconnect_sent
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .ok()
                .map(|_| sid)
        }

        /// Spawn a tracked task; finished handles are pruned on every spawn.
        fn spawn<F>(&self, fut: F)
        where
            F: Future<Output = ()> + Send + 'static,
        {
            let handle = tokio::spawn(fut);
            let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
            tasks.retain(|h| !h.is_finished());
            tasks.push(handle);
        }

        fn take_tasks(&self) -> Vec<JoinHandle<()>> {
            std::mem::take(&mut *self.tasks.lock().unwrap_or_else(|e| e.into_inner()))
        }
    }

    /// Resolve once the session is closing (or all senders are gone).
    async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
        let _ = rx.wait_for(|closing| *closing).await;
    }

    /// Counts an open inbound target connection for the lifetime of the guard.
    struct InboundGuard {
        shared: Arc<SessionShared>,
        addressed_to_us: bool,
    }

    impl InboundGuard {
        fn new(shared: Arc<SessionShared>) -> Self {
            shared.inbound_open.fetch_add(1, Ordering::SeqCst);
            Self {
                shared,
                addressed_to_us: false,
            }
        }

        /// Record that this connection's stream header is addressed to our current JID.
        fn mark_addressed_to_us(&mut self) {
            if !self.addressed_to_us {
                self.addressed_to_us = true;
                self.shared.inbound_to_us.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    impl Drop for InboundGuard {
        fn drop(&mut self) {
            self.shared.inbound_open.fetch_sub(1, Ordering::SeqCst);
            if self.addressed_to_us {
                self.shared.inbound_to_us.fetch_sub(1, Ordering::SeqCst);
            }
        }
    }

    /// Sets shutdown when dropped while armed (a start that failed or was cancelled).
    struct ShutdownOnDrop(Option<Arc<SessionShared>>);

    impl Drop for ShutdownOnDrop {
        fn drop(&mut self) {
            if let Some(shared) = self.0.take() {
                shared.begin_shutdown();
            }
        }
    }

    /// Send the Disconnect (when this task wins the claim and `allow_disconnect`
    /// is set), then the stream end tag, then close our write half.
    async fn send_disconnect_and_close(
        stream: &mut TcpStream,
        shared: &SessionShared,
        our_jid: &str,
        peer_jid: &str,
        allow_disconnect: bool,
    ) {
        if allow_disconnect {
            if let Some(session_id) = shared.claim_disconnect() {
                match build_disconnect(DISCONNECT_IQ_ID, our_jid, peer_jid, &session_id) {
                    Ok(xml) => match stream.write_all(xml.as_bytes()).await {
                        Ok(()) => info!("Disconnect sent (connectionId={})", session_id),
                        Err(e) => warn!("failed to send Disconnect: {}", e),
                    },
                    Err(e) => warn!("not sending Disconnect, unsafe value: {}", e),
                }
            }
        }
        close_stream(stream).await;
    }

    /// Send the stream end tag and shut down our write half (best effort).
    async fn close_stream(stream: &mut TcpStream) {
        let _ = stream.write_all(STREAM_CLOSE.as_bytes()).await;
        let _ = stream.shutdown().await;
    }

    // ── IQ dispatch ───────────────────────────────────────────────────

    /// Result of handling an IQ stanza.
    #[derive(Debug)]
    enum IqResult {
        Session(XmppSessionInfo),
        /// The target speaker sent a Disconnect: the session is over.
        SpeakerLeft,
    }

    /// Parse and dispatch exactly one stanza (`<iq>` or `<message>`).
    ///
    /// `stanza` must be a single complete stanza as produced by
    /// [`StanzaBuffer::push`]. Returns response XML strings and optionally a
    /// session-request result.
    fn handle_iq(
        stanza: &str,
        peer_jid: &str,
        our_jid: &str,
        speaker_ip: &str,
    ) -> (Vec<String>, Option<IqResult>) {
        let mut responses = Vec::new();
        let mut result = None;

        // <message> stanzas (notification probes).
        if stanza.starts_with("<message") {
            if stanza.contains("_notification") {
                responses.push(build_full_status(our_jid, peer_jid));
                info!("FullStatus sent for <message> notification probe");
            }
            return (responses, result);
        }

        let iq_block = stanza;
        let iq_id = extract_attr(iq_block, "id").unwrap_or_else(|| "0".into());
        if validate_xml_attr(&iq_id, "iq_id").is_err() {
            warn!("rejecting IQ with unsafe id attribute: {:?}", iq_id);
            return (responses, result);
        }
        let iq_type = extract_attr(iq_block, "type").unwrap_or_default();

        // Skip results (just log acknowledgments)
        if iq_type == "result" {
            if iq_block.contains("<connected>1</connected>") {
                info!("speaker confirmed connected=1");
            }
            return (responses, result);
        }

        // Speaker-initiated Disconnect (docs/session-flow.md 12.2/12.3).
        //
        // Section 12.2 documents the result IQ (empty `Disconnect` element) only
        // in the speaker-to-leader direction. The leader-to-speaker reply sent
        // here mirrors it and stays UNVERIFIED until the 04-14 hardware step
        // records a speaker-initiated Disconnect (`POST /api/v1/beolink/leave`).
        if iq_type == "set" && iq_block.contains(r#"<Disconnect xmlns="beocore.player.1""#) {
            info!("Disconnect received from speaker (id={})", iq_id);
            responses.push(format!(
                r#"<iq id="{}" to="{}" from="{}" type="result"><Disconnect xmlns="beocore.player.1"/></iq>"#,
                iq_id, peer_jid, our_jid
            ));
            return (responses, Some(IqResult::SpeakerLeft));
        }

        if iq_block.contains("disco#info") {
            debug!("handling disco#info (id={})", iq_id);
            responses.push(build_disco_info_result(&iq_id, our_jid, peer_jid));
        } else if iq_block.contains("negotiation-request") {
            debug!("handling negotiation-request (id={})", iq_id);
            responses.push(build_negotiation_result(
                &iq_id, our_jid, peer_jid, OUR_SSRC,
            ));
            info!("negotiation-result sent (SSRC={}, RTP=30000)", OUR_SSRC);
        } else if iq_block.contains("_notification-subscribe") && !iq_block.contains("unsubscribe")
        {
            debug!("handling _notification-subscribe (id={})", iq_id);
            responses.push(build_notification_subscribe_result(
                &iq_id, our_jid, peer_jid,
            ));
            info!("FullStatus sent for _notification-subscribe");
        } else if iq_block.contains("_notification-unsubscribe") {
            debug!("handling _notification-unsubscribe (id={})", iq_id);
            responses.push(format!(
                r#"<iq id="{}" to="{}" from="{}" type="result"><_notification-unsubscribe xmlns="beocore.notifications.1"></_notification-unsubscribe></iq>"#,
                iq_id, peer_jid, our_jid
            ));
        } else if iq_block.contains("session-request") {
            info!("session-request received (id={})", iq_id);
            let recv_addr = extract_attr(iq_block, "receiverAddress")
                .and_then(|addr| addr.parse::<std::net::IpAddr>().ok().map(|_| addr))
                .unwrap_or_else(|| speaker_ip.to_string());
            let recv_port = extract_attr(iq_block, "receiverPort")
                .and_then(|p| p.parse().ok())
                .unwrap_or(30000u16);
            let session_id = format!("{}_{}", peer_jid, iq_id);
            // Peer-controlled id: wrapping_add so a value near i64::MAX cannot panic.
            let id_num: i64 = iq_id.parse().unwrap_or(0);
            // Session ack + GetVolume/GetVolumeMuted/GetVolumeRange queries
            responses.push(format!(
                r#"<iq id="{}" to="{}" from="{}" type="result"><session xmlns="beocore.player.2" id="{}" maxFeedbackInterval="0"/></iq><iq id="{}" to="{}" from="{}" type="set"><GetVolume xmlns="beocore.product.1"></GetVolume></iq><iq id="{}" to="{}" from="{}" type="set"><GetVolumeMuted xmlns="beocore.product.1"></GetVolumeMuted></iq><iq id="{}" to="{}" from="{}" type="set"><GetVolumeRange xmlns="beocore.product.1"></GetVolumeRange></iq>"#,
                iq_id, peer_jid, our_jid, session_id,
                id_num.wrapping_add(1), peer_jid, our_jid,
                id_num.wrapping_add(2), peer_jid, our_jid,
                id_num.wrapping_add(3), peer_jid, our_jid,
            ));
            #[allow(deprecated)]
            let info = XmppSessionInfo {
                receiver_address: recv_addr,
                receiver_port: recv_port,
                session_id,
                codec: "lc3plus".to_string(),
                render_delay_ms: 0,
            };
            result = Some(IqResult::Session(info));
        } else if iq_type == "set" || iq_type == "get" {
            // Generic ack for unknown IQs
            responses.push(format!(
                r#"<iq id="{}" to="{}" from="{}" type="result"/>"#,
                iq_id, peer_jid, our_jid
            ));
        }

        (responses, result)
    }

    // ── XMPP server task ─────────────────────────────────────────────────

    /// Shared, immutable context for the :5222 listener and its per-connection tasks.
    struct ServerCtx {
        our_jid: String,
        speaker_ip: IpAddr,
        session_tx: mpsc::Sender<XmppSessionInfo>,
        shared: Arc<SessionShared>,
        /// One permit per held non-target peer ([`NON_TARGET_LIMIT`]).
        non_target_slots: Arc<Semaphore>,
        /// Send the reverse handshake (disco#info, unsubscribe, negotiation-request)
        /// on the speaker's inbound connection. Always true outside a test switch.
        reverse_handshake: bool,
    }

    impl ServerCtx {
        fn new(
            our_jid: &str,
            speaker_ip: IpAddr,
            session_tx: mpsc::Sender<XmppSessionInfo>,
            shared: Arc<SessionShared>,
            reverse_handshake: bool,
        ) -> Arc<Self> {
            Arc::new(Self {
                our_jid: our_jid.to_string(),
                speaker_ip,
                session_tx,
                shared,
                non_target_slots: Arc::new(Semaphore::new(NON_TARGET_LIMIT)),
                reverse_handshake,
            })
        }
    }

    /// Accept loop over an already-bound listener.
    ///
    /// Never propagates an error: an accept failure is logged and retried
    /// after a short back-off, and each target connection is served by its
    /// own task so one peer can never block or kill the listener. The loop
    /// ends (releasing the port) when the session is closed.
    async fn run_xmpp_server_on(listener: TcpListener, ctx: Arc<ServerCtx>) {
        let mut shutdown = ctx.shared.shutdown_rx();

        loop {
            let accepted = tokio::select! {
                r = listener.accept() => r,
                _ = wait_shutdown(&mut shutdown) => break,
            };
            let (stream, addr) = match accepted {
                Ok(pair) => pair,
                Err(e) => {
                    warn!("XMPP accept failed: {}", e);
                    // Back off so an EMFILE storm does not spin the loop.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            info!("XMPP connection from {}", addr);

            // Non-target IP: never awaited here. A per-connection task answers
            // the stream header and holds the socket (dropping it makes the
            // speaker retry-flood); the semaphore bounds how many we hold.
            if addr.ip() != ctx.speaker_ip {
                match Arc::clone(&ctx.non_target_slots).try_acquire_owned() {
                    Ok(permit) => {
                        let conn_ctx = Arc::clone(&ctx);
                        tokio::spawn(hold_non_target_conn(stream, addr, conn_ctx, permit));
                    }
                    Err(_) => debug!(
                        "dropping non-target {}: {} non-target peers already held",
                        addr.ip(),
                        NON_TARGET_LIMIT
                    ),
                }
                continue;
            }

            // Target connection: serve it on its own task.
            let conn_ctx = Arc::clone(&ctx);
            ctx.shared.spawn(async move {
                if let Err(e) = handle_target_conn(stream, addr, conn_ctx).await {
                    warn!("XMPP target connection {} ended: {}", addr, e);
                }
            });
        }
    }

    /// Answer a non-target peer's stream header and hold its socket open.
    ///
    /// Reads the preamble (2 s), replies with our stream header only when the
    /// peer's `from` is a safe JID, then reads and discards until EOF, a read
    /// error, [`NON_TARGET_IDLE`] without data, or session shutdown. It never
    /// parses or answers IQs, so a non-target host cannot affect the session
    ///. The permit is released when the task ends.
    async fn hold_non_target_conn(
        mut stream: TcpStream,
        addr: SocketAddr,
        ctx: Arc<ServerCtx>,
        _permit: OwnedSemaphorePermit,
    ) {
        let mut shutdown = ctx.shared.shutdown_rx();
        let mut buf = vec![0u8; 4096];
        let first = tokio::select! {
            r = tokio::time::timeout(NON_TARGET_PREAMBLE_TIMEOUT, stream.read(&mut buf)) => r,
            _ = wait_shutdown(&mut shutdown) => return,
        };
        match first {
            Ok(Ok(0)) | Ok(Err(_)) => return, // closed or reset before a header
            Ok(Ok(n)) => {
                let text = String::from_utf8_lossy(&buf[..n]).to_string();
                let from = extract_attr(&text, "from").unwrap_or_default();
                if validate_jid(&from).is_err() {
                    warn!(
                        "rejecting non-target connection with unsafe JID: {:?}",
                        from
                    );
                    return;
                }
                debug!("non-target {} from {}, keeping alive", addr.ip(), from);
                let ss = build_stream_stream(&ctx.our_jid, &from);
                if stream.write_all(ss.as_bytes()).await.is_err() {
                    return;
                }
            }
            Err(_) => {} // silent peer: hold it without a reply
        }

        loop {
            tokio::select! {
                r = tokio::time::timeout(NON_TARGET_IDLE, stream.read(&mut buf)) => match r {
                    Ok(Ok(n)) if n > 0 => {}
                    _ => return, // EOF, read error or idle limit
                },
                _ = wait_shutdown(&mut shutdown) => return,
            }
        }
    }

    /// Serve one inbound connection from the target speaker: read its stream
    /// header, send ours plus the mutual handshake, then dispatch IQs until the
    /// peer closes, a read or write error, or the session is closed. Any error
    /// ends only this connection.
    async fn handle_target_conn(
        mut stream: TcpStream,
        addr: SocketAddr,
        ctx: Arc<ServerCtx>,
    ) -> Result<(), BeoMozartError> {
        let mut open = InboundGuard::new(Arc::clone(&ctx.shared));
        let our_jid = ctx.our_jid.as_str();
        let speaker_ip = ctx.speaker_ip.to_string();

        // Read stream:stream from speaker.
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf))
            .await
            .map_err(|_| BeoMozartError::XmppSession("stream:stream timeout".into()))?
            .map_err(BeoMozartError::Io)?;
        if n == 0 {
            return Err(BeoMozartError::XmppSession(
                "peer closed before stream header".into(),
            ));
        }
        let initial = String::from_utf8_lossy(&buf[..n]).to_string();
        let from_jid = extract_attr(&initial, "from").unwrap_or_default();

        validate_jid(&from_jid)?;

        info!("target speaker {} connected from {}", from_jid, addr);

        // Which JID did the speaker address? A speaker that connects from a cached mDNS
        // entry of an earlier run addresses that run's JID, not ours. We answer either
        // way; the value is recorded so a failed run shows it.
        let to_jid = extract_attr(&initial, "to").unwrap_or_default();
        if to_jid == our_jid {
            open.mark_addressed_to_us();
            info!("inbound stream is addressed to our current JID");
        } else {
            // `{:?}` escapes the peer-controlled value.
            warn!(
                "inbound stream is addressed to {:?}, not to our current JID {}",
                to_jid, our_jid
            );
        }

        // Send our stream:stream.
        let ss = build_stream_stream(our_jid, &from_jid);
        stream
            .write_all(ss.as_bytes())
            .await
            .map_err(BeoMozartError::Io)?;

        // Send mutual handshake: disco#info GET + unsubscribe SET + negotiation-request GET.
        if ctx.reverse_handshake {
            let handshake = format!(
                "{}{}{}",
                build_disco_info_query("100", &from_jid, our_jid),
                build_unsubscribe_set("101", &from_jid, our_jid),
                build_negotiation_request_query("102", &from_jid, our_jid),
            );
            stream
                .write_all(handshake.as_bytes())
                .await
                .map_err(BeoMozartError::Io)?;
            info!("mutual handshake sent (disco#info + unsubscribe + negotiation)");
        } else {
            warn!(
                "reverse handshake suppressed by the debug switch: no disco#info, \
                 unsubscribe or negotiation-request was sent"
            );
        }

        // IQ dispatch loop: runs for the whole session, not a fixed time.
        let mut shutdown = ctx.shared.shutdown_rx();
        let mut sbuf = StanzaBuffer::new();
        let mut iq_buf = vec![0u8; 8192];
        loop {
            let n = tokio::select! {
                r = stream.read(&mut iq_buf) => match r {
                    Ok(0) => {
                        warn!("speaker closed connection");
                        return Ok(());
                    }
                    Ok(n) => n,
                    Err(e) => {
                        warn!("read error: {}", e);
                        return Ok(());
                    }
                },
                _ = wait_shutdown(&mut shutdown) => {
                    send_disconnect_and_close(&mut stream, &ctx.shared, our_jid, &from_jid, true).await;
                    return Ok(());
                }
            };
            for stanza in sbuf.push(&iq_buf[..n])? {
                let (responses, iq_result) = handle_iq(&stanza, &from_jid, our_jid, &speaker_ip);
                for resp in &responses {
                    stream
                        .write_all(resp.as_bytes())
                        .await
                        .map_err(BeoMozartError::Io)?;
                }
                match iq_result {
                    Some(IqResult::Session(info)) => {
                        info!(
                            "session-request (server): {}:{}",
                            info.receiver_address, info.receiver_port
                        );
                        ctx.shared.set_session_id(&info.session_id);
                        let _ = ctx.session_tx.try_send(info);
                    }
                    Some(IqResult::SpeakerLeft) => {
                        info!("speaker ended the session (inbound connection)");
                        ctx.shared.mark_speaker_left();
                    }
                    None => {}
                }
            }
        }
    }

    // ── XMPP outbound task ───────────────────────────────────────────────

    /// Handle one stanza read on the outbound connection: write the replies and act on
    /// the result (forward a `session-request`, record a speaker-initiated Disconnect).
    ///
    /// Used for every read of the connection, including the first one, so no batch of
    /// stanzas is treated differently from another.
    async fn handle_outbound_stanza(
        stream: &mut TcpStream,
        text: &str,
        target_jid: &str,
        our_jid: &str,
        speaker_ip: &str,
        session_tx: &mpsc::Sender<XmppSessionInfo>,
        shared: &SessionShared,
    ) {
        if text.contains("<connected>") {
            info!("ConnectRequest accepted (connected=1)");
        }
        if text.contains("disco#info") && extract_attr(text, "type").as_deref() == Some("get") {
            info!("speaker sent its own disco#info request on the outbound connection");
        }
        let (responses, iq_result) = handle_iq(text, target_jid, our_jid, speaker_ip);
        for resp in &responses {
            let _ = stream.write_all(resp.as_bytes()).await;
        }
        match iq_result {
            Some(IqResult::Session(info)) => {
                info!(
                    "session-request (outbound): {}:{}",
                    info.receiver_address, info.receiver_port
                );
                shared.set_session_id(&info.session_id);
                let _ = session_tx.try_send(info);
            }
            Some(IqResult::SpeakerLeft) => {
                info!("speaker ended the session (outbound connection)");
                shared.mark_speaker_left();
            }
            None => {}
        }
    }

    /// Open outbound XMPP to the speaker, send ConnectRequest, handle all IQs.
    ///
    /// Some speakers (e.g. Beosound Level) send disco#info, negotiation-request,
    /// _notification-subscribe, and session-request on the outbound connection
    /// rather than the incoming one. This handler keeps reading for the full
    /// session lifetime (until the peer closes, an error, or the session is
    /// closed) and forwards session-request via the shared mpsc channel.
    async fn run_xmpp_outbound(
        addr: SocketAddr,
        speaker_ip: &str,
        our_jid: &str,
        target_jid: &str,
        session_tx: mpsc::Sender<XmppSessionInfo>,
        shared: Arc<SessionShared>,
    ) -> Result<(), BeoMozartError> {
        let mut shutdown = shared.shutdown_rx();
        let mut stream = tokio::select! {
            r = TcpStream::connect(addr) => r.map_err(BeoMozartError::Io)?,
            _ = wait_shutdown(&mut shutdown) => return Ok(()),
        };
        info!("outbound XMPP connected to {}", addr);

        // Send stream:stream.
        let ss = build_stream_stream(our_jid, target_jid);
        stream
            .write_all(ss.as_bytes())
            .await
            .map_err(BeoMozartError::Io)?;

        // One buffer per connection: a stanza split across the first read and
        // the post-ConnectRequest loop is still reassembled.
        let mut sbuf = StanzaBuffer::new();
        let mut buf = vec![0u8; 8192];
        let mut closing = false;

        'work: {
            // Read and handle the speaker's response.
            let first = tokio::select! {
                r = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)) => r,
                _ = wait_shutdown(&mut shutdown) => {
                    closing = true;
                    break 'work;
                }
            };
            if let Ok(Ok(n)) = first {
                if n > 0 {
                    match sbuf.push(&buf[..n]) {
                        Ok(stanzas) => {
                            // Same handling as the main loop: a session-request or
                            // Disconnect in the first batch must not be dropped.
                            for stanza in &stanzas {
                                handle_outbound_stanza(
                                    &mut stream,
                                    stanza,
                                    target_jid,
                                    our_jid,
                                    speaker_ip,
                                    &session_tx,
                                    &shared,
                                )
                                .await;
                            }
                        }
                        Err(e) => {
                            warn!("outbound stanza buffer error: {}", e);
                            break 'work;
                        }
                    }
                }
            }

            // Observability only: record whether any inbound speaker connection is
            // addressed to our JID at the moment the ConnectRequest goes out.
            let to_us = shared.inbound_addressed_to_us();
            if to_us == 0 {
                warn!(
                    "sending ConnectRequest while no inbound speaker connection is addressed to our JID ({} inbound open)",
                    shared.inbound_open()
                );
            } else {
                info!(
                    "sending ConnectRequest with {} inbound connection(s) addressed to our JID",
                    to_us
                );
            }

            // Send ConnectRequest.
            let cr = format!(
                r#"<iq id="99" to="{}" from="{}" type="set"><ConnectRequest xmlns="beocore.player.1"><uniqueSourceId><source>generator</source><jid>{}</jid></uniqueSourceId></ConnectRequest></iq>"#,
                target_jid, our_jid, our_jid
            );
            stream
                .write_all(cr.as_bytes())
                .await
                .map_err(BeoMozartError::Io)?;
            info!("ConnectRequest sent");

            // Keep reading all IQs for the whole session. The 2026-12-01 live
            // runs against a Beosound Level had the speaker's own disco#info,
            // unsubscribe and negotiation-request on this connection (see the
            // Open Questions of docs/session-flow.md); the library answers
            // whatever arrives here.
            loop {
                let n = tokio::select! {
                    r = stream.read(&mut buf) => match r {
                        Ok(0) => break 'work,
                        Ok(n) => n,
                        Err(e) => {
                            warn!("outbound read error: {}", e);
                            break 'work;
                        }
                    },
                    _ = wait_shutdown(&mut shutdown) => {
                        closing = true;
                        break 'work;
                    }
                };
                let stanzas = match sbuf.push(&buf[..n]) {
                    Ok(stanzas) => stanzas,
                    Err(e) => {
                        warn!("outbound stanza buffer error: {}", e);
                        break 'work;
                    }
                };
                for text in &stanzas {
                    handle_outbound_stanza(
                        &mut stream,
                        text,
                        target_jid,
                        our_jid,
                        speaker_ip,
                        &session_tx,
                        &shared,
                    )
                    .await;
                }
            }
        }

        if closing {
            // The Disconnect belongs on the inbound connection (section 12.1).
            // Give an open inbound connection a moment to send it; only send it
            // here when none is open.
            tokio::time::sleep(OUTBOUND_DISCONNECT_GRACE).await;
            let allow = shared.inbound_open() == 0;
            send_disconnect_and_close(&mut stream, &shared, our_jid, target_jid, allow).await;
        }

        info!("outbound XMPP done");
        Ok(())
    }

    // ── Public orchestrator ──────────────────────────────────────────────

    /// A running XMPP session with the target speaker.
    ///
    /// Both XMPP connections stay open and keep answering IQs until the caller
    /// ends the session with [`XmppSession::close`] (or the peer closes them).
    /// Dropping a handle that was neither closed nor detached signals shutdown
    /// (best effort, not awaited) so the connections are not leaked.
    pub struct XmppSession {
        info: XmppSessionInfo,
        shared: Arc<SessionShared>,
        finished: bool,
    }

    impl std::fmt::Debug for XmppSession {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("XmppSession")
                .field("info", &self.info)
                .finish_non_exhaustive()
        }
    }

    impl XmppSession {
        /// Session parameters from the speaker's `session-request`.
        pub fn info(&self) -> &XmppSessionInfo {
            &self.info
        }

        /// Watch that turns `true` when the target speaker ends the session by
        /// sending a Disconnect (e.g. `POST /api/v1/beolink/leave`).
        pub fn speaker_left(&self) -> watch::Receiver<bool> {
            self.shared.left_tx.subscribe()
        }

        /// End the session: send one Disconnect IQ, then close both streams.
        ///
        /// The Disconnect (`beocore.player.1`, `connectionId` = the session id
        /// from the session ack) goes out on the inbound target connection when
        /// one is open and on the outbound connection otherwise
        /// (`docs/session-flow.md` section 12.1). It is skipped when the speaker
        /// already ended the session. Waits up to two seconds for the
        /// connection tasks, then aborts whatever is left.
        pub async fn close(mut self) -> Result<(), BeoMozartError> {
            self.finished = true;
            self.shared.begin_shutdown();
            let handles = self.shared.take_tasks();
            let aborts: Vec<_> = handles.iter().map(|h| h.abort_handle()).collect();
            let joined = tokio::time::timeout(CLOSE_TIMEOUT, async {
                for handle in handles {
                    let _ = handle.await;
                }
            })
            .await;
            if joined.is_err() {
                warn!(
                    "XMPP tasks did not finish within {:?}, aborting",
                    CLOSE_TIMEOUT
                );
                for abort in &aborts {
                    abort.abort();
                }
            }
            Ok(())
        }

        /// Give up the handle and leave every task running for the life of the
        /// process. Sends nothing; the connections are never closed by us.
        pub fn detach(mut self) -> XmppSessionInfo {
            self.finished = true;
            self.info.clone()
        }
    }

    impl Drop for XmppSession {
        fn drop(&mut self) {
            if !self.finished {
                self.shared.begin_shutdown();
            }
        }
    }

    /// Validate the caller-supplied target and return the speaker IP.
    ///
    /// Both JIDs are interpolated into the stream headers and the `ConnectRequest`, and the
    /// `build_*` helpers only check in debug builds, so this is where a library caller's
    /// `speaker_jid` / `our_jid` are validated in every build profile.
    fn validate_target(
        speaker_ip: &str,
        our_jid: &str,
        speaker_jid: &str,
    ) -> Result<IpAddr, BeoMozartError> {
        if speaker_jid.is_empty() {
            return Err(BeoMozartError::XmppSession(
                "speaker_jid is required (resolve via REST /api/v1/beolink/self first)".into(),
            ));
        }
        validate_jid(speaker_jid)?;
        validate_jid(our_jid)?;
        speaker_ip.parse().map_err(|_| {
            BeoMozartError::XmppSession(format!("invalid speaker IP address: {}", speaker_ip))
        })
    }

    /// Run the full two-connection XMPP session and return a live handle.
    ///
    /// Architecture (two-connection pattern from Beolink protocol):
    /// 1. Bind :5222 and run the accept loop (handles inbound connections)
    /// 2. Wait 5s for speaker to discover us via mDNS and connect
    /// 3. Spawn outbound task (ConnectRequest to speaker:5222)
    /// 4. Wait up to 60s for session-request from either connection
    ///
    /// session-request may arrive on either connection depending on speaker model
    /// (Beosound Emerge uses incoming, Beosound Level uses outbound).
    ///
    /// Both connections then stay open until [`XmppSession::close`]. Binding
    /// :5222 is part of starting: a bind failure is returned as an error.
    pub async fn start_xmpp_session(
        speaker_ip: &str,
        our_jid: &str,
        speaker_jid: &str,
    ) -> Result<XmppSession, BeoMozartError> {
        start_xmpp_session_with_reverse_handshake(speaker_ip, our_jid, speaker_jid, true).await
    }

    /// [`start_xmpp_session`] with the reverse handshake switchable.
    ///
    /// Test switch for checking whether a speaker needs the reverse handshake
    /// (disco#info, unsubscribe and negotiation-request sent back on its inbound
    /// connection) before it sends a `session-request`. Production code uses
    /// [`start_xmpp_session`], which always sends it.
    #[doc(hidden)]
    pub async fn start_xmpp_session_with_reverse_handshake(
        speaker_ip: &str,
        our_jid: &str,
        speaker_jid: &str,
        reverse_handshake: bool,
    ) -> Result<XmppSession, BeoMozartError> {
        let ip = validate_target(speaker_ip, our_jid, speaker_jid)?;
        let listener = TcpListener::bind("0.0.0.0:5222")
            .await
            .map_err(BeoMozartError::Io)?;
        info!("XMPP server listening on :5222");
        start_xmpp_session_with(
            listener,
            SocketAddr::new(ip, 5222),
            speaker_ip,
            our_jid,
            speaker_jid,
            Duration::from_secs(5),
            reverse_handshake,
        )
        .await
    }

    /// [`start_xmpp_session`] over an already-bound listener and an explicit
    /// outbound address, with a configurable delay before the outbound
    /// connection (zero in loopback tests).
    async fn start_xmpp_session_with(
        listener: TcpListener,
        outbound_addr: SocketAddr,
        speaker_ip: &str,
        our_jid: &str,
        speaker_jid: &str,
        outbound_delay: Duration,
        reverse_handshake: bool,
    ) -> Result<XmppSession, BeoMozartError> {
        let server_ip = validate_target(speaker_ip, our_jid, speaker_jid)?;

        let shared = SessionShared::new();
        // Failure or cancellation of this future must not leak live connections.
        let mut guard = ShutdownOnDrop(Some(Arc::clone(&shared)));
        let (session_tx, mut session_rx) = mpsc::channel(1);

        // Step 1: accept loop.
        let ctx = ServerCtx::new(
            our_jid,
            server_ip,
            session_tx.clone(),
            Arc::clone(&shared),
            reverse_handshake,
        );
        shared.spawn(run_xmpp_server_on(listener, ctx));

        // Step 2: wait for the speaker to discover us via mDNS and connect.
        info!(
            "waiting {:?} for speaker to discover mDNS and connect...",
            outbound_delay
        );
        tokio::time::sleep(outbound_delay).await;

        let target_jid = speaker_jid.to_string();
        info!("target JID: {}", target_jid);

        let outbound_jid = our_jid.to_string();
        let outbound_ip = speaker_ip.to_string();
        let outbound_shared = Arc::clone(&shared);
        shared.spawn(async move {
            if let Err(e) = run_xmpp_outbound(
                outbound_addr,
                &outbound_ip,
                &outbound_jid,
                &target_jid,
                session_tx,
                outbound_shared,
            )
            .await
            {
                warn!("XMPP outbound error: {}", e);
            }
        });

        // Step 4: wait for session-request from either server or outbound task.
        match tokio::time::timeout(Duration::from_secs(60), session_rx.recv()).await {
            Ok(Some(info)) => {
                info!(
                    "SESSION ESTABLISHED: {}:{}",
                    info.receiver_address, info.receiver_port
                );
                guard.0 = None; // disarm: the handle now owns shutdown
                Ok(XmppSession {
                    info,
                    shared,
                    finished: false,
                })
            }
            Ok(None) => Err(BeoMozartError::XmppSession(
                "both XMPP tasks exited without session-request".into(),
            )),
            Err(_) => Err(BeoMozartError::XmppSession(
                "timed out waiting for session-request (60s)".into(),
            )),
        }
    }

    /// Run the XMPP session and detach: connections stay open for the life of
    /// the process and no Disconnect is ever sent.
    ///
    /// Kept for existing callers. New code should use [`start_xmpp_session`]
    /// and end the session with [`XmppSession::close`].
    pub async fn run_xmpp_session(
        speaker_ip: &str,
        our_jid: &str,
        speaker_jid: &str,
    ) -> Result<XmppSessionInfo, BeoMozartError> {
        start_xmpp_session(speaker_ip, our_jid, speaker_jid)
            .await
            .map(XmppSession::detach)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const TARGET_JID: &str = "6476.0000001.12345678@products.bang-olufsen.com";
        const OUR_TEST_JID: &str = "9999.0000001.00000001@products.bang-olufsen.com";

        fn session_request_iq(id: &str) -> String {
            format!(
                r#"<iq id="{id}" to="{OUR_TEST_JID}" from="{TARGET_JID}" type="set"><session-request xmlns="beocore.player.2" receiverAddress="127.0.0.1" receiverPort="30000" sourceId="TONE GENERATOR:{OUR_TEST_JID}"/></iq>"#
            )
        }

        fn test_ctx(speaker_ip: &str, tx: mpsc::Sender<XmppSessionInfo>) -> Arc<ServerCtx> {
            ServerCtx::new(
                OUR_TEST_JID,
                speaker_ip.parse().unwrap(),
                tx,
                SessionShared::new(),
                true,
            )
        }

        const IO_TIMEOUT: Duration = Duration::from_secs(3);

        /// Read from `s` into `acc` until `acc` contains `needle`.
        async fn read_until(s: &mut TcpStream, acc: &mut String, needle: &str) {
            let mut chunk = vec![0u8; 4096];
            while !acc.contains(needle) {
                let n = tokio::time::timeout(IO_TIMEOUT, s.read(&mut chunk))
                    .await
                    .unwrap_or_else(|_| panic!("timed out waiting for {needle:?}, got: {acc}"))
                    .unwrap();
                assert!(
                    n > 0,
                    "peer closed while waiting for {needle:?}, got: {acc}"
                );
                acc.push_str(&String::from_utf8_lossy(&chunk[..n]));
            }
        }

        /// Read from `s` until EOF, returning everything received.
        async fn read_to_eof(s: &mut TcpStream) -> String {
            let mut out = String::new();
            let mut chunk = vec![0u8; 4096];
            loop {
                let n = tokio::time::timeout(IO_TIMEOUT, s.read(&mut chunk))
                    .await
                    .unwrap_or_else(|_| panic!("timed out waiting for EOF, got: {out}"))
                    .unwrap_or(0);
                if n == 0 {
                    return out;
                }
                out.push_str(&String::from_utf8_lossy(&chunk[..n]));
            }
        }

        /// A fake target speaker wired to a live `XmppSession` over loopback.
        struct Loopback {
            /// Speaker end of the connection it opened to our listener.
            inbound: TcpStream,
            /// Speaker end of the connection we opened to it.
            outbound: TcpStream,
            session: XmppSession,
        }

        /// Run the full handshake against `start_xmpp_session_with`: the fake
        /// speaker accepts our outbound connection, connects inbound as the
        /// target, answers the handshake and sends a session-request.
        async fn establish_loopback() -> Loopback {
            let spk_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let spk_addr = spk_listener.local_addr().unwrap();
            let our_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let our_addr = our_listener.local_addr().unwrap();
            let start = tokio::spawn(start_xmpp_session_with(
                our_listener,
                spk_addr,
                "127.0.0.1",
                OUR_TEST_JID,
                TARGET_JID,
                Duration::ZERO,
                true,
            ));
            let preamble = build_stream_stream(TARGET_JID, OUR_TEST_JID);

            // Outbound side: take our connection, answer its stream header.
            let (mut outbound, _) = tokio::time::timeout(IO_TIMEOUT, spk_listener.accept())
                .await
                .expect("timed out waiting for our outbound connection")
                .unwrap();
            let mut out_acc = String::new();
            read_until(&mut outbound, &mut out_acc, "<stream:stream").await;
            outbound.write_all(preamble.as_bytes()).await.unwrap();
            read_until(&mut outbound, &mut out_acc, "ConnectRequest").await;

            // Inbound side: connect as the target, finish the handshake.
            let mut inbound = TcpStream::connect(our_addr).await.unwrap();
            inbound.write_all(preamble.as_bytes()).await.unwrap();
            let mut in_acc = String::new();
            read_until(&mut inbound, &mut in_acc, "negotiation-request").await;
            inbound
                .write_all(session_request_iq("4").as_bytes())
                .await
                .unwrap();

            let session = tokio::time::timeout(IO_TIMEOUT, start)
                .await
                .expect("timed out starting session")
                .unwrap()
                .expect("start_xmpp_session_with failed");
            Loopback {
                inbound,
                outbound,
                session,
            }
        }

        #[tokio::test]
        async fn test_close_sends_disconnect_on_inbound_connection() {
            let mut lb = establish_loopback().await;
            assert_eq!(lb.session.info().receiver_port, 30000);
            let sid = lb.session.info().session_id.clone();
            assert_eq!(sid, format!("{TARGET_JID}_4"));

            tokio::time::timeout(Duration::from_secs(5), lb.session.close())
                .await
                .expect("close timed out")
                .unwrap();

            // Inbound: exactly one Disconnect with our session id, then the stream end tag, then EOF.
            let inbound = read_to_eof(&mut lb.inbound).await;
            assert_eq!(inbound.matches("<Disconnect ").count(), 1, "got: {inbound}");
            assert!(
                inbound.contains(&format!("<connectionId>{sid}</connectionId>")),
                "got: {inbound}"
            );
            assert!(
                inbound.contains(r#"type="set"><Disconnect xmlns="beocore.player.1">"#),
                "got: {inbound}"
            );
            let d = inbound.find("<Disconnect ").unwrap();
            let c = inbound
                .find(STREAM_CLOSE)
                .expect("no stream close on inbound");
            assert!(d < c, "Disconnect must precede the stream end tag");
            assert!(inbound.ends_with(STREAM_CLOSE), "got: {inbound}");

            // Outbound: stream end tag and EOF, but no Disconnect.
            let outbound = read_to_eof(&mut lb.outbound).await;
            assert!(outbound.contains(STREAM_CLOSE), "got: {outbound}");
            assert!(!outbound.contains("Disconnect"), "got: {outbound}");
        }

        #[tokio::test]
        async fn test_reverse_handshake_suppressed_sends_no_burst_and_still_establishes() {
            let spk_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let spk_addr = spk_listener.local_addr().unwrap();
            let our_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let our_addr = our_listener.local_addr().unwrap();
            let start = tokio::spawn(start_xmpp_session_with(
                our_listener,
                spk_addr,
                "127.0.0.1",
                OUR_TEST_JID,
                TARGET_JID,
                Duration::ZERO,
                false,
            ));
            let preamble = build_stream_stream(TARGET_JID, OUR_TEST_JID);

            // Outbound side: take our connection, answer its stream header.
            let (mut outbound, _) = tokio::time::timeout(IO_TIMEOUT, spk_listener.accept())
                .await
                .expect("timed out waiting for our outbound connection")
                .unwrap();
            let mut out_acc = String::new();
            read_until(&mut outbound, &mut out_acc, "<stream:stream").await;
            outbound.write_all(preamble.as_bytes()).await.unwrap();
            read_until(&mut outbound, &mut out_acc, "ConnectRequest").await;

            // Inbound side: send the stream header, expect ours and then silence.
            let mut inbound = TcpStream::connect(our_addr).await.unwrap();
            inbound.write_all(preamble.as_bytes()).await.unwrap();
            let mut in_acc = String::new();
            read_until(&mut inbound, &mut in_acc, "<stream:stream").await;
            let mut chunk = vec![0u8; 4096];
            while let Ok(r) =
                tokio::time::timeout(Duration::from_millis(500), inbound.read(&mut chunk)).await
            {
                let n = r.unwrap();
                assert!(n > 0, "peer closed unexpectedly, got: {in_acc}");
                in_acc.push_str(&String::from_utf8_lossy(&chunk[..n]));
            }
            for forbidden in [
                "disco#info",
                "_notification-unsubscribe",
                "negotiation-request",
            ] {
                assert!(
                    !in_acc.contains(forbidden),
                    "suppressed run must not send {forbidden}, got: {in_acc}"
                );
            }

            inbound
                .write_all(session_request_iq("4").as_bytes())
                .await
                .unwrap();
            let session = tokio::time::timeout(IO_TIMEOUT, start)
                .await
                .expect("timed out starting session")
                .unwrap()
                .expect("start_xmpp_session_with failed");
            assert_eq!(session.info().session_id, format!("{TARGET_JID}_4"));
        }

        #[tokio::test]
        async fn test_session_request_in_first_outbound_read_establishes_session() {
            // The speaker answers our stream header and sends its session-request in the
            // same write, so the request arrives in the outbound task's first read. It
            // must be forwarded (and its session id recorded), not dropped.
            let spk_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let spk_addr = spk_listener.local_addr().unwrap();
            let our_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let start = tokio::spawn(start_xmpp_session_with(
                our_listener,
                spk_addr,
                "127.0.0.1",
                OUR_TEST_JID,
                TARGET_JID,
                Duration::ZERO,
                true,
            ));

            let (mut outbound, _) = tokio::time::timeout(IO_TIMEOUT, spk_listener.accept())
                .await
                .expect("timed out waiting for our outbound connection")
                .unwrap();
            let mut out_acc = String::new();
            read_until(&mut outbound, &mut out_acc, "<stream:stream").await;
            let first_batch = format!(
                "{}{}",
                build_stream_stream(TARGET_JID, OUR_TEST_JID),
                session_request_iq("5")
            );
            outbound.write_all(first_batch.as_bytes()).await.unwrap();

            let session = tokio::time::timeout(IO_TIMEOUT, start)
                .await
                .expect("session was not established from the first outbound read")
                .unwrap()
                .expect("start_xmpp_session_with failed");
            assert_eq!(session.info().receiver_port, 30000);
            assert_eq!(session.info().session_id, format!("{TARGET_JID}_5"));

            // The ack and the volume queries for that request were written to the speaker.
            read_until(&mut outbound, &mut out_acc, "GetVolume").await;

            // close() has a session id to put in the Disconnect (sent on the outbound
            // connection here because no inbound connection is open).
            tokio::time::timeout(Duration::from_secs(5), session.close())
                .await
                .expect("close timed out")
                .unwrap();
            let tail = read_to_eof(&mut outbound).await;
            assert!(
                tail.contains(&format!("<connectionId>{TARGET_JID}_5</connectionId>")),
                "got: {tail}"
            );
        }

        #[tokio::test]
        async fn test_server_survives_bad_connections_and_delivers_session_request() {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let (tx, mut rx) = mpsc::channel(1);
            let ctx = test_ctx("127.0.0.1", tx);
            let server = tokio::spawn(run_xmpp_server_on(listener, ctx));
            let addr = format!("127.0.0.1:{}", port);
            let t = Duration::from_secs(3);

            // A: connect and close immediately.
            drop(TcpStream::connect(&addr).await.unwrap());

            // B: stream header without a `from` attribute.
            let mut b = TcpStream::connect(&addr).await.unwrap();
            b.write_all(br#"<stream:stream xmlns="jabber:client" version="1.0">"#)
                .await
                .unwrap();

            // C: valid preamble, then drop before reading our reply.
            let mut c = TcpStream::connect(&addr).await.unwrap();
            let preamble = build_stream_stream(TARGET_JID, OUR_TEST_JID);
            c.write_all(preamble.as_bytes()).await.unwrap();
            drop(c);

            // D: well-behaved target.
            let mut d = TcpStream::connect(&addr).await.unwrap();
            d.write_all(preamble.as_bytes()).await.unwrap();
            let mut got = String::new();
            let mut chunk = vec![0u8; 4096];
            while !got.contains("negotiation-request") {
                let n = tokio::time::timeout(t, d.read(&mut chunk))
                    .await
                    .expect("timed out reading handshake")
                    .unwrap();
                assert!(n > 0, "server closed target connection early");
                got.push_str(&String::from_utf8_lossy(&chunk[..n]));
            }
            assert!(got.contains("<stream:stream"), "missing our stream header");
            d.write_all(session_request_iq("4").as_bytes())
                .await
                .unwrap();

            let info = tokio::time::timeout(t, rx.recv())
                .await
                .expect("timed out waiting for session info")
                .expect("session channel closed");
            assert_eq!(info.receiver_port, 30000);
            assert_eq!(info.receiver_address, "127.0.0.1");
            assert!(!server.is_finished(), "accept loop must still be running");
            drop(b);
            server.abort();
        }

        /// Read `d` until the handshake burst (it ends with the negotiation-request) arrived.
        async fn read_handshake(d: &mut TcpStream) {
            let mut acc = String::new();
            read_until(d, &mut acc, "negotiation-request").await;
        }

        /// Poll until `f` holds (or fail after the I/O timeout).
        async fn eventually(what: &str, f: impl Fn() -> bool) {
            let deadline = tokio::time::Instant::now() + IO_TIMEOUT;
            while !f() {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "timed out waiting for: {what}"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }

        #[tokio::test]
        async fn test_inbound_stream_addressed_to_our_jid_is_counted() {
            // The speaker's stream header names the JID it connects to. A connection
            // addressed to a JID other than ours (a cached mDNS entry of an earlier
            // run) is still served but must not count as addressed to us.
            const STALE_JID: &str = "9999.0000001.00000002@products.bang-olufsen.com";
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, _rx) = mpsc::channel(1);
            let ctx = test_ctx("127.0.0.1", tx);
            let shared = Arc::clone(&ctx.shared);
            let server = tokio::spawn(run_xmpp_server_on(listener, ctx));

            let mut stale = TcpStream::connect(addr).await.unwrap();
            stale
                .write_all(build_stream_stream(TARGET_JID, STALE_JID).as_bytes())
                .await
                .unwrap();
            read_handshake(&mut stale).await;
            assert_eq!(shared.inbound_open(), 1);
            assert_eq!(
                shared.inbound_addressed_to_us(),
                0,
                "a stream addressed to another JID must not count as addressed to us"
            );

            let mut ours = TcpStream::connect(addr).await.unwrap();
            ours.write_all(build_stream_stream(TARGET_JID, OUR_TEST_JID).as_bytes())
                .await
                .unwrap();
            read_handshake(&mut ours).await;
            assert_eq!(shared.inbound_open(), 2);
            assert_eq!(shared.inbound_addressed_to_us(), 1);

            // Closing the connection addressed to us releases its count.
            drop(ours);
            eventually("the closed connection to be released", || {
                shared.inbound_open() == 1 && shared.inbound_addressed_to_us() == 0
            })
            .await;
            drop(stale);
            server.abort();
        }

        fn disconnect_iq(id: &str) -> String {
            format!(
                r#"<iq id="{id}" to="{OUR_TEST_JID}" from="{TARGET_JID}" type="set"><Disconnect xmlns="beocore.player.1"><connectionId>sid</connectionId></Disconnect></iq>"#
            )
        }

        #[test]
        fn test_handle_iq_disconnect_replies_result_and_signals_left() {
            let (responses, result) =
                handle_iq(&disconnect_iq("999"), TARGET_JID, OUR_TEST_JID, "127.0.0.1");
            assert!(matches!(result, Some(IqResult::SpeakerLeft)));
            assert_eq!(responses.len(), 1);
            assert_eq!(
                responses[0],
                format!(
                    r#"<iq id="999" to="{TARGET_JID}" from="{OUR_TEST_JID}" type="result"><Disconnect xmlns="beocore.player.1"/></iq>"#
                )
            );
        }

        #[test]
        fn test_handle_iq_disconnect_result_is_not_a_speaker_left_signal() {
            // The speaker's ack of OUR Disconnect (type="result") must not read as "speaker left".
            let ack = format!(
                r#"<iq id="999" to="{OUR_TEST_JID}" from="{TARGET_JID}" type="result"><Disconnect xmlns="beocore.player.1"/></iq>"#
            );
            let (responses, result) = handle_iq(&ack, TARGET_JID, OUR_TEST_JID, "127.0.0.1");
            assert!(responses.is_empty());
            assert!(result.is_none());
        }

        /// Connect to `addr` from 127.0.0.2 so the server sees a non-target peer.
        #[cfg(target_os = "linux")]
        async fn connect_from_127_0_0_2(addr: SocketAddr) -> TcpStream {
            let sock = tokio::net::TcpSocket::new_v4().unwrap();
            sock.bind("127.0.0.2:0".parse().unwrap()).unwrap();
            sock.connect(addr).await.unwrap()
        }

        #[cfg(target_os = "linux")]
        #[tokio::test]
        async fn test_silent_non_target_connections_do_not_delay_target() {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, mut rx) = mpsc::channel(1);
            let server = tokio::spawn(run_xmpp_server_on(listener, test_ctx("127.0.0.1", tx)));

            // Ten silent peers (inline 2 s reads would need over 20 s for these).
            let mut silent = Vec::new();
            for _ in 0..10 {
                silent.push(connect_from_127_0_0_2(addr).await);
            }

            let target = async {
                let mut d = TcpStream::connect(addr).await.unwrap();
                d.write_all(build_stream_stream(TARGET_JID, OUR_TEST_JID).as_bytes())
                    .await
                    .unwrap();
                let mut acc = String::new();
                read_until(&mut d, &mut acc, "negotiation-request").await;
                d.write_all(session_request_iq("4").as_bytes())
                    .await
                    .unwrap();
                rx.recv().await.expect("session channel closed")
            };
            let info = tokio::time::timeout(Duration::from_millis(1500), target)
                .await
                .expect("target delayed by silent non-target peers");
            assert_eq!(info.receiver_port, 30000);
            drop(silent);
            server.abort();
        }

        #[cfg(target_os = "linux")]
        #[tokio::test]
        async fn test_non_target_connection_is_held_open() {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, _rx) = mpsc::channel(1);
            let server = tokio::spawn(run_xmpp_server_on(listener, test_ctx("127.0.0.1", tx)));

            let mut c = connect_from_127_0_0_2(addr).await;
            c.write_all(build_stream_stream(TARGET_JID, OUR_TEST_JID).as_bytes())
                .await
                .unwrap();
            let mut acc = String::new();
            read_until(&mut c, &mut acc, "<stream:stream").await;
            assert!(acc.contains(&format!(r#"to="{TARGET_JID}""#)), "got: {acc}");

            // The connection stays open: the next read is still pending after 3 s.
            let mut chunk = [0u8; 64];
            let pending = tokio::time::timeout(Duration::from_secs(3), c.read(&mut chunk)).await;
            assert!(
                pending.is_err(),
                "non-target connection was closed: {pending:?}"
            );
            server.abort();
        }

        #[cfg(target_os = "linux")]
        #[tokio::test]
        async fn test_non_target_peers_beyond_limit_are_dropped() {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (tx, _rx) = mpsc::channel(1);
            let server = tokio::spawn(run_xmpp_server_on(listener, test_ctx("127.0.0.1", tx)));

            let mut held = Vec::new();
            for _ in 0..NON_TARGET_LIMIT {
                held.push(connect_from_127_0_0_2(addr).await);
            }
            // Let the accept loop take every permit before the extra peer arrives.
            tokio::time::sleep(Duration::from_millis(300)).await;
            let mut extra = connect_from_127_0_0_2(addr).await;
            let mut chunk = [0u8; 64];
            let res = tokio::time::timeout(Duration::from_secs(1), extra.read(&mut chunk))
                .await
                .expect("peer beyond the limit was not dropped");
            assert!(matches!(res, Ok(0) | Err(_)), "got: {res:?}");
            drop(held);
            server.abort();
        }

        #[tokio::test]
        async fn test_speaker_disconnect_sets_speaker_left() {
            let mut lb = establish_loopback().await;
            let mut left = lb.session.speaker_left();
            assert!(!*left.borrow());

            lb.inbound
                .write_all(disconnect_iq("77").as_bytes())
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(1), left.wait_for(|l| *l))
                .await
                .expect("speaker_left did not change within 1 s")
                .unwrap();

            let mut acc = String::new();
            read_until(
                &mut lb.inbound,
                &mut acc,
                r#"id="77" to="6476.0000001.12345678@products.bang-olufsen.com" from="9999.0000001.00000001@products.bang-olufsen.com" type="result"><Disconnect xmlns="beocore.player.1"/>"#,
            )
            .await;

            // The speaker already ended the session: close() sends no Disconnect of its own.
            tokio::time::timeout(Duration::from_secs(5), lb.session.close())
                .await
                .expect("close timed out")
                .unwrap();
            let tail = read_to_eof(&mut lb.inbound).await;
            assert!(tail.contains(STREAM_CLOSE), "got: {tail}");
            assert!(!tail.contains("<connectionId>"), "got: {tail}");
        }

        #[test]
        fn test_validate_target_rejects_xml_unsafe_jids() {
            assert!(validate_target("127.0.0.1", OUR_TEST_JID, TARGET_JID).is_ok());
            // Speaker JID is network-sourced (REST response): injection must be rejected.
            let bad = r#"6476.0000001.12345678@products.bang-olufsen.com" x="<evil/>"#;
            assert!(matches!(
                validate_target("127.0.0.1", OUR_TEST_JID, bad),
                Err(BeoMozartError::XmppSession(_))
            ));
            assert!(matches!(
                validate_target("127.0.0.1", "a<b@host", TARGET_JID),
                Err(BeoMozartError::XmppSession(_))
            ));
            assert!(validate_target("127.0.0.1", OUR_TEST_JID, "").is_err());
            assert!(validate_target("not-an-ip", OUR_TEST_JID, TARGET_JID).is_err());
        }

        #[tokio::test]
        async fn test_start_xmpp_session_with_rejects_unsafe_speaker_jid() {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let res = start_xmpp_session_with(
                listener,
                addr,
                "127.0.0.1",
                OUR_TEST_JID,
                "bad\"jid@host",
                Duration::ZERO,
                true,
            )
            .await;
            assert!(
                matches!(res, Err(BeoMozartError::XmppSession(_))),
                "got {res:?}"
            );
        }

        #[test]
        fn test_handle_iq_large_id_does_not_overflow() {
            let iq = session_request_iq("9223372036854775807");
            let (responses, result) = handle_iq(&iq, TARGET_JID, OUR_TEST_JID, "127.0.0.1");
            assert!(matches!(result, Some(IqResult::Session(_))));
            assert_eq!(responses.len(), 1);
            let r = &responses[0];
            assert!(r.contains("<session "));
            assert_eq!(r.matches("<GetVolume").count(), 3);
        }
    }
}

// ── Internal helpers ──────────────────────────────────────────────────────

/// Generate an ISO-8601 UTC timestamp string for use in stanza `lastUsed` fields.
///
/// The library fills `lastUsed` with the current time. What a speaker does with
/// the value is untested.
fn current_timestamp() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let days = secs / 86400;
    let time_secs = secs % 86400;
    let hours = time_secs / 3600;
    let minutes = (time_secs % 3600) / 60;
    let seconds = time_secs % 60;
    let (year, month, day) = days_to_ymd(days);

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.000000",
        year, month, day, hours, minutes, seconds
    )
}

/// Convert days since Unix epoch to `(year, month, day)`.
fn days_to_ymd(days: u64) -> (u64, u64, u64) {
    let mut y = 1970u64;
    let mut remaining = days;
    loop {
        let dim = if is_leap_year(y) { 366 } else { 365 };
        if remaining < dim {
            break;
        }
        remaining -= dim;
        y += 1;
    }
    let months_days: &[u64] = if is_leap_year(y) {
        &[31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    } else {
        &[31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    };
    let mut m = 0usize;
    for (i, &md) in months_days.iter().enumerate() {
        if remaining < md {
            m = i;
            break;
        }
        remaining -= md;
    }
    (y, (m + 1) as u64, remaining + 1)
}

fn is_leap_year(year: u64) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

// ── Tests ─────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_jid_rejects_empty() {
        assert!(validate_jid("").is_err());
        assert!(validate_jid("6476.0000001.12345678@products.bang-olufsen.com").is_ok());
    }

    // ── Disconnect builder tests ──────────────────────────────────────────

    #[test]
    fn test_build_disconnect_matches_documented_stanza() {
        // docs/session-flow.md section 12.1, whitespace between elements removed.
        let documented = r#"<iq id="999" to="{speaker_jid}" from="{leader_jid}" type="set">
  <Disconnect xmlns="beocore.player.1">
    <connectionId>{session_id}</connectionId>
  </Disconnect>
</iq>"#;
        let expected: String = documented
            .lines()
            .map(str::trim)
            .collect::<String>()
            .replace("{speaker_jid}", "speaker@jid")
            .replace("{leader_jid}", "leader@jid")
            .replace("{session_id}", "sid");
        let built = build_disconnect("999", "leader@jid", "speaker@jid", "sid").unwrap();
        assert_eq!(built, expected);
    }

    #[test]
    fn test_build_disconnect_rejects_unsafe_values() {
        let ok = |id: &str, from: &str, to: &str, cid: &str| build_disconnect(id, from, to, cid);
        assert!(ok("999", "a@b", "c@d", "sid").is_ok());
        assert!(ok("999", "a@b", "c@d", r#"x"y"#).is_err());
        assert!(ok("999", "a@b", "c@d", "x<y").is_err());
        assert!(ok("999", "a@b", "c@d", "x>y").is_err());
        assert!(ok("9>9", "a@b", "c@d", "sid").is_err());
        assert!(ok(r#"9"9"#, "a@b", "c@d", "sid").is_err());
        assert!(ok("999", "", "c@d", "sid").is_err());
        assert!(ok("999", "a@b", "", "sid").is_err());
        assert!(ok("999", r#"a"b"#, "c@d", "sid").is_err());
    }

    // ── StanzaBuffer tests ────────────────────────────────────────────────

    const IQ_A: &str = r#"<iq id="1" to="a@b" from="c@d" type="get"><query xmlns="http://jabber.org/protocol/disco#info"></query></iq>"#;
    const IQ_B: &str = r#"<iq id="2" to="a@b" from="c@d" type="set"><x xmlns="y"/></iq>"#;

    #[test]
    fn test_stanza_buffer_reassembles_split_iq() {
        let mut sb = StanzaBuffer::new();
        let b = IQ_A.as_bytes();
        assert!(sb.push(&b[..10]).unwrap().is_empty());
        assert!(sb.push(&b[10..60]).unwrap().is_empty());
        let out = sb.push(&b[60..]).unwrap();
        assert_eq!(out, vec![IQ_A.to_string()]);
    }

    #[test]
    fn test_stanza_buffer_returns_two_stanzas_from_one_chunk() {
        let mut sb = StanzaBuffer::new();
        let both = format!("{}{}", IQ_A, IQ_B);
        let out = sb.push(both.as_bytes()).unwrap();
        assert_eq!(out, vec![IQ_A.to_string(), IQ_B.to_string()]);
    }

    #[test]
    fn test_stanza_buffer_self_closing_iq() {
        let mut sb = StanzaBuffer::new();
        let iq = r#"<iq id="9" to="a@b" from="c@d" type="result"/>"#;
        let out = sb.push(iq.as_bytes()).unwrap();
        assert_eq!(out, vec![iq.to_string()]);
    }

    #[test]
    fn test_stanza_buffer_retains_incomplete_iq_with_nested_self_closing_child() {
        let mut sb = StanzaBuffer::new();
        let head = r#"<iq id="4" to="a@b" from="c@d" type="set"><session-request xmlns="beocore.player.2" receiverAddress="127.0.0.1" receiverPort="30000"/>"#;
        assert!(sb.push(head.as_bytes()).unwrap().is_empty());
        let out = sb.push(b"</iq>").unwrap();
        assert_eq!(out.len(), 1);
        assert!(out[0].contains("session-request"));
        assert!(out[0].ends_with("</iq>"));
    }

    #[test]
    fn test_stanza_buffer_skips_stream_header_and_features() {
        let mut sb = StanzaBuffer::new();
        let input = format!(
            r#"<stream:stream xmlns="jabber:client" from="c@d" to="a@b"><stream:features><bind/></stream:features> {}"#,
            IQ_A
        );
        let out = sb.push(input.as_bytes()).unwrap();
        assert_eq!(out, vec![IQ_A.to_string()]);
    }

    #[test]
    fn test_stanza_buffer_message_stanza() {
        let mut sb = StanzaBuffer::new();
        let msg = r#"<message from="c@d" to="a@b"><_notification xmlns="beocore.notifications.1"/></message>"#;
        let out = sb.push(msg.as_bytes()).unwrap();
        assert_eq!(out, vec![msg.to_string()]);
    }

    #[test]
    fn test_stanza_buffer_utf8_split_across_chunks() {
        let mut sb = StanzaBuffer::new();
        let iq = "<iq id=\"7\" type=\"set\"><n>Küche</n></iq>";
        let bytes = iq.as_bytes();
        let split = iq.find('ü').unwrap() + 1; // inside the 2-byte character
        assert!(sb.push(&bytes[..split]).unwrap().is_empty());
        let out = sb.push(&bytes[split..]).unwrap();
        assert_eq!(out, vec![iq.to_string()]);
    }

    #[test]
    fn test_stanza_buffer_overflow_is_error() {
        let mut sb = StanzaBuffer::new();
        assert!(sb.push(br#"<iq id="1" type="set">"#).unwrap().is_empty());
        let filler = vec![b'a'; MAX_STANZA_BUFFER];
        assert!(sb.push(&filler).is_err());
        // Buffer was cleared: a fresh stanza parses normally.
        let out = sb.push(IQ_B.as_bytes()).unwrap();
        assert_eq!(out, vec![IQ_B.to_string()]);
    }

    // ── stream:stream tests ───────────────────────────────────────────────

    #[test]
    fn test_build_stream_stream_starts_with_tag() {
        let result = build_stream_stream("our@jid", "speaker@jid");
        assert!(
            result.starts_with("<stream:stream"),
            "Must start with <stream:stream. Got: {}",
            result
        );
    }

    #[test]
    fn test_build_stream_stream_no_xml_declaration() {
        let result = build_stream_stream("our@jid", "speaker@jid");
        assert!(
            !result.contains("<?xml"),
            "stream:stream MUST NOT contain XML declaration. Got: {}",
            result
        );
    }

    #[test]
    fn test_build_stream_stream_has_jabber_client_ns() {
        let result = build_stream_stream("our@jid", "speaker@jid");
        assert!(
            result.contains(r#"xmlns="jabber:client""#),
            "Must contain xmlns=\"jabber:client\". Got: {}",
            result
        );
    }

    #[test]
    fn test_build_stream_stream_has_version() {
        let result = build_stream_stream("our@jid", "speaker@jid");
        assert!(
            result.contains(r#"version="1.0""#),
            "Must contain version=\"1.0\". Got: {}",
            result
        );
    }

    #[test]
    fn test_build_stream_stream_has_stream_ns() {
        let result = build_stream_stream("our@jid", "speaker@jid");
        assert!(
            result.contains(r#"xmlns:stream="http://etherx.jabber.org/streams""#),
            "Must contain xmlns:stream. Got: {}",
            result
        );
    }

    #[test]
    fn test_build_stream_stream_no_stream_features() {
        let result = build_stream_stream("our@jid", "speaker@jid");
        assert!(
            !result.contains("<stream:features"),
            "stream:stream MUST NOT contain <stream:features. Got: {}",
            result
        );
    }

    #[test]
    fn test_build_stream_stream_no_id_attribute() {
        let result = build_stream_stream("our@jid", "speaker@jid");
        assert!(
            !result.contains(" id="),
            "stream:stream MUST NOT contain id= attribute. Got: {}",
            result
        );
    }

    #[test]
    fn test_build_stream_stream_from_to() {
        let result = build_stream_stream("our@jid", "speaker@jid");
        assert!(
            result.contains(r#"from="our@jid""#),
            "Must contain from attribute. Got: {}",
            result
        );
        assert!(
            result.contains(r#"to="speaker@jid""#),
            "Must contain to attribute. Got: {}",
            result
        );
    }

    #[test]
    fn test_build_stream_stream_attribute_order() {
        // The library emits xmlns before version, version before xmlns:stream (code-derived)
        let result = build_stream_stream("our@jid", "speaker@jid");
        let xmlns_pos = result.find(r#"xmlns="jabber:client""#).unwrap();
        let version_pos = result.find(r#"version="1.0""#).unwrap();
        let xstream_pos = result
            .find(r#"xmlns:stream="http://etherx.jabber.org/streams""#)
            .unwrap();
        let from_pos = result.find(r#"from="our@jid""#).unwrap();
        let to_pos = result.find(r#"to="speaker@jid""#).unwrap();
        assert!(
            xmlns_pos < version_pos,
            "xmlns must precede version in attribute order"
        );
        assert!(
            version_pos < xstream_pos,
            "version must precede xmlns:stream in attribute order"
        );
        assert!(
            xstream_pos < from_pos,
            "xmlns:stream must precede from in attribute order"
        );
        assert!(from_pos < to_pos, "from must precede to in attribute order");
    }

    // ── disco#info result tests ───────────────────────────────────────────

    #[test]
    fn test_build_disco_info_result_is_result_type() {
        let result = build_disco_info_result("query-id", "from@jid", "to@jid");
        assert!(
            result.contains(r#"type="result""#),
            "disco#info result must have type=result. Got: {}",
            result
        );
    }

    #[test]
    fn test_build_disco_info_result_contains_all_features() {
        let result = build_disco_info_result("query-id", "from@jid", "to@jid");
        for feat in DISCO_FEATURES {
            assert!(
                result.contains(feat),
                "disco#info result missing feature '{}'. Got: {}",
                feat,
                result
            );
        }
    }

    #[test]
    fn test_disco_features_length_is_7() {
        assert_eq!(
            DISCO_FEATURES.len(),
            7,
            "DISCO_FEATURES must have exactly 7 entries. Got: {}",
            DISCO_FEATURES.len()
        );
    }

    #[test]
    fn test_disco_features_contains_required_namespaces() {
        let required = [
            "beocore.player.1",
            "beocore.notifications.1",
            "beocore.tunnel.1",
            "beocore.product.1",
            "beocore.configuration.1",
            "beocore.leaderless.1",
            "beocore.player.2",
        ];
        for ns in &required {
            assert!(
                DISCO_FEATURES.contains(ns),
                "DISCO_FEATURES missing '{}'",
                ns
            );
        }
    }

    // ── VER and OUR_SSRC constants ────────────────────────────────────────

    #[test]
    fn test_ver_constant() {
        assert_eq!(
            VER, "dSsQBJenapvOryzvtU90IM7SI+o=",
            "VER must equal the constant recorded in the source (not traced to a capture)"
        );
    }

    #[test]
    fn test_our_ssrc_constant() {
        assert_eq!(
            OUR_SSRC, 0x4D4F5A52,
            "OUR_SSRC must equal 0x4D4F5A52 (\"MOZR\" in ASCII)"
        );
    }

    #[test]
    fn test_our_name_constant() {
        assert_eq!(OUR_NAME, "beo-mozart", "OUR_NAME must be 'beo-mozart'");
    }

    // ── build_full_status tests ───────────────────────────────────────────

    #[test]
    fn test_build_full_status_contains_in_use() {
        let result = build_full_status("our@jid", "speaker@jid");
        assert!(
            result.contains("<inUse>1</inUse>"),
            "FullStatus must contain <inUse>1</inUse>. Got: {}",
            result
        );
    }

    #[test]
    fn test_build_full_status_contains_linkable() {
        let result = build_full_status("our@jid", "speaker@jid");
        assert!(
            result.contains("<linkable>1</linkable>"),
            "FullStatus must contain <linkable>1</linkable>. Got: {}",
            result
        );
    }

    #[test]
    fn test_build_full_status_contains_state_play() {
        let result = build_full_status("our@jid", "speaker@jid");
        assert!(
            result.contains("<state>play</state>"),
            "FullStatus must contain <state>play</state>. Got: {}",
            result
        );
    }

    #[test]
    fn test_build_full_status_contains_source() {
        let result = build_full_status("our@jid", "speaker@jid");
        assert!(
            result.contains("SOURCE"),
            "FullStatus must contain SOURCE status item. Got: {}",
            result
        );
    }

    #[test]
    fn test_build_full_status_contains_progress_information() {
        let result = build_full_status("our@jid", "speaker@jid");
        assert!(
            result.contains("PROGRESS_INFORMATION"),
            "FullStatus must contain PROGRESS_INFORMATION status item. Got: {}",
            result
        );
    }

    #[test]
    fn test_build_full_status_contains_volume() {
        let result = build_full_status("our@jid", "speaker@jid");
        assert!(
            result.contains("VOLUME"),
            "FullStatus must contain VOLUME status item. Got: {}",
            result
        );
    }

    #[test]
    fn test_build_full_status_contains_software_update_state() {
        let result = build_full_status("our@jid", "speaker@jid");
        assert!(
            result.contains("SOFTWARE_UPDATE_STATE"),
            "FullStatus must contain SOFTWARE_UPDATE_STATE status item. Got: {}",
            result
        );
    }

    #[test]
    fn test_build_full_status_all_4_items() {
        let result = build_full_status("our@jid", "speaker@jid");
        let required_items = [
            "SOURCE",
            "PROGRESS_INFORMATION",
            "VOLUME",
            "SOFTWARE_UPDATE_STATE",
        ];
        for item in &required_items {
            assert!(
                result.contains(item),
                "FullStatus missing required status item '{}'. Got: {}",
                item,
                result
            );
        }
    }

    // ── build_notification_subscribe_result tests ─────────────────────────

    #[test]
    fn test_build_notification_subscribe_result_is_iq_result() {
        let result = build_notification_subscribe_result("42", "from@jid", "to@jid");
        assert!(
            result.starts_with("<iq"),
            "notification-subscribe result must be an IQ stanza. Got: {}",
            result
        );
        assert!(
            result.contains(r#"type="result""#),
            "notification-subscribe result must have type=result. Got: {}",
            result
        );
    }

    // ── build_unsubscribe tests ───────────────────────────────────────────

    #[test]
    fn test_build_unsubscribe_is_presence() {
        let result = build_unsubscribe("from@jid", "to@jid");
        assert!(
            result.contains("<presence"),
            "unsubscribe must be a presence stanza. Got: {}",
            result
        );
        assert!(
            result.contains(r#"type="unsubscribe""#),
            "unsubscribe must have type=unsubscribe. Got: {}",
            result
        );
    }

    // ── build_negotiation_request tests ──────────────────────────────────

    #[test]
    fn test_build_negotiation_request_contains_stream_config() {
        let result = build_negotiation_request("from@jid", "to@jid", "192.168.1.1", OUR_SSRC);
        assert!(
            result.contains("negotiation-request"),
            "negotiation-request must be present. Got: {}",
            result
        );
        assert!(
            result.contains("beocore.player.2"),
            "Must use beocore.player.2 namespace. Got: {}",
            result
        );
    }

    // ── build_negotiation_result tests ───────────────────────────────────

    #[test]
    fn test_build_negotiation_result_is_result_type() {
        let result = build_negotiation_result("42", "our@jid", "speaker@jid", OUR_SSRC);
        assert!(
            result.contains(r#"type="result""#),
            "negotiation-result must have type=result. Got: {}",
            result
        );
    }

    #[test]
    fn test_build_negotiation_result_contains_ssrc() {
        let result = build_negotiation_result("42", "our@jid", "speaker@jid", OUR_SSRC);
        // OUR_SSRC = 0x4D4F5A52 = 1297046098 decimal
        assert!(
            result.contains(r#"ssrc="1297046098""#),
            "negotiation-result must contain SSRC as decimal (1297046098). Got: {}",
            result
        );
    }

    #[test]
    fn test_build_negotiation_result_contains_rtp_port() {
        let result = build_negotiation_result("42", "our@jid", "speaker@jid", OUR_SSRC);
        assert!(
            result.contains(r#"port="30000""#),
            "negotiation-result must contain RTP port 30000. Got: {}",
            result
        );
    }

    #[test]
    fn test_build_negotiation_result_contains_lc3plus_payload() {
        let result = build_negotiation_result("42", "our@jid", "speaker@jid", OUR_SSRC);
        assert!(
            result.contains(r#"codec="lc3plus""#),
            "negotiation-result must contain lc3plus codec. Got: {}",
            result
        );
    }

    #[test]
    fn test_build_negotiation_result_contains_lpcm24_payload() {
        let result = build_negotiation_result("42", "our@jid", "speaker@jid", OUR_SSRC);
        assert!(
            result.contains(r#"codec="lpcm24""#),
            "negotiation-result must contain lpcm24 codec. Got: {}",
            result
        );
    }

    #[test]
    fn test_build_negotiation_result_contains_sptp_port() {
        let result = build_negotiation_result("42", "our@jid", "speaker@jid", OUR_SSRC);
        assert!(
            result.contains(r#"port="3195""#),
            "negotiation-result must contain SPTP port 3195. Got: {}",
            result
        );
    }

    #[test]
    fn test_build_negotiation_result_contains_streaming_v2() {
        let result = build_negotiation_result("42", "our@jid", "speaker@jid", OUR_SSRC);
        assert!(
            result.contains("streaming-v2"),
            "negotiation-result must contain streaming-v2 element. Got: {}",
            result
        );
    }

    // ── extract_attr tests ────────────────────────────────────────────────

    #[test]
    fn test_extract_attr_finds_value() {
        let xml = r#"<iq id="42" type="get" from="a@b"/>"#;
        assert_eq!(extract_attr(xml, "id"), Some("42".to_string()));
        assert_eq!(extract_attr(xml, "type"), Some("get".to_string()));
        assert_eq!(extract_attr(xml, "from"), Some("a@b".to_string()));
    }

    #[test]
    fn test_extract_attr_returns_none_if_missing() {
        let xml = r#"<iq id="42"/>"#;
        assert_eq!(extract_attr(xml, "to"), None);
    }

    // ── validate_jid tests ────────────────────────────────────────────────

    #[test]
    fn test_validate_jid_accepts_valid_jid() {
        assert!(validate_jid("9999.0000001.12345678@products.bang-olufsen.com").is_ok());
    }

    #[test]
    fn test_validate_jid_rejects_xml_injection() {
        assert!(validate_jid(r#"bad"><script"#).is_err());
        assert!(validate_jid("a&b").is_err());
        assert!(validate_jid("a<b").is_err());
        assert!(validate_jid("a>b").is_err());
    }

    #[test]
    fn test_validate_xml_attr_accepts_safe_values() {
        assert!(validate_xml_attr("42", "id").is_ok());
        assert!(validate_xml_attr("query-100", "id").is_ok());
    }

    #[test]
    fn test_validate_xml_attr_rejects_injection() {
        assert!(validate_xml_attr(r#"42" type="set"#, "id").is_err());
        assert!(validate_xml_attr("a<b", "id").is_err());
        assert!(validate_xml_attr("a&b", "id").is_err());
    }

    // ── identity guard ─────────────────────────────────────────────────────

    #[test]
    fn test_our_name_is_not_mozartbridge() {
        assert_ne!(
            OUR_NAME, "MozartBridge",
            "OUR_NAME must not be 'MozartBridge'"
        );
    }
}
