// Copyright (C) 2026 Arc Riley
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `accordance` wire framing and XML/EXI control codec (see `accordance/PROTOCOL.md`).

use std::io::{self, Read, Write};

use exi::dom::Document;
use exi::grammar::GrammarSet;
use exi::strings::{GlobalConfig, GlobalStrings};
use exi::{Coding, Header, Options, Writer, WriterConfig};

/// RFC 7395 XMPP framing namespace (`<open/>`, `<close/>`).
pub const FRAMING_NS: &str = "urn:ietf:params:xml:ns:xmpp-framing";

/// Proto-XEP stanza routing interest namespace.
pub const INTEREST_NS: &str = "urn:xmpp:interest:0";

/// RFC 6120 stanza error condition namespace.
pub const STANZA_ERROR_NS: &str = "urn:ietf:params:xml:ns:xmpp-stanzas";

/// RFC 6120 C2S stanza namespace.
pub const JABBER_CLIENT_NS: &str = "jabber:client";

/// Default maximum length-prefixed frame size (1 MiB).
pub const DEFAULT_MAX_FRAME_SIZE: usize = 1024 * 1024;

/// Wire encoding negotiated with `accordance`.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum WireEncoding {
    #[default]
    Xml,
    Exi,
}

impl WireEncoding {
    pub fn parse(s: &str) -> Self {
        if s.eq_ignore_ascii_case("exi") {
            Self::Exi
        } else {
            Self::Xml
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Xml => "xml",
            Self::Exi => "exi",
        }
    }
}

/// Update mode on `<interests/>`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InterestMode {
    Replace,
    Add,
    Remove,
}

impl InterestMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Replace => "replace",
            Self::Add => "add",
            Self::Remove => "remove",
        }
    }
}

/// Declarative interest descriptor sent to `accordance`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct InterestDesc {
    pub kind: String,
    pub stanza_type: String,
    pub to: String,
    pub payload: String,
    pub role: String,
    pub affinity: String,
    pub priority: i32,
}

impl InterestDesc {
    /// Full-JID handler matching all stanza kinds for a bound client resource.
    pub fn full_jid(full_jid: impl Into<String>) -> Self {
        Self {
            kind: "*".to_owned(),
            stanza_type: "*".to_owned(),
            to: full_jid.into(),
            payload: "*".to_owned(),
            role: "handler".to_owned(),
            affinity: "any".to_owned(),
            priority: 0,
        }
    }

    /// Bare-JID message broadcast handler for multi-resource fan-out.
    pub fn bare_message_broadcast(bare_jid: impl Into<String>) -> Self {
        Self {
            kind: "message".to_owned(),
            stanza_type: "*".to_owned(),
            to: bare_jid.into(),
            payload: "*".to_owned(),
            role: "handler".to_owned(),
            affinity: "broadcast".to_owned(),
            priority: 0,
        }
    }
}

/// Read the next length-prefixed frame, silently ignoring zero-length keepalives.
///
/// Returns `Ok(None)` on clean EOF.
pub fn read_frame<R: Read>(reader: &mut R, max_size: usize) -> io::Result<Option<Vec<u8>>> {
    let mut hdr = [0u8; 4];
    loop {
        match reader.read_exact(&mut hdr) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(err) => return Err(err),
        }
        let len = u32::from_be_bytes(hdr) as usize;
        if len == 0 {
            // PROTOCOL.md §2.2: zero-length frame is a one-way keepalive heartbeat.
            continue;
        }
        if len > max_size {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("frame length {len} exceeds max {max_size}"),
            ));
        }
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf)?;
        return Ok(Some(buf));
    }
}

/// Write a single 4-byte big-endian length-prefixed frame.
pub fn write_frame<W: Write>(writer: &mut W, payload: &[u8]) -> io::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(payload)?;
    writer.flush()
}

/// Encode an `exi::dom::Document` in the negotiated [`WireEncoding`].
pub fn encode_doc(doc: &Document<'_>, encoding: WireEncoding) -> Result<Vec<u8>, exi::Error> {
    match encoding {
        WireEncoding::Xml => Ok(doc.to_xml()?.into_bytes()),
        WireEncoding::Exi => {
            let set = GrammarSet::schemaless();
            let grammars = set.attach(doc.strings())?;
            let opts = Options::builder().coding(Coding::BitPacked).build()?;
            let cfg =
                WriterConfig::new(opts, &grammars).header(Header::WithOptions { cookie: false });
            let mut writer = Writer::new(Vec::new(), cfg)?;
            doc.write(&mut writer)?;
            Ok(writer.into_sink())
        }
    }
}

/// Encode `<open mode="peer"/>` for connecting `mod_xmpp` to `accordance`.
pub fn encode_open(
    domain: &str,
    from: &str,
    encoding: WireEncoding,
) -> Result<Vec<u8>, exi::Error> {
    let strings = GlobalStrings::new(GlobalConfig::new())?;
    let mut doc = Document::new(&strings);
    let root = doc.new_element((FRAMING_NS, "open"))?;
    doc.set_root(root)?;
    doc.set_attributes(
        root,
        &[
            ("to", domain),
            ("from", from),
            ("version", "1.0"),
            ("mode", "peer"),
            ("encoding", encoding.as_str()),
        ],
    )?;
    encode_doc(&doc, encoding)
}

/// Encode `<close/>` for closing the `accordance` link.
pub fn encode_close(encoding: WireEncoding) -> Result<Vec<u8>, exi::Error> {
    let strings = GlobalStrings::new(GlobalConfig::new())?;
    let mut doc = Document::new(&strings);
    let root = doc.new_element((FRAMING_NS, "close"))?;
    doc.set_root(root)?;
    encode_doc(&doc, encoding)
}

/// Encode an `<interests/>` control message.
pub fn encode_interests(
    id: &str,
    mode: InterestMode,
    interests: &[InterestDesc],
    encoding: WireEncoding,
) -> Result<Vec<u8>, exi::Error> {
    let strings = GlobalStrings::new(GlobalConfig::new())?;
    let mut doc = Document::new(&strings);
    let root = doc.new_element((INTEREST_NS, "interests"))?;
    doc.set_root(root)?;
    doc.set_attributes(root, &[("mode", mode.as_str()), ("id", id)])?;

    for item in interests {
        let el = doc.new_element((INTEREST_NS, "interest"))?;
        let prio = item.priority.to_string();
        doc.set_attributes(
            el,
            &[
                ("kind", item.kind.as_str()),
                ("stanza-type", item.stanza_type.as_str()),
                ("to", item.to.as_str()),
                ("payload", item.payload.as_str()),
                ("role", item.role.as_str()),
                ("affinity", item.affinity.as_str()),
                ("priority", prio.as_str()),
            ],
        )?;
        doc.append_child(root, el)?;
    }
    encode_doc(&doc, encoding)
}

/// Encode raw XML bytes into the negotiated [`WireEncoding`] for `accordance`.
pub fn encode_stanza_xml_bytes(xml: &[u8], encoding: WireEncoding) -> Result<Vec<u8>, exi::Error> {
    match encoding {
        WireEncoding::Xml => Ok(xml.to_vec()),
        WireEncoding::Exi => {
            let strings = GlobalStrings::new(GlobalConfig::new())?;
            let doc = Document::parse_xml(&strings, xml)?;
            encode_doc(&doc, WireEncoding::Exi)
        }
    }
}

/// Build a `<iq type="error"><error type="cancel"><service-unavailable/></error></iq>` reply.
pub fn make_service_unavailable_iq(
    id: Option<&str>,
    to: Option<&str>,
    from: Option<&str>,
) -> Vec<u8> {
    let strings = GlobalStrings::new(GlobalConfig::new()).expect("GlobalStrings");
    let mut doc = Document::new(&strings);
    let root = doc.new_element((JABBER_CLIENT_NS, "iq")).expect("iq");
    doc.set_root(root).expect("root");
    let _ = doc.set_attribute(root, "type", "error");
    if let Some(id) = id {
        let _ = doc.set_attribute(root, "id", id);
    }
    if let Some(to) = to {
        let _ = doc.set_attribute(root, "to", to);
    }
    if let Some(from) = from {
        let _ = doc.set_attribute(root, "from", from);
    }
    let err = doc.new_element((JABBER_CLIENT_NS, "error")).expect("error");
    let _ = doc.set_attribute(err, "type", "cancel");
    let cond = doc
        .new_element((STANZA_ERROR_NS, "service-unavailable"))
        .expect("cond");
    let _ = doc.append_child(err, cond);
    let _ = doc.append_child(root, err);
    doc.to_xml().expect("to_xml").into_bytes()
}

/// Decoded inbound frame from `accordance`.
#[derive(Debug, PartialEq, Eq)]
pub enum RouterFrame {
    Open,
    Close,
    InterestsAck {
        id: String,
    },
    ControlError {
        id: Option<String>,
        text: String,
    },
    Stanza {
        kind: String,
        stanza_type: Option<String>,
        to: Option<String>,
        from: Option<String>,
        id: Option<String>,
        xml: Vec<u8>,
    },
}

/// Decode an inbound XML or EXI frame from `accordance`.
pub fn decode_router_frame(frame: &[u8]) -> Result<RouterFrame, String> {
    let strings = GlobalStrings::new(GlobalConfig::new()).map_err(|e| e.to_string())?;
    let set = GrammarSet::schemaless();
    let grammars = set.attach(&strings).map_err(|e| e.to_string())?;
    let doc = Document::parse_wire(&strings, frame, &grammars).map_err(|e| e.to_string())?;
    let root = doc
        .root()
        .ok_or_else(|| "empty frame document".to_owned())?;
    let name = doc
        .name(root)
        .ok_or_else(|| "root element has no name".to_owned())?;
    let uri = name.uri();
    let local = name.local_name();

    if local == "open" && uri == FRAMING_NS {
        return Ok(RouterFrame::Open);
    }
    if local == "close" && uri == FRAMING_NS {
        return Ok(RouterFrame::Close);
    }
    if local == "interests-ack" && uri == INTEREST_NS {
        let id = doc.attribute_str(root, "id").unwrap_or_default().to_owned();
        return Ok(RouterFrame::InterestsAck { id });
    }
    if local == "error" && (uri == INTEREST_NS || uri.is_empty()) {
        let id = doc.attribute_str(root, "id").map(str::to_owned);
        let text = doc.content(root);
        return Ok(RouterFrame::ControlError { id, text });
    }
    if matches!(local, "iq" | "message" | "presence") {
        let kind = local.to_owned();
        let stanza_type = doc.attribute_str(root, "type").map(str::to_owned);
        let to = doc.attribute_str(root, "to").map(str::to_owned);
        let from = doc.attribute_str(root, "from").map(str::to_owned);
        let id = doc.attribute_str(root, "id").map(str::to_owned);
        let xml_str = doc.to_xml().map_err(|e| e.to_string())?;
        let xml = ensure_jabber_client_ns(xml_str).into_bytes();
        return Ok(RouterFrame::Stanza {
            kind,
            stanza_type,
            to,
            from,
            id,
            xml,
        });
    }
    Err(format!("unrecognized router frame {{{uri}}}{local}"))
}

/// Ensure a serialized stanza root element declares `xmlns="jabber:client"` if it has no default `xmlns`.
pub fn ensure_jabber_client_ns(xml: String) -> String {
    let trimmed = xml.trim_start();
    let Some(gt) = trimmed.find('>') else {
        return xml;
    };
    let open_tag = &trimmed[..gt];
    if open_tag.contains("xmlns=") {
        return xml;
    }
    let prefix_len = xml.len() - trimmed.len();
    for tag in ["iq", "message", "presence"] {
        if let Some(rest) = trimmed.strip_prefix(&format!("<{tag}"))
            && matches!(
                rest.as_bytes().first(),
                Some(b' ' | b'>' | b'/' | b'\t' | b'\n' | b'\r')
            )
        {
            let insert_at = prefix_len + 1 + tag.len();
            let mut out = String::with_capacity(xml.len() + 24);
            out.push_str(&xml[..insert_at]);
            out.push_str(r#" xmlns="jabber:client""#);
            out.push_str(&xml[insert_at..]);
            return out;
        }
    }
    xml
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn read_frame_skips_keepalives() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&0u32.to_be_bytes());
        wire.extend_from_slice(&0u32.to_be_bytes());
        let body = b"<close xmlns=\"urn:ietf:params:xml:ns:xmpp-framing\"/>";
        wire.extend_from_slice(&(body.len() as u32).to_be_bytes());
        wire.extend_from_slice(body);
        let mut cur = Cursor::new(wire);
        let frame = read_frame(&mut cur, DEFAULT_MAX_FRAME_SIZE)
            .unwrap()
            .unwrap();
        assert_eq!(decode_router_frame(&frame).unwrap(), RouterFrame::Close);
        assert!(
            read_frame(&mut cur, DEFAULT_MAX_FRAME_SIZE)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn open_and_interests_round_trip() {
        let open = encode_open("swarm.im", "mod-xmpp.internal", WireEncoding::Xml).unwrap();
        assert_eq!(decode_router_frame(&open).unwrap(), RouterFrame::Open);

        let interests = encode_interests(
            "bind-1",
            InterestMode::Add,
            &[
                InterestDesc::full_jid("alice@swarm.im/web"),
                InterestDesc::bare_message_broadcast("alice@swarm.im"),
            ],
            WireEncoding::Xml,
        )
        .unwrap();
        let s = String::from_utf8(interests).unwrap();
        assert!(s.contains(r#"mode="add""#));
        assert!(s.contains(r#"id="bind-1""#));
        assert!(s.contains(r#"affinity="broadcast""#));
        assert!(s.contains(r#"to="alice@swarm.im/web""#));
    }
}
