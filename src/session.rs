// Copyright (C) 2026 Arc Riley
// SPDX-License-Identifier: AGPL-3.0-or-later

//! RFC 7395 XMPP-over-WebSocket C2S session state machine backed by `exi::dom::Document`.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use exi::dom::{Document, NodeId};
use exi::grammar::GrammarSet;
use exi::header::{Sniff, sniff};
use exi::strings::{GlobalConfig, GlobalStrings};

use crate::bridge::{AccordanceBridge, SessionHandle};
use crate::protocol::{FRAMING_NS, WireEncoding, encode_doc, ensure_jabber_client_ns};

const STREAMS_NS: &str = "http://etherx.jabber.org/streams";
const STREAMS_ERR_NS: &str = "urn:ietf:params:xml:ns:xmpp-streams";
const SASL_NS: &str = "urn:ietf:params:xml:ns:xmpp-sasl";
const AUTH_IQ_NS: &str = "urn:xmpp:auth:0";
const BIND_NS: &str = "urn:ietf:params:xml:ns:xmpp-bind";
const SESSION_NS: &str = "urn:ietf:params:xml:ns:xmpp-session";
const AUTH_IQ_TIMEOUT: Duration = Duration::from_secs(5);

static SESSION_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_tag(prefix: &str) -> String {
    let n = SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    format!("{prefix}-{pid:x}-{n:x}-{:06x}", t & 0xFFFFFF)
}

/// Configured authentication mode for client SASL handshakes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthMode {
    /// Accepts any valid SASL PLAIN username (non-empty) and ANONYMOUS (dogfood/testing).
    Permissive,
    /// Accepts ANONYMOUS only.
    Anonymous,
    /// Reserved for delegating SASL PLAIN to an auth microservice via internal `<iq/>`.
    Iq { auth_jid: String },
}

impl AuthMode {
    pub fn parse(mode: &str, auth_jid: &str) -> Self {
        match mode.to_ascii_lowercase().as_str() {
            "permissive" => Self::Permissive,
            "anonymous" => Self::Anonymous,
            "iq" if !auth_jid.trim().is_empty() => Self::Iq {
                auth_jid: auth_jid.trim().to_owned(),
            },
            _ => Self::Anonymous,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum State {
    Initial,
    PreAuth,
    SaslChallenge {
        sid: String,
    },
    Authenticated {
        local: String,
    },
    PostAuthOpen {
        local: String,
    },
    Bound {
        bare: String,
        full: String,
        sent_unavailable: bool,
    },
    Closed,
}

/// Outcome of handling one complete RFC 7395 WebSocket text message.
pub struct SessionOutput {
    pub replies: Vec<Vec<u8>>,
    pub close: bool,
}

struct SessionCore {
    domain: String,
    auth_mode: AuthMode,
    client_encoding: WireEncoding,
    bridge: Arc<AccordanceBridge>,
    handle: SessionHandle,
    sid: String,
    state: State,
}

/// Single-threaded RFC 7395 / EXI client session owning its `exi::strings::GlobalStrings`.
pub struct XmppSession {
    strings: GlobalStrings,
    core: SessionCore,
}

impl XmppSession {
    pub fn new(
        domain: String,
        auth_mode: AuthMode,
        bridge: Arc<AccordanceBridge>,
        handle: SessionHandle,
    ) -> Self {
        let strings = GlobalStrings::new(GlobalConfig::new()).expect("GlobalStrings");
        Self {
            strings,
            core: SessionCore {
                domain: domain.trim_end_matches('.').to_lowercase(),
                auth_mode,
                client_encoding: WireEncoding::Xml,
                bridge,
                handle,
                sid: String::new(),
                state: State::Initial,
            },
        }
    }

    /// Set the initial client-facing wire encoding (e.g. `Exi` for `Sec-WebSocket-Protocol: xmpp-exi`).
    pub fn with_client_encoding(mut self, encoding: WireEncoding) -> Self {
        self.core.client_encoding = encoding;
        self
    }

    /// Active client-facing wire encoding (`Xml` for text frames, `Exi` for binary frames).
    pub fn client_encoding(&self) -> WireEncoding {
        self.core.client_encoding
    }

    /// Encode an outbound XML stanza from `accordance` for delivery to this client.
    ///
    /// Returns `(payload_bytes, is_binary)`.
    pub fn encode_outbound_for_client(&self, xml: &[u8]) -> Result<(Vec<u8>, bool), exi::Error> {
        match self.core.client_encoding {
            WireEncoding::Xml => Ok((xml.to_vec(), false)),
            WireEncoding::Exi => {
                let doc = Document::parse_xml(&self.strings, xml)?;
                let exi = encode_doc(&doc, WireEncoding::Exi)?;
                Ok((exi, true))
            }
        }
    }

    pub fn bound_full_jid(&self) -> Option<&str> {
        match &self.core.state {
            State::Bound { full, .. } => Some(full.as_str()),
            _ => None,
        }
    }

    /// Process a single UTF-8 XML document from a WebSocket text frame.
    pub fn handle_text(&mut self, text: &str) -> SessionOutput {
        self.handle_frame(text.as_bytes(), false)
    }

    /// Process a single XML or EXI document from a WebSocket text or binary frame.
    pub fn handle_frame(&mut self, bytes: &[u8], is_binary: bool) -> SessionOutput {
        let mut out = SessionOutput {
            replies: Vec::new(),
            close: false,
        };
        if matches!(self.core.state, State::Closed) {
            out.close = true;
            return out;
        }

        if is_binary || matches!(sniff(bytes), Sniff::Exi { .. }) {
            self.core.client_encoding = WireEncoding::Exi;
        }

        let set = GrammarSet::schemaless();
        let Ok(grammars) = set.attach(&self.strings) else {
            out.close = true;
            self.core.unbind_if_bound();
            self.core.state = State::Closed;
            return out;
        };

        let mut doc = match Document::parse_wire(&self.strings, bytes, &grammars) {
            Ok(d) => d,
            Err(_) => {
                out.replies.push(
                    format!(
                        r#"<stream:error xmlns:stream="{STREAMS_NS}"><not-well-formed xmlns="{STREAMS_ERR_NS}"/></stream:error>"#
                    )
                    .into_bytes(),
                );
                out.replies.push(close_xml().into_bytes());
                out.close = true;
                self.core.unbind_if_bound();
                self.core.state = State::Closed;
                self.transcode_replies(&mut out);
                return out;
            }
        };

        let Some(root) = doc.root() else {
            return out;
        };
        let Some(name) = doc.name(root) else {
            return out;
        };
        let uri = name.uri().to_owned();
        let local = name.local_name().to_owned();

        if local == "open" && uri == FRAMING_NS {
            if let Some(enc_attr) = doc.attribute_str(root, "encoding")
                && enc_attr.eq_ignore_ascii_case("exi")
            {
                self.core.client_encoding = WireEncoding::Exi;
            }
            self.core.handle_open(&mut out);
            self.transcode_replies(&mut out);
            return out;
        }
        if local == "close" && uri == FRAMING_NS {
            out.replies.push(close_xml().into_bytes());
            out.close = true;
            self.core.unbind_if_bound();
            self.core.state = State::Closed;
            self.transcode_replies(&mut out);
            return out;
        }
        if local == "auth" && uri == SASL_NS {
            self.core.handle_auth(&self.strings, &doc, root, &mut out);
            self.transcode_replies(&mut out);
            return out;
        }
        if local == "response" && uri == SASL_NS {
            self.core
                .handle_sasl_response(&self.strings, &doc, root, &mut out);
            self.transcode_replies(&mut out);
            return out;
        }

        if matches!(local.as_str(), "iq" | "message" | "presence") {
            self.core.handle_stanza(&mut doc, root, &local, &mut out);
            self.transcode_replies(&mut out);
        }

        out
    }

    fn transcode_replies(&self, out: &mut SessionOutput) {
        if self.core.client_encoding != WireEncoding::Exi {
            return;
        }
        for reply in &mut out.replies {
            if let Ok(doc) = Document::parse_xml(&self.strings, reply)
                && let Ok(exi) = encode_doc(&doc, WireEncoding::Exi)
            {
                *reply = exi;
            }
        }
    }

    /// Must be called when the WebSocket closes or errors so `accordance` drops the route.
    pub fn unbind_if_bound(&mut self) {
        self.core.unbind_if_bound();
    }
}

impl SessionCore {
    fn unbind_if_bound(&mut self) {
        if let State::Bound {
            bare,
            full,
            sent_unavailable,
        } = &self.state
        {
            if !sent_unavailable {
                // RFC 6121 §4.6 / accordance PROTOCOL.md §7: leave `to` omitted on broadcast presence.
                let unavail = format!(
                    r#"<presence xmlns="jabber:client" type="unavailable" from="{}"/>"#,
                    xml_escape(full)
                );
                let _ = self.bridge.send_stanza(unavail.as_bytes());
            }
            self.bridge.unbind_session(full, bare);
            self.state = State::Closed;
        }
    }

    fn handle_open(&mut self, out: &mut SessionOutput) {
        let sid = unique_tag("s");
        self.sid = sid.clone();
        out.replies.push(
            format!(
                r#"<open xmlns="{FRAMING_NS}" id="{sid}" from="{}" version="1.0" xml:lang="en"/>"#,
                xml_escape(&self.domain)
            )
            .into_bytes(),
        );

        match self.state.clone() {
            State::Initial | State::PreAuth | State::SaslChallenge { .. } => {
                let mechs = match self.auth_mode {
                    AuthMode::Anonymous => "<mechanism>ANONYMOUS</mechanism>",
                    AuthMode::Permissive => {
                        "<mechanism>PLAIN</mechanism><mechanism>ANONYMOUS</mechanism>"
                    }
                    AuthMode::Iq { .. } => {
                        "<mechanism>SCRAM-SHA-256</mechanism><mechanism>PLAIN</mechanism>"
                    }
                };
                out.replies.push(
                    format!(
                        r#"<stream:features xmlns:stream="{STREAMS_NS}"><mechanisms xmlns="{SASL_NS}">{mechs}</mechanisms></stream:features>"#
                    )
                    .into_bytes(),
                );
                self.state = State::PreAuth;
            }
            State::Authenticated { local } | State::PostAuthOpen { local } => {
                out.replies.push(
                    format!(
                        r#"<stream:features xmlns:stream="{STREAMS_NS}"><bind xmlns="{BIND_NS}"/></stream:features>"#
                    )
                    .into_bytes(),
                );
                self.state = State::PostAuthOpen { local };
            }
            State::Bound { .. } | State::Closed => {}
        }
    }

    fn handle_auth(
        &mut self,
        strings: &GlobalStrings,
        doc: &Document<'_>,
        root: NodeId,
        out: &mut SessionOutput,
    ) {
        if !matches!(self.state, State::PreAuth) {
            out.replies.push(
                format!(r#"<failure xmlns="{SASL_NS}"><not-authorized/></failure>"#).into_bytes(),
            );
            return;
        }
        let mech = doc
            .attribute_str(root, "mechanism")
            .unwrap_or("")
            .to_ascii_uppercase();
        let body = doc.content(root);
        let body = body.trim();

        match (mech.as_str(), self.auth_mode.clone()) {
            ("ANONYMOUS", AuthMode::Permissive | AuthMode::Anonymous) => {
                let local = unique_tag("anon");
                self.state = State::Authenticated { local };
                out.replies
                    .push(format!(r#"<success xmlns="{SASL_NS}"/>"#).into_bytes());
            }
            ("PLAIN", AuthMode::Permissive) => match parse_sasl_plain_local(body) {
                Some(local) => {
                    self.state = State::Authenticated { local };
                    out.replies
                        .push(format!(r#"<success xmlns="{SASL_NS}"/>"#).into_bytes());
                }
                None => {
                    out.replies.push(
                        format!(r#"<failure xmlns="{SASL_NS}"><not-authorized/></failure>"#)
                            .into_bytes(),
                    );
                }
            },
            ("PLAIN" | "SCRAM-SHA-256", AuthMode::Iq { auth_jid }) => {
                self.relay_sasl_iq(strings, &auth_jid, "auth", Some(&mech), body, out);
            }
            _ => {
                out.replies.push(
                    format!(r#"<failure xmlns="{SASL_NS}"><not-authorized/></failure>"#)
                        .into_bytes(),
                );
            }
        }
    }

    fn handle_sasl_response(
        &mut self,
        strings: &GlobalStrings,
        doc: &Document<'_>,
        root: NodeId,
        out: &mut SessionOutput,
    ) {
        let State::SaslChallenge { sid } = self.state.clone() else {
            out.replies.push(
                format!(r#"<failure xmlns="{SASL_NS}"><not-authorized/></failure>"#).into_bytes(),
            );
            return;
        };
        let AuthMode::Iq { auth_jid } = self.auth_mode.clone() else {
            self.state = State::PreAuth;
            out.replies.push(
                format!(r#"<failure xmlns="{SASL_NS}"><not-authorized/></failure>"#).into_bytes(),
            );
            return;
        };
        let body = doc.content(root);
        self.sid = sid;
        self.relay_sasl_iq(strings, &auth_jid, "response", None, body.trim(), out);
    }

    fn relay_sasl_iq(
        &mut self,
        strings: &GlobalStrings,
        auth_jid: &str,
        tag: &str,
        mechanism: Option<&str>,
        body: &str,
        out: &mut SessionOutput,
    ) {
        let sid = if self.sid.is_empty() {
            let s = unique_tag("s");
            self.sid = s.clone();
            s
        } else {
            self.sid.clone()
        };
        let iq_id = unique_tag("sasl");
        let mech_attr = mechanism
            .map(|m| format!(r#" mechanism="{}""#, xml_escape(m)))
            .unwrap_or_default();
        let req_xml = format!(
            r#"<iq xmlns="jabber:client" type="get" to="{}" from="{}" id="{}"><{tag} xmlns="{AUTH_IQ_NS}"{mech_attr} sid="{}">{}</{tag}></iq>"#,
            xml_escape(auth_jid),
            xml_escape(&self.domain),
            xml_escape(&iq_id),
            xml_escape(&sid),
            xml_escape(body),
        );

        let reply_bytes =
            match self
                .bridge
                .send_internal_iq(&iq_id, req_xml.as_bytes(), AUTH_IQ_TIMEOUT)
            {
                Ok(bytes) => bytes,
                Err(_) => {
                    self.state = State::PreAuth;
                    out.replies.push(
                        format!(r#"<failure xmlns="{SASL_NS}"><not-authorized/></failure>"#)
                            .into_bytes(),
                    );
                    return;
                }
            };

        let Ok(reply_doc) = Document::parse_xml(strings, &reply_bytes) else {
            self.state = State::PreAuth;
            out.replies.push(
                format!(r#"<failure xmlns="{SASL_NS}"><not-authorized/></failure>"#).into_bytes(),
            );
            return;
        };
        let Some(rroot) = reply_doc.root() else {
            self.state = State::PreAuth;
            out.replies.push(
                format!(r#"<failure xmlns="{SASL_NS}"><not-authorized/></failure>"#).into_bytes(),
            );
            return;
        };
        if reply_doc.attribute_str(rroot, "type") != Some("result") {
            self.state = State::PreAuth;
            out.replies.push(
                format!(r#"<failure xmlns="{SASL_NS}"><not-authorized/></failure>"#).into_bytes(),
            );
            return;
        }
        let Some(child) = reply_doc.first_element_child(rroot) else {
            self.state = State::PreAuth;
            out.replies.push(
                format!(r#"<failure xmlns="{SASL_NS}"><not-authorized/></failure>"#).into_bytes(),
            );
            return;
        };
        let Some(cname) = reply_doc.name(child) else {
            self.state = State::PreAuth;
            out.replies.push(
                format!(r#"<failure xmlns="{SASL_NS}"><not-authorized/></failure>"#).into_bytes(),
            );
            return;
        };
        if cname.uri() != AUTH_IQ_NS {
            self.state = State::PreAuth;
            out.replies.push(
                format!(r#"<failure xmlns="{SASL_NS}"><not-authorized/></failure>"#).into_bytes(),
            );
            return;
        }

        let payload_text = reply_doc.content(child);
        let payload_text = payload_text.trim();
        match cname.local_name() {
            "challenge" => {
                let next_sid = reply_doc
                    .attribute_str(child, "sid")
                    .map(str::to_owned)
                    .unwrap_or(sid);
                self.state = State::SaslChallenge { sid: next_sid };
                out.replies.push(
                    format!(
                        r#"<challenge xmlns="{SASL_NS}">{}</challenge>"#,
                        xml_escape(payload_text)
                    )
                    .into_bytes(),
                );
            }
            "success" => {
                let jid_raw = reply_doc.attribute_str(child, "jid").unwrap_or("");
                let local = jid_raw
                    .split_once('@')
                    .map(|(l, _)| l)
                    .unwrap_or(jid_raw)
                    .trim()
                    .to_lowercase();
                if local.is_empty() {
                    self.state = State::PreAuth;
                    out.replies.push(
                        format!(r#"<failure xmlns="{SASL_NS}"><not-authorized/></failure>"#)
                            .into_bytes(),
                    );
                    return;
                }
                self.state = State::Authenticated { local };
                if payload_text.is_empty() {
                    out.replies
                        .push(format!(r#"<success xmlns="{SASL_NS}"/>"#).into_bytes());
                } else {
                    out.replies.push(
                        format!(
                            r#"<success xmlns="{SASL_NS}">{}</success>"#,
                            xml_escape(payload_text)
                        )
                        .into_bytes(),
                    );
                }
            }
            _ => {
                self.state = State::PreAuth;
                out.replies.push(
                    format!(r#"<failure xmlns="{SASL_NS}"><not-authorized/></failure>"#)
                        .into_bytes(),
                );
            }
        }
    }

    fn handle_stanza(
        &mut self,
        doc: &mut Document<'_>,
        root: NodeId,
        kind: &str,
        out: &mut SessionOutput,
    ) {
        // Pre-bind resource binding (RFC 6120 §7)
        if let State::PostAuthOpen { local } = self.state.clone() {
            if kind == "iq"
                && doc.attribute_str(root, "type") == Some("set")
                && let Some(bind_el) = doc.first_element_child(root)
                && doc
                    .name(bind_el)
                    .is_some_and(|n| n.local_name() == "bind" && n.uri() == BIND_NS)
            {
                let req_id = doc.attribute_str(root, "id").unwrap_or("bind").to_owned();
                let req_res = doc
                    .first_element_child(bind_el)
                    .filter(|&c| doc.name(c).is_some_and(|n| n.local_name() == "resource"))
                    .map(|c| doc.content(c).trim().to_owned())
                    .filter(|s| !s.is_empty());
                // PLAN.md §3.3 v1 conflict policy: generate/suffix unique resources.
                let resource = match req_res {
                    Some(r) => unique_tag(&sanitize_resource(&r)),
                    None => unique_tag("ws"),
                };
                let bare = format!("{local}@{}", self.domain);
                let full = format!("{bare}/{resource}");

                match self.bridge.bind_session(&full, &bare, self.handle.clone()) {
                    Ok(()) => {
                        self.state = State::Bound {
                            bare,
                            full: full.clone(),
                            sent_unavailable: false,
                        };
                        out.replies.push(
                            format!(
                                r#"<iq xmlns="jabber:client" type="result" id="{}"><bind xmlns="{BIND_NS}"><jid>{}</jid></bind></iq>"#,
                                xml_escape(&req_id),
                                xml_escape(&full)
                            )
                            .into_bytes(),
                        );
                    }
                    Err(err) => {
                        out.replies.push(
                            format!(
                                r#"<iq xmlns="jabber:client" type="error" id="{}"><error type="wait"><internal-server-error xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/><text xmlns="urn:ietf:params:xml:ns:xmpp-stanzas">{}</text></error></iq>"#,
                                xml_escape(&req_id),
                                xml_escape(&err)
                            )
                            .into_bytes(),
                        );
                    }
                }
                return;
            }
            return;
        }

        let State::Bound { bare, full, .. } = self.state.clone() else {
            return;
        };

        // Handle legacy RFC 3921 <session/> IQ locally so clients proceed cleanly.
        if kind == "iq"
            && doc.attribute_str(root, "type") == Some("set")
            && let Some(child) = doc.first_element_child(root)
            && doc
                .name(child)
                .is_some_and(|n| n.local_name() == "session" && n.uri() == SESSION_NS)
        {
            let id_attr = doc
                .attribute_str(root, "id")
                .map(|id| format!(r#" id="{}""#, xml_escape(id)))
                .unwrap_or_default();
            out.replies.push(
                format!(r#"<iq xmlns="jabber:client" type="result"{id_attr}/>"#).into_bytes(),
            );
            return;
        }

        // PROTOCOL.md §7 outbound C2S normalization:
        // 1. Always stamp authoritative `from`.
        let _ = doc.set_attribute(root, "from", &full);

        // 2. Omitted `to` normalization:
        //    - <iq/> with no `to`: MUST stamp `to="<sender_bare_jid>"` (RFC 6121 §2.1.3).
        //    - <presence/> (and broadcast <message/>): leave `to` omitted (RFC 6121 §4.6).
        if kind == "iq" && doc.attribute_str(root, "to").is_none() {
            let _ = doc.set_attribute(root, "to", &bare);
        }

        if kind == "presence"
            && doc.attribute_str(root, "type") == Some("unavailable")
            && doc.attribute_str(root, "to").is_none()
            && let State::Bound {
                sent_unavailable, ..
            } = &mut self.state
        {
            *sent_unavailable = true;
        }

        if let Ok(xml) = doc.to_xml() {
            let normalized = ensure_jabber_client_ns(xml);
            let _ = self.bridge.send_stanza(normalized.as_bytes());
        }
    }
}

fn parse_sasl_plain_local(b64: &str) -> Option<String> {
    let decoded = BASE64.decode(b64).ok()?;
    let mut parts = decoded.split(|&b| b == 0);
    let _authzid = parts.next()?;
    let authcid = parts.next()?;
    let _passwd = parts.next()?;
    let user = std::str::from_utf8(authcid).ok()?.trim();
    if user.is_empty() {
        return None;
    }
    let local = user.split_once('@').map(|(l, _)| l).unwrap_or(user);
    if local.is_empty()
        || local.contains('/')
        || local.contains('@')
        || local.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    Some(local.to_lowercase())
}

fn sanitize_resource(raw: &str) -> String {
    let clean: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(24)
        .collect();
    if clean.is_empty() {
        "ws".to_owned()
    } else {
        clean
    }
}

fn close_xml() -> String {
    format!(r#"<close xmlns="{FRAMING_NS}"/>"#)
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

impl Drop for XmppSession {
    fn drop(&mut self) {
        self.unbind_if_bound();
    }
}
