// Copyright (C) 2026 Arc Riley
// SPDX-License-Identifier: AGPL-3.0-or-later

//! RFC 6455 WebSocket handshake and frame codec.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use sha1::{Digest as _, Sha1};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Default maximum reassembled WebSocket message size (1 MiB, matching `accordance`).
pub const DEFAULT_MAX_MESSAGE_SIZE: usize = 1024 * 1024;

/// Compute the RFC 6455 `Sec-WebSocket-Accept` header value from `Sec-WebSocket-Key`.
pub fn compute_accept_key(sec_ws_key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(sec_ws_key.trim().as_bytes());
    hasher.update(WS_GUID.as_bytes());
    BASE64.encode(hasher.finalize())
}

/// Check whether a comma-separated HTTP header value contains `token` (ASCII case-insensitive).
fn header_has_token(value: &str, token: &str) -> bool {
    value
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case(token))
}

/// Validate RFC 6455 + RFC 7395 / EXI WebSocket upgrade request headers.
///
/// Returns `(accept_key, negotiated_protocol)` on success.
/// `Sec-WebSocket-Protocol` accepts `xmpp-exi` and `xmpp` (honoring client
/// preference order). When omitted, upgrades cleanly with `negotiated_protocol = None`
/// (some CLI test clients omit it).
pub fn validate_upgrade_headers(
    upgrade: Option<&str>,
    connection: Option<&str>,
    version: Option<&str>,
    key: Option<&str>,
    protocol: Option<&str>,
) -> Result<(String, Option<&'static str>), (u16, &'static str)> {
    match upgrade {
        Some(u) if u.trim().eq_ignore_ascii_case("websocket") => {}
        _ => return Err((400, "missing or invalid Upgrade: websocket header")),
    }
    match connection {
        Some(c) if header_has_token(c, "upgrade") => {}
        _ => return Err((400, "missing Upgrade token in Connection header")),
    }
    match version {
        Some(v) if v.trim() == "13" => {}
        _ => return Err((426, "Sec-WebSocket-Version must be 13")),
    }
    let key = match key.map(str::trim) {
        Some(k) if !k.is_empty() => k,
        _ => return Err((400, "missing Sec-WebSocket-Key header")),
    };
    let negotiated = match protocol {
        Some(p) if !p.trim().is_empty() => {
            let mut chosen = None;
            for part in p.split(',') {
                let tok = part.trim();
                if tok.eq_ignore_ascii_case("xmpp-exi") {
                    chosen = Some("xmpp-exi");
                    break;
                }
                if tok.eq_ignore_ascii_case("xmpp") {
                    chosen = Some("xmpp");
                    break;
                }
            }
            match chosen {
                Some(proto) => Some(proto),
                None => return Err((400, "Sec-WebSocket-Protocol must include xmpp or xmpp-exi")),
            }
        }
        _ => None,
    };
    Ok((compute_accept_key(key), negotiated))
}

/// Events produced by [`WsDecoder`].
#[derive(Debug, PartialEq, Eq)]
pub enum WsEvent {
    Text(String),
    Binary(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Close(Option<u16>),
    ProtocolError(&'static str),
}

/// Incremental RFC 6455 frame decoder with fragmentation reassembly.
pub struct WsDecoder {
    buf: Vec<u8>,
    max_message_size: usize,
    frag_opcode: Option<u8>,
    frag_buf: Vec<u8>,
}

impl Default for WsDecoder {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_MESSAGE_SIZE)
    }
}

impl WsDecoder {
    pub fn new(max_message_size: usize) -> Self {
        Self {
            buf: Vec::new(),
            max_message_size,
            frag_opcode: None,
            frag_buf: Vec::new(),
        }
    }

    pub fn feed(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// Decode the next complete WebSocket event, if enough bytes have arrived.
    pub fn next_event(&mut self) -> Option<WsEvent> {
        if self.buf.len() < 2 {
            return None;
        }
        let b0 = self.buf[0];
        let b1 = self.buf[1];
        let fin = (b0 & 0x80) != 0;
        let rsv = b0 & 0x70;
        if rsv != 0 {
            self.buf.clear();
            return Some(WsEvent::ProtocolError("non-zero RSV bits"));
        }
        let opcode = b0 & 0x0F;
        let masked = (b1 & 0x80) != 0;
        let mut idx = 2usize;

        let payload_len: usize = match b1 & 0x7F {
            n @ 0..=125 => n as usize,
            126 => {
                if self.buf.len() < idx + 2 {
                    return None;
                }
                let n = u16::from_be_bytes([self.buf[idx], self.buf[idx + 1]]) as usize;
                idx += 2;
                n
            }
            127 => {
                if self.buf.len() < idx + 8 {
                    return None;
                }
                let n = u64::from_be_bytes([
                    self.buf[idx],
                    self.buf[idx + 1],
                    self.buf[idx + 2],
                    self.buf[idx + 3],
                    self.buf[idx + 4],
                    self.buf[idx + 5],
                    self.buf[idx + 6],
                    self.buf[idx + 7],
                ]);
                idx += 8;
                match usize::try_from(n) {
                    Ok(v) => v,
                    Err(_) => {
                        self.buf.clear();
                        return Some(WsEvent::ProtocolError("frame length overflow"));
                    }
                }
            }
            _ => unreachable!(),
        };

        // Control frames must have FIN=1 and payload <= 125 bytes (RFC 6455 §5.5).
        if opcode >= 0x8 && (!fin || payload_len > 125) {
            self.buf.clear();
            return Some(WsEvent::ProtocolError("invalid control frame"));
        }
        if payload_len > self.max_message_size {
            self.buf.clear();
            return Some(WsEvent::ProtocolError("frame exceeds max message size"));
        }

        let mask = if masked {
            if self.buf.len() < idx + 4 {
                return None;
            }
            let m = [
                self.buf[idx],
                self.buf[idx + 1],
                self.buf[idx + 2],
                self.buf[idx + 3],
            ];
            idx += 4;
            Some(m)
        } else {
            None
        };

        let total = match idx.checked_add(payload_len) {
            Some(t) => t,
            None => {
                self.buf.clear();
                return Some(WsEvent::ProtocolError("frame length overflow"));
            }
        };
        if self.buf.len() < total {
            return None;
        }

        let mut payload = self.buf[idx..total].to_vec();
        self.buf.drain(..total);

        if let Some(m) = mask {
            for (i, byte) in payload.iter_mut().enumerate() {
                *byte ^= m[i & 3];
            }
        }

        match opcode {
            // Continuation frame
            0x0 => {
                let Some(orig_op) = self.frag_opcode else {
                    return Some(WsEvent::ProtocolError("unexpected continuation frame"));
                };
                if self.frag_buf.len() + payload.len() > self.max_message_size {
                    self.frag_opcode = None;
                    self.frag_buf.clear();
                    return Some(WsEvent::ProtocolError("message exceeds max size"));
                }
                self.frag_buf.extend_from_slice(&payload);
                if fin {
                    self.frag_opcode = None;
                    let msg = std::mem::take(&mut self.frag_buf);
                    if orig_op == 0x2 {
                        Some(WsEvent::Binary(msg))
                    } else {
                        match String::from_utf8(msg) {
                            Ok(s) => Some(WsEvent::Text(s)),
                            Err(_) => Some(WsEvent::ProtocolError("invalid UTF-8 in text frame")),
                        }
                    }
                } else {
                    self.next_event()
                }
            }
            // Text frame (RFC 7395 UTF-8 XML)
            0x1 => {
                if self.frag_opcode.is_some() {
                    return Some(WsEvent::ProtocolError(
                        "new data frame during fragmented message",
                    ));
                }
                if fin {
                    match String::from_utf8(payload) {
                        Ok(s) => Some(WsEvent::Text(s)),
                        Err(_) => Some(WsEvent::ProtocolError("invalid UTF-8 in text frame")),
                    }
                } else {
                    self.frag_opcode = Some(0x1);
                    self.frag_buf = payload;
                    self.next_event()
                }
            }
            // Binary frame (EXI-encoded XMPP document per WISHLIST.GOAT.md / XEP-0322)
            0x2 => {
                if self.frag_opcode.is_some() {
                    return Some(WsEvent::ProtocolError(
                        "new data frame during fragmented message",
                    ));
                }
                if fin {
                    Some(WsEvent::Binary(payload))
                } else {
                    self.frag_opcode = Some(0x2);
                    self.frag_buf = payload;
                    self.next_event()
                }
            }
            // Close frame
            0x8 => {
                let code = if payload.len() >= 2 {
                    Some(u16::from_be_bytes([payload[0], payload[1]]))
                } else {
                    None
                };
                Some(WsEvent::Close(code))
            }
            // Ping
            0x9 => Some(WsEvent::Ping(payload)),
            // Pong
            0xA => Some(WsEvent::Pong(payload)),
            _ => Some(WsEvent::ProtocolError("unknown opcode")),
        }
    }
}

fn encode_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + payload.len());
    out.push(0x80 | (opcode & 0x0F));
    let len = payload.len();
    if len <= 125 {
        out.push(len as u8);
    } else if len <= 65535 {
        out.push(126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

/// Encode an unmasked server-to-client UTF-8 text frame.
pub fn encode_text_frame(payload: &[u8]) -> Vec<u8> {
    encode_frame(0x1, payload)
}

/// Encode an unmasked server-to-client binary frame (e.g. EXI document).
pub fn encode_binary_frame(payload: &[u8]) -> Vec<u8> {
    encode_frame(0x2, payload)
}

/// Encode an unmasked server-to-client ping frame.
pub fn encode_ping_frame(payload: &[u8]) -> Vec<u8> {
    encode_frame(0x9, payload)
}

/// Encode an unmasked server-to-client pong frame.
pub fn encode_pong_frame(payload: &[u8]) -> Vec<u8> {
    encode_frame(0xA, payload)
}

/// Encode an unmasked server-to-client close frame with a status code.
pub fn encode_close_frame(code: u16) -> Vec<u8> {
    encode_frame(0x8, &code.to_be_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6455_accept_key_vector() {
        assert_eq!(
            compute_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn masked_and_fragmented_text_frames() {
        let mut dec = WsDecoder::default();
        let mask = [0x37, 0xFA, 0x21, 0x3D];

        let part1 = b"Hello, ";
        let mut f1 = vec![0x01, 0x80 | (part1.len() as u8)];
        f1.extend_from_slice(&mask);
        for (i, &b) in part1.iter().enumerate() {
            f1.push(b ^ mask[i & 3]);
        }

        let part2 = b"swarm.im!";
        let mut f2 = vec![0x80, 0x80 | (part2.len() as u8)];
        f2.extend_from_slice(&mask);
        for (i, &b) in part2.iter().enumerate() {
            f2.push(b ^ mask[i & 3]);
        }

        dec.feed(&f1[..4]);
        assert_eq!(dec.next_event(), None);
        dec.feed(&f1[4..]);
        assert_eq!(dec.next_event(), None);
        dec.feed(&f2);
        assert_eq!(
            dec.next_event(),
            Some(WsEvent::Text("Hello, swarm.im!".to_owned()))
        );
    }

    #[test]
    fn validate_headers_cases() {
        let (acc, proto) = validate_upgrade_headers(
            Some("WebSocket"),
            Some("keep-alive, Upgrade"),
            Some("13"),
            Some("dGhlIHNhbXBsZSBub25jZQ=="),
            Some("xmpp, other"),
        )
        .unwrap();
        assert_eq!(acc, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        assert_eq!(proto, Some("xmpp"));

        assert!(
            validate_upgrade_headers(
                Some("websocket"),
                Some("Upgrade"),
                Some("13"),
                Some("abc"),
                Some("json")
            )
            .is_err()
        );
        assert!(
            validate_upgrade_headers(
                Some("websocket"),
                Some("Upgrade"),
                Some("8"),
                Some("abc"),
                Some("xmpp")
            )
            .is_err()
        );

        let (_, proto_exi) = validate_upgrade_headers(
            Some("websocket"),
            Some("Upgrade"),
            Some("13"),
            Some("dGhlIHNhbXBsZSBub25jZQ=="),
            Some("xmpp-exi, xmpp"),
        )
        .unwrap();
        assert_eq!(proto_exi, Some("xmpp-exi"));
    }

    #[test]
    fn masked_and_fragmented_binary_frames() {
        let mut dec = WsDecoder::default();
        let mask = [0x12, 0x34, 0x56, 0x78];

        let p1 = [0x80u8, 0x01, 0x02];
        let mut f1 = vec![0x02, 0x80 | (p1.len() as u8)];
        f1.extend_from_slice(&mask);
        for (i, &b) in p1.iter().enumerate() {
            f1.push(b ^ mask[i & 3]);
        }

        let p2 = [0x03u8, 0xFF];
        let mut f2 = vec![0x80, 0x80 | (p2.len() as u8)];
        f2.extend_from_slice(&mask);
        for (i, &b) in p2.iter().enumerate() {
            f2.push(b ^ mask[i & 3]);
        }

        dec.feed(&f1);
        assert_eq!(dec.next_event(), None);
        dec.feed(&f2);
        assert_eq!(
            dec.next_event(),
            Some(WsEvent::Binary(vec![0x80, 0x01, 0x02, 0x03, 0xFF]))
        );
    }
}
