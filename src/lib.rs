// Copyright (C) 2026 Arc Riley
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `mod_xmpp` — Apache httpd 2.4 module implementing XMPP over WebSockets
//! (RFC 6455 + RFC 7395) over APR bucket brigades and `exi`, connected to an
//! `accordance` stanza router via `PROTOCOL.md`.

pub mod bridge;
pub mod protocol;
pub mod session;
pub mod ws;

#[cfg(feature = "apache")]
pub mod apache;

pub use bridge::{AccordanceBridge, SessionHandle, get_or_connect};
pub use protocol::{
    DEFAULT_MAX_FRAME_SIZE, FRAMING_NS, INTEREST_NS, InterestDesc, InterestMode, JABBER_CLIENT_NS,
    RouterFrame, STANZA_ERROR_NS, WireEncoding,
};
pub use session::{AuthMode, SessionOutput, XmppSession};
pub use ws::{WsDecoder, WsEvent, validate_upgrade_headers};
