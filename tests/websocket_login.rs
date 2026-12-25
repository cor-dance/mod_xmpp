// Copyright (C) 2026 Arc Riley
// SPDX-License-Identifier: AGPL-3.0-or-later

//! End-to-end integration tests demonstrating XMPP-over-WebSocket login
//! (RFC 6455 masked frames -> RFC 7395 -> `urn:xmpp:auth:0` IQ relay -> `<bind/>`
//! -> automatic `<presence type="unavailable"/>` on close).

use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use exi::dom::Document;
use exi::strings::{GlobalConfig, GlobalStrings};
use mod_xmpp::bridge::{AccordanceBridge, SessionHandle};
use mod_xmpp::protocol::{
    DEFAULT_MAX_FRAME_SIZE, FRAMING_NS, INTEREST_NS, WireEncoding, read_frame, write_frame,
};
use mod_xmpp::session::{AuthMode, XmppSession};
use mod_xmpp::ws::{WsDecoder, WsEvent, validate_upgrade_headers};

const AUTH_IQ_NS: &str = "urn:xmpp:auth:0";

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_sock_path(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "mod_xmpp_ws_login_{label}_{}_{n}.sock",
        std::process::id()
    ))
}

fn masked_ws_text(xml: &str) -> Vec<u8> {
    let payload = xml.as_bytes();
    let mask = [0x13, 0x37, 0xC0, 0xDE];
    let mut out = Vec::with_capacity(14 + payload.len());
    out.push(0x81);
    let len = payload.len();
    if len <= 125 {
        out.push(0x80 | (len as u8));
    } else if len <= 65535 {
        out.push(0x80 | 126);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(len as u64).to_be_bytes());
    }
    out.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ mask[i & 3]);
    }
    out
}

fn send_ws(decoder: &mut WsDecoder, session: &mut XmppSession, xml: &str) -> (Vec<String>, bool) {
    let frame = masked_ws_text(xml);
    decoder.feed(&frame);
    let Some(WsEvent::Text(decoded)) = decoder.next_event() else {
        panic!("expected decoded WebSocket text frame");
    };
    let out = session.handle_text(&decoded);
    let replies = out
        .replies
        .into_iter()
        .map(|b| String::from_utf8(b).expect("utf-8 reply"))
        .collect();
    (replies, out.close)
}

fn create_pipe() -> (i32, i32) {
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    for fd in fds {
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL, 0);
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
    (fds[0], fds[1])
}

struct MockAuthRouterState {
    recorded_presence: Vec<String>,
    scram_sids: Vec<String>,
}

/// Spawns a mock `accordance` Unix socket router implementing `cordance/src/services/auth.py`'s
/// `urn:xmpp:auth:0` contract for `PLAIN` and 2-step `SCRAM-SHA-256` (mocked server-first/final).
fn spawn_mock_auth_router(
    sock_path: PathBuf,
    expected_user: &'static str,
    expected_password: &'static str,
) -> (Arc<Mutex<MockAuthRouterState>>, thread::JoinHandle<()>) {
    let _ = std::fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).unwrap();
    let state = Arc::new(Mutex::new(MockAuthRouterState {
        recorded_presence: Vec::new(),
        scram_sids: Vec::new(),
    }));
    let st = Arc::clone(&state);

    let handle = thread::spawn(move || {
        for incoming in listener.incoming() {
            let Ok(mut stream) = incoming else {
                break;
            };
            let st = Arc::clone(&st);
            thread::spawn(move || {
                let mut writer = stream.try_clone().unwrap();
                let strings = GlobalStrings::new(GlobalConfig::new()).unwrap();
                while let Ok(Some(frame)) = read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE) {
                    let doc = Document::parse_xml(&strings, &frame).unwrap();
                    let root = doc.root().unwrap();
                    let name = doc.name(root).unwrap();
                    let local = name.local_name();
                    let uri = name.uri();

                    if local == "open" && uri == FRAMING_NS {
                        let reply = format!(
                            r#"<open xmlns="{FRAMING_NS}" to="swarm.im" from="swarm.im" version="1.0" mode="peer" encoding="xml"/>"#
                        );
                        write_frame(&mut writer, reply.as_bytes()).unwrap();
                    } else if local == "interests" && uri == INTEREST_NS {
                        let id = doc.attribute_str(root, "id").unwrap_or("");
                        if !id.is_empty() {
                            let ack =
                                format!(r#"<interests-ack xmlns="{INTEREST_NS}" id="{id}"/>"#);
                            write_frame(&mut writer, ack.as_bytes()).unwrap();
                        }
                    } else if local == "iq"
                        && doc.attribute_str(root, "to") == Some("auth.swarm.im")
                    {
                        let iq_id = doc.attribute_str(root, "id").unwrap_or("");
                        let child = doc.first_element_child(root).unwrap();
                        let cname = doc.name(child).unwrap();
                        assert_eq!(cname.uri(), AUTH_IQ_NS);
                        let sid = doc.attribute_str(child, "sid").unwrap_or("").to_owned();
                        let body = doc.content(child);
                        let body = body.trim();

                        let reply = match cname.local_name() {
                            "auth" => {
                                let mech = doc.attribute_str(child, "mechanism").unwrap_or("");
                                if mech == "PLAIN" {
                                    let expected_b64 = BASE64
                                        .encode(format!("\0{expected_user}\0{expected_password}"));
                                    if body == expected_b64 {
                                        format!(
                                            r#"<iq xmlns="jabber:client" type="result" from="auth.swarm.im" to="swarm.im" id="{iq_id}"><success xmlns="{AUTH_IQ_NS}" jid="{expected_user}@swarm.im"/></iq>"#
                                        )
                                    } else {
                                        format!(
                                            r#"<iq xmlns="jabber:client" type="error" from="auth.swarm.im" to="swarm.im" id="{iq_id}"><error type="auth"><not-authorized xmlns="urn:ietf:params:xml:ns:xmpp-stanzas"/></error></iq>"#
                                        )
                                    }
                                } else if mech == "SCRAM-SHA-256" {
                                    let first =
                                        String::from_utf8(BASE64.decode(body).unwrap()).unwrap();
                                    assert!(first.contains(&format!("n={expected_user}")));
                                    assert!(!sid.is_empty());
                                    st.lock().unwrap().scram_sids.push(sid.clone());
                                    let server_first =
                                        BASE64.encode("r=nonce123,s=c2FsdA==,i=4096");
                                    format!(
                                        r#"<iq xmlns="jabber:client" type="result" from="auth.swarm.im" to="swarm.im" id="{iq_id}"><challenge xmlns="{AUTH_IQ_NS}" sid="{sid}">{server_first}</challenge></iq>"#
                                    )
                                } else {
                                    panic!("unexpected mechanism: {mech}");
                                }
                            }
                            "response" => {
                                assert!(st.lock().unwrap().scram_sids.contains(&sid));
                                let server_final = BASE64.encode("v=mockServerSig==");
                                format!(
                                    r#"<iq xmlns="jabber:client" type="result" from="auth.swarm.im" to="swarm.im" id="{iq_id}"><success xmlns="{AUTH_IQ_NS}" jid="{expected_user}@swarm.im">{server_final}</success></iq>"#
                                )
                            }
                            other => panic!("unexpected auth IQ payload: {other}"),
                        };
                        write_frame(&mut writer, reply.as_bytes()).unwrap();
                    } else if local == "presence" {
                        st.lock()
                            .unwrap()
                            .recorded_presence
                            .push(doc.to_xml().unwrap());
                    }
                }
            });
        }
    });

    (state, handle)
}

#[test]
fn ws_login_plain_via_auth_iq_and_bad_password_rejected() {
    let (accept, proto) = validate_upgrade_headers(
        Some("websocket"),
        Some("Upgrade"),
        Some("13"),
        Some("dGhlIHNhbXBsZSBub25jZQ=="),
        Some("xmpp"),
    )
    .unwrap();
    assert_eq!(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    assert_eq!(proto, Some("xmpp"));

    let sock = temp_sock_path("plain");
    let (router_state, _jh) = spawn_mock_auth_router(sock.clone(), "alice", "s3cr3t");
    let bridge = AccordanceBridge::start(sock.clone(), "swarm.im".to_owned(), WireEncoding::Xml);
    assert!(bridge.wait_connected(Duration::from_secs(2)));

    let (rfd, wfd) = create_pipe();
    let (handle, _q) = SessionHandle::new(wfd);
    let mut decoder = WsDecoder::default();
    let mut session = XmppSession::new(
        "swarm.im".to_owned(),
        AuthMode::parse("iq", "auth.swarm.im"),
        bridge,
        handle,
    );

    let (open_replies, closed) = send_ws(
        &mut decoder,
        &mut session,
        r#"<open xmlns="urn:ietf:params:xml:ns:xmpp-framing" to="swarm.im" version="1.0"/>"#,
    );
    assert!(!closed);
    assert!(open_replies[1].contains("<mechanism>SCRAM-SHA-256</mechanism>"));
    assert!(open_replies[1].contains("<mechanism>PLAIN</mechanism>"));

    // Wrong password -> <failure><not-authorized/></failure>.
    let bad = BASE64.encode("\0alice\0wrong");
    let (bad_replies, _) = send_ws(
        &mut decoder,
        &mut session,
        &format!(
            r#"<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="PLAIN">{bad}</auth>"#
        ),
    );
    assert!(bad_replies[0].contains("<not-authorized/>"));
    assert!(session.bound_full_jid().is_none());

    // Valid password -> <success/>.
    let good = BASE64.encode("\0alice\0s3cr3t");
    let (ok_replies, _) = send_ws(
        &mut decoder,
        &mut session,
        &format!(
            r#"<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="PLAIN">{good}</auth>"#
        ),
    );
    assert_eq!(
        ok_replies[0],
        r#"<success xmlns="urn:ietf:params:xml:ns:xmpp-sasl"/>"#
    );

    // Post-auth <open/> + <bind/>.
    let (open2, _) = send_ws(
        &mut decoder,
        &mut session,
        r#"<open xmlns="urn:ietf:params:xml:ns:xmpp-framing" to="swarm.im" version="1.0"/>"#,
    );
    assert!(open2[1].contains("urn:ietf:params:xml:ns:xmpp-bind"));

    let (bind_replies, _) = send_ws(
        &mut decoder,
        &mut session,
        r#"<iq type="set" id="b1"><bind xmlns="urn:ietf:params:xml:ns:xmpp-bind"><resource>web</resource></bind></iq>"#,
    );
    let full_jid = session.bound_full_jid().unwrap().to_owned();
    assert!(full_jid.starts_with("alice@swarm.im/web-"));
    assert!(bind_replies[0].contains(&full_jid));

    // Closing the WebSocket emits broadcast <presence type="unavailable"/> without `to`.
    let (close_replies, closed) = send_ws(
        &mut decoder,
        &mut session,
        r#"<close xmlns="urn:ietf:params:xml:ns:xmpp-framing"/>"#,
    );
    assert!(closed);
    assert!(close_replies[0].contains("<close"));
    thread::sleep(Duration::from_millis(80));

    let pres = router_state.lock().unwrap().recorded_presence.clone();
    assert_eq!(pres.len(), 1, "expected unavailable presence: {pres:?}");
    assert!(pres[0].contains(r#"type="unavailable""#));
    assert!(pres[0].contains(&format!(r#"from="{full_jid}""#)));
    assert!(!pres[0].contains("to="));

    unsafe {
        libc::close(rfd);
        libc::close(wfd);
    }
    let _ = std::fs::remove_file(&sock);
}

#[test]
fn ws_login_scram_sha256_multistep_via_auth_iq() {
    let sock = temp_sock_path("scram");
    let (_router_state, _jh) = spawn_mock_auth_router(sock.clone(), "bob", "hunter2");
    let bridge = AccordanceBridge::start(sock.clone(), "swarm.im".to_owned(), WireEncoding::Xml);
    assert!(bridge.wait_connected(Duration::from_secs(2)));

    let (rfd, wfd) = create_pipe();
    let (handle, _q) = SessionHandle::new(wfd);
    let mut decoder = WsDecoder::default();
    let mut session = XmppSession::new(
        "swarm.im".to_owned(),
        AuthMode::parse("iq", "auth.swarm.im"),
        bridge,
        handle,
    );

    send_ws(
        &mut decoder,
        &mut session,
        r#"<open xmlns="urn:ietf:params:xml:ns:xmpp-framing" to="swarm.im" version="1.0"/>"#,
    );

    // Step 1: client-first-message -> <challenge/>.
    let client_first = BASE64.encode("n,,n=bob,r=clientnonce");
    let (chal_replies, _) = send_ws(
        &mut decoder,
        &mut session,
        &format!(
            r#"<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="SCRAM-SHA-256">{client_first}</auth>"#
        ),
    );
    assert!(
        chal_replies[0].starts_with(r#"<challenge xmlns="urn:ietf:params:xml:ns:xmpp-sasl">"#),
        "unexpected challenge reply: {:?}",
        chal_replies
    );
    let expected_chal = BASE64.encode("r=nonce123,s=c2FsdA==,i=4096");
    assert!(chal_replies[0].contains(&expected_chal));

    // Step 2: client-final-message -> <success>v=...</success>.
    let client_final = BASE64.encode("c=biws,r=nonce123,p=mockProof==");
    let (ok_replies, _) = send_ws(
        &mut decoder,
        &mut session,
        &format!(r#"<response xmlns="urn:ietf:params:xml:ns:xmpp-sasl">{client_final}</response>"#),
    );
    let expected_final = BASE64.encode("v=mockServerSig==");
    assert_eq!(
        ok_replies[0],
        format!(r#"<success xmlns="urn:ietf:params:xml:ns:xmpp-sasl">{expected_final}</success>"#)
    );

    // Post-auth <open/> + <bind/>.
    send_ws(
        &mut decoder,
        &mut session,
        r#"<open xmlns="urn:ietf:params:xml:ns:xmpp-framing" to="swarm.im" version="1.0"/>"#,
    );
    let (bind_replies, _) = send_ws(
        &mut decoder,
        &mut session,
        r#"<iq type="set" id="b1"><bind xmlns="urn:ietf:params:xml:ns:xmpp-bind"><resource>agent</resource></bind></iq>"#,
    );
    let full_jid = session.bound_full_jid().unwrap().to_owned();
    assert!(full_jid.starts_with("bob@swarm.im/agent-"));
    assert!(bind_replies[0].contains(&full_jid));

    session.unbind_if_bound();
    unsafe {
        libc::close(rfd);
        libc::close(wfd);
    }
    let _ = std::fs::remove_file(&sock);
}

#[test]
fn malformed_xml_emits_stream_error_before_close() {
    let sock = temp_sock_path("badxml");
    let (_router_state, _jh) = spawn_mock_auth_router(sock.clone(), "alice", "pw");
    let bridge = AccordanceBridge::start(sock.clone(), "swarm.im".to_owned(), WireEncoding::Xml);
    let (rfd, wfd) = create_pipe();
    let (handle, _q) = SessionHandle::new(wfd);
    let mut decoder = WsDecoder::default();
    let mut session = XmppSession::new("swarm.im".to_owned(), AuthMode::Permissive, bridge, handle);

    let (replies, closed) = send_ws(&mut decoder, &mut session, "<message><body>unclosed");
    assert!(closed);
    assert_eq!(replies.len(), 2);
    assert!(replies[0].contains("<stream:error"));
    assert!(replies[0].contains("<not-well-formed"));
    assert!(replies[0].contains("urn:ietf:params:xml:ns:xmpp-streams"));
    assert!(replies[1].contains("<close"));

    unsafe {
        libc::close(rfd);
        libc::close(wfd);
    }
    let _ = std::fs::remove_file(&sock);
}
