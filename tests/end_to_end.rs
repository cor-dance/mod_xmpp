// Copyright (C) 2026 Arc Riley
// SPDX-License-Identifier: AGPL-3.0-or-later

//! End-to-end integration tests against a mock `accordance` Unix socket router.

use std::os::unix::net::{UnixListener, UnixStream};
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

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_sock_path(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("mod_xmpp_{label}_{}_{n}.sock", std::process::id()))
}

struct MockRouterState {
    /// to_pattern -> list of (kind, affinity, stream)
    routes: Vec<(String, String, String, UnixStream)>,
    saw_add_bare_count: usize,
    saw_remove_bare_count: usize,
    saw_resync_replace: bool,
    recorded_stanzas: Vec<String>,
}

fn spawn_mock_router(sock_path: PathBuf) -> (Arc<Mutex<MockRouterState>>, thread::JoinHandle<()>) {
    let _ = std::fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).unwrap();
    let state = Arc::new(Mutex::new(MockRouterState {
        routes: Vec::new(),
        saw_add_bare_count: 0,
        saw_remove_bare_count: 0,
        saw_resync_replace: false,
        recorded_stanzas: Vec::new(),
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
                        let mode = doc.attribute_str(root, "mode").unwrap_or("replace");
                        let id = doc.attribute_str(root, "id").unwrap_or("");
                        {
                            let mut r = st.lock().unwrap();
                            if mode == "replace" {
                                r.saw_resync_replace = true;
                                r.routes.clear();
                            }
                            for child in doc.children(root) {
                                if doc.kind(child) != exi::dom::NodeKind::Element {
                                    continue;
                                }
                                let kind =
                                    doc.attribute_str(child, "kind").unwrap_or("*").to_owned();
                                let to = doc.attribute_str(child, "to").unwrap_or("*").to_owned();
                                let aff = doc
                                    .attribute_str(child, "affinity")
                                    .unwrap_or("any")
                                    .to_owned();
                                match mode {
                                    "add" | "replace" => {
                                        if to == "alice@swarm.im" && kind == "message" {
                                            r.saw_add_bare_count += 1;
                                        }
                                        r.routes.push((to, kind, aff, writer.try_clone().unwrap()));
                                    }
                                    "remove" => {
                                        if to == "alice@swarm.im" && kind == "message" {
                                            r.saw_remove_bare_count += 1;
                                        }
                                        r.routes
                                            .retain(|(rt, rk, _, _)| !(rt == &to && rk == &kind));
                                    }
                                    _ => {}
                                }
                            }
                        }
                        if !id.is_empty() {
                            let ack =
                                format!(r#"<interests-ack xmlns="{INTEREST_NS}" id="{id}"/>"#);
                            write_frame(&mut writer, ack.as_bytes()).unwrap();
                        }
                    } else if matches!(local, "iq" | "message" | "presence") {
                        let to = doc.attribute_str(root, "to").unwrap_or("").to_owned();
                        let xml_str = doc.to_xml().unwrap();
                        let mut targets = Vec::new();
                        {
                            let mut r = st.lock().unwrap();
                            r.recorded_stanzas.push(xml_str.clone());
                            for (rt, rk, _, s) in &r.routes {
                                if rt == &to && (rk == "*" || rk == local) {
                                    targets.push(s.try_clone().unwrap());
                                }
                            }
                        }
                        for mut t in targets {
                            let _ = write_frame(&mut t, xml_str.as_bytes());
                        }
                    }
                }
            });
        }
    });

    (state, handle)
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

#[test]
fn two_clients_hairpin_refcount_and_omitted_to_normalization() {
    let sock = temp_sock_path("e2e");
    let (router_state, _jh) = spawn_mock_router(sock.clone());

    let bridge = AccordanceBridge::start(sock.clone(), "swarm.im".to_owned(), WireEncoding::Xml);
    assert!(bridge.wait_connected(Duration::from_secs(2)));

    let (ar, aw) = create_pipe();
    let (br, bw) = create_pipe();
    let (cr, cw) = create_pipe();
    let (ah, aq) = SessionHandle::new(aw);
    let (bh, bq) = SessionHandle::new(bw);
    let (ch, _cq) = SessionHandle::new(cw);

    let mut alice1 = XmppSession::new("swarm.im".into(), AuthMode::Permissive, bridge.clone(), ah);
    let mut alice2 = XmppSession::new("swarm.im".into(), AuthMode::Permissive, bridge.clone(), ch);
    let mut bob = XmppSession::new("swarm.im".into(), AuthMode::Permissive, bridge.clone(), bh);

    let bind_client = |s: &mut XmppSession, user: &str, res: &str| -> String {
        let open = s.handle_text(
            r#"<open xmlns="urn:ietf:params:xml:ns:xmpp-framing" to="swarm.im" version="1.0"/>"#,
        );
        assert_eq!(open.replies.len(), 2);

        let plain = BASE64.encode(format!("\0{user}\0pw"));
        let auth = s.handle_text(&format!(
            r#"<auth xmlns="urn:ietf:params:xml:ns:xmpp-sasl" mechanism="PLAIN">{plain}</auth>"#
        ));
        assert!(String::from_utf8_lossy(&auth.replies[0]).contains("<success"));

        let open2 = s.handle_text(
            r#"<open xmlns="urn:ietf:params:xml:ns:xmpp-framing" to="swarm.im" version="1.0"/>"#,
        );
        assert!(String::from_utf8_lossy(&open2.replies[1]).contains("xmpp-bind"));

        let bind = s.handle_text(&format!(
            r#"<iq type="set" id="b1"><bind xmlns="urn:ietf:params:xml:ns:xmpp-bind"><resource>{res}</resource></bind></iq>"#
        ));
        let xml = String::from_utf8_lossy(&bind.replies[0]).to_string();
        assert!(
            xml.contains(r#"type="result""#),
            "unexpected bind reply: {xml}"
        );
        s.bound_full_jid().unwrap().to_owned()
    };

    let a1_jid = bind_client(&mut alice1, "alice", "web");
    let _a2_jid = bind_client(&mut alice2, "alice", "bot");
    let b_jid = bind_client(&mut bob, "bob", "cli");
    assert!(a1_jid.starts_with("alice@swarm.im/web-"));
    assert!(b_jid.starts_with("bob@swarm.im/cli-"));

    // Verify bare-JID message broadcast was refcounted (only added once for alice1 + alice2).
    {
        let r = router_state.lock().unwrap();
        assert_eq!(
            r.saw_add_bare_count, 1,
            "bare JID should be added once (0->1)"
        );
    }

    // Bob sends message to Alice's bare JID -> delivered to alice1 (and alice2 via local fan-out).
    bob.handle_text(
        r#"<message to="alice@swarm.im" type="chat"><body>Merry Christmas!</body></message>"#,
    );

    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    let mut got_msg = None;
    while std::time::Instant::now() < deadline {
        if let Some(m) = aq.lock().unwrap().pop_front() {
            got_msg = Some(String::from_utf8(m).unwrap());
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let msg = got_msg.expect("alice1 should receive bare-JID message from bob");
    assert!(msg.contains("Merry Christmas!"), "msg={msg}");
    assert!(
        msg.contains(&format!(r#"from="{b_jid}""#)),
        "authoritative from missing: {msg}"
    );
    assert!(
        msg.contains(r#"xmlns="jabber:client""#),
        "jabber:client xmlns missing: {msg}"
    );

    // Outbound omitted-`to` normalization:
    // - <iq/> gets to="alice@swarm.im"
    // - <presence/> keeps `to` omitted
    alice1.handle_text(r#"<iq type="get" id="r1"><query xmlns="jabber:iq:roster"/></iq>"#);
    alice1.handle_text(r#"<presence><show>chat</show></presence>"#);
    thread::sleep(Duration::from_millis(100));

    {
        let r = router_state.lock().unwrap();
        let iq = r
            .recorded_stanzas
            .iter()
            .find(|s| s.contains(r#"id="r1""#))
            .unwrap();
        assert!(
            iq.contains(r#"to="alice@swarm.im""#),
            "omitted-to IQ must stamp bare JID: {iq}"
        );
        assert!(
            iq.contains(&format!(r#"from="{a1_jid}""#)),
            "IQ must stamp full from: {iq}"
        );

        let pres = r
            .recorded_stanzas
            .iter()
            .find(|s| s.contains("<show>chat</show>"))
            .unwrap();
        assert!(
            !pres.contains("to="),
            "broadcast presence must keep `to` omitted: {pres}"
        );
        assert!(
            pres.contains(&format!(r#"from="{a1_jid}""#)),
            "presence must stamp full from: {pres}"
        );
    }

    // Disconnecting alice1 keeps bare-JID refcount at 1 (no remove yet).
    alice1.unbind_if_bound();
    thread::sleep(Duration::from_millis(50));
    assert_eq!(router_state.lock().unwrap().saw_remove_bare_count, 0);

    // Disconnecting alice2 drops refcount 1 -> 0 (now remove is sent).
    alice2.unbind_if_bound();
    thread::sleep(Duration::from_millis(50));
    assert_eq!(router_state.lock().unwrap().saw_remove_bare_count, 1);

    // Directed message to b_jid via bridge still unused queue check.
    assert!(bq.lock().unwrap().is_empty());

    // Cleanup
    bob.unbind_if_bound();
    unsafe {
        libc::close(ar);
        libc::close(aw);
        libc::close(br);
        libc::close(bw);
        libc::close(cr);
        libc::close(cw);
    }
    let _ = std::fs::remove_file(&sock);
}
