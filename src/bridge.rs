// Copyright (C) 2026 Arc Riley
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Per-child shared `accordance` Unix socket connection with session registry,
//! bare-JID refcounting, wakeup pipes, and automatic reconnect/resync.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::os::fd::RawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread;
use std::time::Duration;

use crate::protocol::{
    DEFAULT_MAX_FRAME_SIZE, InterestDesc, InterestMode, RouterFrame, WireEncoding,
    decode_router_frame, encode_interests, encode_open, encode_stanza_xml_bytes,
    make_service_unavailable_iq, read_frame, write_frame,
};

const MAX_SESSION_QUEUE: usize = 1024;
const ACK_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct BridgeKey {
    socket_path: PathBuf,
    domain: String,
    encoding: WireEncoding,
}

static BRIDGES: OnceLock<Mutex<HashMap<BridgeKey, Arc<AccordanceBridge>>>> = OnceLock::new();

/// Obtain (or lazily open) the shared `accordance` bridge for this httpd child process.
pub fn get_or_connect(
    socket_path: PathBuf,
    domain: String,
    encoding: WireEncoding,
) -> Arc<AccordanceBridge> {
    let map = BRIDGES.get_or_init(|| Mutex::new(HashMap::new()));
    let key = BridgeKey {
        socket_path: socket_path.clone(),
        domain: domain.clone(),
        encoding,
    };
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(existing) = guard.get(&key) {
        return Arc::clone(existing);
    }
    let bridge = AccordanceBridge::start(socket_path, domain, encoding);
    guard.insert(key, Arc::clone(&bridge));
    bridge
}

/// Thread-safe handle allowing the bridge reader thread to deliver stanzas to a WebSocket session.
#[derive(Clone)]
pub struct SessionHandle {
    queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
    wakeup_write_fd: Arc<Mutex<Option<RawFd>>>,
    overflowed: Arc<AtomicBool>,
}

impl SessionHandle {
    pub fn new(wakeup_write_fd: RawFd) -> (Self, Arc<Mutex<VecDeque<Vec<u8>>>>) {
        let queue = Arc::new(Mutex::new(VecDeque::new()));
        (
            Self {
                queue: Arc::clone(&queue),
                wakeup_write_fd: Arc::new(Mutex::new(Some(wakeup_write_fd))),
                overflowed: Arc::new(AtomicBool::new(false)),
            },
            queue,
        )
    }

    /// Returns `true` if the inbound queue filled up and the session should be closed.
    pub fn is_overflowed(&self) -> bool {
        self.overflowed.load(Ordering::Acquire)
    }

    /// Close the wakeup write descriptor atomically so concurrent deliveries cannot hit a reused fd.
    pub fn close_wakeup(&self) {
        if let Some(fd) = self
            .wakeup_write_fd
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            unsafe {
                let _ = libc::close(fd);
            }
        }
    }

    /// Push an inbound XML stanza onto the session's queue and wake its worker thread.
    ///
    /// If the queue is full (`MAX_SESSION_QUEUE`), marks the session as overflowed
    /// and wakes the worker thread so the stalled client is disconnected instead of
    /// silently dropping stanzas.
    pub fn push_inbound(&self, xml: Vec<u8>) {
        {
            let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
            if q.len() >= MAX_SESSION_QUEUE {
                self.overflowed.store(true, Ordering::Release);
            } else {
                q.push_back(xml);
            }
        }
        let guard = self
            .wakeup_write_fd
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(fd) = *guard {
            let byte: u8 = 1;
            unsafe {
                let _ = libc::write(fd, (&byte as *const u8).cast::<libc::c_void>(), 1);
            }
        }
    }
}

struct BridgeState {
    sessions: HashMap<String, SessionHandle>,
    /// bare JID -> list of active full JIDs on this worker (refcount = vec.len()).
    bare_refcounts: HashMap<String, Vec<String>>,
    pending_acks: HashMap<String, mpsc::Sender<Result<(), String>>>,
    pending_iqs: HashMap<String, mpsc::Sender<Vec<u8>>>,
    writer: Option<UnixStream>,
}

impl BridgeState {
    fn active_interests(&self) -> Vec<InterestDesc> {
        let mut out = Vec::with_capacity(self.sessions.len() + self.bare_refcounts.len());
        for full in self.sessions.keys() {
            out.push(InterestDesc::full_jid(full.clone()));
        }
        for (bare, members) in &self.bare_refcounts {
            if !members.is_empty() {
                out.push(InterestDesc::bare_message_broadcast(bare.clone()));
            }
        }
        out
    }
}

/// Shared multiplexed `mode="peer"` link to `accordance`.
pub struct AccordanceBridge {
    socket_path: PathBuf,
    domain: String,
    encoding: WireEncoding,
    seq: AtomicU64,
    state: Mutex<BridgeState>,
    write_lock: Mutex<()>,
}

impl AccordanceBridge {
    /// Start a bridge and spawn its background connect/read/resync thread.
    pub fn start(socket_path: PathBuf, domain: String, encoding: WireEncoding) -> Arc<Self> {
        let bridge = Arc::new(Self {
            socket_path,
            domain,
            encoding,
            seq: AtomicU64::new(1),
            state: Mutex::new(BridgeState {
                sessions: HashMap::new(),
                bare_refcounts: HashMap::new(),
                pending_acks: HashMap::new(),
                pending_iqs: HashMap::new(),
                writer: None,
            }),
            write_lock: Mutex::new(()),
        });
        let bg = Arc::clone(&bridge);
        let _ = thread::Builder::new()
            .name("mod_xmpp-accordance".to_owned())
            .spawn(move || bg.reader_loop());
        bridge
    }

    fn next_id(&self, prefix: &str) -> String {
        format!("{prefix}-{}", self.seq.fetch_add(1, Ordering::Relaxed))
    }

    fn send_raw_frame(&self, frame: &[u8]) -> io::Result<()> {
        let _wguard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut stream = {
            let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.writer
                .as_ref()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "router disconnected"))?
                .try_clone()?
        };
        write_frame(&mut stream, frame)
    }

    /// Ensure the initial connection has been established (brief wait after lazy startup).
    pub fn wait_connected(&self, timeout: Duration) -> bool {
        let start = std::time::Instant::now();
        while start.elapsed() < timeout {
            if self
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .writer
                .is_some()
            {
                return true;
            }
            thread::sleep(Duration::from_millis(20));
        }
        false
    }

    /// Bind a session, refcounting its bare-JID message broadcast interest, and await `<interests-ack/>`.
    pub fn bind_session(
        &self,
        full_jid: &str,
        bare_jid: &str,
        handle: SessionHandle,
    ) -> Result<(), String> {
        if !self.wait_connected(Duration::from_secs(3)) {
            return Err("accordance router unavailable".to_owned());
        }

        let id = self.next_id("bind");
        let (ack_tx, ack_rx) = mpsc::channel();
        let mut interests = vec![InterestDesc::full_jid(full_jid)];

        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.sessions.insert(full_jid.to_owned(), handle);
            let members = st.bare_refcounts.entry(bare_jid.to_owned()).or_default();
            let was_empty = members.is_empty();
            if !members.iter().any(|m| m == full_jid) {
                members.push(full_jid.to_owned());
            }
            if was_empty {
                interests.push(InterestDesc::bare_message_broadcast(bare_jid));
            }
            st.pending_acks.insert(id.clone(), ack_tx);
        }

        let frame = match encode_interests(&id, InterestMode::Add, &interests, self.encoding) {
            Ok(f) => f,
            Err(e) => {
                self.rollback_bind(full_jid, bare_jid, &id);
                return Err(e.to_string());
            }
        };
        if let Err(e) = self.send_raw_frame(&frame) {
            self.rollback_bind(full_jid, bare_jid, &id);
            return Err(format!("failed to send interests: {e}"));
        }

        match ack_rx.recv_timeout(ACK_TIMEOUT) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(msg)) => {
                self.rollback_bind(full_jid, bare_jid, &id);
                Err(msg)
            }
            Err(_) => {
                self.rollback_bind(full_jid, bare_jid, &id);
                Err("timed out waiting for interests-ack".to_owned())
            }
        }
    }

    fn rollback_bind(&self, full_jid: &str, bare_jid: &str, ack_id: &str) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.pending_acks.remove(ack_id);
        st.sessions.remove(full_jid);
        if let Some(members) = st.bare_refcounts.get_mut(bare_jid) {
            members.retain(|m| m != full_jid);
            if members.is_empty() {
                st.bare_refcounts.remove(bare_jid);
            }
        }
    }

    /// Unbind a session and remove its bare-JID interest only when the worker refcount hits 0.
    pub fn unbind_session(&self, full_jid: &str, bare_jid: &str) {
        let mut to_remove = vec![InterestDesc::full_jid(full_jid)];
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.sessions.remove(full_jid);
            if let Some(members) = st.bare_refcounts.get_mut(bare_jid) {
                members.retain(|m| m != full_jid);
                if members.is_empty() {
                    st.bare_refcounts.remove(bare_jid);
                    to_remove.push(InterestDesc::bare_message_broadcast(bare_jid));
                }
            }
        }
        let id = self.next_id("unbind");
        if let Ok(frame) = encode_interests(&id, InterestMode::Remove, &to_remove, self.encoding) {
            let _ = self.send_raw_frame(&frame);
        }
    }

    /// Forward an outbound XML stanza to `accordance`.
    pub fn send_stanza(&self, xml: &[u8]) -> Result<(), String> {
        let frame = encode_stanza_xml_bytes(xml, self.encoding).map_err(|e| e.to_string())?;
        self.send_raw_frame(&frame)
            .map_err(|e| format!("send to accordance failed: {e}"))
    }

    /// Send an internal `<iq/>` (e.g. `urn:xmpp:auth:0` SASL relay) and await its correlated reply.
    pub fn send_internal_iq(
        &self,
        id: &str,
        xml: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>, String> {
        if !self.wait_connected(Duration::from_secs(3)) {
            return Err("accordance router unavailable".to_owned());
        }
        let (tx, rx) = mpsc::channel();
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.pending_iqs.insert(id.to_owned(), tx);
        }
        if let Err(err) = self.send_stanza(xml) {
            self.state
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pending_iqs
                .remove(id);
            return Err(err);
        }
        match rx.recv_timeout(timeout) {
            Ok(reply) => Ok(reply),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                self.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .pending_iqs
                    .remove(id);
                Err("timed out waiting for internal IQ reply".to_owned())
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                self.state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .pending_iqs
                    .remove(id);
                Err("router connection lost waiting for internal IQ reply".to_owned())
            }
        }
    }

    fn reader_loop(self: Arc<Self>) {
        let mut backoff = Duration::from_millis(200);
        let from_id = format!("mod-xmpp-{}", std::process::id());

        loop {
            let stream = match UnixStream::connect(&self.socket_path) {
                Ok(s) => s,
                Err(_) => {
                    thread::sleep(backoff);
                    backoff = (backoff * 2).min(Duration::from_secs(2));
                    continue;
                }
            };
            backoff = Duration::from_millis(200);

            let mut reader = match stream.try_clone() {
                Ok(s) => s,
                Err(_) => {
                    thread::sleep(backoff);
                    continue;
                }
            };

            let Ok(open_bytes) = encode_open(&self.domain, &from_id, self.encoding) else {
                thread::sleep(backoff);
                continue;
            };
            let mut writer = stream;
            if write_frame(&mut writer, &open_bytes).is_err() {
                thread::sleep(backoff);
                continue;
            }

            // Wait for router's <open/> reply.
            match read_frame(&mut reader, DEFAULT_MAX_FRAME_SIZE) {
                Ok(Some(reply)) if matches!(decode_router_frame(&reply), Ok(RouterFrame::Open)) => {
                }
                _ => {
                    thread::sleep(backoff);
                    continue;
                }
            }

            // Install writer and resync all active refcounted interests (PROTOCOL.md §3.2).
            let resync_interests = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.writer = writer.try_clone().ok();
                st.active_interests()
            };
            if !resync_interests.is_empty() {
                let resync_id = self.next_id("resync");
                if let Ok(frame) = encode_interests(
                    &resync_id,
                    InterestMode::Replace,
                    &resync_interests,
                    self.encoding,
                ) {
                    let _ = self.send_raw_frame(&frame);
                }
            }

            // Pump inbound frames until EOF or error.
            loop {
                match read_frame(&mut reader, DEFAULT_MAX_FRAME_SIZE) {
                    Ok(Some(frame)) => self.handle_inbound(&frame),
                    Ok(None) | Err(_) => break,
                }
            }

            // Connection lost: fail pending acks/IQs and clear writer before reconnecting.
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.writer = None;
            for (_, tx) in st.pending_acks.drain() {
                let _ = tx.send(Err("router connection lost".to_owned()));
            }
            st.pending_iqs.clear();
            drop(st);
            thread::sleep(backoff);
        }
    }

    fn handle_inbound(&self, frame: &[u8]) {
        let decoded = match decode_router_frame(frame) {
            Ok(m) => m,
            Err(_) => return,
        };
        match decoded {
            RouterFrame::Open => {}
            RouterFrame::Close => {}
            RouterFrame::InterestsAck { id } => {
                let tx = self
                    .state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .pending_acks
                    .remove(&id);
                if let Some(tx) = tx {
                    let _ = tx.send(Ok(()));
                }
            }
            RouterFrame::ControlError { id, text } => {
                if let Some(id) = id {
                    let tx = self
                        .state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .pending_acks
                        .remove(&id);
                    if let Some(tx) = tx {
                        let _ = tx.send(Err(if text.is_empty() {
                            "interest rejected by router".to_owned()
                        } else {
                            text
                        }));
                    }
                }
            }
            RouterFrame::Stanza {
                kind,
                stanza_type,
                to,
                from,
                id,
                xml,
            } => {
                if kind == "iq"
                    && matches!(stanza_type.as_deref(), Some("result" | "error"))
                    && let Some(ref req_id) = id
                {
                    let waiter = self
                        .state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .pending_iqs
                        .remove(req_id);
                    if let Some(tx) = waiter {
                        let _ = tx.send(xml);
                        return;
                    }
                }

                let mut targets: Vec<SessionHandle> = Vec::new();
                if let Some(ref to_jid) = to {
                    let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(h) = st.sessions.get(to_jid) {
                        targets.push(h.clone());
                    } else if kind == "message"
                        && let Some(members) = st.bare_refcounts.get(to_jid)
                    {
                        for full in members {
                            if let Some(h) = st.sessions.get(full) {
                                targets.push(h.clone());
                            }
                        }
                    }
                }

                if !targets.is_empty() {
                    for h in targets {
                        h.push_inbound(xml.clone());
                    }
                    return;
                }

                // PLAN.md §3.5: Never re-emit unrecognized stanzas back to accordance.
                // Synthesize <service-unavailable/> only for unmatched IQ requests.
                if kind == "iq" && matches!(stanza_type.as_deref(), Some("get" | "set")) {
                    let err_iq =
                        make_service_unavailable_iq(id.as_deref(), from.as_deref(), to.as_deref());
                    let _ = self.send_stanza(&err_iq);
                }
            }
        }
    }
}
