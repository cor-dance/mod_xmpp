// Copyright (C) 2026 Arc Riley
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Apache httpd 2.4 C shim integration and single-thread `mod_ssl`-safe poll loop.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::os::fd::RawFd;
use std::path::PathBuf;

use crate::bridge::{SessionHandle, get_or_connect};
use crate::protocol::WireEncoding;
use crate::session::{AuthMode, XmppSession};
use crate::ws::{
    WsDecoder, WsEvent, encode_binary_frame, encode_close_frame, encode_ping_frame,
    encode_pong_frame, encode_text_frame, validate_upgrade_headers,
};

const OK: c_int = 0;
const HTTP_BAD_REQUEST: c_int = 400;
const HTTP_INTERNAL_SERVER_ERROR: c_int = 500;
const HTTP_UPGRADE_REQUIRED: c_int = 426;

const APLOG_ERR: c_int = 3;
const APLOG_INFO: c_int = 6;

const POLL_TIMEOUT_MS: c_int = 30_000;
const READ_BUF_SIZE: usize = 16 * 1024;

unsafe extern "C" {
    fn mod_xmpp_req_conn(r: *mut c_void) -> *mut c_void;
    fn mod_xmpp_req_server(r: *mut c_void) -> *mut c_void;
    fn mod_xmpp_conn_aborted(c: *mut c_void) -> c_int;
    fn mod_xmpp_conn_fd(c: *mut c_void) -> c_int;
    fn mod_xmpp_brigade_create(c: *mut c_void) -> *mut c_void;
    fn mod_xmpp_brigade_destroy(bb: *mut c_void);
    fn mod_xmpp_log(s: *mut c_void, level: c_int, msg: *const c_char);
    fn mod_xmpp_write_flush(c: *mut c_void, bb: *mut c_void, buf: *const u8, len: usize) -> c_int;
    fn mod_xmpp_send_101(
        r: *mut c_void,
        out_bb: *mut c_void,
        accept_key: *const c_char,
        protocol: *const c_char,
    ) -> c_int;
    fn mod_xmpp_read_nonblock(
        c: *mut c_void,
        bb: *mut c_void,
        buf: *mut u8,
        cap: usize,
        out_len: *mut usize,
    ) -> c_int;
    fn mod_xmpp_finish_conn(r: *mut c_void, had_error: c_int);
}

struct BrigadeGuard(*mut c_void);

impl Drop for BrigadeGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                mod_xmpp_brigade_destroy(self.0);
            }
        }
    }
}

struct WakeupPipe {
    read_fd: RawFd,
    handle: SessionHandle,
}

impl Drop for WakeupPipe {
    fn drop(&mut self) {
        self.handle.close_wakeup();
        unsafe {
            let _ = libc::close(self.read_fd);
        }
    }
}

fn cstr_opt<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(p).to_str().ok() }
}

fn ap_log(server: *mut c_void, level: c_int, msg: &str) {
    if let Ok(cmsg) = CString::new(msg.replace('\0', " ")) {
        unsafe {
            mod_xmpp_log(server, level, cmsg.as_ptr());
        }
    }
}

fn create_wakeup_pipe() -> Option<(RawFd, RawFd)> {
    let mut fds = [0 as c_int; 2];
    let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    for &fd in &fds {
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL, 0);
            if flags >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
            let fd_flags = libc::fcntl(fd, libc::F_GETFD, 0);
            if fd_flags >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC);
            }
        }
    }
    Some((fds[0], fds[1]))
}

fn drain_pipe(read_fd: RawFd) {
    let mut scratch = [0u8; 256];
    loop {
        let n = unsafe {
            libc::read(
                read_fd,
                scratch.as_mut_ptr().cast::<c_void>(),
                scratch.len(),
            )
        };
        if n <= 0 {
            break;
        }
    }
}

/// Entrypoint called from `csrc/mod_xmpp_shim.c`'s `xmpp_handler`.
///
/// # Safety
/// All pointer arguments must be valid Apache httpd request/header pointers for the call duration.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mod_xmpp_handle_request(
    r: *mut c_void,
    domain: *const c_char,
    router_socket: *const c_char,
    encoding: *const c_char,
    auth_mode: *const c_char,
    auth_jid: *const c_char,
    hdr_upgrade: *const c_char,
    hdr_connection: *const c_char,
    hdr_ws_version: *const c_char,
    hdr_ws_key: *const c_char,
    hdr_ws_protocol: *const c_char,
) -> c_int {
    let server = unsafe { mod_xmpp_req_server(r) };
    let conn = unsafe { mod_xmpp_req_conn(r) };
    if conn.is_null() {
        return HTTP_INTERNAL_SERVER_ERROR;
    }

    let (accept_key, negotiated_proto) = match validate_upgrade_headers(
        cstr_opt(hdr_upgrade),
        cstr_opt(hdr_connection),
        cstr_opt(hdr_ws_version),
        cstr_opt(hdr_ws_key),
        cstr_opt(hdr_ws_protocol),
    ) {
        Ok(res) => res,
        Err((code, reason)) => {
            ap_log(server, APLOG_INFO, &format!("rejected upgrade: {reason}"));
            return if code == 426 {
                HTTP_UPGRADE_REQUIRED
            } else {
                HTTP_BAD_REQUEST
            };
        }
    };

    let domain = cstr_opt(domain).unwrap_or("localhost").to_owned();
    let socket_path =
        PathBuf::from(cstr_opt(router_socket).unwrap_or("/run/accordance/router.sock"));
    let enc = WireEncoding::parse(cstr_opt(encoding).unwrap_or("xml"));
    let auth = AuthMode::parse(
        cstr_opt(auth_mode).unwrap_or("iq"),
        cstr_opt(auth_jid).unwrap_or(""),
    );

    let in_bb = BrigadeGuard(unsafe { mod_xmpp_brigade_create(conn) });
    let out_bb = BrigadeGuard(unsafe { mod_xmpp_brigade_create(conn) });
    if in_bb.0.is_null() || out_bb.0.is_null() {
        ap_log(server, APLOG_ERR, "failed to allocate APR bucket brigades");
        return HTTP_INTERNAL_SERVER_ERROR;
    }

    let accept_c = match CString::new(accept_key) {
        Ok(s) => s,
        Err(_) => return HTTP_INTERNAL_SERVER_ERROR,
    };
    let proto_c = negotiated_proto.and_then(|p| CString::new(p).ok());
    let proto_ptr = proto_c
        .as_ref()
        .map(|s| s.as_ptr())
        .unwrap_or(std::ptr::null());

    if unsafe { mod_xmpp_send_101(r, out_bb.0, accept_c.as_ptr(), proto_ptr) } != 0 {
        ap_log(server, APLOG_ERR, "failed to send 101 Switching Protocols");
        unsafe {
            mod_xmpp_finish_conn(r, 1);
        }
        return OK;
    }

    let client_fd = unsafe { mod_xmpp_conn_fd(conn) };
    if client_fd < 0 {
        ap_log(server, APLOG_ERR, "failed to obtain connection socket fd");
        unsafe {
            mod_xmpp_finish_conn(r, 1);
        }
        return OK;
    }

    let Some((wake_r, wake_w)) = create_wakeup_pipe() else {
        ap_log(server, APLOG_ERR, "failed to create wakeup pipe");
        unsafe {
            mod_xmpp_finish_conn(r, 1);
        }
        return OK;
    };

    let (handle, inbound_queue) = SessionHandle::new(wake_w);
    let _pipe_guard = WakeupPipe {
        read_fd: wake_r,
        handle: handle.clone(),
    };

    let bridge = get_or_connect(socket_path, domain.clone(), enc);
    let wake_handle = handle.clone();
    let initial_client_enc = if negotiated_proto == Some("xmpp-exi") {
        WireEncoding::Exi
    } else {
        WireEncoding::Xml
    };
    let mut session =
        XmppSession::new(domain, auth, bridge, handle).with_client_encoding(initial_client_enc);
    let mut decoder = WsDecoder::default();
    let mut read_buf = vec![0u8; READ_BUF_SIZE];
    let mut had_error = false;

    let write_frame = |frame: &[u8]| -> bool {
        unsafe { mod_xmpp_write_flush(conn, out_bb.0, frame.as_ptr(), frame.len()) == 0 }
    };

    // Single-threaded mod_ssl-safe loop: ALL brigade reads/writes happen on this thread.
    'session: loop {
        // 1. Drain all available bytes from mod_ssl/CORE_IN until EAGAIN so buffered
        //    OpenSSL records never stall poll().
        loop {
            let mut got: usize = 0;
            let rc = unsafe {
                mod_xmpp_read_nonblock(
                    conn,
                    in_bb.0,
                    read_buf.as_mut_ptr(),
                    read_buf.len(),
                    &mut got,
                )
            };
            if rc == 0 && got > 0 {
                decoder.feed(&read_buf[..got]);
                while let Some(ev) = decoder.next_event() {
                    match ev {
                        WsEvent::Text(text) => {
                            let res = session.handle_frame(text.as_bytes(), false);
                            let is_exi = session.client_encoding() == WireEncoding::Exi;
                            for reply in res.replies {
                                let frame = if is_exi {
                                    encode_binary_frame(&reply)
                                } else {
                                    encode_text_frame(&reply)
                                };
                                if !write_frame(&frame) {
                                    had_error = true;
                                    break 'session;
                                }
                            }
                            if res.close {
                                let _ = write_frame(&encode_close_frame(1000));
                                break 'session;
                            }
                        }
                        WsEvent::Binary(bytes) => {
                            let res = session.handle_frame(&bytes, true);
                            let is_exi = session.client_encoding() == WireEncoding::Exi;
                            for reply in res.replies {
                                let frame = if is_exi {
                                    encode_binary_frame(&reply)
                                } else {
                                    encode_text_frame(&reply)
                                };
                                if !write_frame(&frame) {
                                    had_error = true;
                                    break 'session;
                                }
                            }
                            if res.close {
                                let _ = write_frame(&encode_close_frame(1000));
                                break 'session;
                            }
                        }
                        WsEvent::Ping(payload) => {
                            if !write_frame(&encode_pong_frame(&payload)) {
                                had_error = true;
                                break 'session;
                            }
                        }
                        WsEvent::Pong(_) => {}
                        WsEvent::Close(_) => {
                            let _ = write_frame(&encode_close_frame(1000));
                            break 'session;
                        }
                        WsEvent::ProtocolError(msg) => {
                            ap_log(server, APLOG_INFO, &format!("ws protocol error: {msg}"));
                            let _ = write_frame(&encode_close_frame(1002));
                            had_error = true;
                            break 'session;
                        }
                    }
                }
            } else if rc == 1 {
                break;
            } else {
                // EOF or connection error.
                break 'session;
            }
        }

        // 2. Drain wakeup pipe and flush any stanzas queued by the accordance reader thread.
        drain_pipe(wake_r);
        if wake_handle.is_overflowed() {
            ap_log(
                server,
                APLOG_ERR,
                "closing slow WebSocket client due to inbound queue overflow",
            );
            let _ = write_frame(&encode_close_frame(1008));
            had_error = true;
            break 'session;
        }
        loop {
            let next_msg = inbound_queue
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .pop_front();
            let Some(xml) = next_msg else {
                break;
            };
            let (payload, is_binary) = match session.encode_outbound_for_client(&xml) {
                Ok(pair) => pair,
                Err(_) => continue,
            };
            let frame = if is_binary {
                encode_binary_frame(&payload)
            } else {
                encode_text_frame(&payload)
            };
            if !write_frame(&frame) {
                had_error = true;
                break 'session;
            }
        }

        if unsafe { mod_xmpp_conn_aborted(conn) } != 0 {
            break 'session;
        }

        // 3. Poll both the client socket and the per-session wakeup pipe.
        let mut pfds = [
            libc::pollfd {
                fd: client_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: wake_r,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let prc = unsafe {
            libc::poll(
                pfds.as_mut_ptr(),
                pfds.len() as libc::nfds_t,
                POLL_TIMEOUT_MS,
            )
        };
        if prc < 0 {
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if errno == libc::EINTR {
                continue;
            }
            had_error = true;
            break 'session;
        }
        if prc == 0 {
            // Idle keepalive ping.
            if !write_frame(&encode_ping_frame(b"")) {
                had_error = true;
                break 'session;
            }
            continue;
        }
        if (pfds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            // Let next read_nonblock drain any final bytes before exiting.
            if (pfds[0].revents & libc::POLLIN) == 0 {
                break 'session;
            }
        }
    }

    // Remove route from accordance before dropping wakeup pipe.
    session.unbind_if_bound();

    unsafe {
        mod_xmpp_finish_conn(r, if had_error { 1 } else { 0 });
    }
    OK
}
