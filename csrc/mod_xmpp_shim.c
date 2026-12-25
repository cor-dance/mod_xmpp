/*
 * Copyright (C) 2026 Arc Riley
 * SPDX-License-Identifier: AGPL-3.0-or-later
 *
 * Minimal C shim exposing Apache httpd 2.4 module registration, server config
 * directives, and APR bucket-brigade macros to the Rust mod_xmpp cdylib.
 */

#include "httpd.h"
#include "http_config.h"
#include "http_protocol.h"
#include "http_core.h"
#include "http_log.h"
#include "http_request.h"
#include "util_filter.h"
#include "apr_buckets.h"
#include "apr_strings.h"
#include "apr_network_io.h"
#include "apr_portable.h"

#include <stdint.h>
#include <string.h>

typedef struct {
    const char *domain;
    const char *router_socket;
    const char *encoding;
    const char *auth_mode;
    const char *auth_jid;
} xmpp_server_cfg;

/* Implemented in Rust (src/apache.rs). */
extern int mod_xmpp_handle_request(
    request_rec *r,
    const char *domain,
    const char *router_socket,
    const char *encoding,
    const char *auth_mode,
    const char *auth_jid,
    const char *hdr_upgrade,
    const char *hdr_connection,
    const char *hdr_ws_version,
    const char *hdr_ws_key,
    const char *hdr_ws_protocol
);

static void *create_xmpp_server_cfg(apr_pool_t *p, server_rec *s) {
    xmpp_server_cfg *cfg = apr_pcalloc(p, sizeof(*cfg));
    cfg->domain = NULL;
    cfg->router_socket = NULL;
    cfg->encoding = NULL;
    cfg->auth_mode = NULL;
    cfg->auth_jid = NULL;
    return cfg;
}

static void *merge_xmpp_server_cfg(apr_pool_t *p, void *basev, void *addv) {
    xmpp_server_cfg *base = (xmpp_server_cfg *)basev;
    xmpp_server_cfg *add = (xmpp_server_cfg *)addv;
    xmpp_server_cfg *cfg = apr_pcalloc(p, sizeof(*cfg));

    cfg->domain = add->domain ? add->domain : base->domain;
    cfg->router_socket = add->router_socket ? add->router_socket : base->router_socket;
    cfg->encoding = add->encoding ? add->encoding : base->encoding;
    cfg->auth_mode = add->auth_mode ? add->auth_mode : base->auth_mode;
    cfg->auth_jid = add->auth_jid ? add->auth_jid : base->auth_jid;
    return cfg;
}

module AP_MODULE_DECLARE_DATA xmpp_module;

static const char *set_server_string(cmd_parms *cmd, void *dummy, const char *arg) {
    xmpp_server_cfg *cfg = ap_get_module_config(cmd->server->module_config, &xmpp_module);
    if (!cfg) {
        return "mod_xmpp: missing server configuration";
    }
    const char *err = ap_check_cmd_context(cmd, NOT_IN_DIR_LOC_FILE);
    if (err) {
        return err;
    }
    apr_size_t offset = (apr_size_t)(uintptr_t)cmd->info;
    const char **slot = (const char **)((char *)cfg + offset);
    *slot = arg;
    return NULL;
}

static const command_rec xmpp_cmds[] = {
    AP_INIT_TAKE1("XmppDomain", set_server_string,
                  (void *)APR_OFFSETOF(xmpp_server_cfg, domain),
                  RSRC_CONF, "Primary XMPP domain served by mod_xmpp"),
    AP_INIT_TAKE1("XmppRouterSocket", set_server_string,
                  (void *)APR_OFFSETOF(xmpp_server_cfg, router_socket),
                  RSRC_CONF, "Path to accordance AF_UNIX socket"),
    AP_INIT_TAKE1("XmppEncoding", set_server_string,
                  (void *)APR_OFFSETOF(xmpp_server_cfg, encoding),
                  RSRC_CONF, "Wire encoding for accordance link (xml or exi)"),
    AP_INIT_TAKE1("XmppAuthMode", set_server_string,
                  (void *)APR_OFFSETOF(xmpp_server_cfg, auth_mode),
                  RSRC_CONF, "SASL auth mode (iq, permissive, or anonymous)"),
    AP_INIT_TAKE1("XmppAuthService", set_server_string,
                  (void *)APR_OFFSETOF(xmpp_server_cfg, auth_jid),
                  RSRC_CONF, "JID of auth microservice for XmppAuthMode iq"),
    { NULL }
};

static int xmpp_handler(request_rec *r) {
    if (!r->handler || strcmp(r->handler, "xmpp-websocket") != 0) {
        return DECLINED;
    }

    xmpp_server_cfg *cfg = ap_get_module_config(r->server->module_config, &xmpp_module);

    const char *domain = (cfg && cfg->domain) ? cfg->domain : r->server->server_hostname;
    const char *router_socket = (cfg && cfg->router_socket)
        ? cfg->router_socket
        : "/run/accordance/router.sock";
    const char *encoding = (cfg && cfg->encoding) ? cfg->encoding : "xml";
    const char *auth_mode = (cfg && cfg->auth_mode) ? cfg->auth_mode : "iq";
    const char *auth_jid = (cfg && cfg->auth_jid) ? cfg->auth_jid : "";

    const char *hdr_upgrade = apr_table_get(r->headers_in, "Upgrade");
    const char *hdr_connection = apr_table_get(r->headers_in, "Connection");
    const char *hdr_ws_version = apr_table_get(r->headers_in, "Sec-WebSocket-Version");
    const char *hdr_ws_key = apr_table_get(r->headers_in, "Sec-WebSocket-Key");
    const char *hdr_ws_protocol = apr_table_get(r->headers_in, "Sec-WebSocket-Protocol");

    return mod_xmpp_handle_request(
        r,
        domain ? domain : "localhost",
        router_socket,
        encoding,
        auth_mode,
        auth_jid,
        hdr_upgrade,
        hdr_connection,
        hdr_ws_version,
        hdr_ws_key,
        hdr_ws_protocol
    );
}

static void xmpp_register_hooks(apr_pool_t *p) {
    ap_hook_handler(xmpp_handler, NULL, NULL, APR_HOOK_MIDDLE);
}

AP_DECLARE_MODULE(xmpp) = {
    STANDARD20_MODULE_STUFF,
    NULL,                   /* create per-dir config */
    NULL,                   /* merge per-dir config */
    create_xmpp_server_cfg, /* create per-server config */
    merge_xmpp_server_cfg,  /* merge per-server config */
    xmpp_cmds,              /* command table */
    xmpp_register_hooks     /* register hooks */
};

/* --- Helper functions callable from Rust --- */

conn_rec *mod_xmpp_req_conn(request_rec *r) {
    return r->connection;
}

server_rec *mod_xmpp_req_server(request_rec *r) {
    return r->server;
}

int mod_xmpp_conn_aborted(conn_rec *c) {
    return c->aborted;
}

int mod_xmpp_conn_fd(conn_rec *c) {
    apr_socket_t *sock = ap_get_conn_socket(c);
    if (!sock) {
        return -1;
    }
    apr_os_sock_t fd = -1;
    if (apr_os_sock_get(&fd, sock) != APR_SUCCESS) {
        return -1;
    }
    return (int)fd;
}

apr_bucket_brigade *mod_xmpp_brigade_create(conn_rec *c) {
    return apr_brigade_create(c->pool, c->bucket_alloc);
}

void mod_xmpp_brigade_destroy(apr_bucket_brigade *bb) {
    if (bb) {
        apr_brigade_destroy(bb);
    }
}

void mod_xmpp_log(server_rec *s, int level, const char *msg) {
    ap_log_error(APLOG_MARK, level, 0, s, "mod_xmpp: %s", msg ? msg : "");
}

int mod_xmpp_write_flush(conn_rec *c, apr_bucket_brigade *bb, const uint8_t *buf, size_t len) {
    if (!c || c->aborted || !bb) {
        return -1;
    }
    apr_brigade_cleanup(bb);
    if (len > 0) {
        apr_bucket *data_b = apr_bucket_transient_create((const char *)buf, len, c->bucket_alloc);
        APR_BRIGADE_INSERT_TAIL(bb, data_b);
    }
    apr_bucket *flush_b = apr_bucket_flush_create(c->bucket_alloc);
    APR_BRIGADE_INSERT_TAIL(bb, flush_b);
    apr_status_t rv = ap_pass_brigade(c->output_filters, bb);
    apr_brigade_cleanup(bb);
    return (rv == APR_SUCCESS) ? 0 : -1;
}

/*
 * Strip HTTP request-level filters while preserving connection-level filters
 * (mod_ssl, CORE_IN, CORE), send HTTP/1.1 101 Switching Protocols, and mark
 * the connection to close when the handler returns.
 */
int mod_xmpp_send_101(request_rec *r, apr_bucket_brigade *out_bb,
                      const char *accept_key, const char *protocol) {
    conn_rec *c = r->connection;
    if (!c || c->aborted) {
        return -1;
    }

    /*
     * Discard any unread HTTP request body and strip request-level filters so
     * subsequent ap_get_brigade/ap_pass_brigade talk directly to mod_ssl/CORE.
     */
    ap_filter_t *f = r->input_filters;
    while (f && f != c->input_filters) {
        ap_filter_t *next = f->next;
        if (f->frec && f->frec->ftype < AP_FTYPE_CONNECTION) {
            ap_remove_input_filter(f);
        }
        f = next;
    }
    r->input_filters = c->input_filters;

    f = r->output_filters;
    while (f && f != c->output_filters) {
        ap_filter_t *next = f->next;
        if (f->frec && f->frec->ftype < AP_FTYPE_CONNECTION) {
            ap_remove_output_filter(f);
        }
        f = next;
    }
    r->output_filters = c->output_filters;

    r->status = HTTP_SWITCHING_PROTOCOLS;
    r->eos_sent = 1;
    c->keepalive = AP_CONN_CLOSE;

    const char *resp;
    if (protocol && protocol[0] != '\0') {
        resp = apr_psprintf(
            r->pool,
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Accept: %s\r\n"
            "Sec-WebSocket-Protocol: %s\r\n"
            "\r\n",
            accept_key,
            protocol
        );
    } else {
        resp = apr_psprintf(
            r->pool,
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "Sec-WebSocket-Accept: %s\r\n"
            "\r\n",
            accept_key
        );
    }

    return mod_xmpp_write_flush(c, out_bb, (const uint8_t *)resp, strlen(resp));
}

/*
 * Non-blocking read from the connection input filter chain (mod_ssl -> CORE_IN).
 * Returns:
 *   0  if *out_len > 0 bytes were read
 *   1  if no data is currently available (EAGAIN)
 *  -1  on EOS, EOF, error, or aborted connection
 */
int mod_xmpp_read_nonblock(conn_rec *c, apr_bucket_brigade *bb,
                           uint8_t *buf, size_t cap, size_t *out_len) {
    *out_len = 0;
    if (!c || c->aborted || !bb) {
        return -1;
    }

    apr_brigade_cleanup(bb);
    apr_status_t rv = ap_get_brigade(
        c->input_filters,
        bb,
        AP_MODE_READBYTES,
        APR_NONBLOCK_READ,
        (apr_off_t)cap
    );

    if (rv != APR_SUCCESS && !APR_STATUS_IS_EAGAIN(rv)) {
        apr_brigade_cleanup(bb);
        if (APR_STATUS_IS_EOF(rv)) {
            return -1;
        }
        return -1;
    }

    int saw_eos = 0;
    size_t total = 0;

    for (apr_bucket *b = APR_BRIGADE_FIRST(bb);
         b != APR_BRIGADE_SENTINEL(bb);
         b = APR_BUCKET_NEXT(b)) {
        if (APR_BUCKET_IS_EOS(b)) {
            saw_eos = 1;
            break;
        }
        if (APR_BUCKET_IS_METADATA(b)) {
            continue;
        }
        if (total >= cap) {
            break;
        }
        const char *data = NULL;
        apr_size_t len = 0;
        apr_status_t brv = apr_bucket_read(b, &data, &len, APR_NONBLOCK_READ);
        if (brv == APR_SUCCESS && data && len > 0) {
            size_t avail = cap - total;
            size_t take = (len <= avail) ? len : avail;
            memcpy(buf + total, data, take);
            total += take;
            if (len > avail) {
                apr_bucket_split(b, take);
                break;
            }
        } else if (APR_STATUS_IS_EAGAIN(brv)) {
            break;
        } else if (brv != APR_SUCCESS) {
            apr_brigade_cleanup(bb);
            return -1;
        }
    }

    apr_brigade_cleanup(bb);
    *out_len = total;

    if (total > 0) {
        return 0;
    }
    if (saw_eos) {
        return -1;
    }
    return 1;
}

void mod_xmpp_finish_conn(request_rec *r, int had_error) {
    if (!r || !r->connection) {
        return;
    }
    r->eos_sent = 1;
    r->connection->keepalive = AP_CONN_CLOSE;
    if (had_error) {
        r->connection->aborted = 1;
    }
}
