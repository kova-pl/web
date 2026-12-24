#include "transport_common.h"

#include <errno.h>
#include <nghttp2/nghttp2.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct h2_stream_state {
    int32_t stream_id;
    kova_buf_t send_body;
    size_t send_off;
    int send_eof;
    int deferred;
    int rst_emitted;
    kova_buf_t recv_headers;
    struct h2_stream_state *next;
} h2_stream_state_t;

typedef struct h2_event_node {
    int32_t kind;
    int32_t stream_id;
    uint32_t flags_or_err;
    kova_buf_t payload;
    struct h2_event_node *next;
} h2_event_node_t;

typedef struct h2_conn {
    nghttp2_session *session;
    int is_server;
    int closed;
    int fd;
    int use_tls;
    int tls_send_pending;
    gnutls_session_t tls;
    gnutls_certificate_credentials_t own_creds;
    kova_shared_creds_t *shared_creds;
    char alpn[32];
    kova_buf_t out_buf;
    h2_stream_state_t *streams;
    h2_event_node_t *evt_head;
    h2_event_node_t *evt_tail;
    uint32_t max_header_list_size;
    int64_t idle_timeout_ms;
    int64_t request_timeout_ms;
    uint8_t *rx_scratch;
} h2_conn_t;

typedef struct h2_listener {
    int fd;
    uint16_t port;
    int use_tls;
    kova_web_h2_config_t cfg;
    kova_shared_creds_t *shared_creds;
    char *cert_file;
    char *key_file;
    char *ca_file;
} h2_listener_t;

static h2_stream_state_t *h2_find_stream(h2_conn_t *c, int32_t stream_id, int create) {
    h2_stream_state_t *cur = c->streams;
    while (cur) {
        if (cur->stream_id == stream_id) return cur;
        cur = cur->next;
    }
    if (!create) return NULL;
    h2_stream_state_t *st = (h2_stream_state_t *)calloc(1, sizeof(h2_stream_state_t));
    if (!st) return NULL;
    st->stream_id = stream_id;
    kova_buf_init(&st->send_body);
    kova_buf_init(&st->recv_headers);
    st->next = c->streams;
    c->streams = st;
    return st;
}

static void h2_remove_stream(h2_conn_t *c, int32_t stream_id) {
    h2_stream_state_t **pp = &c->streams;
    while (*pp) {
        if ((*pp)->stream_id == stream_id) {
            h2_stream_state_t *dead = *pp;
            *pp = dead->next;
            kova_buf_free(&dead->send_body);
            kova_buf_free(&dead->recv_headers);
            free(dead);
            return;
        }
        pp = &(*pp)->next;
    }
}

static int h2_push_event(
    h2_conn_t *c,
    int32_t kind,
    int32_t stream_id,
    uint32_t flags_or_err,
    const uint8_t *data,
    size_t len) {
    h2_event_node_t *ev = (h2_event_node_t *)calloc(1, sizeof(h2_event_node_t));
    if (!ev) return -1;
    ev->kind = kind;
    ev->stream_id = stream_id;
    ev->flags_or_err = flags_or_err;
    kova_buf_init(&ev->payload);
    if (len > 0 && kova_buf_append(&ev->payload, data, len) != 0) {
        kova_buf_free(&ev->payload);
        free(ev);
        return -1;
    }
    if (c->evt_tail) {
        c->evt_tail->next = ev;
        c->evt_tail = ev;
    } else {
        c->evt_head = ev;
        c->evt_tail = ev;
    }
    return 0;
}

static int h2_on_begin_headers(
    nghttp2_session *session,
    const nghttp2_frame *frame,
    void *user_data) {
    (void)session;
    h2_conn_t *c = (h2_conn_t *)user_data;
    if (frame->hd.type != NGHTTP2_HEADERS) return 0;
    h2_stream_state_t *st = h2_find_stream(c, frame->hd.stream_id, 1);
    if (!st) return NGHTTP2_ERR_CALLBACK_FAILURE;
    kova_buf_clear(&st->recv_headers);
    return 0;
}

static int h2_on_header(
    nghttp2_session *session,
    const nghttp2_frame *frame,
    const uint8_t *name,
    size_t namelen,
    const uint8_t *value,
    size_t valuelen,
    uint8_t flags,
    void *user_data) {
    (void)session;
    (void)flags;
    h2_conn_t *c = (h2_conn_t *)user_data;
    if (frame->hd.type != NGHTTP2_HEADERS) return 0;
    h2_stream_state_t *st = h2_find_stream(c, frame->hd.stream_id, 1);
    if (!st) return NGHTTP2_ERR_CALLBACK_FAILURE;
    if (c->max_header_list_size > 0 &&
        st->recv_headers.len + namelen + valuelen + 8 > (size_t)c->max_header_list_size * 2) {
        return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    }
    if (kova_hdr_block_append(&st->recv_headers, name, namelen, value, valuelen) != 0) {
        return NGHTTP2_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

static int h2_on_data_chunk_recv(
    nghttp2_session *session,
    uint8_t flags,
    int32_t stream_id,
    const uint8_t *data,
    size_t len,
    void *user_data) {
    (void)session;
    (void)flags;
    h2_conn_t *c = (h2_conn_t *)user_data;
    if (h2_push_event(c, KOVA_WEB_H2_EVT_DATA, stream_id, 0, data, len) != 0) {
        return NGHTTP2_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

static int h2_on_frame_recv(
    nghttp2_session *session,
    const nghttp2_frame *frame,
    void *user_data) {
    (void)session;
    h2_conn_t *c = (h2_conn_t *)user_data;
    switch (frame->hd.type) {
    case NGHTTP2_HEADERS: {
        h2_stream_state_t *st = h2_find_stream(c, frame->hd.stream_id, 0);
        uint32_t fl = (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) ? KOVA_WEB_H2_FLAG_END_STREAM : 0u;
        const uint8_t *ptr = st ? st->recv_headers.data : NULL;
        size_t len = st ? st->recv_headers.len : 0;
        if (h2_push_event(c, KOVA_WEB_H2_EVT_HEADERS, frame->hd.stream_id, fl, ptr, len) != 0) {
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        if (st) {
            kova_buf_clear(&st->recv_headers);
        }
        break;
    }
    case NGHTTP2_DATA:
        if (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) {
            if (h2_push_event(c, KOVA_WEB_H2_EVT_STREAM_END, frame->hd.stream_id, 0, NULL, 0) != 0) {
                return NGHTTP2_ERR_CALLBACK_FAILURE;
            }
        }
        break;
    case NGHTTP2_RST_STREAM: {
        h2_stream_state_t *st = h2_find_stream(c, frame->hd.stream_id, 0);
        if (st) st->rst_emitted = 1;
        if (h2_push_event(c, KOVA_WEB_H2_EVT_STREAM_RESET, frame->hd.stream_id,
                          frame->rst_stream.error_code, NULL, 0) != 0) {
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        break;
    }
    case NGHTTP2_GOAWAY:
        if (h2_push_event(c, KOVA_WEB_H2_EVT_GOAWAY, frame->goaway.last_stream_id,
                          frame->goaway.error_code, frame->goaway.opaque_data,
                          frame->goaway.opaque_data_len) != 0) {
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        break;
    case NGHTTP2_WINDOW_UPDATE:
        if (h2_push_event(c, KOVA_WEB_H2_EVT_WINDOW_UPDATE, frame->hd.stream_id,
                          (uint32_t)frame->window_update.window_size_increment, NULL, 0) != 0) {
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        break;
    case NGHTTP2_PING:
        if (frame->hd.flags & NGHTTP2_FLAG_ACK) {
            if (h2_push_event(c, KOVA_WEB_H2_EVT_PING_ACK, 0, 0,
                              frame->ping.opaque_data, 8) != 0) {
                return NGHTTP2_ERR_CALLBACK_FAILURE;
            }
        }
        break;
    default:
        break;
    }
    return 0;
}

static int h2_on_stream_close(
    nghttp2_session *session,
    int32_t stream_id,
    uint32_t error_code,
    void *user_data) {
    (void)session;
    h2_conn_t *c = (h2_conn_t *)user_data;
    h2_stream_state_t *st = h2_find_stream(c, stream_id, 0);
    if (error_code != NGHTTP2_NO_ERROR && (!st || !st->rst_emitted)) {
        (void)h2_push_event(c, KOVA_WEB_H2_EVT_STREAM_RESET, stream_id, error_code, NULL, 0);
    }
    h2_remove_stream(c, stream_id);
    return 0;
}

static nghttp2_ssize h2_data_source_read(
    nghttp2_session *session,
    int32_t stream_id,
    uint8_t *buf,
    size_t length,
    uint32_t *data_flags,
    nghttp2_data_source *source,
    void *user_data) {
    (void)session;
    (void)source;
    h2_conn_t *c = (h2_conn_t *)user_data;
    h2_stream_state_t *st = h2_find_stream(c, stream_id, 0);
    if (!st) {
        *data_flags |= NGHTTP2_DATA_FLAG_EOF;
        return 0;
    }
    size_t avail = st->send_body.len - st->send_off;
    if (avail == 0) {
        if (st->send_eof) {
            *data_flags |= NGHTTP2_DATA_FLAG_EOF;
            return 0;
        }
        st->deferred = 1;
        return NGHTTP2_ERR_DEFERRED;
    }
    size_t to_copy = avail < length ? avail : length;
    memcpy(buf, st->send_body.data + st->send_off, to_copy);
    st->send_off += to_copy;
    if (st->send_off == st->send_body.len) {
        kova_buf_clear(&st->send_body);
        st->send_off = 0;
        if (st->send_eof) {
            *data_flags |= NGHTTP2_DATA_FLAG_EOF;
        }
    }
    return (nghttp2_ssize)to_copy;
}

static int h2_collect_send_bytes(h2_conn_t *c) {
    for (;;) {
        const uint8_t *data = NULL;
        nghttp2_ssize n = nghttp2_session_mem_send2(c->session, &data);
        if (n < 0) {
            return KOVA_WEB_ERR_PROTOCOL;
        }
        if (n == 0) {
            break;
        }
        if (kova_buf_append(&c->out_buf, data, (size_t)n) != 0) {
            return KOVA_WEB_ERR_OUT_OF_MEMORY;
        }
    }
    return KOVA_WEB_OK;
}

static int h2_flush_socket(h2_conn_t *c) {
    int rc = h2_collect_send_bytes(c);
    if (rc != KOVA_WEB_OK) return rc;
    if (c->fd < 0) return KOVA_WEB_OK;

    while (c->out_buf.len > 0 || c->tls_send_pending) {
        ssize_t n;
        if (c->use_tls) {
            if (c->tls_send_pending) {
                n = gnutls_record_send(c->tls, NULL, 0);
            } else {
                size_t chunk = c->out_buf.len > 16384 ? 16384 : c->out_buf.len;
                n = gnutls_record_send(c->tls, c->out_buf.data, chunk);
            }
            if (n == GNUTLS_E_AGAIN || n == GNUTLS_E_INTERRUPTED) {
                c->tls_send_pending = 1;
                break;
            }
            if (n <= 0) {
                c->tls_send_pending = 0;
                c->closed = 1;
                return KOVA_WEB_ERR_TLS;
            }
            c->tls_send_pending = 0;
            size_t consume = (size_t)n <= c->out_buf.len ? (size_t)n : c->out_buf.len;
            kova_buf_consume(&c->out_buf, consume);
            continue;
        } else {
            int flags = 0;
#ifdef MSG_NOSIGNAL
            flags |= MSG_NOSIGNAL;
#endif
            n = send(c->fd, c->out_buf.data, c->out_buf.len, flags);
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                break;
            }
            if (n < 0 && errno == EINTR) {
                continue;
            }
            if (n <= 0) {
                c->closed = 1;
                return KOVA_WEB_ERR_IO;
            }
            kova_buf_consume(&c->out_buf, (size_t)n);
        }
    }
    return KOVA_WEB_OK;
}

static h2_conn_t *h2_conn_alloc(int is_server, const kova_web_h2_config_t *cfg, int32_t *out_err) {
    if (cfg && cfg->max_frame_size != 0 &&
        (cfg->max_frame_size < 16384u || cfg->max_frame_size > 16777215u)) {
        kova_set_err(out_err, KOVA_WEB_ERR_INVALID);
        return NULL;
    }
    if (cfg && (cfg->initial_window_size > 0x7fffffffu || cfg->initial_conn_window_size > 0x7fffffffu)) {
        kova_set_err(out_err, KOVA_WEB_ERR_INVALID);
        return NULL;
    }

    h2_conn_t *c = (h2_conn_t *)calloc(1, sizeof(h2_conn_t));
    if (!c) {
        kova_set_err(out_err, KOVA_WEB_ERR_OUT_OF_MEMORY);
        return NULL;
    }
    c->is_server = is_server;
    c->fd = -1;
    kova_buf_init(&c->out_buf);

    uint32_t max_streams = (cfg && cfg->max_concurrent_streams > 0) ? cfg->max_concurrent_streams : 100u;
    uint32_t init_win = (cfg && cfg->initial_window_size > 0) ? cfg->initial_window_size : 65535u;
    uint32_t conn_win = (cfg && cfg->initial_conn_window_size > 0) ? cfg->initial_conn_window_size : (65535u * 16u);
    uint32_t max_frame = (cfg && cfg->max_frame_size >= 16384u) ? cfg->max_frame_size : 16384u;
    uint32_t max_hdr = (cfg && cfg->max_header_list_size > 0) ? cfg->max_header_list_size : 65536u;

    c->max_header_list_size = max_hdr;
    c->idle_timeout_ms = (cfg && cfg->idle_timeout_ms > 0) ? cfg->idle_timeout_ms : 30000;
    c->request_timeout_ms = (cfg && cfg->request_timeout_ms > 0) ? cfg->request_timeout_ms : 15000;

    nghttp2_session_callbacks *cbs = NULL;
    if (nghttp2_session_callbacks_new(&cbs) != 0) {
        free(c);
        kova_set_err(out_err, KOVA_WEB_ERR_OUT_OF_MEMORY);
        return NULL;
    }
    nghttp2_session_callbacks_set_on_begin_headers_callback(cbs, h2_on_begin_headers);
    nghttp2_session_callbacks_set_on_header_callback(cbs, h2_on_header);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cbs, h2_on_data_chunk_recv);
    nghttp2_session_callbacks_set_on_frame_recv_callback(cbs, h2_on_frame_recv);
    nghttp2_session_callbacks_set_on_stream_close_callback(cbs, h2_on_stream_close);

    int rv = is_server
        ? nghttp2_session_server_new(&c->session, cbs, c)
        : nghttp2_session_client_new(&c->session, cbs, c);
    nghttp2_session_callbacks_del(cbs);
    if (rv != 0) {
        free(c);
        kova_set_err(out_err, KOVA_WEB_ERR_INTERNAL);
        return NULL;
    }

    nghttp2_settings_entry iv[4] = {
        { NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, max_streams },
        { NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, init_win },
        { NGHTTP2_SETTINGS_MAX_FRAME_SIZE, max_frame },
        { NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE, max_hdr },
    };
    if (nghttp2_submit_settings(c->session, NGHTTP2_FLAG_NONE, iv, 4) != 0) {
        nghttp2_session_del(c->session);
        free(c);
        kova_set_err(out_err, KOVA_WEB_ERR_PROTOCOL);
        return NULL;
    }
    if (conn_win > 65535u) {
        (void)nghttp2_session_set_local_window_size(c->session, NGHTTP2_FLAG_NONE, 0, (int32_t)conn_win);
    }
    (void)h2_collect_send_bytes(c);
    kova_set_err(out_err, KOVA_WEB_OK);
    return c;
}

void *kova_web_h2_conn_new_client(const kova_web_h2_config_t *cfg, int32_t *out_err) {
    return h2_conn_alloc(0, cfg, out_err);
}

void *kova_web_h2_conn_new_server(const kova_web_h2_config_t *cfg, int32_t *out_err) {
    return h2_conn_alloc(1, cfg, out_err);
}

void *kova_web_h2_client_connect_tcp(
    const char *host,
    uint16_t port,
    const kova_web_h2_config_t *cfg,
    int32_t *out_err) {
    int64_t tmo = (cfg && cfg->request_timeout_ms > 0) ? cfg->request_timeout_ms : 5000;
    int fd = kova_tcp_connect(host, port, tmo, out_err);
    if (fd < 0) return NULL;
    h2_conn_t *c = h2_conn_alloc(0, cfg, out_err);
    if (!c) {
        close(fd);
        return NULL;
    }
    c->fd = fd;
    snprintf(c->alpn, sizeof(c->alpn), "h2c");
    (void)h2_flush_socket(c);
    return c;
}

void *kova_web_h2_client_connect_tls(
    const char *host,
    uint16_t port,
    const char *sni,
    const kova_web_h2_config_t *cfg,
    int32_t *out_err) {
    int64_t tmo = (cfg && cfg->request_timeout_ms > 0) ? cfg->request_timeout_ms : 5000;
    int fd = kova_tcp_connect(host, port, tmo, out_err);
    if (fd < 0) return NULL;

    gnutls_certificate_credentials_t creds = NULL;
    int cr = kova_tls_creds_client(cfg ? cfg->ca_file : NULL,
                                   cfg ? cfg->cert_file : NULL,
                                   cfg ? cfg->key_file : NULL,
                                   cfg ? cfg->insecure_skip_verify : 0, &creds);
    if (cr != KOVA_WEB_OK) {
        close(fd);
        kova_set_err(out_err, cr);
        return NULL;
    }

    gnutls_session_t tls = NULL;
    if (gnutls_init(&tls, GNUTLS_CLIENT | GNUTLS_NONBLOCK | GNUTLS_NO_SIGNAL) != 0) {
        gnutls_certificate_free_credentials(creds);
        close(fd);
        kova_set_err(out_err, KOVA_WEB_ERR_TLS);
        return NULL;
    }
    if (gnutls_priority_set_direct(tls, "NORMAL:-VERS-ALL:+VERS-TLS1.3:+VERS-TLS1.2", NULL) != 0 ||
        gnutls_credentials_set(tls, GNUTLS_CRD_CERTIFICATE, creds) != 0) {
        gnutls_deinit(tls);
        gnutls_certificate_free_credentials(creds);
        close(fd);
        kova_set_err(out_err, KOVA_WEB_ERR_TLS);
        return NULL;
    }

    const char *verify_host = (sni && sni[0]) ? sni : ((host && host[0]) ? host : "127.0.0.1");
    if (!kova_is_numeric_host(verify_host)) {
        (void)gnutls_server_name_set(tls, GNUTLS_NAME_DNS, verify_host, strlen(verify_host));
    }
    if (!cfg || !cfg->insecure_skip_verify) {
        gnutls_session_set_verify_cert(tls, verify_host, 0);
    }
    static const uint8_t h2_proto[] = "h2";
    gnutls_datum_t alpn_datum = { (unsigned char *)h2_proto, 2 };
    (void)gnutls_alpn_set_protocols(tls, &alpn_datum, 1, GNUTLS_ALPN_MANDATORY);
    gnutls_transport_set_int(tls, fd);

    int hr = kova_tls_handshake_fd(tls, fd, tmo);
    if (hr != KOVA_WEB_OK) {
        gnutls_deinit(tls);
        gnutls_certificate_free_credentials(creds);
        close(fd);
        kova_set_err(out_err, hr);
        return NULL;
    }

    gnutls_datum_t selected = { NULL, 0 };
    if (gnutls_alpn_get_selected_protocol(tls, &selected) != 0 ||
        selected.size != 2 || memcmp(selected.data, "h2", 2) != 0) {
        gnutls_deinit(tls);
        gnutls_certificate_free_credentials(creds);
        close(fd);
        kova_set_err(out_err, KOVA_WEB_ERR_HANDSHAKE);
        return NULL;
    }

    h2_conn_t *c = h2_conn_alloc(0, cfg, out_err);
    if (!c) {
        gnutls_deinit(tls);
        gnutls_certificate_free_credentials(creds);
        close(fd);
        return NULL;
    }
    c->fd = fd;
    c->use_tls = 1;
    c->tls = tls;
    c->own_creds = creds;
    snprintf(c->alpn, sizeof(c->alpn), "h2");
    (void)h2_flush_socket(c);
    return c;
}

void *kova_web_h2_listener_bind(
    const char *host,
    uint16_t port,
    int32_t use_tls,
    const kova_web_h2_config_t *cfg,
    int32_t *out_err) {
    if (use_tls && (!cfg || !cfg->cert_file || !cfg->cert_file[0] || !cfg->key_file || !cfg->key_file[0])) {
        kova_set_err(out_err, KOVA_WEB_ERR_INVALID);
        return NULL;
    }
    kova_shared_creds_t *shared_creds = NULL;
    if (use_tls) {
        int cr = kova_shared_creds_new_server(cfg->cert_file, cfg->key_file, cfg->ca_file, &shared_creds);
        if (cr != KOVA_WEB_OK) {
            kova_set_err(out_err, cr);
            return NULL;
        }
    }

    uint16_t bound_port = 0;
    int fd = kova_tcp_listen(host, port, &bound_port, out_err);
    if (fd < 0) {
        kova_shared_creds_release(shared_creds);
        return NULL;
    }
    h2_listener_t *l = (h2_listener_t *)calloc(1, sizeof(h2_listener_t));
    if (!l) {
        close(fd);
        kova_shared_creds_release(shared_creds);
        kova_set_err(out_err, KOVA_WEB_ERR_OUT_OF_MEMORY);
        return NULL;
    }
    l->fd = fd;
    l->port = bound_port;
    l->use_tls = use_tls ? 1 : 0;
    l->shared_creds = shared_creds;
    if (cfg) {
        int oom1 = 0, oom2 = 0, oom3 = 0;
        l->cfg = *cfg;
        l->cert_file = kova_dup_opt_str(cfg->cert_file, &oom1);
        l->key_file = kova_dup_opt_str(cfg->key_file, &oom2);
        l->ca_file = kova_dup_opt_str(cfg->ca_file, &oom3);
        if (oom1 || oom2 || oom3) {
            kova_web_h2_listener_destroy(l);
            kova_set_err(out_err, KOVA_WEB_ERR_OUT_OF_MEMORY);
            return NULL;
        }
        l->cfg.cert_file = l->cert_file;
        l->cfg.key_file = l->key_file;
        l->cfg.ca_file = l->ca_file;
    }
    kova_set_err(out_err, KOVA_WEB_OK);
    return l;
}

uint16_t kova_web_h2_listener_local_port(void *listener) {
    if (!listener) return 0;
    return ((h2_listener_t *)listener)->port;
}

void *kova_web_h2_listener_accept(void *listener, int64_t timeout_ms, int32_t *out_err) {
    if (!listener) {
        kova_set_err(out_err, KOVA_WEB_ERR_INVALID);
        return NULL;
    }
    h2_listener_t *l = (h2_listener_t *)listener;
    int pr = kova_poll_fd(l->fd, POLLIN, timeout_ms);
    if (pr == 0) {
        kova_set_err(out_err, KOVA_WEB_ERR_TIMED_OUT);
        return NULL;
    }
    if (pr < 0) {
        kova_set_err(out_err, KOVA_WEB_ERR_IO);
        return NULL;
    }
    int cfd = accept(l->fd, NULL, NULL);
    if (cfd < 0) {
        kova_set_err(out_err, (errno == EAGAIN || errno == EWOULDBLOCK) ? KOVA_WEB_ERR_WOULD_BLOCK : KOVA_WEB_ERR_IO);
        return NULL;
    }
    int one = 1;
    (void)setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifdef SO_NOSIGPIPE
    (void)setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    if (kova_set_nonblocking(cfd) != 0) {
        close(cfd);
        kova_set_err(out_err, KOVA_WEB_ERR_IO);
        return NULL;
    }

    gnutls_session_t tls = NULL;
    if (l->use_tls) {
        if (!l->shared_creds) {
            close(cfd);
            kova_set_err(out_err, KOVA_WEB_ERR_TLS);
            return NULL;
        }
        if (gnutls_init(&tls, GNUTLS_SERVER | GNUTLS_NONBLOCK | GNUTLS_NO_SIGNAL) != 0 ||
            gnutls_priority_set_direct(tls, "NORMAL:-VERS-ALL:+VERS-TLS1.3:+VERS-TLS1.2", NULL) != 0 ||
            gnutls_credentials_set(tls, GNUTLS_CRD_CERTIFICATE, l->shared_creds->creds) != 0) {
            if (tls) gnutls_deinit(tls);
            close(cfd);
            kova_set_err(out_err, KOVA_WEB_ERR_TLS);
            return NULL;
        }
        if (l->shared_creds->require_client_cert) {
            gnutls_certificate_server_set_request(tls, GNUTLS_CERT_REQUIRE);
            gnutls_session_set_verify_cert(tls, NULL, 0);
        }
        static const uint8_t h2_proto[] = "h2";
        gnutls_datum_t alpn_datum = { (unsigned char *)h2_proto, 2 };
        (void)gnutls_alpn_set_protocols(tls, &alpn_datum, 1, GNUTLS_ALPN_MANDATORY | GNUTLS_ALPN_SERVER_PRECEDENCE);
        gnutls_transport_set_int(tls, cfd);
        int hr = kova_tls_handshake_fd(tls, cfd, timeout_ms > 0 ? timeout_ms : 5000);
        if (hr != KOVA_WEB_OK) {
            gnutls_deinit(tls);
            close(cfd);
            kova_set_err(out_err, hr);
            return NULL;
        }
    }

    h2_conn_t *c = h2_conn_alloc(1, &l->cfg, out_err);
    if (!c) {
        if (tls) gnutls_deinit(tls);
        close(cfd);
        return NULL;
    }
    c->fd = cfd;
    c->use_tls = l->use_tls;
    c->tls = tls;
    if (l->use_tls && l->shared_creds) {
        kova_shared_creds_retain(l->shared_creds);
        c->shared_creds = l->shared_creds;
    }
    snprintf(c->alpn, sizeof(c->alpn), l->use_tls ? "h2" : "h2c");
    (void)h2_flush_socket(c);
    return c;
}

void kova_web_h2_listener_destroy(void *listener) {
    if (!listener) return;
    h2_listener_t *l = (h2_listener_t *)listener;
    if (l->fd >= 0) close(l->fd);
    kova_shared_creds_release(l->shared_creds);
    free(l->cert_file);
    free(l->key_file);
    free(l->ca_file);
    free(l);
}

void kova_web_h2_conn_destroy(void *conn) {
    if (!conn) return;
    h2_conn_t *c = (h2_conn_t *)conn;
    if (c->tls) {
        (void)gnutls_bye(c->tls, GNUTLS_SHUT_WR);
        gnutls_deinit(c->tls);
    }
    if (c->own_creds) {
        gnutls_certificate_free_credentials(c->own_creds);
    }
    if (c->shared_creds) {
        kova_shared_creds_release(c->shared_creds);
    }
    if (c->fd >= 0) {
        close(c->fd);
    }
    if (c->session) {
        nghttp2_session_del(c->session);
    }
    while (c->streams) {
        h2_stream_state_t *st = c->streams;
        c->streams = st->next;
        kova_buf_free(&st->send_body);
        kova_buf_free(&st->recv_headers);
        free(st);
    }
    while (c->evt_head) {
        h2_event_node_t *ev = c->evt_head;
        c->evt_head = ev->next;
        kova_buf_free(&ev->payload);
        free(ev);
    }
    kova_buf_free(&c->out_buf);
    free(c->rx_scratch);
    free(c);
}

int64_t kova_web_h2_conn_feed(void *conn, const uint8_t *data, size_t len, int32_t *out_err) {
    if (!conn) {
        kova_set_err(out_err, KOVA_WEB_ERR_INVALID);
        return -1;
    }
    h2_conn_t *c = (h2_conn_t *)conn;
    if (len == 0) {
        kova_set_err(out_err, KOVA_WEB_OK);
        return 0;
    }
    if (!data) {
        kova_set_err(out_err, KOVA_WEB_ERR_INVALID);
        return -1;
    }
    nghttp2_ssize n = nghttp2_session_mem_recv2(c->session, data, len);
    if (n < 0) {
        kova_set_err(out_err, KOVA_WEB_ERR_PROTOCOL);
        return -1;
    }
    int rc = h2_collect_send_bytes(c);
    if (rc != KOVA_WEB_OK) {
        kova_set_err(out_err, rc);
        return -1;
    }
    kova_set_err(out_err, KOVA_WEB_OK);
    return (int64_t)n;
}

int64_t kova_web_h2_conn_drain(void *conn, uint8_t *out, size_t cap, int32_t *out_err) {
    if (!conn) {
        kova_set_err(out_err, KOVA_WEB_ERR_INVALID);
        return -1;
    }
    h2_conn_t *c = (h2_conn_t *)conn;
    int rc = h2_collect_send_bytes(c);
    if (rc != KOVA_WEB_OK) {
        kova_set_err(out_err, rc);
        return -1;
    }
    if (c->out_buf.len == 0 || cap == 0) {
        kova_set_err(out_err, KOVA_WEB_OK);
        return 0;
    }
    if (!out) {
        kova_set_err(out_err, KOVA_WEB_ERR_INVALID);
        return -1;
    }
    size_t n = c->out_buf.len < cap ? c->out_buf.len : cap;
    memcpy(out, c->out_buf.data, n);
    kova_buf_consume(&c->out_buf, n);
    kova_set_err(out_err, KOVA_WEB_OK);
    return (int64_t)n;
}

int32_t kova_web_h2_conn_pump(void *conn, int64_t timeout_ms) {
    if (!conn) return KOVA_WEB_ERR_INVALID;
    h2_conn_t *c = (h2_conn_t *)conn;
    int rc = h2_flush_socket(c);
    if (rc != KOVA_WEB_OK) return rc;
    if (c->fd < 0) return KOVA_WEB_OK;
    if (c->closed) return KOVA_WEB_ERR_CLOSED;

    short ev = POLLIN;
    if (c->out_buf.len > 0 || c->tls_send_pending) ev |= POLLOUT;

    int has_buffered_tls = c->use_tls && gnutls_record_check_pending(c->tls) > 0;
    if (!has_buffered_tls) {
        int pr = kova_poll_fd(c->fd, ev, timeout_ms);
        if (pr == 0) return KOVA_WEB_ERR_TIMED_OUT;
        if (pr < 0) return KOVA_WEB_ERR_IO;
    }

    rc = h2_flush_socket(c);
    if (rc != KOVA_WEB_OK) return rc;

    if (!c->rx_scratch) {
        c->rx_scratch = (uint8_t *)malloc(16384);
        if (!c->rx_scratch) return KOVA_WEB_ERR_OUT_OF_MEMORY;
    }
    uint8_t *buf = c->rx_scratch;
    for (int iter = 0; iter < 16; iter++) {
        ssize_t n;
        if (c->use_tls) {
            n = gnutls_record_recv(c->tls, buf, 16384);
            if (n == GNUTLS_E_AGAIN || n == GNUTLS_E_INTERRUPTED) {
                break;
            }
            if (n < 0) {
                c->closed = 1;
                (void)h2_push_event(c, KOVA_WEB_H2_EVT_CLOSED, 0, 0, NULL, 0);
                return KOVA_WEB_ERR_TLS;
            }
        } else {
            n = recv(c->fd, buf, 16384, 0);
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                break;
            }
            if (n < 0 && errno == EINTR) {
                continue;
            }
            if (n < 0) {
                c->closed = 1;
                (void)h2_push_event(c, KOVA_WEB_H2_EVT_CLOSED, 0, 0, NULL, 0);
                return KOVA_WEB_ERR_IO;
            }
        }
        if (n == 0) {
            c->closed = 1;
            (void)h2_push_event(c, KOVA_WEB_H2_EVT_CLOSED, 0, 0, NULL, 0);
            break;
        }
        nghttp2_ssize used = nghttp2_session_mem_recv2(c->session, buf, (size_t)n);
        if (used < 0) {
            c->closed = 1;
            return KOVA_WEB_ERR_PROTOCOL;
        }
        if (!c->use_tls || gnutls_record_check_pending(c->tls) == 0) {
            rc = h2_flush_socket(c);
            if (rc != KOVA_WEB_OK) return rc;
            break;
        }
    }
    return h2_flush_socket(c);
}

int32_t kova_web_h2_conn_is_closed(void *conn) {
    if (!conn) return 1;
    h2_conn_t *c = (h2_conn_t *)conn;
    if (c->closed) return 1;
    if (!nghttp2_session_want_read(c->session) && !nghttp2_session_want_write(c->session)) {
        return 1;
    }
    return 0;
}

int64_t kova_web_h2_conn_alpn(void *conn, uint8_t *out, size_t cap) {
    if (!conn) return -1;
    h2_conn_t *c = (h2_conn_t *)conn;
    size_t len = strlen(c->alpn);
    if (!out || cap == 0) return (int64_t)len;
    size_t n = len < cap ? len : cap;
    memcpy(out, c->alpn, n);
    return (int64_t)n;
}

static nghttp2_nv *h2_make_nva(const kova_hdr_list_t *list) {
    if (list->count == 0) return NULL;
    nghttp2_nv *nva = (nghttp2_nv *)calloc(list->count, sizeof(nghttp2_nv));
    if (!nva) return NULL;
    for (size_t i = 0; i < list->count; i++) {
        nva[i].name = (uint8_t *)list->items[i].name;
        nva[i].namelen = list->items[i].name_len;
        nva[i].value = (uint8_t *)list->items[i].value;
        nva[i].valuelen = list->items[i].value_len;
        nva[i].flags = NGHTTP2_NV_FLAG_NONE;
    }
    return nva;
}

int32_t kova_web_h2_submit_request(
    void *conn,
    const uint8_t *hdr_block,
    size_t hdr_len,
    const uint8_t *body,
    size_t body_len,
    int32_t end_stream,
    int32_t *out_err) {
    if (!conn || (body_len > 0 && !body)) {
        kova_set_err(out_err, KOVA_WEB_ERR_INVALID);
        return -1;
    }
    h2_conn_t *c = (h2_conn_t *)conn;
    kova_hdr_list_t list;
    int pr = kova_hdr_block_parse(hdr_block, hdr_len, &list);
    if (pr != 0 || list.count == 0) {
        kova_hdr_list_free(&list);
        kova_set_err(out_err, pr != 0 ? pr : KOVA_WEB_ERR_INVALID);
        return -1;
    }
    nghttp2_nv *nva = h2_make_nva(&list);
    if (!nva) {
        kova_hdr_list_free(&list);
        kova_set_err(out_err, KOVA_WEB_ERR_OUT_OF_MEMORY);
        return -1;
    }

    int need_provider = (!end_stream) || (body_len > 0);
    nghttp2_data_provider2 dp;
    memset(&dp, 0, sizeof(dp));
    dp.read_callback = h2_data_source_read;

    int32_t stream_id = nghttp2_submit_request2(
        c->session, NULL, nva, list.count, need_provider ? &dp : NULL, NULL);
    free(nva);
    kova_hdr_list_free(&list);
    if (stream_id < 0) {
        kova_set_err(out_err, KOVA_WEB_ERR_PROTOCOL);
        return -1;
    }
    if (need_provider) {
        h2_stream_state_t *st = h2_find_stream(c, stream_id, 1);
        if (!st) {
            kova_set_err(out_err, KOVA_WEB_ERR_OUT_OF_MEMORY);
            return -1;
        }
        if (body_len > 0 && kova_buf_append(&st->send_body, body, body_len) != 0) {
            kova_set_err(out_err, KOVA_WEB_ERR_OUT_OF_MEMORY);
            return -1;
        }
        st->send_eof = end_stream ? 1 : 0;
    }
    int frc = h2_flush_socket(c);
    if (frc != KOVA_WEB_OK) {
        kova_set_err(out_err, frc);
        return -1;
    }
    kova_set_err(out_err, KOVA_WEB_OK);
    return stream_id;
}

int32_t kova_web_h2_submit_response(
    void *conn,
    int32_t stream_id,
    const uint8_t *hdr_block,
    size_t hdr_len,
    const uint8_t *body,
    size_t body_len,
    int32_t end_stream) {
    if (!conn || stream_id <= 0 || (body_len > 0 && !body)) return KOVA_WEB_ERR_INVALID;
    h2_conn_t *c = (h2_conn_t *)conn;
    kova_hdr_list_t list;
    int pr = kova_hdr_block_parse(hdr_block, hdr_len, &list);
    if (pr != 0 || list.count == 0) {
        kova_hdr_list_free(&list);
        return pr != 0 ? pr : KOVA_WEB_ERR_INVALID;
    }
    nghttp2_nv *nva = h2_make_nva(&list);
    if (!nva) {
        kova_hdr_list_free(&list);
        return KOVA_WEB_ERR_OUT_OF_MEMORY;
    }

    int is_1xx = 0;
    for (size_t i = 0; i < list.count; i++) {
        if (list.items[i].name_len == 7 && memcmp(list.items[i].name, ":status", 7) == 0 &&
            list.items[i].value_len == 3 && list.items[i].value[0] == '1') {
            is_1xx = 1;
            break;
        }
    }

    if (is_1xx) {
        if (body_len > 0 || end_stream) {
            free(nva);
            kova_hdr_list_free(&list);
            return KOVA_WEB_ERR_INVALID;
        }
        int rv = nghttp2_submit_headers(
            c->session, NGHTTP2_FLAG_NONE, stream_id, NULL, nva, list.count, NULL);
        free(nva);
        kova_hdr_list_free(&list);
        if (rv < 0) {
            return KOVA_WEB_ERR_PROTOCOL;
        }
        return h2_flush_socket(c);
    }

    int need_provider = (!end_stream) || (body_len > 0);
    if (need_provider) {
        h2_stream_state_t *st = h2_find_stream(c, stream_id, 1);
        if (!st) {
            free(nva);
            kova_hdr_list_free(&list);
            return KOVA_WEB_ERR_OUT_OF_MEMORY;
        }
        kova_buf_clear(&st->send_body);
        st->send_off = 0;
        if (body_len > 0 && kova_buf_append(&st->send_body, body, body_len) != 0) {
            free(nva);
            kova_hdr_list_free(&list);
            return KOVA_WEB_ERR_OUT_OF_MEMORY;
        }
        st->send_eof = end_stream ? 1 : 0;
    }

    nghttp2_data_provider2 dp;
    memset(&dp, 0, sizeof(dp));
    dp.read_callback = h2_data_source_read;

    int rv = nghttp2_submit_response2(
        c->session, stream_id, nva, list.count, need_provider ? &dp : NULL);
    free(nva);
    kova_hdr_list_free(&list);
    if (rv != 0) {
        return KOVA_WEB_ERR_PROTOCOL;
    }
    return h2_flush_socket(c);
}

int32_t kova_web_h2_submit_data(
    void *conn,
    int32_t stream_id,
    const uint8_t *data,
    size_t len,
    int32_t end_stream) {
    if (!conn || stream_id <= 0 || (len > 0 && !data)) return KOVA_WEB_ERR_INVALID;
    h2_conn_t *c = (h2_conn_t *)conn;
    h2_stream_state_t *st = h2_find_stream(c, stream_id, 0);
    if (!st) return KOVA_WEB_ERR_STREAM_CLOSED;
    if (len > 0 && kova_buf_append(&st->send_body, data, len) != 0) {
        return KOVA_WEB_ERR_OUT_OF_MEMORY;
    }
    if (end_stream) {
        st->send_eof = 1;
    }
    if (st->deferred) {
        st->deferred = 0;
        int rv = nghttp2_session_resume_data(c->session, stream_id);
        if (rv != 0 && rv != NGHTTP2_ERR_INVALID_ARGUMENT) {
            return KOVA_WEB_ERR_PROTOCOL;
        }
    }
    return h2_flush_socket(c);
}

int32_t kova_web_h2_reset_stream(void *conn, int32_t stream_id, uint32_t error_code) {
    if (!conn || stream_id <= 0) return KOVA_WEB_ERR_INVALID;
    h2_conn_t *c = (h2_conn_t *)conn;
    int rv = nghttp2_submit_rst_stream(c->session, NGHTTP2_FLAG_NONE, stream_id, error_code);
    if (rv != 0) return KOVA_WEB_ERR_PROTOCOL;
    return h2_flush_socket(c);
}

int32_t kova_web_h2_goaway(
    void *conn,
    int32_t last_stream_id,
    uint32_t error_code,
    const uint8_t *debug,
    size_t debug_len) {
    if (!conn || (debug_len > 0 && !debug)) return KOVA_WEB_ERR_INVALID;
    h2_conn_t *c = (h2_conn_t *)conn;
    int32_t lid = last_stream_id >= 0
        ? last_stream_id
        : nghttp2_session_get_last_proc_stream_id(c->session);
    int rv = nghttp2_submit_goaway(c->session, NGHTTP2_FLAG_NONE, lid, error_code, debug, debug_len);
    if (rv != 0) return KOVA_WEB_ERR_PROTOCOL;
    return h2_flush_socket(c);
}

int32_t kova_web_h2_ping(void *conn, uint64_t opaque_data) {
    if (!conn) return KOVA_WEB_ERR_INVALID;
    h2_conn_t *c = (h2_conn_t *)conn;
    uint8_t buf[8];
    for (int i = 0; i < 8; i++) {
        buf[i] = (uint8_t)((opaque_data >> (i * 8)) & 0xffu);
    }
    int rv = nghttp2_submit_ping(c->session, NGHTTP2_FLAG_NONE, buf);
    if (rv != 0) return KOVA_WEB_ERR_PROTOCOL;
    return h2_flush_socket(c);
}

int32_t kova_web_h2_consume_window(void *conn, int32_t stream_id, uint32_t bytes) {
    if (!conn || bytes == 0 || bytes > 0x7fffffffu) return KOVA_WEB_ERR_INVALID;
    h2_conn_t *c = (h2_conn_t *)conn;
    int rv = nghttp2_submit_window_update(c->session, NGHTTP2_FLAG_NONE, stream_id, (int32_t)bytes);
    if (rv != 0) return KOVA_WEB_ERR_FLOW_CONTROL;
    return h2_flush_socket(c);
}

int32_t kova_web_h2_get_windows(
    void *conn,
    int32_t stream_id,
    int32_t *conn_send,
    int32_t *conn_recv,
    int32_t *stream_send,
    int32_t *stream_recv) {
    if (!conn) return KOVA_WEB_ERR_INVALID;
    h2_conn_t *c = (h2_conn_t *)conn;
    if (conn_send) *conn_send = nghttp2_session_get_remote_window_size(c->session);
    if (conn_recv) *conn_recv = nghttp2_session_get_local_window_size(c->session);
    if (stream_send) {
        *stream_send = stream_id > 0
            ? nghttp2_session_get_stream_remote_window_size(c->session, stream_id)
            : 0;
    }
    if (stream_recv) {
        *stream_recv = stream_id > 0
            ? nghttp2_session_get_stream_local_window_size(c->session, stream_id)
            : 0;
    }
    return KOVA_WEB_OK;
}

int32_t kova_web_h2_poll_event(
    void *conn,
    int64_t timeout_ms,
    int32_t *out_kind,
    int32_t *out_stream_id,
    uint32_t *out_flags_or_err,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len) {
    if (!conn || !out_kind || !out_stream_id || !out_flags_or_err || !out_len) {
        return KOVA_WEB_ERR_INVALID;
    }
    h2_conn_t *c = (h2_conn_t *)conn;
    int64_t deadline = timeout_ms > 0 ? (kova_now_ms() + timeout_ms) : 0;

    while (!c->evt_head) {
        if (c->fd < 0) {
            *out_kind = KOVA_WEB_H2_EVT_NONE;
            *out_stream_id = 0;
            *out_flags_or_err = 0;
            *out_len = 0;
            return KOVA_WEB_OK;
        }
        if (c->closed) {
            *out_kind = KOVA_WEB_H2_EVT_CLOSED;
            *out_stream_id = 0;
            *out_flags_or_err = 0;
            *out_len = 0;
            return KOVA_WEB_OK;
        }
        int64_t rem = timeout_ms;
        if (timeout_ms > 0) {
            rem = deadline - kova_now_ms();
            if (rem <= 0) {
                return KOVA_WEB_ERR_TIMED_OUT;
            }
        }
        int rc = kova_web_h2_conn_pump(c, rem);
        if (rc == KOVA_WEB_ERR_TIMED_OUT) {
            if (timeout_ms == 0) {
                *out_kind = KOVA_WEB_H2_EVT_NONE;
                *out_stream_id = 0;
                *out_flags_or_err = 0;
                *out_len = 0;
                return KOVA_WEB_OK;
            }
            return KOVA_WEB_ERR_TIMED_OUT;
        }
        if (rc != KOVA_WEB_OK && !c->evt_head) {
            return rc;
        }
    }

    h2_event_node_t *ev = c->evt_head;
    *out_kind = ev->kind;
    *out_stream_id = ev->stream_id;
    *out_flags_or_err = ev->flags_or_err;
    *out_len = ev->payload.len;

    if (ev->payload.len > out_cap) {
        return KOVA_WEB_ERR_BUFFER_TOO_SMALL;
    }
    if (ev->payload.len > 0 && !out_buf) {
        return KOVA_WEB_ERR_INVALID;
    }
    if (ev->payload.len > 0) {
        memcpy(out_buf, ev->payload.data, ev->payload.len);
    }

    c->evt_head = ev->next;
    if (!c->evt_head) c->evt_tail = NULL;
    kova_buf_free(&ev->payload);
    free(ev);
    return KOVA_WEB_OK;
}
