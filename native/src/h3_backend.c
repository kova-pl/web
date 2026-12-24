#include "transport_common.h"

#include <errno.h>
#include <nghttp3/nghttp3.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_gnutls.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const char H3_TLS_PRIORITY[] =
    "NORMAL:-VERS-ALL:+VERS-TLS1.3:-CIPHER-ALL:+AES-128-GCM:+AES-256-GCM:"
    "+CHACHA20-POLY1305:+AES-128-CCM:-GROUP-ALL:+GROUP-SECP256R1:+GROUP-X25519:"
    "+GROUP-SECP384R1:+GROUP-SECP521R1:%DISABLE_TLS13_COMPAT_MODE";

#define H3_SCID_LEN 8
#define H3_MAX_UDP_PKT 1452
#define H3_MAX_SERVER_CONNS 1024
#define H3_MAX_BODY_BYTES (16ULL * 1024ULL * 1024ULL)

typedef struct h3_stream_ctx {
    int64_t stream_id;
    int headers_done;
    int rx_status;
    int tx_submitted;
    kova_buf_t rx_headers;
    kova_buf_t rx_body;
    kova_buf_t tx_body;
    size_t tx_off;
    struct h3_stream_ctx *next;
} h3_stream_ctx_t;

typedef struct h3_msg_node {
    uint64_t conn_id;
    int64_t stream_id;
    kova_buf_t headers;
    kova_buf_t body;
    struct h3_msg_node *next;
} h3_msg_node_t;

typedef struct h3_conn {
    uint64_t conn_id;
    int is_server;
    int fd;
    int owns_fd;
    ngtcp2_crypto_conn_ref conn_ref;
    ngtcp2_conn *qconn;
    nghttp3_conn *h3conn;
    gnutls_session_t tls;
    gnutls_certificate_credentials_t own_creds;
    kova_shared_creds_t *shared_creds;
    struct sockaddr_storage local_addr;
    socklen_t local_addrlen;
    struct sockaddr_storage remote_addr;
    socklen_t remote_addrlen;
    ngtcp2_cid orig_dcid;
    int established;
    int h3_bound;
    int closed;
    uint64_t qpack_max_dtable_capacity;
    uint64_t qpack_blocked_streams;
    uint64_t max_field_section_size;
    h3_stream_ctx_t *streams;
    h3_msg_node_t **ready_head_ptr;
    h3_msg_node_t **ready_tail_ptr;
    struct h3_conn *next;
} h3_conn_t;

typedef struct h3_client {
    h3_conn_t *conn;
    h3_msg_node_t *ready_head;
    h3_msg_node_t *ready_tail;
    uint8_t *rx_scratch;
} h3_client_t;

typedef struct h3_server {
    int fd;
    uint16_t port;
    size_t active_conns;
    struct sockaddr_storage local_addr;
    socklen_t local_addrlen;
    kova_web_h3_config_t cfg;
    kova_shared_creds_t *server_creds;
    char *cert_file;
    char *key_file;
    char *ca_file;
    uint8_t *rx_scratch;
    uint64_t next_conn_id;
    h3_conn_t *conns;
    h3_msg_node_t *ready_head;
    h3_msg_node_t *ready_tail;
} h3_server_t;

static h3_stream_ctx_t *h3_find_stream(h3_conn_t *c, int64_t sid, int create) {
    h3_stream_ctx_t *cur = c->streams;
    while (cur) {
        if (cur->stream_id == sid) return cur;
        cur = cur->next;
    }
    if (!create) return NULL;
    h3_stream_ctx_t *st = (h3_stream_ctx_t *)calloc(1, sizeof(h3_stream_ctx_t));
    if (!st) return NULL;
    st->stream_id = sid;
    kova_buf_init(&st->rx_headers);
    kova_buf_init(&st->rx_body);
    kova_buf_init(&st->tx_body);
    st->next = c->streams;
    c->streams = st;
    return st;
}

static void h3_remove_stream(h3_conn_t *c, int64_t sid) {
    h3_stream_ctx_t **pp = &c->streams;
    while (*pp) {
        if ((*pp)->stream_id == sid) {
            h3_stream_ctx_t *dead = *pp;
            *pp = dead->next;
            kova_buf_free(&dead->rx_headers);
            kova_buf_free(&dead->rx_body);
            kova_buf_free(&dead->tx_body);
            free(dead);
            return;
        }
        pp = &(*pp)->next;
    }
}

static int h3_push_ready_msg(h3_conn_t *c, h3_stream_ctx_t *st) {
    h3_msg_node_t *m = (h3_msg_node_t *)calloc(1, sizeof(h3_msg_node_t));
    if (!m) return -1;
    m->conn_id = c->conn_id;
    m->stream_id = st->stream_id;
    m->headers = st->rx_headers;
    m->body = st->rx_body;
    kova_buf_init(&st->rx_headers);
    kova_buf_init(&st->rx_body);
    if (*c->ready_tail_ptr) {
        (*c->ready_tail_ptr)->next = m;
        *c->ready_tail_ptr = m;
    } else {
        *c->ready_head_ptr = m;
        *c->ready_tail_ptr = m;
    }
    return 0;
}

/* --- nghttp3 callbacks --- */

static int h3_cb_begin_headers(nghttp3_conn *conn, int64_t stream_id, void *user_data, void *stream_user_data) {
    (void)conn;
    (void)stream_user_data;
    h3_conn_t *c = (h3_conn_t *)user_data;
    h3_stream_ctx_t *st = h3_find_stream(c, stream_id, 1);
    if (!st) return NGHTTP3_ERR_CALLBACK_FAILURE;
    /* Do not wipe primary headers when trailing HEADERS frame arrives */
    if (!st->headers_done) {
        kova_buf_clear(&st->rx_headers);
        st->rx_status = 0;
    }
    return 0;
}

static int h3_cb_recv_header(
    nghttp3_conn *conn,
    int64_t stream_id,
    int32_t token,
    nghttp3_rcbuf *name,
    nghttp3_rcbuf *value,
    uint8_t flags,
    void *user_data,
    void *stream_user_data) {
    (void)conn;
    (void)token;
    (void)flags;
    (void)stream_user_data;
    h3_conn_t *c = (h3_conn_t *)user_data;
    h3_stream_ctx_t *st = h3_find_stream(c, stream_id, 1);
    if (!st) return NGHTTP3_ERR_CALLBACK_FAILURE;
    if (st->headers_done) {
        /* Ignore trailer fields without corrupting primary request/response headers */
        return 0;
    }
    nghttp3_vec nv = nghttp3_rcbuf_get_buf(name);
    nghttp3_vec vv = nghttp3_rcbuf_get_buf(value);
    if (!c->is_server && nv.len == 7 && memcmp(nv.base, ":status", 7) == 0 && vv.len == 3 &&
        vv.base[0] >= '0' && vv.base[0] <= '9' &&
        vv.base[1] >= '0' && vv.base[1] <= '9' &&
        vv.base[2] >= '0' && vv.base[2] <= '9') {
        st->rx_status = (vv.base[0] - '0') * 100 + (vv.base[1] - '0') * 10 + (vv.base[2] - '0');
    }
    if (c->max_field_section_size > 0 &&
        st->rx_headers.len + nv.len + vv.len + 8 > (size_t)c->max_field_section_size * 2) {
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    }
    if (kova_hdr_block_append(&st->rx_headers, nv.base, nv.len, vv.base, vv.len) != 0) {
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

static int h3_cb_end_headers(nghttp3_conn *conn, int64_t stream_id, int fin, void *user_data, void *stream_user_data) {
    (void)conn;
    (void)fin;
    (void)stream_user_data;
    h3_conn_t *c = (h3_conn_t *)user_data;
    h3_stream_ctx_t *st = h3_find_stream(c, stream_id, 0);
    if (st) {
        if (!c->is_server && st->rx_status >= 100 && st->rx_status < 200) {
            /* Informational 1xx response: allow final >= 200 HEADERS to replace it */
            st->headers_done = 0;
        } else {
            st->headers_done = 1;
        }
    }
    return 0;
}

static int h3_cb_recv_data(
    nghttp3_conn *conn,
    int64_t stream_id,
    const uint8_t *data,
    size_t datalen,
    void *user_data,
    void *stream_user_data) {
    (void)conn;
    (void)stream_user_data;
    h3_conn_t *c = (h3_conn_t *)user_data;
    h3_stream_ctx_t *st = h3_find_stream(c, stream_id, 1);
    if (!st) return NGHTTP3_ERR_CALLBACK_FAILURE;
    if (datalen > H3_MAX_BODY_BYTES || st->rx_body.len > H3_MAX_BODY_BYTES - datalen) {
        (void)ngtcp2_conn_shutdown_stream(c->qconn, 0, stream_id, NGHTTP3_H3_REQUEST_REJECTED);
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    }
    if (datalen > 0 && kova_buf_append(&st->rx_body, data, datalen) != 0) {
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    }
    (void)ngtcp2_conn_extend_max_stream_offset(c->qconn, stream_id, datalen);
    ngtcp2_conn_extend_max_offset(c->qconn, datalen);
    return 0;
}

static int h3_cb_deferred_consume(
    nghttp3_conn *conn,
    int64_t stream_id,
    size_t consumed,
    void *user_data,
    void *stream_user_data) {
    (void)conn;
    (void)stream_user_data;
    h3_conn_t *c = (h3_conn_t *)user_data;
    (void)ngtcp2_conn_extend_max_stream_offset(c->qconn, stream_id, consumed);
    ngtcp2_conn_extend_max_offset(c->qconn, consumed);
    return 0;
}

static int h3_cb_end_stream(nghttp3_conn *conn, int64_t stream_id, void *user_data, void *stream_user_data) {
    (void)conn;
    (void)stream_user_data;
    h3_conn_t *c = (h3_conn_t *)user_data;
    h3_stream_ctx_t *st = h3_find_stream(c, stream_id, 1);
    if (!st) return NGHTTP3_ERR_CALLBACK_FAILURE;
    if (h3_push_ready_msg(c, st) != 0) {
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

static int h3_cb_stream_close(
    nghttp3_conn *conn,
    int64_t stream_id,
    uint64_t app_error_code,
    void *user_data,
    void *stream_user_data) {
    (void)conn;
    (void)app_error_code;
    (void)stream_user_data;
    h3_conn_t *c = (h3_conn_t *)user_data;
    h3_remove_stream(c, stream_id);
    return 0;
}

static int h3_cb_stop_sending(
    nghttp3_conn *conn,
    int64_t stream_id,
    uint64_t app_error_code,
    void *user_data,
    void *stream_user_data) {
    (void)conn;
    (void)stream_user_data;
    h3_conn_t *c = (h3_conn_t *)user_data;
    (void)ngtcp2_conn_shutdown_stream_read(c->qconn, 0, stream_id, app_error_code);
    return 0;
}

static int h3_cb_reset_stream(
    nghttp3_conn *conn,
    int64_t stream_id,
    uint64_t app_error_code,
    void *user_data,
    void *stream_user_data) {
    (void)conn;
    (void)stream_user_data;
    h3_conn_t *c = (h3_conn_t *)user_data;
    (void)ngtcp2_conn_shutdown_stream_write(c->qconn, 0, stream_id, app_error_code);
    return 0;
}

static nghttp3_ssize h3_read_data_cb(
    nghttp3_conn *conn,
    int64_t stream_id,
    nghttp3_vec *vec,
    size_t veccnt,
    uint32_t *pflags,
    void *user_data,
    void *stream_user_data) {
    (void)conn;
    (void)stream_user_data;
    if (veccnt == 0) return 0;
    h3_conn_t *c = (h3_conn_t *)user_data;
    h3_stream_ctx_t *st = h3_find_stream(c, stream_id, 0);
    if (!st || st->tx_off >= st->tx_body.len) {
        *pflags |= NGHTTP3_DATA_FLAG_EOF;
        return 0;
    }
    vec[0].base = st->tx_body.data + st->tx_off;
    vec[0].len = st->tx_body.len - st->tx_off;
    st->tx_off = st->tx_body.len;
    *pflags |= NGHTTP3_DATA_FLAG_EOF;
    return 1;
}

static int h3_bind_session(h3_conn_t *c) {
    if (c->h3_bound) return 0;
    nghttp3_callbacks cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.begin_headers = h3_cb_begin_headers;
    cbs.recv_header = h3_cb_recv_header;
    cbs.end_headers = h3_cb_end_headers;
    cbs.recv_data = h3_cb_recv_data;
    cbs.deferred_consume = h3_cb_deferred_consume;
    cbs.end_stream = h3_cb_end_stream;
    cbs.stream_close = h3_cb_stream_close;
    cbs.stop_sending = h3_cb_stop_sending;
    cbs.reset_stream = h3_cb_reset_stream;

    nghttp3_settings settings;
    nghttp3_settings_default(&settings);
    settings.qpack_max_dtable_capacity = c->qpack_max_dtable_capacity;
    settings.qpack_blocked_streams = c->qpack_blocked_streams;
    settings.max_field_section_size = c->max_field_section_size;

    int rv = c->is_server
        ? nghttp3_conn_server_new(&c->h3conn, &cbs, &settings, NULL, c)
        : nghttp3_conn_client_new(&c->h3conn, &cbs, &settings, NULL, c);
    if (rv != 0) return -1;

    if (c->is_server) {
        const ngtcp2_transport_params *lp = ngtcp2_conn_get_local_transport_params(c->qconn);
        if (lp) {
            nghttp3_conn_set_max_client_streams_bidi(c->h3conn, lp->initial_max_streams_bidi);
        }
    }

    int64_t ctrl_sid = -1, qenc_sid = -1, qdec_sid = -1;
    if (ngtcp2_conn_open_uni_stream(c->qconn, &ctrl_sid, NULL) != 0 ||
        ngtcp2_conn_open_uni_stream(c->qconn, &qenc_sid, NULL) != 0 ||
        ngtcp2_conn_open_uni_stream(c->qconn, &qdec_sid, NULL) != 0 ||
        nghttp3_conn_bind_control_stream(c->h3conn, ctrl_sid) != 0 ||
        nghttp3_conn_bind_qpack_streams(c->h3conn, qenc_sid, qdec_sid) != 0) {
        nghttp3_conn_del(c->h3conn);
        c->h3conn = NULL;
        return -1;
    }
    c->h3_bound = 1;
    return 0;
}

/* --- ngtcp2 callbacks for H3 --- */

static ngtcp2_conn *h3_get_qconn(ngtcp2_crypto_conn_ref *ref) {
    return ((h3_conn_t *)ref->user_data)->qconn;
}

static void h3_rand_cb(uint8_t *dest, size_t destlen, const ngtcp2_rand_ctx *ctx) {
    (void)ctx;
    (void)kova_random_bytes(dest, destlen);
}

static int h3_get_new_cid_cb(
    ngtcp2_conn *conn,
    ngtcp2_cid *cid,
    ngtcp2_stateless_reset_token *token,
    size_t cidlen,
    void *user_data) {
    (void)conn;
    (void)user_data;
    if (kova_random_bytes(cid->data, cidlen) != 0) return NGTCP2_ERR_CALLBACK_FAILURE;
    cid->datalen = cidlen;
    if (kova_random_bytes(token->data, sizeof(token->data)) != 0) return NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}

static int h3_handshake_completed_cb(ngtcp2_conn *conn, void *user_data) {
    (void)conn;
    h3_conn_t *c = (h3_conn_t *)user_data;
    c->established = 1;
    if (!c->h3_bound && h3_bind_session(c) != 0) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    return 0;
}

static int h3_recv_stream_data_cb(
    ngtcp2_conn *conn,
    uint32_t flags,
    int64_t stream_id,
    uint64_t offset,
    const uint8_t *data,
    size_t datalen,
    void *user_data,
    void *stream_user_data) {
    (void)offset;
    (void)stream_user_data;
    h3_conn_t *c = (h3_conn_t *)user_data;
    if (!c->h3_bound && h3_bind_session(c) != 0) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    nghttp3_ssize nconsumed = nghttp3_conn_read_stream2(
        c->h3conn, stream_id, data, datalen,
        (flags & NGTCP2_STREAM_DATA_FLAG_FIN) ? 1 : 0, kova_now_ns());
    if (nconsumed < 0) {
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    if (nconsumed > 0) {
        (void)ngtcp2_conn_extend_max_stream_offset(conn, stream_id, (uint64_t)nconsumed);
        ngtcp2_conn_extend_max_offset(conn, (uint64_t)nconsumed);
    }
    return 0;
}

static int h3_acked_stream_data_cb(
    ngtcp2_conn *conn,
    int64_t stream_id,
    uint64_t offset,
    uint64_t datalen,
    void *user_data,
    void *stream_user_data) {
    (void)conn;
    (void)offset;
    (void)stream_user_data;
    h3_conn_t *c = (h3_conn_t *)user_data;
    if (c->h3conn) {
        if (nghttp3_conn_add_ack_offset(c->h3conn, stream_id, datalen) != 0) {
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
    }
    return 0;
}

static int h3_stream_close_cb(
    ngtcp2_conn *conn,
    uint32_t flags,
    int64_t stream_id,
    uint64_t app_error_code,
    void *user_data,
    void *stream_user_data) {
    (void)conn;
    (void)flags;
    (void)stream_user_data;
    h3_conn_t *c = (h3_conn_t *)user_data;
    if (c->h3conn) {
        (void)nghttp3_conn_close_stream(c->h3conn, stream_id, app_error_code);
    }
    return 0;
}

static int h3_stream_reset_cb(
    ngtcp2_conn *conn,
    int64_t stream_id,
    uint64_t final_size,
    uint64_t app_error_code,
    void *user_data,
    void *stream_user_data) {
    (void)conn;
    (void)final_size;
    (void)app_error_code;
    (void)stream_user_data;
    h3_conn_t *c = (h3_conn_t *)user_data;
    if (c->h3conn) {
        (void)nghttp3_conn_shutdown_stream_read(c->h3conn, stream_id);
    }
    return 0;
}

static int h3_extend_max_stream_data_cb(
    ngtcp2_conn *conn,
    int64_t stream_id,
    uint64_t max_data,
    void *user_data,
    void *stream_user_data) {
    (void)conn;
    (void)max_data;
    (void)stream_user_data;
    h3_conn_t *c = (h3_conn_t *)user_data;
    if (c->h3conn) {
        (void)nghttp3_conn_unblock_stream(c->h3conn, stream_id);
    }
    return 0;
}

static int h3_conn_flush(h3_conn_t *c) {
    if (!c || !c->qconn || c->closed) return KOVA_WEB_OK;
    uint8_t pkt[H3_MAX_UDP_PKT];
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_pkt_info pi;
    uint64_t ts = kova_now_ns();

    int more_pending = 0;
    int sent_total = 0;
    for (int iter = 0; iter < 64; iter++) {
        int64_t stream_id = -1;
        int fin = 0;
        nghttp3_vec hvec[16];
        ngtcp2_vec qvec[16];
        nghttp3_ssize sveccnt = 0;

        if (c->h3conn && c->established) {
            sveccnt = nghttp3_conn_writev_stream(c->h3conn, &stream_id, &fin, hvec, 16);
            if (sveccnt < 0) {
                return KOVA_WEB_ERR_PROTOCOL;
            }
            for (nghttp3_ssize k = 0; k < sveccnt; k++) {
                qvec[k].base = hvec[k].base;
                qvec[k].len = hvec[k].len;
            }
        }

        uint32_t wflags = (iter == 63) ? NGTCP2_WRITE_STREAM_FLAG_NONE : NGTCP2_WRITE_STREAM_FLAG_MORE;
        if (fin) wflags |= NGTCP2_WRITE_STREAM_FLAG_FIN;

        ngtcp2_ssize wdatalen = 0;
        ngtcp2_ssize nwrite = ngtcp2_conn_writev_stream(
            c->qconn, &ps.path, &pi, pkt, sizeof(pkt), &wdatalen,
            wflags, stream_id,
            sveccnt > 0 ? qvec : NULL, (size_t)sveccnt, ts);

        if (nwrite < 0) {
            if (nwrite == NGTCP2_ERR_STREAM_DATA_BLOCKED) {
                if (c->h3conn && stream_id >= 0) {
                    nghttp3_conn_block_stream(c->h3conn, stream_id);
                }
                continue;
            }
            if (nwrite == NGTCP2_ERR_STREAM_SHUT_WR || nwrite == NGTCP2_ERR_STREAM_NOT_FOUND) {
                if (c->h3conn && stream_id >= 0) {
                    nghttp3_conn_shutdown_stream_write(c->h3conn, stream_id);
                }
                continue;
            }
            if (nwrite == NGTCP2_ERR_WRITE_MORE) {
                more_pending = 1;
                if (c->h3conn && stream_id >= 0 && wdatalen >= 0) {
                    (void)nghttp3_conn_add_write_offset(c->h3conn, stream_id, (size_t)wdatalen);
                }
                continue;
            }
            return KOVA_WEB_ERR_PROTOCOL;
        }

        more_pending = 0;
        if (c->h3conn && stream_id >= 0 && wdatalen >= 0) {
            (void)nghttp3_conn_add_write_offset(c->h3conn, stream_id, (size_t)wdatalen);
        }

        if (nwrite == 0) {
            break;
        }

        ssize_t s;
        if (c->is_server) {
            const struct sockaddr *dst = (ps.path.remote.addr && ps.path.remote.addrlen > 0)
                ? ps.path.remote.addr : (const struct sockaddr *)&c->remote_addr;
            socklen_t dstlen = (ps.path.remote.addr && ps.path.remote.addrlen > 0)
                ? ps.path.remote.addrlen : c->remote_addrlen;
            s = sendto(c->fd, pkt, (size_t)nwrite, 0, dst, dstlen);
        } else {
            s = send(c->fd, pkt, (size_t)nwrite, 0);
        }
        if (s < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        }
        if (s < 0) {
            return KOVA_WEB_ERR_IO;
        }
        sent_total = 1;
    }

    /* Finalize any coalesced packet if the loop exited after NGTCP2_ERR_WRITE_MORE */
    if (more_pending) {
        ngtcp2_ssize wdatalen = 0;
        ngtcp2_ssize nwrite = ngtcp2_conn_writev_stream(
            c->qconn, &ps.path, &pi, pkt, sizeof(pkt), &wdatalen,
            NGTCP2_WRITE_STREAM_FLAG_NONE, -1, NULL, 0, ts);
        if (nwrite < 0) {
            return KOVA_WEB_ERR_PROTOCOL;
        }
        if (nwrite > 0) {
            ssize_t s;
            if (c->is_server) {
                const struct sockaddr *dst = (ps.path.remote.addr && ps.path.remote.addrlen > 0)
                    ? ps.path.remote.addr : (const struct sockaddr *)&c->remote_addr;
                socklen_t dstlen = (ps.path.remote.addr && ps.path.remote.addrlen > 0)
                    ? ps.path.remote.addrlen : c->remote_addrlen;
                s = sendto(c->fd, pkt, (size_t)nwrite, 0, dst, dstlen);
            } else {
                s = send(c->fd, pkt, (size_t)nwrite, 0);
            }
            if (s < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                return KOVA_WEB_ERR_IO;
            }
            if (s > 0) {
                sent_total = 1;
            }
        }
    }
    if (sent_total) {
        ngtcp2_conn_update_pkt_tx_time(c->qconn, kova_now_ns());
    }
    return KOVA_WEB_OK;
}

static void h3_conn_free(h3_conn_t *c) {
    if (!c) return;
    if (c->h3conn) nghttp3_conn_del(c->h3conn);
    if (c->qconn) ngtcp2_conn_del(c->qconn);
    if (c->tls) gnutls_deinit(c->tls);
    if (c->own_creds) gnutls_certificate_free_credentials(c->own_creds);
    if (c->shared_creds) kova_shared_creds_release(c->shared_creds);
    if (c->owns_fd && c->fd >= 0) close(c->fd);
    while (c->streams) {
        h3_stream_ctx_t *st = c->streams;
        c->streams = st->next;
        kova_buf_free(&st->rx_headers);
        kova_buf_free(&st->rx_body);
        kova_buf_free(&st->tx_body);
        free(st);
    }
    free(c);
}

static void h3_free_msg_list(h3_msg_node_t *head) {
    while (head) {
        h3_msg_node_t *m = head;
        head = m->next;
        kova_buf_free(&m->headers);
        kova_buf_free(&m->body);
        free(m);
    }
}

static int h3_validate_and_fill_qparams(ngtcp2_transport_params *params, const kova_web_quic_config_t *qcfg) {
    ngtcp2_transport_params_default(params);
    if (qcfg) {
        if (qcfg->max_idle_timeout_ms > (NGTCP2_MAX_VARINT / NGTCP2_MILLISECONDS)) return KOVA_WEB_ERR_INVALID;
        if (qcfg->initial_max_data > NGTCP2_MAX_VARINT ||
            qcfg->initial_max_stream_data_bidi > NGTCP2_MAX_VARINT ||
            qcfg->initial_max_stream_data_uni > NGTCP2_MAX_VARINT ||
            qcfg->initial_max_streams_bidi > NGTCP2_MAX_VARINT ||
            qcfg->initial_max_streams_uni > NGTCP2_MAX_VARINT) {
            return KOVA_WEB_ERR_INVALID;
        }
    }
    params->max_idle_timeout = (qcfg && qcfg->max_idle_timeout_ms > 0)
        ? qcfg->max_idle_timeout_ms * NGTCP2_MILLISECONDS
        : 30000ULL * NGTCP2_MILLISECONDS;
    params->initial_max_data = (qcfg && qcfg->initial_max_data > 0)
        ? qcfg->initial_max_data : (4ULL * 1024ULL * 1024ULL);
    uint64_t bidi = (qcfg && qcfg->initial_max_stream_data_bidi > 0)
        ? qcfg->initial_max_stream_data_bidi : (1024ULL * 1024ULL);
    params->initial_max_stream_data_bidi_local = bidi;
    params->initial_max_stream_data_bidi_remote = bidi;
    params->initial_max_stream_data_uni = (qcfg && qcfg->initial_max_stream_data_uni > 0)
        ? qcfg->initial_max_stream_data_uni : (256ULL * 1024ULL);
    params->initial_max_streams_bidi = (qcfg && qcfg->initial_max_streams_bidi > 0)
        ? qcfg->initial_max_streams_bidi : 128ULL;
    params->initial_max_streams_uni = (qcfg && qcfg->initial_max_streams_uni >= 3)
        ? qcfg->initial_max_streams_uni : 16ULL;
    return KOVA_WEB_OK;
}

static int h3_client_pump(h3_client_t *cl, int64_t timeout_ms) {
    h3_conn_t *c = cl->conn;
    if (!c || c->closed) return KOVA_WEB_ERR_CLOSED;
    (void)h3_conn_flush(c);
    uint64_t now = kova_now_ns();
    int64_t wait_ms = timeout_ms;
    uint64_t exp = ngtcp2_conn_get_expiry(c->qconn);
    if (exp != UINT64_MAX) {
        int64_t diff_ms = exp <= now ? 0 : (int64_t)((exp - now) / 1000000ULL) + 1;
        if (wait_ms < 0 || diff_ms < wait_ms) wait_ms = diff_ms;
    }
    int pr = kova_poll_fd(c->fd, POLLIN, wait_ms);
    if (pr < 0) return KOVA_WEB_ERR_IO;
    if (pr > 0) {
        if (!cl->rx_scratch) {
            cl->rx_scratch = (uint8_t *)malloc(65536);
            if (!cl->rx_scratch) return KOVA_WEB_ERR_OUT_OF_MEMORY;
        }
        uint8_t *buf = cl->rx_scratch;
        for (int i = 0; i < 64; i++) {
            struct sockaddr_storage peer;
            socklen_t peerlen = sizeof(peer);
            ssize_t n = recvfrom(c->fd, buf, 65536, 0, (struct sockaddr *)&peer, &peerlen);
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            ngtcp2_path path = {
                .local = { .addr = (struct sockaddr *)&c->local_addr, .addrlen = c->local_addrlen },
                .remote = { .addr = (struct sockaddr *)&peer, .addrlen = peerlen },
            };
            ngtcp2_pkt_info pi;
            memset(&pi, 0, sizeof(pi));
            uint64_t pkt_ts = kova_now_ns();
            int rv = ngtcp2_conn_read_pkt(c->qconn, &path, &pi, buf, (size_t)n, pkt_ts);
            if (rv == NGTCP2_ERR_DRAINING || rv == NGTCP2_ERR_CLOSING) {
                c->closed = 1;
                break;
            }
            if (rv != 0) {
                c->closed = 1;
                return KOVA_WEB_ERR_PROTOCOL;
            }
        }
    }
    now = kova_now_ns();
    if (!c->closed && ngtcp2_conn_get_expiry(c->qconn) <= now) {
        if (ngtcp2_conn_handle_expiry(c->qconn, now) != 0) {
            c->closed = 1;
            return KOVA_WEB_ERR_TIMED_OUT;
        }
    }
    return h3_conn_flush(c);
}

void *kova_web_h3_client_connect(
    const char *host,
    uint16_t port,
    const char *server_name,
    const kova_web_h3_config_t *cfg,
    int32_t *out_err) {
    if (!host || port == 0) {
        kova_set_err(out_err, KOVA_WEB_ERR_INVALID);
        return NULL;
    }
    ngtcp2_transport_params params;
    if (h3_validate_and_fill_qparams(&params, cfg ? &cfg->quic : NULL) != KOVA_WEB_OK) {
        kova_set_err(out_err, KOVA_WEB_ERR_INVALID);
        return NULL;
    }
    kova_tls_global_ensure();

    struct sockaddr_storage remote;
    socklen_t remote_len = 0;
    if (kova_resolve_addr(host, port, SOCK_DGRAM, &remote, &remote_len) != 0) {
        kova_set_err(out_err, KOVA_WEB_ERR_IO);
        return NULL;
    }
    int fd = socket(remote.ss_family, SOCK_DGRAM, 0);
    if (fd < 0) {
        kova_set_err(out_err, KOVA_WEB_ERR_IO);
        return NULL;
    }
    if (kova_set_nonblocking(fd) != 0 ||
        connect(fd, (const struct sockaddr *)&remote, remote_len) != 0) {
        close(fd);
        kova_set_err(out_err, KOVA_WEB_ERR_IO);
        return NULL;
    }
    struct sockaddr_storage local;
    socklen_t local_len = sizeof(local);
    if (getsockname(fd, (struct sockaddr *)&local, &local_len) != 0) {
        close(fd);
        kova_set_err(out_err, KOVA_WEB_ERR_IO);
        return NULL;
    }

    h3_client_t *cl = (h3_client_t *)calloc(1, sizeof(h3_client_t));
    h3_conn_t *c = (h3_conn_t *)calloc(1, sizeof(h3_conn_t));
    if (!cl || !c) {
        free(cl);
        free(c);
        close(fd);
        kova_set_err(out_err, KOVA_WEB_ERR_OUT_OF_MEMORY);
        return NULL;
    }
    cl->conn = c;
    c->conn_id = 1;
    c->fd = fd;
    c->owns_fd = 1;
    c->local_addr = local;
    c->local_addrlen = local_len;
    c->remote_addr = remote;
    c->remote_addrlen = remote_len;
    c->ready_head_ptr = &cl->ready_head;
    c->ready_tail_ptr = &cl->ready_tail;
    c->qpack_max_dtable_capacity = (cfg && cfg->qpack_max_dtable_capacity > 0)
        ? cfg->qpack_max_dtable_capacity : 4096ULL;
    c->qpack_blocked_streams = (cfg && cfg->qpack_blocked_streams > 0)
        ? cfg->qpack_blocked_streams : 100ULL;
    c->max_field_section_size = (cfg && cfg->max_field_section_size > 0)
        ? cfg->max_field_section_size : 65536ULL;
    c->conn_ref.get_conn = h3_get_qconn;
    c->conn_ref.user_data = c;

    int cr = kova_tls_creds_client(cfg ? cfg->quic.ca_file : NULL,
                                   cfg ? cfg->quic.cert_file : NULL,
                                   cfg ? cfg->quic.key_file : NULL,
                                   cfg ? cfg->quic.insecure_skip_verify : 0, &c->own_creds);
    if (cr != KOVA_WEB_OK) {
        h3_conn_free(c);
        free(cl);
        kova_set_err(out_err, cr);
        return NULL;
    }
    if (gnutls_init(&c->tls, GNUTLS_CLIENT) != 0 ||
        ngtcp2_crypto_gnutls_configure_client_session(c->tls) != 0 ||
        gnutls_priority_set_direct(c->tls, H3_TLS_PRIORITY, NULL) != 0 ||
        gnutls_credentials_set(c->tls, GNUTLS_CRD_CERTIFICATE, c->own_creds) != 0) {
        h3_conn_free(c);
        free(cl);
        kova_set_err(out_err, KOVA_WEB_ERR_TLS);
        return NULL;
    }
    gnutls_session_set_ptr(c->tls, &c->conn_ref);
    static const uint8_t h3_alpn[] = "h3";
    gnutls_datum_t alpn_d = { (unsigned char *)h3_alpn, 2 };
    (void)gnutls_alpn_set_protocols(c->tls, &alpn_d, 1, GNUTLS_ALPN_MANDATORY);

    const char *verify_host = (server_name && server_name[0]) ? server_name
        : ((host && host[0]) ? host : "127.0.0.1");
    if (!kova_is_numeric_host(verify_host)) {
        (void)gnutls_server_name_set(c->tls, GNUTLS_NAME_DNS, verify_host, strlen(verify_host));
    }
    if (!cfg || !cfg->quic.insecure_skip_verify) {
        gnutls_session_set_verify_cert(c->tls, verify_host, 0);
    }

    ngtcp2_cid dcid, scid;
    dcid.datalen = NGTCP2_MIN_INITIAL_DCIDLEN;
    scid.datalen = H3_SCID_LEN;
    if (kova_random_bytes(dcid.data, dcid.datalen) != 0 ||
        kova_random_bytes(scid.data, scid.datalen) != 0) {
        h3_conn_free(c);
        free(cl);
        kova_set_err(out_err, KOVA_WEB_ERR_INTERNAL);
        return NULL;
    }
    c->orig_dcid = dcid;

    ngtcp2_path path = {
        .local = { .addr = (struct sockaddr *)&c->local_addr, .addrlen = c->local_addrlen },
        .remote = { .addr = (struct sockaddr *)&c->remote_addr, .addrlen = c->remote_addrlen },
    };
    ngtcp2_callbacks cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.client_initial = ngtcp2_crypto_client_initial_cb;
    cbs.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
    cbs.handshake_completed = h3_handshake_completed_cb;
    cbs.encrypt = ngtcp2_crypto_encrypt_cb;
    cbs.decrypt = ngtcp2_crypto_decrypt_cb;
    cbs.hp_mask = ngtcp2_crypto_hp_mask_cb;
    cbs.recv_retry = ngtcp2_crypto_recv_retry_cb;
    cbs.recv_stream_data = h3_recv_stream_data_cb;
    cbs.acked_stream_data_offset = h3_acked_stream_data_cb;
    cbs.stream_close = h3_stream_close_cb;
    cbs.stream_reset = h3_stream_reset_cb;
    cbs.extend_max_stream_data = h3_extend_max_stream_data_cb;
    cbs.rand = h3_rand_cb;
    cbs.get_new_connection_id2 = h3_get_new_cid_cb;
    cbs.update_key = ngtcp2_crypto_update_key_cb;
    cbs.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    cbs.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    cbs.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;
    cbs.version_negotiation = ngtcp2_crypto_version_negotiation_cb;

    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = kova_now_ns();

    if (ngtcp2_conn_client_new(&c->qconn, &dcid, &scid, &path, NGTCP2_PROTO_VER_V1,
                               &cbs, &settings, &params, NULL, c) != 0) {
        h3_conn_free(c);
        free(cl);
        kova_set_err(out_err, KOVA_WEB_ERR_HANDSHAKE);
        return NULL;
    }
    ngtcp2_conn_set_tls_native_handle(c->qconn, c->tls);

    int64_t tmo = (cfg && cfg->quic.handshake_timeout_ms > 0) ? cfg->quic.handshake_timeout_ms : 5000;
    int64_t deadline = kova_now_ms() + tmo;
    while (!c->established && !c->closed) {
        int64_t rem = deadline - kova_now_ms();
        if (rem <= 0) {
            h3_conn_free(c);
            free(cl);
            kova_set_err(out_err, KOVA_WEB_ERR_TIMED_OUT);
            return NULL;
        }
        int rc = h3_client_pump(cl, rem > 25 ? 25 : rem);
        if (rc != KOVA_WEB_OK && !c->established) {
            h3_conn_free(c);
            free(cl);
            kova_set_err(out_err, KOVA_WEB_ERR_HANDSHAKE);
            return NULL;
        }
    }
    if (!c->established || !c->h3conn) {
        h3_conn_free(c);
        free(cl);
        kova_set_err(out_err, KOVA_WEB_ERR_HANDSHAKE);
        return NULL;
    }
    (void)h3_conn_flush(c);
    kova_set_err(out_err, KOVA_WEB_OK);
    return cl;
}

void kova_web_h3_client_destroy(void *client) {
    if (!client) return;
    h3_client_t *cl = (h3_client_t *)client;
    h3_free_msg_list(cl->ready_head);
    h3_conn_free(cl->conn);
    free(cl->rx_scratch);
    free(cl);
}

static nghttp3_nv *h3_make_nva(const kova_hdr_list_t *list) {
    if (list->count == 0) return NULL;
    nghttp3_nv *nva = (nghttp3_nv *)calloc(list->count, sizeof(nghttp3_nv));
    if (!nva) return NULL;
    for (size_t i = 0; i < list->count; i++) {
        nva[i].name = (uint8_t *)list->items[i].name;
        nva[i].namelen = list->items[i].name_len;
        nva[i].value = (uint8_t *)list->items[i].value;
        nva[i].valuelen = list->items[i].value_len;
        nva[i].flags = NGHTTP3_NV_FLAG_NONE;
    }
    return nva;
}

int64_t kova_web_h3_client_submit_request(
    void *client,
    const uint8_t *hdr_block,
    size_t hdr_len,
    const uint8_t *body,
    size_t body_len,
    int32_t *out_err) {
    if (!client || (body_len > 0 && !body)) {
        kova_set_err(out_err, KOVA_WEB_ERR_INVALID);
        return -1;
    }
    h3_client_t *cl = (h3_client_t *)client;
    h3_conn_t *c = cl->conn;
    if (!c || c->closed || !c->h3conn) {
        kova_set_err(out_err, KOVA_WEB_ERR_CLOSED);
        return -1;
    }
    kova_hdr_list_t list;
    int pr = kova_hdr_block_parse(hdr_block, hdr_len, &list);
    if (pr != 0 || list.count == 0) {
        kova_hdr_list_free(&list);
        kova_set_err(out_err, pr != 0 ? pr : KOVA_WEB_ERR_INVALID);
        return -1;
    }
    int64_t sid = -1;
    int orv = ngtcp2_conn_open_bidi_stream(c->qconn, &sid, NULL);
    if (orv != 0) {
        kova_hdr_list_free(&list);
        kova_set_err(out_err, orv == NGTCP2_ERR_STREAM_ID_BLOCKED ? KOVA_WEB_ERR_STREAM_LIMIT : KOVA_WEB_ERR_PROTOCOL);
        return -1;
    }
    nghttp3_nv *nva = h3_make_nva(&list);
    if (!nva) {
        (void)ngtcp2_conn_shutdown_stream(c->qconn, 0, sid, NGHTTP3_H3_INTERNAL_ERROR);
        kova_hdr_list_free(&list);
        kova_set_err(out_err, KOVA_WEB_ERR_OUT_OF_MEMORY);
        return -1;
    }
    h3_stream_ctx_t *st = h3_find_stream(c, sid, 1);
    if (!st) {
        (void)ngtcp2_conn_shutdown_stream(c->qconn, 0, sid, NGHTTP3_H3_INTERNAL_ERROR);
        free(nva);
        kova_hdr_list_free(&list);
        kova_set_err(out_err, KOVA_WEB_ERR_OUT_OF_MEMORY);
        return -1;
    }
    nghttp3_data_reader dr;
    dr.read_data = h3_read_data_cb;
    if (body_len > 0) {
        if (kova_buf_append(&st->tx_body, body, body_len) != 0) {
            (void)ngtcp2_conn_shutdown_stream(c->qconn, 0, sid, NGHTTP3_H3_INTERNAL_ERROR);
            h3_remove_stream(c, sid);
            free(nva);
            kova_hdr_list_free(&list);
            kova_set_err(out_err, KOVA_WEB_ERR_OUT_OF_MEMORY);
            return -1;
        }
    }
    int rv = nghttp3_conn_submit_request(
        c->h3conn, sid, nva, list.count, body_len > 0 ? &dr : NULL, st);
    free(nva);
    kova_hdr_list_free(&list);
    if (rv != 0) {
        (void)ngtcp2_conn_shutdown_stream(c->qconn, 0, sid, NGHTTP3_H3_INTERNAL_ERROR);
        h3_remove_stream(c, sid);
        kova_set_err(out_err, KOVA_WEB_ERR_QPACK);
        return -1;
    }
    st->tx_submitted = 1;
    int frc = h3_conn_flush(c);
    if (frc != KOVA_WEB_OK) {
        kova_set_err(out_err, frc);
        return -1;
    }
    kova_set_err(out_err, KOVA_WEB_OK);
    return sid;
}

static int32_t h3_deliver_msg(
    h3_msg_node_t **head_ptr,
    h3_msg_node_t **tail_ptr,
    int64_t target_stream_id,
    uint64_t *out_conn_id,
    int64_t *out_stream_id,
    uint8_t *hdr_out,
    size_t hdr_cap,
    size_t *hdr_len,
    uint8_t *body_out,
    size_t body_cap,
    size_t *body_len) {
    h3_msg_node_t **pp = head_ptr;
    while (*pp) {
        h3_msg_node_t *m = *pp;
        if (target_stream_id < 0 || m->stream_id == target_stream_id) {
            if (out_conn_id) *out_conn_id = m->conn_id;
            if (out_stream_id) *out_stream_id = m->stream_id;
            *hdr_len = m->headers.len;
            *body_len = m->body.len;
            if (m->headers.len > hdr_cap || m->body.len > body_cap) {
                return KOVA_WEB_ERR_BUFFER_TOO_SMALL;
            }
            if ((m->headers.len > 0 && !hdr_out) || (m->body.len > 0 && !body_out)) {
                return KOVA_WEB_ERR_INVALID;
            }
            if (m->headers.len > 0) {
                memcpy(hdr_out, m->headers.data, m->headers.len);
            }
            if (m->body.len > 0) {
                memcpy(body_out, m->body.data, m->body.len);
            }
            *pp = m->next;
            if (*tail_ptr == m) {
                *tail_ptr = NULL;
                for (h3_msg_node_t *t = *head_ptr; t; t = t->next) {
                    *tail_ptr = t;
                }
            }
            kova_buf_free(&m->headers);
            kova_buf_free(&m->body);
            free(m);
            return KOVA_WEB_OK;
        }
        pp = &(*pp)->next;
    }
    return KOVA_WEB_ERR_WOULD_BLOCK;
}

int32_t kova_web_h3_client_poll_response(
    void *client,
    int64_t target_stream_id,
    int64_t timeout_ms,
    int64_t *out_stream_id,
    uint8_t *hdr_out,
    size_t hdr_cap,
    size_t *hdr_len,
    uint8_t *body_out,
    size_t body_cap,
    size_t *body_len) {
    if (!client || !out_stream_id || !hdr_len || !body_len) return KOVA_WEB_ERR_INVALID;
    h3_client_t *cl = (h3_client_t *)client;
    int64_t deadline = timeout_ms > 0 ? (kova_now_ms() + timeout_ms) : 0;
    int pumped_once = 0;

    for (;;) {
        int32_t dr = h3_deliver_msg(&cl->ready_head, &cl->ready_tail, target_stream_id,
                                    NULL, out_stream_id, hdr_out, hdr_cap, hdr_len,
                                    body_out, body_cap, body_len);
        if (dr != KOVA_WEB_ERR_WOULD_BLOCK) return dr;
        if (cl->conn->closed) return KOVA_WEB_ERR_CLOSED;
        if (timeout_ms == 0) {
            if (pumped_once) return KOVA_WEB_ERR_WOULD_BLOCK;
            pumped_once = 1;
            (void)h3_client_pump(cl, 0);
            continue;
        }
        int64_t rem = timeout_ms;
        if (timeout_ms > 0) {
            rem = deadline - kova_now_ms();
            if (rem <= 0) return KOVA_WEB_ERR_TIMED_OUT;
        }
        int pr = h3_client_pump(cl, (rem < 0 || rem > 25) ? 25 : rem);
        if (pr != KOVA_WEB_OK && !cl->ready_head) return pr;
    }
}

int32_t kova_web_h3_client_cancel_stream(void *client, int64_t stream_id, uint64_t app_err) {
    if (!client || stream_id < 0) return KOVA_WEB_ERR_INVALID;
    h3_client_t *cl = (h3_client_t *)client;
    if (!cl->conn || cl->conn->closed) return KOVA_WEB_ERR_CLOSED;
    (void)ngtcp2_conn_shutdown_stream(cl->conn->qconn, 0, stream_id, app_err);
    if (cl->conn->h3conn) {
        (void)nghttp3_conn_close_stream(cl->conn->h3conn, stream_id, app_err);
    }
    return h3_conn_flush(cl->conn);
}

int32_t kova_web_h3_client_shutdown(void *client) {
    if (!client) return KOVA_WEB_ERR_INVALID;
    h3_client_t *cl = (h3_client_t *)client;
    if (!cl->conn || cl->conn->closed) return KOVA_WEB_OK;
    if (cl->conn->h3conn) {
        (void)nghttp3_conn_submit_shutdown_notice(cl->conn->h3conn);
        (void)h3_conn_flush(cl->conn);
    }
    uint8_t pkt[H3_MAX_UDP_PKT];
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_pkt_info pi;
    ngtcp2_ccerr ccerr;
    ngtcp2_ccerr_set_application_error(&ccerr, 0, NULL, 0);
    ngtcp2_ssize n = ngtcp2_conn_write_connection_close(
        cl->conn->qconn, &ps.path, &pi, pkt, sizeof(pkt), &ccerr, kova_now_ns());
    if (n > 0) {
        (void)send(cl->conn->fd, pkt, (size_t)n, 0);
    }
    cl->conn->closed = 1;
    return KOVA_WEB_OK;
}

/* --- HTTP/3 Server --- */

static int h3_cid_matches(h3_conn_t *c, const uint8_t *dcid, size_t dcidlen) {
    if (c->orig_dcid.datalen == dcidlen && memcmp(c->orig_dcid.data, dcid, dcidlen) == 0) {
        return 1;
    }
    size_t n = ngtcp2_conn_get_scid(c->qconn, NULL);
    if (n == 0) return 0;
    ngtcp2_cid stack_scids[8];
    ngtcp2_cid *scids = stack_scids;
    if (n > 8) {
        scids = (ngtcp2_cid *)malloc(n * sizeof(ngtcp2_cid));
        if (!scids) return 0;
    }
    (void)ngtcp2_conn_get_scid(c->qconn, scids);
    int matched = 0;
    for (size_t i = 0; i < n; i++) {
        if (scids[i].datalen == dcidlen && memcmp(scids[i].data, dcid, dcidlen) == 0) {
            matched = 1;
            break;
        }
    }
    if (scids != stack_scids) free(scids);
    return matched;
}

static int h3_ready_queue_has_conn(h3_server_t *srv, uint64_t conn_id) {
    for (h3_msg_node_t *m = srv->ready_head; m; m = m->next) {
        if (m->conn_id == conn_id) return 1;
    }
    return 0;
}

static void h3_server_reap_closed(h3_server_t *srv) {
    h3_conn_t **pp = &srv->conns;
    while (*pp) {
        h3_conn_t *c = *pp;
        if (c->closed && !h3_ready_queue_has_conn(srv, c->conn_id)) {
            *pp = c->next;
            if (srv->active_conns > 0) srv->active_conns--;
            h3_conn_free(c);
            continue;
        }
        pp = &(*pp)->next;
    }
}

static h3_conn_t *h3_server_create_conn(
    h3_server_t *srv,
    const ngtcp2_pkt_hd *hd,
    const struct sockaddr_storage *remote,
    socklen_t remote_len) {
    if (!srv->server_creds || srv->active_conns >= H3_MAX_SERVER_CONNS) {
        return NULL;
    }
    h3_conn_t *c = (h3_conn_t *)calloc(1, sizeof(h3_conn_t));
    if (!c) return NULL;
    c->conn_id = ++srv->next_conn_id;
    c->is_server = 1;
    c->fd = srv->fd;
    c->owns_fd = 0;
    c->local_addr = srv->local_addr;
    c->local_addrlen = srv->local_addrlen;
    c->remote_addr = *remote;
    c->remote_addrlen = remote_len;
    c->orig_dcid = hd->dcid;
    c->ready_head_ptr = &srv->ready_head;
    c->ready_tail_ptr = &srv->ready_tail;
    c->qpack_max_dtable_capacity = srv->cfg.qpack_max_dtable_capacity > 0
        ? srv->cfg.qpack_max_dtable_capacity : 4096ULL;
    c->qpack_blocked_streams = srv->cfg.qpack_blocked_streams > 0
        ? srv->cfg.qpack_blocked_streams : 100ULL;
    c->max_field_section_size = srv->cfg.max_field_section_size > 0
        ? srv->cfg.max_field_section_size : 65536ULL;
    c->conn_ref.get_conn = h3_get_qconn;
    c->conn_ref.user_data = c;

    kova_shared_creds_retain(srv->server_creds);
    c->shared_creds = srv->server_creds;

    if (gnutls_init(&c->tls, GNUTLS_SERVER | GNUTLS_NO_AUTO_SEND_TICKET) != 0 ||
        gnutls_priority_set_direct(c->tls, H3_TLS_PRIORITY, NULL) != 0 ||
        ngtcp2_crypto_gnutls_configure_server_session(c->tls) != 0 ||
        gnutls_credentials_set(c->tls, GNUTLS_CRD_CERTIFICATE, c->shared_creds->creds) != 0) {
        h3_conn_free(c);
        return NULL;
    }
    if (c->shared_creds->require_client_cert) {
        gnutls_certificate_server_set_request(c->tls, GNUTLS_CERT_REQUIRE);
        gnutls_session_set_verify_cert(c->tls, NULL, 0);
    }
    gnutls_session_set_ptr(c->tls, &c->conn_ref);
    static const uint8_t h3_alpn[] = "h3";
    gnutls_datum_t alpn_d = { (unsigned char *)h3_alpn, 2 };
    (void)gnutls_alpn_set_protocols(c->tls, &alpn_d, 1,
                                    GNUTLS_ALPN_MANDATORY | GNUTLS_ALPN_SERVER_PRECEDENCE);

    ngtcp2_cid scid;
    scid.datalen = H3_SCID_LEN;
    if (kova_random_bytes(scid.data, scid.datalen) != 0) {
        h3_conn_free(c);
        return NULL;
    }

    ngtcp2_path path = {
        .local = { .addr = (struct sockaddr *)&c->local_addr, .addrlen = c->local_addrlen },
        .remote = { .addr = (struct sockaddr *)&c->remote_addr, .addrlen = c->remote_addrlen },
    };
    ngtcp2_callbacks cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.recv_client_initial = ngtcp2_crypto_recv_client_initial_cb;
    cbs.recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb;
    cbs.handshake_completed = h3_handshake_completed_cb;
    cbs.encrypt = ngtcp2_crypto_encrypt_cb;
    cbs.decrypt = ngtcp2_crypto_decrypt_cb;
    cbs.hp_mask = ngtcp2_crypto_hp_mask_cb;
    cbs.recv_stream_data = h3_recv_stream_data_cb;
    cbs.acked_stream_data_offset = h3_acked_stream_data_cb;
    cbs.stream_close = h3_stream_close_cb;
    cbs.stream_reset = h3_stream_reset_cb;
    cbs.extend_max_stream_data = h3_extend_max_stream_data_cb;
    cbs.rand = h3_rand_cb;
    cbs.get_new_connection_id2 = h3_get_new_cid_cb;
    cbs.update_key = ngtcp2_crypto_update_key_cb;
    cbs.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    cbs.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    cbs.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;
    cbs.version_negotiation = ngtcp2_crypto_version_negotiation_cb;

    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = kova_now_ns();
    ngtcp2_transport_params params;
    if (h3_validate_and_fill_qparams(&params, &srv->cfg.quic) != KOVA_WEB_OK) {
        h3_conn_free(c);
        return NULL;
    }
    params.original_dcid = hd->dcid;
    params.original_dcid_present = 1;
    (void)kova_random_bytes(params.stateless_reset_token, sizeof(params.stateless_reset_token));
    params.stateless_reset_token_present = 1;

    if (ngtcp2_conn_server_new(&c->qconn, &hd->scid, &scid, &path, hd->version,
                               &cbs, &settings, &params, NULL, c) != 0) {
        h3_conn_free(c);
        return NULL;
    }
    ngtcp2_conn_set_tls_native_handle(c->qconn, c->tls);
    c->next = srv->conns;
    srv->conns = c;
    srv->active_conns++;
    return c;
}

static int h3_server_pump(h3_server_t *srv, int64_t timeout_ms) {
    uint64_t now = kova_now_ns();
    int64_t wait_ms = timeout_ms;
    for (h3_conn_t *c = srv->conns; c; c = c->next) {
        if (!c->closed) {
            (void)h3_conn_flush(c);
            uint64_t exp = ngtcp2_conn_get_expiry(c->qconn);
            if (exp != UINT64_MAX) {
                int64_t diff_ms = exp <= now ? 0 : (int64_t)((exp - now) / 1000000ULL) + 1;
                if (wait_ms < 0 || diff_ms < wait_ms) wait_ms = diff_ms;
            }
        }
    }

    int pr = kova_poll_fd(srv->fd, POLLIN, wait_ms);
    if (pr < 0) return KOVA_WEB_ERR_IO;

    if (pr > 0) {
        if (!srv->rx_scratch) {
            srv->rx_scratch = (uint8_t *)malloc(65536);
            if (!srv->rx_scratch) return KOVA_WEB_ERR_OUT_OF_MEMORY;
        }
        uint8_t *buf = srv->rx_scratch;
        for (int iter = 0; iter < 64; iter++) {
            struct sockaddr_storage peer;
            socklen_t peerlen = sizeof(peer);
            ssize_t n = recvfrom(srv->fd, buf, 65536, 0, (struct sockaddr *)&peer, &peerlen);
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;

            ngtcp2_version_cid vc;
            if (ngtcp2_pkt_decode_version_cid(&vc, buf, (size_t)n, H3_SCID_LEN) != 0) {
                continue;
            }
            h3_conn_t *target = NULL;
            for (h3_conn_t *c = srv->conns; c; c = c->next) {
                if (!c->closed && h3_cid_matches(c, vc.dcid, vc.dcidlen)) {
                    target = c;
                    break;
                }
            }
            if (!target) {
                ngtcp2_pkt_hd hd;
                if (ngtcp2_accept(&hd, buf, (size_t)n) == 0) {
                    target = h3_server_create_conn(srv, &hd, &peer, peerlen);
                }
            }
            if (target && !target->closed) {
                ngtcp2_path path = {
                    .local = { .addr = (struct sockaddr *)&target->local_addr, .addrlen = target->local_addrlen },
                    .remote = { .addr = (struct sockaddr *)&peer, .addrlen = peerlen },
                };
                ngtcp2_pkt_info pi;
                memset(&pi, 0, sizeof(pi));
                uint64_t pkt_ts = kova_now_ns();
                int rv = ngtcp2_conn_read_pkt(target->qconn, &path, &pi, buf, (size_t)n, pkt_ts);
                if (rv != 0) {
                    target->closed = 1;
                } else {
                    target->remote_addr = peer;
                    target->remote_addrlen = peerlen;
                }
                (void)h3_conn_flush(target);
            }
        }
    }

    now = kova_now_ns();
    for (h3_conn_t *c = srv->conns; c; c = c->next) {
        if (!c->closed) {
            if (ngtcp2_conn_get_expiry(c->qconn) <= now) {
                if (ngtcp2_conn_handle_expiry(c->qconn, now) != 0) {
                    c->closed = 1;
                }
            }
            (void)h3_conn_flush(c);
        }
    }
    h3_server_reap_closed(srv);
    return KOVA_WEB_OK;
}

void *kova_web_h3_server_bind(
    const char *host,
    uint16_t port,
    const kova_web_h3_config_t *cfg,
    int32_t *out_err) {
    if (!cfg || !cfg->quic.cert_file || !cfg->quic.cert_file[0] ||
        !cfg->quic.key_file || !cfg->quic.key_file[0]) {
        kova_set_err(out_err, KOVA_WEB_ERR_INVALID);
        return NULL;
    }
    ngtcp2_transport_params check_params;
    if (h3_validate_and_fill_qparams(&check_params, &cfg->quic) != KOVA_WEB_OK) {
        kova_set_err(out_err, KOVA_WEB_ERR_INVALID);
        return NULL;
    }
    kova_tls_global_ensure();

    kova_shared_creds_t *server_creds = NULL;
    int cr = kova_shared_creds_new_server(
        cfg->quic.cert_file, cfg->quic.key_file, cfg->quic.ca_file, &server_creds);
    if (cr != KOVA_WEB_OK) {
        kova_set_err(out_err, cr);
        return NULL;
    }

    struct sockaddr_storage laddr;
    socklen_t laddrlen = 0;
    uint16_t bound_port = 0;
    int fd = kova_udp_bind(host, port, &laddr, &laddrlen, &bound_port, out_err);
    if (fd < 0) {
        kova_shared_creds_release(server_creds);
        return NULL;
    }

    h3_server_t *srv = (h3_server_t *)calloc(1, sizeof(h3_server_t));
    if (!srv) {
        close(fd);
        kova_shared_creds_release(server_creds);
        kova_set_err(out_err, KOVA_WEB_ERR_OUT_OF_MEMORY);
        return NULL;
    }
    srv->fd = fd;
    srv->port = bound_port;
    srv->local_addr = laddr;
    srv->local_addrlen = laddrlen;
    srv->cfg = *cfg;
    srv->server_creds = server_creds;

    int oom1 = 0, oom2 = 0, oom3 = 0;
    srv->cert_file = kova_dup_opt_str(cfg->quic.cert_file, &oom1);
    srv->key_file = kova_dup_opt_str(cfg->quic.key_file, &oom2);
    srv->ca_file = kova_dup_opt_str(cfg->quic.ca_file, &oom3);
    if (oom1 || oom2 || oom3) {
        kova_web_h3_server_destroy(srv);
        kova_set_err(out_err, KOVA_WEB_ERR_OUT_OF_MEMORY);
        return NULL;
    }
    srv->cfg.quic.cert_file = srv->cert_file;
    srv->cfg.quic.key_file = srv->key_file;
    srv->cfg.quic.ca_file = srv->ca_file;
    kova_set_err(out_err, KOVA_WEB_OK);
    return srv;
}

uint16_t kova_web_h3_server_local_port(void *server) {
    if (!server) return 0;
    return ((h3_server_t *)server)->port;
}

void kova_web_h3_server_destroy(void *server) {
    if (!server) return;
    h3_server_t *srv = (h3_server_t *)server;
    h3_free_msg_list(srv->ready_head);
    while (srv->conns) {
        h3_conn_t *c = srv->conns;
        srv->conns = c->next;
        h3_conn_free(c);
    }
    if (srv->fd >= 0) close(srv->fd);
    kova_shared_creds_release(srv->server_creds);
    free(srv->cert_file);
    free(srv->key_file);
    free(srv->ca_file);
    free(srv->rx_scratch);
    free(srv);
}

int32_t kova_web_h3_server_poll_request(
    void *server,
    int64_t timeout_ms,
    uint64_t *out_conn_id,
    int64_t *out_stream_id,
    uint8_t *hdr_out,
    size_t hdr_cap,
    size_t *hdr_len,
    uint8_t *body_out,
    size_t body_cap,
    size_t *body_len) {
    if (!server || !out_conn_id || !out_stream_id || !hdr_len || !body_len) {
        return KOVA_WEB_ERR_INVALID;
    }
    h3_server_t *srv = (h3_server_t *)server;
    int64_t deadline = timeout_ms > 0 ? (kova_now_ms() + timeout_ms) : 0;

    for (;;) {
        int32_t dr = h3_deliver_msg(&srv->ready_head, &srv->ready_tail, -1,
                                    out_conn_id, out_stream_id, hdr_out, hdr_cap, hdr_len,
                                    body_out, body_cap, body_len);
        if (dr != KOVA_WEB_ERR_WOULD_BLOCK) return dr;
        if (timeout_ms == 0) {
            (void)h3_server_pump(srv, 0);
            return h3_deliver_msg(&srv->ready_head, &srv->ready_tail, -1,
                                  out_conn_id, out_stream_id, hdr_out, hdr_cap, hdr_len,
                                  body_out, body_cap, body_len);
        }
        int64_t rem = timeout_ms;
        if (timeout_ms > 0) {
            rem = deadline - kova_now_ms();
            if (rem <= 0) return KOVA_WEB_ERR_TIMED_OUT;
        }
        (void)h3_server_pump(srv, (rem < 0 || rem > 25) ? 25 : rem);
    }
}

int32_t kova_web_h3_server_send_response(
    void *server,
    uint64_t conn_id,
    int64_t stream_id,
    const uint8_t *hdr_block,
    size_t hdr_len,
    const uint8_t *body,
    size_t body_len) {
    if (!server || conn_id == 0 || stream_id < 0 || (body_len > 0 && !body)) {
        return KOVA_WEB_ERR_INVALID;
    }
    h3_server_t *srv = (h3_server_t *)server;
    h3_conn_t *c = srv->conns;
    while (c && c->conn_id != conn_id) c = c->next;
    if (!c || c->closed || !c->h3conn) return KOVA_WEB_ERR_CLOSED;

    kova_hdr_list_t list;
    int pr = kova_hdr_block_parse(hdr_block, hdr_len, &list);
    if (pr != 0 || list.count == 0) {
        kova_hdr_list_free(&list);
        return pr != 0 ? pr : KOVA_WEB_ERR_INVALID;
    }
    nghttp3_nv *nva = h3_make_nva(&list);
    if (!nva) {
        kova_hdr_list_free(&list);
        return KOVA_WEB_ERR_OUT_OF_MEMORY;
    }
    h3_stream_ctx_t *st = h3_find_stream(c, stream_id, 1);
    if (!st) {
        free(nva);
        kova_hdr_list_free(&list);
        return KOVA_WEB_ERR_OUT_OF_MEMORY;
    }
    if (st->tx_submitted) {
        free(nva);
        kova_hdr_list_free(&list);
        return KOVA_WEB_ERR_INVALID;
    }
    kova_buf_clear(&st->tx_body);
    st->tx_off = 0;
    if (body_len > 0 && kova_buf_append(&st->tx_body, body, body_len) != 0) {
        free(nva);
        kova_hdr_list_free(&list);
        return KOVA_WEB_ERR_OUT_OF_MEMORY;
    }
    nghttp3_data_reader dr;
    dr.read_data = h3_read_data_cb;
    int rv = nghttp3_conn_submit_response(
        c->h3conn, stream_id, nva, list.count, body_len > 0 ? &dr : NULL);
    free(nva);
    kova_hdr_list_free(&list);
    if (rv != 0) {
        return KOVA_WEB_ERR_QPACK;
    }
    st->tx_submitted = 1;
    return h3_conn_flush(c);
}

int32_t kova_web_h3_server_drive(void *server, int64_t timeout_ms) {
    if (!server) return KOVA_WEB_ERR_INVALID;
    return h3_server_pump((h3_server_t *)server, timeout_ms);
}

int32_t kova_web_h3_server_goaway(void *server, uint64_t conn_id) {
    if (!server) return KOVA_WEB_ERR_INVALID;
    h3_server_t *srv = (h3_server_t *)server;
    for (h3_conn_t *c = srv->conns; c; c = c->next) {
        if ((conn_id == 0 || c->conn_id == conn_id) && !c->closed && c->h3conn) {
            (void)nghttp3_conn_submit_shutdown_notice(c->h3conn);
            (void)h3_conn_flush(c);
        }
    }
    return KOVA_WEB_OK;
}
