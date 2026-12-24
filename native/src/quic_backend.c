#include "transport_common.h"

#include <errno.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_gnutls.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static const char QUIC_TLS_PRIORITY[] =
    "NORMAL:-VERS-ALL:+VERS-TLS1.3:-CIPHER-ALL:+AES-128-GCM:+AES-256-GCM:"
    "+CHACHA20-POLY1305:+AES-128-CCM:-GROUP-ALL:+GROUP-SECP256R1:+GROUP-X25519:"
    "+GROUP-SECP384R1:+GROUP-SECP521R1:%DISABLE_TLS13_COMPAT_MODE";

#define QUIC_SCID_LEN 8
#define QUIC_MAX_UDP_PKT 1452
#define QUIC_MAX_SERVER_CONNS 1024

typedef struct quic_tx_chunk {
    uint64_t start_off;
    size_t len;
    uint8_t *bytes;
    struct quic_tx_chunk *next;
} quic_tx_chunk_t;

typedef struct quic_rx_stream {
    int64_t stream_id;
    kova_buf_t data;
    int fin;
    int reset;
    uint64_t err_code;
    struct quic_rx_stream *next;
} quic_rx_stream_t;

typedef struct quic_tx_stream {
    int64_t stream_id;
    quic_tx_chunk_t *head;
    quic_tx_chunk_t *tail;
    uint64_t total_len;
    uint64_t sent_off;
    uint64_t acked_off;
    int fin;
    int fin_sent;
    int closed;
    struct quic_tx_stream *next;
} quic_tx_stream_t;

typedef struct quic_dgram_node {
    kova_buf_t payload;
    struct quic_dgram_node *next;
} quic_dgram_node_t;

typedef struct quic_hub quic_hub_t;
typedef struct quic_conn quic_conn_t;

struct quic_conn {
    ngtcp2_crypto_conn_ref conn_ref;
    ngtcp2_conn *conn;
    gnutls_session_t tls;
    gnutls_certificate_credentials_t own_creds;
    kova_shared_creds_t *shared_creds;
    quic_hub_t *hub;
    int own_fd;
    struct sockaddr_storage local_addr;
    socklen_t local_addrlen;
    struct sockaddr_storage remote_addr;
    socklen_t remote_addrlen;
    ngtcp2_cid orig_dcid;
    int is_server;
    int established;
    int closed;
    int accepted;
    uint64_t dgram_id_seq;
    char alpn[64];
    quic_rx_stream_t *rx_streams;
    quic_tx_stream_t *tx_streams;
    quic_dgram_node_t *dgram_head;
    quic_dgram_node_t *dgram_tail;
    uint8_t *rx_scratch;
    quic_conn_t *hub_next;
    quic_conn_t *accept_next;
};

struct quic_hub {
    pthread_mutex_t mu;
    int refcount;
    int fd;
    uint16_t port;
    int is_server;
    size_t active_conns;
    struct sockaddr_storage local_addr;
    socklen_t local_addrlen;
    kova_web_quic_config_t cfg;
    kova_shared_creds_t *server_creds;
    char *alpn;
    char *cert_file;
    char *key_file;
    char *ca_file;
    uint8_t *rx_scratch;
    quic_conn_t *conns;
    quic_conn_t *accept_head;
    quic_conn_t *accept_tail;
};

typedef struct quic_endpoint {
    quic_hub_t *hub;
} quic_endpoint_t;

static void quic_hub_release(quic_hub_t *h) {
    if (!h) return;
    pthread_mutex_lock(&h->mu);
    int left = --h->refcount;
    pthread_mutex_unlock(&h->mu);
    if (left == 0) {
        if (h->fd >= 0) close(h->fd);
        kova_shared_creds_release(h->server_creds);
        free(h->alpn);
        free(h->cert_file);
        free(h->key_file);
        free(h->ca_file);
        free(h->rx_scratch);
        pthread_mutex_destroy(&h->mu);
        free(h);
    }
}

static void q_tx_stream_free(quic_tx_stream_t *st) {
    if (!st) return;
    quic_tx_chunk_t *ch = st->head;
    while (ch) {
        quic_tx_chunk_t *next = ch->next;
        free(ch->bytes);
        free(ch);
        ch = next;
    }
    free(st);
}

static ngtcp2_conn *q_get_conn(ngtcp2_crypto_conn_ref *conn_ref) {
    quic_conn_t *c = (quic_conn_t *)conn_ref->user_data;
    return c->conn;
}

static void q_rand_cb(uint8_t *dest, size_t destlen, const ngtcp2_rand_ctx *rand_ctx) {
    (void)rand_ctx;
    (void)kova_random_bytes(dest, destlen);
}

static int q_get_new_cid_cb(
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

static quic_rx_stream_t *q_find_rx(quic_conn_t *c, int64_t sid, int create) {
    quic_rx_stream_t *cur = c->rx_streams;
    while (cur) {
        if (cur->stream_id == sid) return cur;
        cur = cur->next;
    }
    if (!create) return NULL;
    quic_rx_stream_t *st = (quic_rx_stream_t *)calloc(1, sizeof(quic_rx_stream_t));
    if (!st) return NULL;
    st->stream_id = sid;
    kova_buf_init(&st->data);
    st->next = c->rx_streams;
    c->rx_streams = st;
    return st;
}

static void q_remove_rx(quic_conn_t *c, int64_t sid) {
    quic_rx_stream_t **pp = &c->rx_streams;
    while (*pp) {
        if ((*pp)->stream_id == sid) {
            quic_rx_stream_t *dead = *pp;
            *pp = dead->next;
            kova_buf_free(&dead->data);
            free(dead);
            return;
        }
        pp = &(*pp)->next;
    }
}

static quic_tx_stream_t *q_find_tx(quic_conn_t *c, int64_t sid, int create) {
    quic_tx_stream_t *cur = c->tx_streams;
    while (cur) {
        if (cur->stream_id == sid) return cur;
        cur = cur->next;
    }
    if (!create) return NULL;
    quic_tx_stream_t *st = (quic_tx_stream_t *)calloc(1, sizeof(quic_tx_stream_t));
    if (!st) return NULL;
    st->stream_id = sid;
    st->next = c->tx_streams;
    c->tx_streams = st;
    return st;
}

static void q_remove_tx(quic_conn_t *c, int64_t sid) {
    quic_tx_stream_t **pp = &c->tx_streams;
    while (*pp) {
        if ((*pp)->stream_id == sid) {
            quic_tx_stream_t *dead = *pp;
            *pp = dead->next;
            q_tx_stream_free(dead);
            return;
        }
        pp = &(*pp)->next;
    }
}

static int q_handshake_completed_cb(ngtcp2_conn *conn, void *user_data) {
    (void)conn;
    quic_conn_t *c = (quic_conn_t *)user_data;
    c->established = 1;
    gnutls_datum_t sel = { NULL, 0 };
    if (gnutls_alpn_get_selected_protocol(c->tls, &sel) == 0 && sel.data && sel.size > 0) {
        size_t n = sel.size < sizeof(c->alpn) - 1 ? sel.size : sizeof(c->alpn) - 1;
        memcpy(c->alpn, sel.data, n);
        c->alpn[n] = '\0';
    }
    return 0;
}

static int q_recv_stream_data_cb(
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
    quic_conn_t *c = (quic_conn_t *)user_data;
    quic_rx_stream_t *st = q_find_rx(c, stream_id, 1);
    if (!st) return NGTCP2_ERR_CALLBACK_FAILURE;
    if (datalen > 0) {
        if (kova_buf_append(&st->data, data, datalen) != 0) {
            return NGTCP2_ERR_CALLBACK_FAILURE;
        }
        (void)ngtcp2_conn_extend_max_stream_offset(conn, stream_id, datalen);
        ngtcp2_conn_extend_max_offset(conn, datalen);
    }
    if (flags & NGTCP2_STREAM_DATA_FLAG_FIN) {
        st->fin = 1;
    }
    return 0;
}

static int q_acked_stream_data_cb(
    ngtcp2_conn *conn,
    int64_t stream_id,
    uint64_t offset,
    uint64_t datalen,
    void *user_data,
    void *stream_user_data) {
    (void)conn;
    (void)stream_user_data;
    quic_conn_t *c = (quic_conn_t *)user_data;
    quic_tx_stream_t *st = q_find_tx(c, stream_id, 0);
    if (!st) return 0;
    uint64_t end_off = offset + datalen;
    if (end_off > st->acked_off) {
        st->acked_off = end_off;
    }
    /* Safely free immutable chunks whose entire byte range has been acknowledged */
    while (st->head && (st->head->start_off + (uint64_t)st->head->len) <= st->acked_off) {
        quic_tx_chunk_t *dead = st->head;
        st->head = dead->next;
        if (!st->head) st->tail = NULL;
        free(dead->bytes);
        free(dead);
    }
    if (st->closed && !st->head) {
        q_remove_tx(c, stream_id);
    }
    return 0;
}

static int q_stream_close_cb(
    ngtcp2_conn *conn,
    uint32_t flags,
    int64_t stream_id,
    uint64_t app_error_code,
    void *user_data,
    void *stream_user_data) {
    (void)conn;
    (void)flags;
    (void)app_error_code;
    (void)stream_user_data;
    quic_conn_t *c = (quic_conn_t *)user_data;
    quic_tx_stream_t *tx = q_find_tx(c, stream_id, 0);
    if (tx) {
        tx->closed = 1;
        if (!tx->head) {
            q_remove_tx(c, stream_id);
        }
    }
    return 0;
}

static int q_stream_reset_cb(
    ngtcp2_conn *conn,
    int64_t stream_id,
    uint64_t final_size,
    uint64_t app_error_code,
    void *user_data,
    void *stream_user_data) {
    (void)conn;
    (void)final_size;
    (void)stream_user_data;
    quic_conn_t *c = (quic_conn_t *)user_data;
    quic_rx_stream_t *st = q_find_rx(c, stream_id, 1);
    if (st) {
        st->reset = 1;
        st->err_code = app_error_code;
    }
    return 0;
}

static int q_recv_datagram_cb(
    ngtcp2_conn *conn,
    uint32_t flags,
    const uint8_t *data,
    size_t datalen,
    void *user_data) {
    (void)conn;
    (void)flags;
    quic_conn_t *c = (quic_conn_t *)user_data;
    quic_dgram_node_t *node = (quic_dgram_node_t *)calloc(1, sizeof(quic_dgram_node_t));
    if (!node) return NGTCP2_ERR_CALLBACK_FAILURE;
    kova_buf_init(&node->payload);
    if (datalen > 0 && kova_buf_append(&node->payload, data, datalen) != 0) {
        kova_buf_free(&node->payload);
        free(node);
        return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    if (c->dgram_tail) {
        c->dgram_tail->next = node;
        c->dgram_tail = node;
    } else {
        c->dgram_head = node;
        c->dgram_tail = node;
    }
    return 0;
}

static int q_validate_and_fill_params(ngtcp2_transport_params *params, const kova_web_quic_config_t *cfg) {
    ngtcp2_transport_params_default(params);
    if (cfg) {
        if (cfg->max_idle_timeout_ms > (NGTCP2_MAX_VARINT / NGTCP2_MILLISECONDS)) return KOVA_WEB_ERR_INVALID;
        if (cfg->initial_max_data > NGTCP2_MAX_VARINT ||
            cfg->initial_max_stream_data_bidi > NGTCP2_MAX_VARINT ||
            cfg->initial_max_stream_data_uni > NGTCP2_MAX_VARINT ||
            cfg->initial_max_streams_bidi > NGTCP2_MAX_VARINT ||
            cfg->initial_max_streams_uni > NGTCP2_MAX_VARINT ||
            cfg->max_datagram_frame_size > NGTCP2_MAX_VARINT) {
            return KOVA_WEB_ERR_INVALID;
        }
    }
    params->max_idle_timeout = (cfg && cfg->max_idle_timeout_ms > 0)
        ? cfg->max_idle_timeout_ms * NGTCP2_MILLISECONDS
        : 30000ULL * NGTCP2_MILLISECONDS;
    params->initial_max_data = (cfg && cfg->initial_max_data > 0)
        ? cfg->initial_max_data : (1024ULL * 1024ULL * 4ULL);
    uint64_t bidi_win = (cfg && cfg->initial_max_stream_data_bidi > 0)
        ? cfg->initial_max_stream_data_bidi : (1024ULL * 1024ULL);
    params->initial_max_stream_data_bidi_local = bidi_win;
    params->initial_max_stream_data_bidi_remote = bidi_win;
    params->initial_max_stream_data_uni = (cfg && cfg->initial_max_stream_data_uni > 0)
        ? cfg->initial_max_stream_data_uni : (256ULL * 1024ULL);
    params->initial_max_streams_bidi = (cfg && cfg->initial_max_streams_bidi > 0)
        ? cfg->initial_max_streams_bidi : 128ULL;
    params->initial_max_streams_uni = (cfg && cfg->initial_max_streams_uni > 0)
        ? cfg->initial_max_streams_uni : 16ULL;
    if (!cfg || cfg->enable_datagrams) {
        params->max_datagram_frame_size = (cfg && cfg->max_datagram_frame_size > 0)
            ? cfg->max_datagram_frame_size : 65535ULL;
    }
    return KOVA_WEB_OK;
}

static int q_conn_fd(quic_conn_t *c) {
    return c->hub ? c->hub->fd : c->own_fd;
}

static int q_conn_send_pkt(
    quic_conn_t *c,
    const struct sockaddr *remote,
    socklen_t remote_len,
    const uint8_t *buf,
    size_t len,
    uint64_t ts) {
    int fd = q_conn_fd(c);
    if (fd < 0) return KOVA_WEB_ERR_CLOSED;
    ssize_t n;
    if (c->is_server) {
        const struct sockaddr *dst = (remote && remote_len > 0)
            ? remote : (const struct sockaddr *)&c->remote_addr;
        socklen_t dstlen = (remote && remote_len > 0) ? remote_len : c->remote_addrlen;
        n = sendto(fd, buf, len, 0, dst, dstlen);
    } else {
        n = send(fd, buf, len, 0);
    }
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        return KOVA_WEB_ERR_WOULD_BLOCK;
    }
    if (n < 0) return KOVA_WEB_ERR_IO;
    return KOVA_WEB_OK;
}

static size_t q_tx_collect_vecs(quic_tx_stream_t *tx, ngtcp2_vec *vecs, size_t max_vecs) {
    size_t cnt = 0;
    for (quic_tx_chunk_t *ch = tx->head; ch && cnt < max_vecs; ch = ch->next) {
        uint64_t ch_end = ch->start_off + (uint64_t)ch->len;
        if (ch_end <= tx->sent_off) continue;
        size_t skip = tx->sent_off > ch->start_off ? (size_t)(tx->sent_off - ch->start_off) : 0;
        vecs[cnt].base = ch->bytes + skip;
        vecs[cnt].len = ch->len - skip;
        cnt++;
    }
    return cnt;
}

static int q_conn_flush(quic_conn_t *c) {
    if (!c || !c->conn || c->closed) return KOVA_WEB_OK;
    uint8_t pkt[QUIC_MAX_UDP_PKT];
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_pkt_info pi;
    int sent_total = 0;
    int more_pending = 0;
    int ret = KOVA_WEB_OK;

    for (int rounds = 0; rounds < 64; rounds++) {
        uint64_t ts = kova_now_ns();
        int sent_any = 0;
        int is_last_round = (rounds == 63);

        quic_tx_stream_t *tx = c->tx_streams;
        while (tx) {
            ngtcp2_vec vecs[16];
            size_t vcnt = q_tx_collect_vecs(tx, vecs, 16);
            int need_fin = tx->fin && !tx->fin_sent;
            if (vcnt > 0 || need_fin) {
                uint32_t wflags = is_last_round ? NGTCP2_WRITE_STREAM_FLAG_NONE : NGTCP2_WRITE_STREAM_FLAG_MORE;
                if (tx->fin && (vcnt == 0 || (tx->sent_off + vecs[0].len <= tx->total_len))) {
                    /* Only attach FIN if the gathered vecs cover the end of tx */
                    uint64_t covered = tx->sent_off;
                    for (size_t k = 0; k < vcnt; k++) covered += vecs[k].len;
                    if (covered == tx->total_len) {
                        wflags |= NGTCP2_WRITE_STREAM_FLAG_FIN;
                    }
                }
                ngtcp2_ssize wdatalen = 0;
                ngtcp2_ssize nwrite = ngtcp2_conn_writev_stream(
                    c->conn, &ps.path, &pi, pkt, sizeof(pkt), &wdatalen,
                    wflags, tx->stream_id, vcnt > 0 ? vecs : NULL, vcnt, ts);
                if (nwrite < 0) {
                    if (nwrite == NGTCP2_ERR_WRITE_MORE) {
                        more_pending = 1;
                        if (wdatalen > 0) tx->sent_off += (uint64_t)wdatalen;
                        if (tx->fin && tx->sent_off == tx->total_len) tx->fin_sent = 1;
                        sent_any = 1;
                        continue;
                    }
                    if (nwrite == NGTCP2_ERR_STREAM_DATA_BLOCKED ||
                        nwrite == NGTCP2_ERR_STREAM_SHUT_WR ||
                        nwrite == NGTCP2_ERR_STREAM_NOT_FOUND) {
                        tx = tx->next;
                        continue;
                    }
                    ret = KOVA_WEB_ERR_PROTOCOL;
                    goto done;
                }
                more_pending = 0;
                if (wdatalen > 0) {
                    tx->sent_off += (uint64_t)wdatalen;
                }
                if (tx->fin && tx->sent_off == tx->total_len && nwrite > 0) {
                    tx->fin_sent = 1;
                }
                if (nwrite > 0) {
                    int sr = q_conn_send_pkt(c, ps.path.remote.addr, ps.path.remote.addrlen,
                                             pkt, (size_t)nwrite, ts);
                    if (sr == KOVA_WEB_ERR_WOULD_BLOCK) goto done;
                    if (sr != KOVA_WEB_OK) { ret = sr; goto done; }
                    sent_any = 1;
                    sent_total = 1;
                    continue;
                }
            }
            tx = tx->next;
        }

        ngtcp2_ssize nwrite = ngtcp2_conn_write_pkt(c->conn, &ps.path, &pi, pkt, sizeof(pkt), ts);
        if (nwrite < 0) {
            if (nwrite == NGTCP2_ERR_WRITE_MORE) {
                more_pending = 1;
                continue;
            }
            ret = KOVA_WEB_ERR_PROTOCOL;
            goto done;
        }
        more_pending = 0;
        if (nwrite == 0) {
            if (!sent_any) break;
            continue;
        }
        int sr = q_conn_send_pkt(c, ps.path.remote.addr, ps.path.remote.addrlen,
                                 pkt, (size_t)nwrite, ts);
        if (sr == KOVA_WEB_ERR_WOULD_BLOCK) goto done;
        if (sr != KOVA_WEB_OK) { ret = sr; goto done; }
        sent_total = 1;
    }

done:
    if (more_pending && ret == KOVA_WEB_OK) {
        uint64_t ts = kova_now_ns();
        ngtcp2_ssize wdatalen = 0;
        ngtcp2_ssize nwrite = ngtcp2_conn_writev_stream(
            c->conn, &ps.path, &pi, pkt, sizeof(pkt), &wdatalen,
            NGTCP2_WRITE_STREAM_FLAG_NONE, -1, NULL, 0, ts);
        if (nwrite < 0) {
            ret = KOVA_WEB_ERR_PROTOCOL;
        } else if (nwrite > 0) {
            int sr = q_conn_send_pkt(c, ps.path.remote.addr, ps.path.remote.addrlen,
                                     pkt, (size_t)nwrite, ts);
            if (sr == KOVA_WEB_OK) sent_total = 1;
            else if (sr != KOVA_WEB_ERR_WOULD_BLOCK) ret = sr;
        }
    }
    if (sent_total) {
        ngtcp2_conn_update_pkt_tx_time(c->conn, kova_now_ns());
    }
    return ret;
}

static void q_conn_free_resources(quic_conn_t *c) {
    if (!c) return;
    if (c->conn) ngtcp2_conn_del(c->conn);
    if (c->tls) gnutls_deinit(c->tls);
    if (c->own_creds) gnutls_certificate_free_credentials(c->own_creds);
    if (c->shared_creds) kova_shared_creds_release(c->shared_creds);
    if (c->own_fd >= 0) close(c->own_fd);
    while (c->rx_streams) {
        quic_rx_stream_t *st = c->rx_streams;
        c->rx_streams = st->next;
        kova_buf_free(&st->data);
        free(st);
    }
    while (c->tx_streams) {
        quic_tx_stream_t *st = c->tx_streams;
        c->tx_streams = st->next;
        q_tx_stream_free(st);
    }
    while (c->dgram_head) {
        quic_dgram_node_t *dn = c->dgram_head;
        c->dgram_head = dn->next;
        kova_buf_free(&dn->payload);
        free(dn);
    }
    free(c->rx_scratch);
    free(c);
}

static quic_conn_t *q_server_create_conn_locked(
    quic_hub_t *hub,
    const ngtcp2_pkt_hd *hd,
    const struct sockaddr_storage *remote,
    socklen_t remote_len) {
    if (!hub->server_creds || hub->active_conns >= QUIC_MAX_SERVER_CONNS) {
        return NULL;
    }
    quic_conn_t *c = (quic_conn_t *)calloc(1, sizeof(quic_conn_t));
    if (!c) return NULL;
    c->is_server = 1;
    c->own_fd = -1;
    c->hub = hub;
    c->local_addr = hub->local_addr;
    c->local_addrlen = hub->local_addrlen;
    c->remote_addr = *remote;
    c->remote_addrlen = remote_len;
    c->orig_dcid = hd->dcid;
    c->conn_ref.get_conn = q_get_conn;
    c->conn_ref.user_data = c;

    kova_shared_creds_retain(hub->server_creds);
    c->shared_creds = hub->server_creds;

    if (gnutls_init(&c->tls, GNUTLS_SERVER | GNUTLS_NO_AUTO_SEND_TICKET) != 0 ||
        gnutls_priority_set_direct(c->tls, QUIC_TLS_PRIORITY, NULL) != 0 ||
        ngtcp2_crypto_gnutls_configure_server_session(c->tls) != 0 ||
        gnutls_credentials_set(c->tls, GNUTLS_CRD_CERTIFICATE, c->shared_creds->creds) != 0) {
        q_conn_free_resources(c);
        return NULL;
    }
    if (c->shared_creds->require_client_cert) {
        gnutls_certificate_server_set_request(c->tls, GNUTLS_CERT_REQUIRE);
        gnutls_session_set_verify_cert(c->tls, NULL, 0);
    }
    gnutls_session_set_ptr(c->tls, &c->conn_ref);
    const char *alpn_s = (hub->alpn && hub->alpn[0]) ? hub->alpn : "h3";
    gnutls_datum_t alpn_d = { (unsigned char *)alpn_s, (unsigned int)strlen(alpn_s) };
    (void)gnutls_alpn_set_protocols(c->tls, &alpn_d, 1,
                                    GNUTLS_ALPN_MANDATORY | GNUTLS_ALPN_SERVER_PRECEDENCE);

    ngtcp2_cid scid;
    scid.datalen = QUIC_SCID_LEN;
    if (kova_random_bytes(scid.data, scid.datalen) != 0) {
        q_conn_free_resources(c);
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
    cbs.handshake_completed = q_handshake_completed_cb;
    cbs.encrypt = ngtcp2_crypto_encrypt_cb;
    cbs.decrypt = ngtcp2_crypto_decrypt_cb;
    cbs.hp_mask = ngtcp2_crypto_hp_mask_cb;
    cbs.recv_stream_data = q_recv_stream_data_cb;
    cbs.acked_stream_data_offset = q_acked_stream_data_cb;
    cbs.stream_close = q_stream_close_cb;
    cbs.stream_reset = q_stream_reset_cb;
    cbs.recv_datagram = q_recv_datagram_cb;
    cbs.rand = q_rand_cb;
    cbs.get_new_connection_id2 = q_get_new_cid_cb;
    cbs.update_key = ngtcp2_crypto_update_key_cb;
    cbs.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    cbs.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    cbs.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;
    cbs.version_negotiation = ngtcp2_crypto_version_negotiation_cb;

    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = kova_now_ns();

    ngtcp2_transport_params params;
    if (q_validate_and_fill_params(&params, &hub->cfg) != KOVA_WEB_OK) {
        q_conn_free_resources(c);
        return NULL;
    }
    params.original_dcid = hd->dcid;
    params.original_dcid_present = 1;
    (void)kova_random_bytes(params.stateless_reset_token, sizeof(params.stateless_reset_token));
    params.stateless_reset_token_present = 1;

    if (ngtcp2_conn_server_new(&c->conn, &hd->scid, &scid, &path, hd->version,
                               &cbs, &settings, &params, NULL, c) != 0) {
        q_conn_free_resources(c);
        return NULL;
    }
    ngtcp2_conn_set_tls_native_handle(c->conn, c->tls);

    hub->refcount++;
    hub->active_conns++;
    c->hub_next = hub->conns;
    hub->conns = c;
    if (hub->accept_tail) {
        hub->accept_tail->accept_next = c;
        hub->accept_tail = c;
    } else {
        hub->accept_head = c;
        hub->accept_tail = c;
    }
    return c;
}

static int q_cid_matches(quic_conn_t *c, const uint8_t *dcid, size_t dcidlen) {
    if (c->orig_dcid.datalen == dcidlen && memcmp(c->orig_dcid.data, dcid, dcidlen) == 0) {
        return 1;
    }
    size_t n = ngtcp2_conn_get_scid(c->conn, NULL);
    if (n == 0) return 0;
    ngtcp2_cid stack_scids[8];
    ngtcp2_cid *scids = stack_scids;
    if (n > 8) {
        scids = (ngtcp2_cid *)malloc(n * sizeof(ngtcp2_cid));
        if (!scids) return 0;
    }
    (void)ngtcp2_conn_get_scid(c->conn, scids);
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

static void q_hub_reap_closed_unaccepted_locked(quic_hub_t *hub) {
    quic_conn_t **app = &hub->accept_head;
    while (*app) {
        quic_conn_t *cand = *app;
        if (cand->closed && !cand->accepted) {
            *app = cand->accept_next;
            if (hub->accept_tail == cand) {
                hub->accept_tail = NULL;
                for (quic_conn_t *t = hub->accept_head; t; t = t->accept_next) {
                    hub->accept_tail = t;
                }
            }
            quic_conn_t **cpp = &hub->conns;
            while (*cpp) {
                if (*cpp == cand) {
                    *cpp = cand->hub_next;
                    break;
                }
                cpp = &(*cpp)->hub_next;
            }
            if (hub->active_conns > 0) hub->active_conns--;
            hub->refcount--;
            q_conn_free_resources(cand);
            continue;
        }
        app = &(*app)->accept_next;
    }
}

/* Unlocked poll + locked state step so one connection never starves siblings on the hub. */
static int q_hub_pump(quic_hub_t *hub, int64_t timeout_ms) {
    pthread_mutex_lock(&hub->mu);
    uint64_t now = kova_now_ns();
    int64_t wait_ms = timeout_ms;
    for (quic_conn_t *c = hub->conns; c; c = c->hub_next) {
        if (!c->closed) {
            (void)q_conn_flush(c);
            uint64_t exp = ngtcp2_conn_get_expiry(c->conn);
            if (exp != UINT64_MAX) {
                int64_t diff_ms = exp <= now ? 0 : (int64_t)((exp - now) / 1000000ULL) + 1;
                if (wait_ms < 0 || diff_ms < wait_ms) {
                    wait_ms = diff_ms;
                }
            }
        }
    }
    int fd = hub->fd;
    pthread_mutex_unlock(&hub->mu);

    if (wait_ms < 0 || wait_ms > 25) wait_ms = 25;
    int pr = kova_poll_fd(fd, POLLIN, wait_ms);
    if (pr < 0) return KOVA_WEB_ERR_IO;

    pthread_mutex_lock(&hub->mu);
    if (pr > 0) {
        if (!hub->rx_scratch) {
            hub->rx_scratch = (uint8_t *)malloc(65536);
            if (!hub->rx_scratch) {
                pthread_mutex_unlock(&hub->mu);
                return KOVA_WEB_ERR_OUT_OF_MEMORY;
            }
        }
        uint8_t *buf = hub->rx_scratch;
        for (int iter = 0; iter < 64; iter++) {
            struct sockaddr_storage peer;
            socklen_t peerlen = sizeof(peer);
            ssize_t n = recvfrom(hub->fd, buf, 65536, 0,
                                 (struct sockaddr *)&peer, &peerlen);
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;

            ngtcp2_version_cid vc;
            if (ngtcp2_pkt_decode_version_cid(&vc, buf, (size_t)n, QUIC_SCID_LEN) != 0) {
                continue;
            }
            quic_conn_t *target = NULL;
            for (quic_conn_t *c = hub->conns; c; c = c->hub_next) {
                if (!c->closed && q_cid_matches(c, vc.dcid, vc.dcidlen)) {
                    target = c;
                    break;
                }
            }
            if (!target && hub->is_server) {
                ngtcp2_pkt_hd hd;
                if (ngtcp2_accept(&hd, buf, (size_t)n) == 0) {
                    target = q_server_create_conn_locked(hub, &hd, &peer, peerlen);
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
                int rv = ngtcp2_conn_read_pkt(target->conn, &path, &pi, buf, (size_t)n, pkt_ts);
                if (rv != 0) {
                    target->closed = 1;
                } else {
                    target->remote_addr = peer;
                    target->remote_addrlen = peerlen;
                }
                (void)q_conn_flush(target);
            }
        }
    }

    now = kova_now_ns();
    for (quic_conn_t *c = hub->conns; c; c = c->hub_next) {
        if (!c->closed) {
            if (ngtcp2_conn_get_expiry(c->conn) <= now) {
                int erv = ngtcp2_conn_handle_expiry(c->conn, now);
                if (erv != 0) {
                    c->closed = 1;
                }
            }
            (void)q_conn_flush(c);
        }
    }
    q_hub_reap_closed_unaccepted_locked(hub);
    pthread_mutex_unlock(&hub->mu);
    return KOVA_WEB_OK;
}

static int q_client_pump(quic_conn_t *c, int64_t timeout_ms) {
    if (!c || c->closed) return KOVA_WEB_ERR_CLOSED;
    (void)q_conn_flush(c);
    uint64_t now = kova_now_ns();
    int64_t wait_ms = timeout_ms;
    uint64_t exp = ngtcp2_conn_get_expiry(c->conn);
    if (exp != UINT64_MAX) {
        int64_t diff_ms = exp <= now ? 0 : (int64_t)((exp - now) / 1000000ULL) + 1;
        if (wait_ms < 0 || diff_ms < wait_ms) wait_ms = diff_ms;
    }
    int pr = kova_poll_fd(c->own_fd, POLLIN, wait_ms);
    if (pr < 0) return KOVA_WEB_ERR_IO;
    if (pr > 0) {
        if (!c->rx_scratch) {
            c->rx_scratch = (uint8_t *)malloc(65536);
            if (!c->rx_scratch) return KOVA_WEB_ERR_OUT_OF_MEMORY;
        }
        uint8_t *buf = c->rx_scratch;
        for (int iter = 0; iter < 64; iter++) {
            struct sockaddr_storage peer;
            socklen_t peerlen = sizeof(peer);
            ssize_t n = recvfrom(c->own_fd, buf, 65536, 0,
                                 (struct sockaddr *)&peer, &peerlen);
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
            int rv = ngtcp2_conn_read_pkt(c->conn, &path, &pi, buf, (size_t)n, pkt_ts);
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
    if (!c->closed && ngtcp2_conn_get_expiry(c->conn) <= now) {
        if (ngtcp2_conn_handle_expiry(c->conn, now) != 0) {
            c->closed = 1;
            return KOVA_WEB_ERR_TIMED_OUT;
        }
    }
    return q_conn_flush(c);
}

static int q_conn_step(quic_conn_t *c, int64_t timeout_ms) {
    if (c->hub) {
        return q_hub_pump(c->hub, timeout_ms);
    }
    return q_client_pump(c, timeout_ms);
}

void *kova_web_quic_endpoint_bind(
    const char *host,
    uint16_t port,
    int32_t is_server,
    const kova_web_quic_config_t *cfg,
    int32_t *out_err) {
    if (is_server && (!cfg || !cfg->cert_file || !cfg->cert_file[0] || !cfg->key_file || !cfg->key_file[0])) {
        kova_set_err(out_err, KOVA_WEB_ERR_INVALID);
        return NULL;
    }
    ngtcp2_transport_params check_params;
    if (q_validate_and_fill_params(&check_params, cfg) != KOVA_WEB_OK) {
        kova_set_err(out_err, KOVA_WEB_ERR_INVALID);
        return NULL;
    }
    kova_tls_global_ensure();

    kova_shared_creds_t *server_creds = NULL;
    if (is_server) {
        int cr = kova_shared_creds_new_server(cfg->cert_file, cfg->key_file, cfg->ca_file, &server_creds);
        if (cr != KOVA_WEB_OK) {
            kova_set_err(out_err, cr);
            return NULL;
        }
    }

    struct sockaddr_storage laddr;
    socklen_t laddrlen = 0;
    uint16_t bound_port = 0;
    int fd = kova_udp_bind(host, port, &laddr, &laddrlen, &bound_port, out_err);
    if (fd < 0) {
        kova_shared_creds_release(server_creds);
        return NULL;
    }

    quic_hub_t *hub = (quic_hub_t *)calloc(1, sizeof(quic_hub_t));
    if (!hub) {
        close(fd);
        kova_shared_creds_release(server_creds);
        kova_set_err(out_err, KOVA_WEB_ERR_OUT_OF_MEMORY);
        return NULL;
    }
    pthread_mutex_init(&hub->mu, NULL);
    hub->refcount = 1;
    hub->fd = fd;
    hub->port = bound_port;
    hub->is_server = is_server ? 1 : 0;
    hub->local_addr = laddr;
    hub->local_addrlen = laddrlen;
    hub->server_creds = server_creds;
    if (cfg) {
        int oom1 = 0, oom2 = 0, oom3 = 0, oom4 = 0;
        hub->cfg = *cfg;
        hub->alpn = kova_dup_opt_str(cfg->alpn, &oom1);
        hub->cert_file = kova_dup_opt_str(cfg->cert_file, &oom2);
        hub->key_file = kova_dup_opt_str(cfg->key_file, &oom3);
        hub->ca_file = kova_dup_opt_str(cfg->ca_file, &oom4);
        if (oom1 || oom2 || oom3 || oom4) {
            quic_hub_release(hub);
            kova_set_err(out_err, KOVA_WEB_ERR_OUT_OF_MEMORY);
            return NULL;
        }
        hub->cfg.alpn = hub->alpn;
        hub->cfg.cert_file = hub->cert_file;
        hub->cfg.key_file = hub->key_file;
        hub->cfg.ca_file = hub->ca_file;
    }

    quic_endpoint_t *ep = (quic_endpoint_t *)calloc(1, sizeof(quic_endpoint_t));
    if (!ep) {
        quic_hub_release(hub);
        kova_set_err(out_err, KOVA_WEB_ERR_OUT_OF_MEMORY);
        return NULL;
    }
    ep->hub = hub;
    kova_set_err(out_err, KOVA_WEB_OK);
    return ep;
}

uint16_t kova_web_quic_endpoint_local_port(void *ep_ptr) {
    if (!ep_ptr) return 0;
    return ((quic_endpoint_t *)ep_ptr)->hub->port;
}

void kova_web_quic_endpoint_destroy(void *ep_ptr) {
    if (!ep_ptr) return;
    quic_endpoint_t *ep = (quic_endpoint_t *)ep_ptr;
    quic_hub_t *hub = ep->hub;
    pthread_mutex_lock(&hub->mu);
    while (hub->accept_head) {
        quic_conn_t *c = hub->accept_head;
        hub->accept_head = c->accept_next;
        if (!hub->accept_head) hub->accept_tail = NULL;
        if (!c->accepted) {
            quic_conn_t **pp = &hub->conns;
            while (*pp) {
                if (*pp == c) {
                    *pp = c->hub_next;
                    break;
                }
                pp = &(*pp)->hub_next;
            }
            if (hub->active_conns > 0) hub->active_conns--;
            hub->refcount--;
            q_conn_free_resources(c);
        }
    }
    pthread_mutex_unlock(&hub->mu);
    quic_hub_release(hub);
    free(ep);
}

void *kova_web_quic_endpoint_connect(
    void *ep_ptr,
    const char *host,
    uint16_t port,
    const char *server_name,
    int64_t timeout_ms,
    int32_t *out_err) {
    if (!ep_ptr || !host || port == 0) {
        kova_set_err(out_err, KOVA_WEB_ERR_INVALID);
        return NULL;
    }
    quic_endpoint_t *ep = (quic_endpoint_t *)ep_ptr;
    quic_hub_t *hub = ep->hub;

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

    quic_conn_t *c = (quic_conn_t *)calloc(1, sizeof(quic_conn_t));
    if (!c) {
        close(fd);
        kova_set_err(out_err, KOVA_WEB_ERR_OUT_OF_MEMORY);
        return NULL;
    }
    c->own_fd = fd;
    c->local_addr = local;
    c->local_addrlen = local_len;
    c->remote_addr = remote;
    c->remote_addrlen = remote_len;
    c->conn_ref.get_conn = q_get_conn;
    c->conn_ref.user_data = c;

    int cr = kova_tls_creds_client(hub->ca_file, hub->cert_file, hub->key_file,
                                   hub->cfg.insecure_skip_verify, &c->own_creds);
    if (cr != KOVA_WEB_OK) {
        q_conn_free_resources(c);
        kova_set_err(out_err, cr);
        return NULL;
    }
    if (gnutls_init(&c->tls, GNUTLS_CLIENT) != 0 ||
        ngtcp2_crypto_gnutls_configure_client_session(c->tls) != 0 ||
        gnutls_priority_set_direct(c->tls, QUIC_TLS_PRIORITY, NULL) != 0 ||
        gnutls_credentials_set(c->tls, GNUTLS_CRD_CERTIFICATE, c->own_creds) != 0) {
        q_conn_free_resources(c);
        kova_set_err(out_err, KOVA_WEB_ERR_TLS);
        return NULL;
    }
    gnutls_session_set_ptr(c->tls, &c->conn_ref);
    const char *alpn_s = (hub->alpn && hub->alpn[0]) ? hub->alpn : "h3";
    gnutls_datum_t alpn_d = { (unsigned char *)alpn_s, (unsigned int)strlen(alpn_s) };
    (void)gnutls_alpn_set_protocols(c->tls, &alpn_d, 1, GNUTLS_ALPN_MANDATORY);

    const char *verify_host = (server_name && server_name[0]) ? server_name
        : ((host && host[0]) ? host : "127.0.0.1");
    if (!kova_is_numeric_host(verify_host)) {
        (void)gnutls_server_name_set(c->tls, GNUTLS_NAME_DNS, verify_host, strlen(verify_host));
    }
    if (!hub->cfg.insecure_skip_verify) {
        gnutls_session_set_verify_cert(c->tls, verify_host, 0);
    }

    ngtcp2_cid dcid, scid;
    dcid.datalen = NGTCP2_MIN_INITIAL_DCIDLEN;
    scid.datalen = QUIC_SCID_LEN;
    if (kova_random_bytes(dcid.data, dcid.datalen) != 0 ||
        kova_random_bytes(scid.data, scid.datalen) != 0) {
        q_conn_free_resources(c);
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
    cbs.handshake_completed = q_handshake_completed_cb;
    cbs.encrypt = ngtcp2_crypto_encrypt_cb;
    cbs.decrypt = ngtcp2_crypto_decrypt_cb;
    cbs.hp_mask = ngtcp2_crypto_hp_mask_cb;
    cbs.recv_retry = ngtcp2_crypto_recv_retry_cb;
    cbs.recv_stream_data = q_recv_stream_data_cb;
    cbs.acked_stream_data_offset = q_acked_stream_data_cb;
    cbs.stream_close = q_stream_close_cb;
    cbs.stream_reset = q_stream_reset_cb;
    cbs.recv_datagram = q_recv_datagram_cb;
    cbs.rand = q_rand_cb;
    cbs.get_new_connection_id2 = q_get_new_cid_cb;
    cbs.update_key = ngtcp2_crypto_update_key_cb;
    cbs.delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    cbs.delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    cbs.get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb;
    cbs.version_negotiation = ngtcp2_crypto_version_negotiation_cb;

    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts = kova_now_ns();

    ngtcp2_transport_params params;
    if (q_validate_and_fill_params(&params, &hub->cfg) != KOVA_WEB_OK) {
        q_conn_free_resources(c);
        kova_set_err(out_err, KOVA_WEB_ERR_INVALID);
        return NULL;
    }

    if (ngtcp2_conn_client_new(&c->conn, &dcid, &scid, &path, NGTCP2_PROTO_VER_V1,
                               &cbs, &settings, &params, NULL, c) != 0) {
        q_conn_free_resources(c);
        kova_set_err(out_err, KOVA_WEB_ERR_HANDSHAKE);
        return NULL;
    }
    ngtcp2_conn_set_tls_native_handle(c->conn, c->tls);

    int64_t tmo = timeout_ms > 0 ? timeout_ms
        : (hub->cfg.handshake_timeout_ms > 0 ? hub->cfg.handshake_timeout_ms : 5000);
    int64_t deadline = kova_now_ms() + tmo;

    while (!c->established && !c->closed) {
        int64_t rem = deadline - kova_now_ms();
        if (rem <= 0) {
            q_conn_free_resources(c);
            kova_set_err(out_err, KOVA_WEB_ERR_TIMED_OUT);
            return NULL;
        }
        int rc = q_client_pump(c, rem > 25 ? 25 : rem);
        if (rc != KOVA_WEB_OK && !c->established) {
            q_conn_free_resources(c);
            kova_set_err(out_err, KOVA_WEB_ERR_HANDSHAKE);
            return NULL;
        }
    }
    if (!c->established) {
        q_conn_free_resources(c);
        kova_set_err(out_err, KOVA_WEB_ERR_HANDSHAKE);
        return NULL;
    }
    (void)q_conn_flush(c);
    kova_set_err(out_err, KOVA_WEB_OK);
    return c;
}

void *kova_web_quic_endpoint_accept(void *ep_ptr, int64_t timeout_ms, int32_t *out_err) {
    if (!ep_ptr) {
        kova_set_err(out_err, KOVA_WEB_ERR_INVALID);
        return NULL;
    }
    quic_endpoint_t *ep = (quic_endpoint_t *)ep_ptr;
    quic_hub_t *hub = ep->hub;
    if (!hub->is_server) {
        kova_set_err(out_err, KOVA_WEB_ERR_INVALID);
        return NULL;
    }
    int64_t deadline = timeout_ms > 0 ? (kova_now_ms() + timeout_ms) : 0;

    for (;;) {
        pthread_mutex_lock(&hub->mu);
        quic_conn_t **pp = &hub->accept_head;
        while (*pp) {
            quic_conn_t *cand = *pp;
            if (cand->established) {
                *pp = cand->accept_next;
                if (hub->accept_tail == cand) {
                    hub->accept_tail = NULL;
                    for (quic_conn_t *t = hub->accept_head; t; t = t->accept_next) {
                        hub->accept_tail = t;
                    }
                }
                cand->accept_next = NULL;
                cand->accepted = 1;
                (void)q_conn_flush(cand);
                pthread_mutex_unlock(&hub->mu);
                kova_set_err(out_err, KOVA_WEB_OK);
                return cand;
            }
            pp = &(*pp)->accept_next;
        }
        pthread_mutex_unlock(&hub->mu);

        int64_t rem = timeout_ms;
        if (timeout_ms > 0) {
            rem = deadline - kova_now_ms();
            if (rem <= 0) {
                kova_set_err(out_err, KOVA_WEB_ERR_TIMED_OUT);
                return NULL;
            }
        }
        (void)q_hub_pump(hub, (rem < 0 || rem > 25) ? 25 : rem);
        if (timeout_ms == 0) {
            kova_set_err(out_err, KOVA_WEB_ERR_WOULD_BLOCK);
            return NULL;
        }
    }
}

void kova_web_quic_conn_destroy(void *conn_ptr) {
    if (!conn_ptr) return;
    quic_conn_t *c = (quic_conn_t *)conn_ptr;
    quic_hub_t *hub = c->hub;
    if (hub) {
        pthread_mutex_lock(&hub->mu);
        quic_conn_t **pp = &hub->conns;
        while (*pp) {
            if (*pp == c) {
                *pp = c->hub_next;
                if (hub->active_conns > 0) hub->active_conns--;
                break;
            }
            pp = &(*pp)->hub_next;
        }
        pthread_mutex_unlock(&hub->mu);
        q_conn_free_resources(c);
        quic_hub_release(hub);
    } else {
        q_conn_free_resources(c);
    }
}

int32_t kova_web_quic_conn_drive(void *conn_ptr, int64_t timeout_ms) {
    if (!conn_ptr) return KOVA_WEB_ERR_INVALID;
    return q_conn_step((quic_conn_t *)conn_ptr, timeout_ms);
}

int32_t kova_web_quic_conn_is_established(void *conn_ptr) {
    if (!conn_ptr) return 0;
    quic_conn_t *c = (quic_conn_t *)conn_ptr;
    if (c->hub) pthread_mutex_lock(&c->hub->mu);
    int res = c->established ? 1 : 0;
    if (c->hub) pthread_mutex_unlock(&c->hub->mu);
    return res;
}

int32_t kova_web_quic_conn_is_closed(void *conn_ptr) {
    if (!conn_ptr) return 1;
    quic_conn_t *c = (quic_conn_t *)conn_ptr;
    if (c->hub) pthread_mutex_lock(&c->hub->mu);
    int res = c->closed ? 1 : 0;
    if (c->hub) pthread_mutex_unlock(&c->hub->mu);
    return res;
}

int64_t kova_web_quic_conn_alpn(void *conn_ptr, uint8_t *out, size_t cap) {
    if (!conn_ptr) return -1;
    quic_conn_t *c = (quic_conn_t *)conn_ptr;
    if (c->hub) pthread_mutex_lock(&c->hub->mu);
    size_t len = strlen(c->alpn);
    int64_t ret;
    if (!out || cap == 0) {
        ret = (int64_t)len;
    } else {
        size_t n = len < cap ? len : cap;
        memcpy(out, c->alpn, n);
        ret = (int64_t)n;
    }
    if (c->hub) pthread_mutex_unlock(&c->hub->mu);
    return ret;
}

int32_t kova_web_quic_conn_close(void *conn_ptr, uint64_t app_err, const char *reason) {
    if (!conn_ptr) return KOVA_WEB_ERR_INVALID;
    quic_conn_t *c = (quic_conn_t *)conn_ptr;
    if (c->hub) pthread_mutex_lock(&c->hub->mu);
    if (!c->closed && c->conn) {
        uint8_t pkt[QUIC_MAX_UDP_PKT];
        ngtcp2_path_storage ps;
        ngtcp2_path_storage_zero(&ps);
        ngtcp2_pkt_info pi;
        ngtcp2_ccerr ccerr;
        ngtcp2_ccerr_set_application_error(
            &ccerr, app_err,
            (const uint8_t *)(reason ? reason : ""),
            reason ? strlen(reason) : 0);
        uint64_t ts = kova_now_ns();
        ngtcp2_ssize n = ngtcp2_conn_write_connection_close(
            c->conn, &ps.path, &pi, pkt, sizeof(pkt), &ccerr, ts);
        if (n > 0) {
            (void)q_conn_send_pkt(c, ps.path.remote.addr, ps.path.remote.addrlen,
                                  pkt, (size_t)n, ts);
        }
        c->closed = 1;
    }
    if (c->hub) pthread_mutex_unlock(&c->hub->mu);
    return KOVA_WEB_OK;
}

int64_t kova_web_quic_open_bidi_stream(void *conn_ptr, int32_t *out_err) {
    if (!conn_ptr) {
        kova_set_err(out_err, KOVA_WEB_ERR_INVALID);
        return -1;
    }
    quic_conn_t *c = (quic_conn_t *)conn_ptr;
    if (c->hub) pthread_mutex_lock(&c->hub->mu);
    int64_t sid = -1;
    int rv = ngtcp2_conn_open_bidi_stream(c->conn, &sid, NULL);
    if (c->hub) pthread_mutex_unlock(&c->hub->mu);
    if (rv == NGTCP2_ERR_STREAM_ID_BLOCKED) {
        kova_set_err(out_err, KOVA_WEB_ERR_STREAM_LIMIT);
        return -1;
    }
    if (rv != 0) {
        kova_set_err(out_err, KOVA_WEB_ERR_PROTOCOL);
        return -1;
    }
    kova_set_err(out_err, KOVA_WEB_OK);
    return sid;
}

int64_t kova_web_quic_open_uni_stream(void *conn_ptr, int32_t *out_err) {
    if (!conn_ptr) {
        kova_set_err(out_err, KOVA_WEB_ERR_INVALID);
        return -1;
    }
    quic_conn_t *c = (quic_conn_t *)conn_ptr;
    if (c->hub) pthread_mutex_lock(&c->hub->mu);
    int64_t sid = -1;
    int rv = ngtcp2_conn_open_uni_stream(c->conn, &sid, NULL);
    if (c->hub) pthread_mutex_unlock(&c->hub->mu);
    if (rv == NGTCP2_ERR_STREAM_ID_BLOCKED) {
        kova_set_err(out_err, KOVA_WEB_ERR_STREAM_LIMIT);
        return -1;
    }
    if (rv != 0) {
        kova_set_err(out_err, KOVA_WEB_ERR_PROTOCOL);
        return -1;
    }
    kova_set_err(out_err, KOVA_WEB_OK);
    return sid;
}

int64_t kova_web_quic_write_stream(
    void *conn_ptr,
    int64_t stream_id,
    const uint8_t *data,
    size_t len,
    int32_t fin,
    int32_t *out_err) {
    if (!conn_ptr || stream_id < 0 || (len > 0 && !data)) {
        kova_set_err(out_err, KOVA_WEB_ERR_INVALID);
        return -1;
    }
    quic_conn_t *c = (quic_conn_t *)conn_ptr;
    if (c->hub) pthread_mutex_lock(&c->hub->mu);
    if (c->closed) {
        if (c->hub) pthread_mutex_unlock(&c->hub->mu);
        kova_set_err(out_err, KOVA_WEB_ERR_CLOSED);
        return -1;
    }
    quic_tx_stream_t *tx = q_find_tx(c, stream_id, 1);
    if (!tx) {
        if (c->hub) pthread_mutex_unlock(&c->hub->mu);
        kova_set_err(out_err, KOVA_WEB_ERR_OUT_OF_MEMORY);
        return -1;
    }
    if (tx->fin) {
        if (c->hub) pthread_mutex_unlock(&c->hub->mu);
        kova_set_err(out_err, KOVA_WEB_ERR_STREAM_CLOSED);
        return -1;
    }
    if (len > 0) {
        quic_tx_chunk_t *ch = (quic_tx_chunk_t *)calloc(1, sizeof(quic_tx_chunk_t));
        uint8_t *copy = (uint8_t *)malloc(len);
        if (!ch || !copy) {
            free(ch);
            free(copy);
            if (c->hub) pthread_mutex_unlock(&c->hub->mu);
            kova_set_err(out_err, KOVA_WEB_ERR_OUT_OF_MEMORY);
            return -1;
        }
        memcpy(copy, data, len);
        ch->start_off = tx->total_len;
        ch->len = len;
        ch->bytes = copy;
        tx->total_len += (uint64_t)len;
        if (tx->tail) {
            tx->tail->next = ch;
            tx->tail = ch;
        } else {
            tx->head = ch;
            tx->tail = ch;
        }
    }
    if (fin) tx->fin = 1;
    int rc = q_conn_flush(c);
    if (c->hub) pthread_mutex_unlock(&c->hub->mu);
    if (rc != KOVA_WEB_OK) {
        kova_set_err(out_err, rc);
        return -1;
    }
    kova_set_err(out_err, KOVA_WEB_OK);
    return (int64_t)len;
}

int64_t kova_web_quic_read_stream(
    void *conn_ptr,
    int64_t stream_id,
    int64_t timeout_ms,
    uint8_t *out,
    size_t cap,
    int32_t *out_fin,
    int32_t *out_err) {
    if (!conn_ptr || stream_id < 0 || (cap > 0 && !out)) {
        kova_set_err(out_err, KOVA_WEB_ERR_INVALID);
        return -1;
    }
    quic_conn_t *c = (quic_conn_t *)conn_ptr;
    int64_t deadline = timeout_ms > 0 ? (kova_now_ms() + timeout_ms) : 0;
    int pumped_once = 0;

    for (;;) {
        if (c->hub) pthread_mutex_lock(&c->hub->mu);
        quic_rx_stream_t *st = q_find_rx(c, stream_id, 0);
        if (st && (st->data.len > 0 || st->fin || st->reset)) {
            if (st->reset && st->data.len == 0) {
                q_remove_rx(c, stream_id);
                if (c->hub) pthread_mutex_unlock(&c->hub->mu);
                kova_set_err(out_err, KOVA_WEB_ERR_STREAM_RESET);
                return -1;
            }
            size_t n = st->data.len < cap ? st->data.len : cap;
            if (n > 0) {
                memcpy(out, st->data.data, n);
                kova_buf_consume(&st->data, n);
            }
            int is_fin = (st->fin && st->data.len == 0) ? 1 : 0;
            if (out_fin) *out_fin = is_fin;
            if (is_fin) {
                q_remove_rx(c, stream_id);
            }
            if (c->hub) pthread_mutex_unlock(&c->hub->mu);
            kova_set_err(out_err, KOVA_WEB_OK);
            return (int64_t)n;
        }
        int is_closed = c->closed;
        if (c->hub) pthread_mutex_unlock(&c->hub->mu);
        if (is_closed) {
            kova_set_err(out_err, KOVA_WEB_ERR_CLOSED);
            return -1;
        }
        if (timeout_ms == 0) {
            if (pumped_once) {
                kova_set_err(out_err, KOVA_WEB_ERR_WOULD_BLOCK);
                return -1;
            }
            pumped_once = 1;
            (void)q_conn_step(c, 0);
            continue;
        }
        int64_t rem = timeout_ms;
        if (timeout_ms > 0) {
            rem = deadline - kova_now_ms();
            if (rem <= 0) {
                kova_set_err(out_err, KOVA_WEB_ERR_TIMED_OUT);
                return -1;
            }
        }
        (void)q_conn_step(c, (rem < 0 || rem > 25) ? 25 : rem);
    }
}

int32_t kova_web_quic_poll_stream(
    void *conn_ptr,
    int64_t timeout_ms,
    int64_t *out_stream_id,
    uint8_t *out,
    size_t cap,
    size_t *out_len,
    int32_t *out_fin) {
    if (!conn_ptr || !out_stream_id || !out_len || !out_fin || (cap > 0 && !out)) {
        return KOVA_WEB_ERR_INVALID;
    }
    quic_conn_t *c = (quic_conn_t *)conn_ptr;
    int64_t deadline = timeout_ms > 0 ? (kova_now_ms() + timeout_ms) : 0;
    int pumped_once = 0;

    for (;;) {
        if (c->hub) pthread_mutex_lock(&c->hub->mu);
        for (quic_rx_stream_t *st = c->rx_streams; st; st = st->next) {
            if (st->reset && st->data.len == 0) {
                *out_stream_id = st->stream_id;
                *out_len = 0;
                *out_fin = 0;
                q_remove_rx(c, st->stream_id);
                if (c->hub) pthread_mutex_unlock(&c->hub->mu);
                return KOVA_WEB_ERR_STREAM_RESET;
            }
            if (st->data.len > 0 || st->fin) {
                *out_stream_id = st->stream_id;
                size_t n = st->data.len < cap ? st->data.len : cap;
                if (n > 0) {
                    memcpy(out, st->data.data, n);
                    kova_buf_consume(&st->data, n);
                }
                *out_len = n;
                *out_fin = (st->fin && st->data.len == 0) ? 1 : 0;
                if (*out_fin) {
                    q_remove_rx(c, st->stream_id);
                }
                if (c->hub) pthread_mutex_unlock(&c->hub->mu);
                return KOVA_WEB_OK;
            }
        }
        int is_closed = c->closed;
        if (c->hub) pthread_mutex_unlock(&c->hub->mu);
        if (is_closed) return KOVA_WEB_ERR_CLOSED;
        if (timeout_ms == 0) {
            if (pumped_once) return KOVA_WEB_ERR_WOULD_BLOCK;
            pumped_once = 1;
            (void)q_conn_step(c, 0);
            continue;
        }
        int64_t rem = timeout_ms;
        if (timeout_ms > 0) {
            rem = deadline - kova_now_ms();
            if (rem <= 0) return KOVA_WEB_ERR_TIMED_OUT;
        }
        (void)q_conn_step(c, (rem < 0 || rem > 25) ? 25 : rem);
    }
}

int32_t kova_web_quic_reset_stream(void *conn_ptr, int64_t stream_id, uint64_t app_err) {
    if (!conn_ptr || stream_id < 0) return KOVA_WEB_ERR_INVALID;
    quic_conn_t *c = (quic_conn_t *)conn_ptr;
    if (c->hub) pthread_mutex_lock(&c->hub->mu);
    int rv = ngtcp2_conn_shutdown_stream_write(c->conn, 0, stream_id, app_err);
    (void)q_conn_flush(c);
    if (c->hub) pthread_mutex_unlock(&c->hub->mu);
    return rv == 0 ? KOVA_WEB_OK : KOVA_WEB_ERR_PROTOCOL;
}

int32_t kova_web_quic_stop_sending(void *conn_ptr, int64_t stream_id, uint64_t app_err) {
    if (!conn_ptr || stream_id < 0) return KOVA_WEB_ERR_INVALID;
    quic_conn_t *c = (quic_conn_t *)conn_ptr;
    if (c->hub) pthread_mutex_lock(&c->hub->mu);
    int rv = ngtcp2_conn_shutdown_stream_read(c->conn, 0, stream_id, app_err);
    (void)q_conn_flush(c);
    if (c->hub) pthread_mutex_unlock(&c->hub->mu);
    return rv == 0 ? KOVA_WEB_OK : KOVA_WEB_ERR_PROTOCOL;
}

int64_t kova_web_quic_max_datagram_size(void *conn_ptr) {
    if (!conn_ptr) return 0;
    quic_conn_t *c = (quic_conn_t *)conn_ptr;
    if (c->hub) pthread_mutex_lock(&c->hub->mu);
    const ngtcp2_transport_params *rp = ngtcp2_conn_get_remote_transport_params(c->conn);
    uint64_t max_sz = rp ? rp->max_datagram_frame_size : 0;
    if (c->hub) pthread_mutex_unlock(&c->hub->mu);
    if (max_sz > 1200) max_sz = 1200;
    return (int64_t)max_sz;
}

int32_t kova_web_quic_send_datagram(void *conn_ptr, const uint8_t *data, size_t len) {
    if (!conn_ptr || (len > 0 && !data)) return KOVA_WEB_ERR_INVALID;
    quic_conn_t *c = (quic_conn_t *)conn_ptr;
    if (c->hub) pthread_mutex_lock(&c->hub->mu);
    if (c->closed) {
        if (c->hub) pthread_mutex_unlock(&c->hub->mu);
        return KOVA_WEB_ERR_CLOSED;
    }
    const ngtcp2_transport_params *rp = ngtcp2_conn_get_remote_transport_params(c->conn);
    if (!rp || rp->max_datagram_frame_size == 0) {
        if (c->hub) pthread_mutex_unlock(&c->hub->mu);
        return KOVA_WEB_ERR_DATAGRAM_UNSUPP;
    }
    if (len > rp->max_datagram_frame_size || len > 1200) {
        if (c->hub) pthread_mutex_unlock(&c->hub->mu);
        return KOVA_WEB_ERR_DATAGRAM_TOO_LARGE;
    }
    uint8_t pkt[QUIC_MAX_UDP_PKT];
    ngtcp2_path_storage ps;
    ngtcp2_path_storage_zero(&ps);
    ngtcp2_pkt_info pi;
    int accepted = 0;
    int sent_any = 0;
    uint64_t dgram_id = ++c->dgram_id_seq;
    for (int iter = 0; iter < 16; iter++) {
        if (c->closed) {
            if (c->hub) pthread_mutex_unlock(&c->hub->mu);
            return KOVA_WEB_ERR_CLOSED;
        }
        uint64_t ts = kova_now_ns();
        ngtcp2_ssize nwrite = ngtcp2_conn_write_datagram(
            c->conn, &ps.path, &pi, pkt, sizeof(pkt), &accepted,
            NGTCP2_WRITE_DATAGRAM_FLAG_NONE, dgram_id,
            data, len, ts);
        if (nwrite < 0) {
            if (c->hub) pthread_mutex_unlock(&c->hub->mu);
            return KOVA_WEB_ERR_PROTOCOL;
        }
        if (nwrite > 0) {
            int sr = q_conn_send_pkt(c, ps.path.remote.addr, ps.path.remote.addrlen,
                                     pkt, (size_t)nwrite, ts);
            if (sr != KOVA_WEB_OK) {
                if (c->hub) pthread_mutex_unlock(&c->hub->mu);
                return sr;
            }
            sent_any = 1;
        }
        if (accepted) {
            ngtcp2_conn_update_pkt_tx_time(c->conn, kova_now_ns());
            if (c->hub) pthread_mutex_unlock(&c->hub->mu);
            return KOVA_WEB_OK;
        }
        if (nwrite == 0) {
            /* If packet pacing delayed transmission briefly, wait for the pacing timer once */
            ngtcp2_tstamp exp = ngtcp2_conn_get_expiry(c->conn);
            if (exp != UINT64_MAX && exp > ts && (exp - ts) <= 20000000ULL) {
                uint64_t wait_ns = exp - ts + 10000ULL;
                struct timespec req;
                req.tv_sec = (time_t)(wait_ns / 1000000000ULL);
                req.tv_nsec = (long)(wait_ns % 1000000000ULL);
                if (c->hub) pthread_mutex_unlock(&c->hub->mu);
                (void)nanosleep(&req, NULL);
                if (c->hub) pthread_mutex_lock(&c->hub->mu);
                continue;
            }
            break;
        }
    }
    if (sent_any) {
        ngtcp2_conn_update_pkt_tx_time(c->conn, kova_now_ns());
    }
    if (c->hub) pthread_mutex_unlock(&c->hub->mu);
    return KOVA_WEB_ERR_WOULD_BLOCK;
}

int32_t kova_web_quic_recv_datagram(
    void *conn_ptr,
    int64_t timeout_ms,
    uint8_t *out,
    size_t cap,
    size_t *out_len) {
    if (!conn_ptr || !out_len || (cap > 0 && !out)) return KOVA_WEB_ERR_INVALID;
    quic_conn_t *c = (quic_conn_t *)conn_ptr;
    int64_t deadline = timeout_ms > 0 ? (kova_now_ms() + timeout_ms) : 0;
    int pumped_once = 0;

    for (;;) {
        if (c->hub) pthread_mutex_lock(&c->hub->mu);
        if (c->dgram_head) {
            quic_dgram_node_t *dn = c->dgram_head;
            *out_len = dn->payload.len;
            if (dn->payload.len > cap) {
                if (c->hub) pthread_mutex_unlock(&c->hub->mu);
                return KOVA_WEB_ERR_BUFFER_TOO_SMALL;
            }
            if (dn->payload.len > 0 && !out) {
                if (c->hub) pthread_mutex_unlock(&c->hub->mu);
                return KOVA_WEB_ERR_INVALID;
            }
            if (dn->payload.len > 0) {
                memcpy(out, dn->payload.data, dn->payload.len);
            }
            c->dgram_head = dn->next;
            if (!c->dgram_head) c->dgram_tail = NULL;
            kova_buf_free(&dn->payload);
            free(dn);
            if (c->hub) pthread_mutex_unlock(&c->hub->mu);
            return KOVA_WEB_OK;
        }
        int is_closed = c->closed;
        if (c->hub) pthread_mutex_unlock(&c->hub->mu);
        if (is_closed) return KOVA_WEB_ERR_CLOSED;
        if (timeout_ms == 0) {
            if (pumped_once) return KOVA_WEB_ERR_WOULD_BLOCK;
            pumped_once = 1;
            (void)q_conn_step(c, 0);
            continue;
        }
        int64_t rem = timeout_ms;
        if (timeout_ms > 0) {
            rem = deadline - kova_now_ms();
            if (rem <= 0) return KOVA_WEB_ERR_TIMED_OUT;
        }
        (void)q_conn_step(c, (rem < 0 || rem > 25) ? 25 : rem);
    }
}
