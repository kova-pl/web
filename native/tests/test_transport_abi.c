#include "kova_web_transport_abi.h"

#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void append_u32_le(uint8_t *dst, size_t *pos, uint32_t v) {
    dst[(*pos)++] = (uint8_t)(v & 0xffu);
    dst[(*pos)++] = (uint8_t)((v >> 8) & 0xffu);
    dst[(*pos)++] = (uint8_t)((v >> 16) & 0xffu);
    dst[(*pos)++] = (uint8_t)((v >> 24) & 0xffu);
}

static void append_hdr(uint8_t *dst, size_t *pos, const char *k, const char *v) {
    size_t kl = strlen(k), vl = strlen(v);
    append_u32_le(dst, pos, (uint32_t)kl);
    memcpy(dst + *pos, k, kl);
    *pos += kl;
    append_u32_le(dst, pos, (uint32_t)vl);
    memcpy(dst + *pos, v, vl);
    *pos += vl;
}

static void pump_h2_sansio_pair(void *a, void *b) {
    uint8_t buf[16384];
    int32_t err = 0;
    for (int round = 0; round < 16; round++) {
        int progressed = 0;
        int64_t n = kova_web_h2_conn_drain(a, buf, sizeof(buf), &err);
        assert(err == KOVA_WEB_OK);
        if (n > 0) {
            int64_t used = kova_web_h2_conn_feed(b, buf, (size_t)n, &err);
            assert(err == KOVA_WEB_OK && used == n);
            progressed = 1;
        }
        n = kova_web_h2_conn_drain(b, buf, sizeof(buf), &err);
        assert(err == KOVA_WEB_OK);
        if (n > 0) {
            int64_t used = kova_web_h2_conn_feed(a, buf, (size_t)n, &err);
            assert(err == KOVA_WEB_OK && used == n);
            progressed = 1;
        }
        if (!progressed) break;
    }
}

static void test_h2_sansio_multiplex_and_goaway(void) {
    assert(kova_web_transport_abi_version() == KOVA_WEB_TRANSPORT_ABI_VERSION);
    kova_web_h2_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.max_concurrent_streams = 32;
    cfg.initial_window_size = 65535;
    cfg.max_frame_size = 16384;
    cfg.max_header_list_size = 65536;

    int32_t err = 0;
    void *cli = kova_web_h2_conn_new_client(&cfg, &err);
    assert(cli && err == KOVA_WEB_OK);
    void *srv = kova_web_h2_conn_new_server(&cfg, &err);
    assert(srv && err == KOVA_WEB_OK);

    pump_h2_sansio_pair(cli, srv);

    /* Submit two multiplexed requests */
    uint8_t hdr1[512];
    size_t hlen1 = 0;
    append_hdr(hdr1, &hlen1, ":method", "POST");
    append_hdr(hdr1, &hlen1, ":scheme", "http");
    append_hdr(hdr1, &hlen1, ":authority", "localhost");
    append_hdr(hdr1, &hlen1, ":path", "/one");
    int32_t s1 = kova_web_h2_submit_request(cli, hdr1, hlen1, (const uint8_t *)"hello-1", 7, 1, &err);
    assert(s1 == 1 && err == KOVA_WEB_OK);

    uint8_t hdr2[512];
    size_t hlen2 = 0;
    append_hdr(hdr2, &hlen2, ":method", "GET");
    append_hdr(hdr2, &hlen2, ":scheme", "http");
    append_hdr(hdr2, &hlen2, ":authority", "localhost");
    append_hdr(hdr2, &hlen2, ":path", "/two");
    int32_t s2 = kova_web_h2_submit_request(cli, hdr2, hlen2, NULL, 0, 1, &err);
    assert(s2 == 3 && err == KOVA_WEB_OK);

    /* Flow control window update & ping */
    assert(kova_web_h2_consume_window(cli, 0, 4096) == KOVA_WEB_OK);
    assert(kova_web_h2_ping(cli, 0x1122334455667788ULL) == KOVA_WEB_OK);

    pump_h2_sansio_pair(cli, srv);

    int seen_s1_hdr = 0, seen_s1_data = 0, seen_s2_hdr = 0;
    uint8_t evbuf[4096];
    for (int i = 0; i < 32; i++) {
        int32_t kind = 0, sid = 0;
        uint32_t fl = 0;
        size_t elen = 0;
        assert(kova_web_h2_poll_event(srv, 0, &kind, &sid, &fl, evbuf, sizeof(evbuf), &elen) == KOVA_WEB_OK);
        if (kind == KOVA_WEB_H2_EVT_NONE) break;
        if (kind == KOVA_WEB_H2_EVT_HEADERS && sid == s1) seen_s1_hdr = 1;
        if (kind == KOVA_WEB_H2_EVT_DATA && sid == s1 && elen == 7 && memcmp(evbuf, "hello-1", 7) == 0) seen_s1_data = 1;
        if (kind == KOVA_WEB_H2_EVT_HEADERS && sid == s2) seen_s2_hdr = 1;
    }
    assert(seen_s1_hdr && seen_s1_data && seen_s2_hdr);

    /* Respond on s2 BEFORE s1 (true multiplexing out-of-order!) */
    uint8_t rhdr[256];
    size_t rlen = 0;
    append_hdr(rhdr, &rlen, ":status", "200");
    append_hdr(rhdr, &rlen, "x-stream", "two");
    assert(kova_web_h2_submit_response(srv, s2, rhdr, rlen, (const uint8_t *)"resp-2", 6, 1) == KOVA_WEB_OK);

    rlen = 0;
    append_hdr(rhdr, &rlen, ":status", "201");
    assert(kova_web_h2_submit_response(srv, s1, rhdr, rlen, (const uint8_t *)"resp-1", 6, 1) == KOVA_WEB_OK);

    /* Send GOAWAY from server */
    assert(kova_web_h2_goaway(srv, s2, 0, (const uint8_t *)"bye", 3) == KOVA_WEB_OK);

    pump_h2_sansio_pair(cli, srv);

    int got_r1 = 0, got_r2 = 0, got_goaway = 0, got_ping = 0;
    for (int i = 0; i < 32; i++) {
        int32_t kind = 0, sid = 0;
        uint32_t fl = 0;
        size_t elen = 0;
        assert(kova_web_h2_poll_event(cli, 0, &kind, &sid, &fl, evbuf, sizeof(evbuf), &elen) == KOVA_WEB_OK);
        if (kind == KOVA_WEB_H2_EVT_NONE) break;
        if (kind == KOVA_WEB_H2_EVT_DATA && sid == s1 && elen == 6 && memcmp(evbuf, "resp-1", 6) == 0) got_r1 = 1;
        if (kind == KOVA_WEB_H2_EVT_DATA && sid == s2 && elen == 6 && memcmp(evbuf, "resp-2", 6) == 0) got_r2 = 1;
        if (kind == KOVA_WEB_H2_EVT_GOAWAY && sid == s2 && fl == 0 && elen == 3 && memcmp(evbuf, "bye", 3) == 0) got_goaway = 1;
        if (kind == KOVA_WEB_H2_EVT_PING_ACK && elen == 8) got_ping = 1;
    }
    assert(got_r1 && got_r2 && got_goaway && got_ping);

    int32_t cs = 0, cr = 0, ss = 0, sr = 0;
    assert(kova_web_h2_get_windows(cli, 0, &cs, &cr, &ss, &sr) == KOVA_WEB_OK);
    assert(cs > 0 && cr > 0);

    kova_web_h2_conn_destroy(cli);
    kova_web_h2_conn_destroy(srv);
    printf("[PASS] C ABI test_h2_sansio_multiplex_and_goaway\n");
}

typedef struct {
    void *ep;
    int ok;
} quic_srv_args_t;

static void *quic_server_thread(void *arg) {
    quic_srv_args_t *a = (quic_srv_args_t *)arg;
    int32_t err = 0;
    void *conn = kova_web_quic_endpoint_accept(a->ep, 5000, &err);
    assert(conn && err == KOVA_WEB_OK);
    assert(kova_web_quic_conn_is_established(conn) == 1);

    /* Receive multi-chunk bidi stream & echo back in 2 chunks */
    int64_t sid = -1;
    uint8_t buf[1024];
    uint8_t acc[1024];
    size_t acc_len = 0;
    size_t rlen = 0;
    int32_t fin = 0;
    while (!fin) {
        assert(kova_web_quic_poll_stream(conn, 3000, &sid, buf, sizeof(buf), &rlen, &fin) == KOVA_WEB_OK);
        assert(sid == 0);
        assert(acc_len + rlen <= sizeof(acc));
        if (rlen > 0) {
            memcpy(acc + acc_len, buf, rlen);
            acc_len += rlen;
        }
    }
    assert(acc_len == 17 && memcmp(acc, "ping-multi-chunk!", 17) == 0);
    assert(kova_web_quic_write_stream(conn, 0, (const uint8_t *)"pong-", 5, 0, &err) == 5);
    assert(kova_web_quic_write_stream(conn, 0, (const uint8_t *)"chunk!", 6, 1, &err) == 6);

    /* Receive uni stream */
    fin = 0;
    acc_len = 0;
    while (!fin) {
        assert(kova_web_quic_poll_stream(conn, 3000, &sid, buf, sizeof(buf), &rlen, &fin) == KOVA_WEB_OK);
        assert((sid & 0x2) != 0);
        assert(acc_len + rlen <= sizeof(acc));
        if (rlen > 0) {
            memcpy(acc + acc_len, buf, rlen);
            acc_len += rlen;
        }
    }
    assert(acc_len == 8 && memcmp(acc, "uni-note", 8) == 0);

    /* Receive datagram & echo datagram */
    size_t dlen = 0;
    assert(kova_web_quic_recv_datagram(conn, 3000, buf, sizeof(buf), &dlen) == KOVA_WEB_OK);
    assert(dlen == 10 && memcmp(buf, "dgram-echo", 10) == 0);
    assert(kova_web_quic_send_datagram(conn, (const uint8_t *)"dgram-ok!", 9) == KOVA_WEB_OK);

    /* Drive briefly so client receives everything */
    for (int i = 0; i < 10; i++) {
        (void)kova_web_quic_conn_drive(conn, 20);
    }
    kova_web_quic_conn_destroy(conn);
    a->ok = 1;
    return NULL;
}

static void test_quic_loopback(const char *cert, const char *key) {
    kova_web_quic_config_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.alpn = "kova-quic";
    scfg.cert_file = cert;
    scfg.key_file = key;
    scfg.enable_datagrams = 1;
    scfg.max_datagram_frame_size = 1200;

    int32_t err = 0;
    void *sep = kova_web_quic_endpoint_bind("127.0.0.1", 0, 1, &scfg, &err);
    assert(sep && err == KOVA_WEB_OK);
    uint16_t port = kova_web_quic_endpoint_local_port(sep);
    assert(port > 0);

    quic_srv_args_t sargs = { .ep = sep, .ok = 0 };
    pthread_t tid;
    assert(pthread_create(&tid, NULL, quic_server_thread, &sargs) == 0);

    kova_web_quic_config_t ccfg;
    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.alpn = "kova-quic";
    ccfg.ca_file = cert;
    ccfg.enable_datagrams = 1;
    ccfg.max_datagram_frame_size = 1200;

    void *cep = kova_web_quic_endpoint_bind("127.0.0.1", 0, 0, &ccfg, &err);
    assert(cep && err == KOVA_WEB_OK);
    void *cconn = kova_web_quic_endpoint_connect(cep, "127.0.0.1", port, "localhost", 5000, &err);
    assert(cconn && err == KOVA_WEB_OK);

    uint8_t alpn_buf[32];
    int64_t alpn_len = kova_web_quic_conn_alpn(cconn, alpn_buf, sizeof(alpn_buf));
    assert(alpn_len == 9 && memcmp(alpn_buf, "kova-quic", 9) == 0);

    /* Multi-chunk bidi stream (verifies immutable TX chunk queue with zero UAF) */
    int64_t bidi = kova_web_quic_open_bidi_stream(cconn, &err);
    assert(bidi == 0 && err == KOVA_WEB_OK);
    assert(kova_web_quic_write_stream(cconn, bidi, (const uint8_t *)"ping-", 5, 0, &err) == 5);
    assert(kova_web_quic_write_stream(cconn, bidi, (const uint8_t *)"multi-", 6, 0, &err) == 6);
    assert(kova_web_quic_write_stream(cconn, bidi, (const uint8_t *)"chunk!", 6, 1, &err) == 6);
    uint8_t rbuf[1024];
    uint8_t racc[1024];
    size_t racc_len = 0;
    int32_t fin = 0;
    while (!fin) {
        int64_t rn = kova_web_quic_read_stream(cconn, bidi, 3000, rbuf, sizeof(rbuf), &fin, &err);
        assert(rn >= 0 && err == KOVA_WEB_OK);
        assert(racc_len + (size_t)rn <= sizeof(racc));
        if (rn > 0) {
            memcpy(racc + racc_len, rbuf, (size_t)rn);
            racc_len += (size_t)rn;
        }
    }
    assert(racc_len == 11 && memcmp(racc, "pong-chunk!", 11) == 0);

    /* Uni stream */
    int64_t uni = kova_web_quic_open_uni_stream(cconn, &err);
    assert((uni & 0x2) != 0 && err == KOVA_WEB_OK);
    assert(kova_web_quic_write_stream(cconn, uni, (const uint8_t *)"uni-note", 8, 1, &err) == 8);

    /* Datagram */
    assert(kova_web_quic_max_datagram_size(cconn) >= 100);
    assert(kova_web_quic_send_datagram(cconn, (const uint8_t *)"dgram-echo", 10) == KOVA_WEB_OK);
    size_t dlen = 0;
    assert(kova_web_quic_recv_datagram(cconn, 3000, rbuf, sizeof(rbuf), &dlen) == KOVA_WEB_OK);
    assert(dlen == 9 && memcmp(rbuf, "dgram-ok!", 9) == 0);

    assert(kova_web_quic_conn_close(cconn, 0, "done") == KOVA_WEB_OK);
    kova_web_quic_conn_destroy(cconn);
    kova_web_quic_endpoint_destroy(cep);

    pthread_join(tid, NULL);
    assert(sargs.ok == 1);
    kova_web_quic_endpoint_destroy(sep);
    printf("[PASS] C ABI test_quic_loopback\n");
}

typedef struct {
    void *srv;
    int ok;
} h3_srv_args_t;

static void *h3_server_thread(void *arg) {
    h3_srv_args_t *a = (h3_srv_args_t *)arg;
    for (int handled = 0; handled < 2; handled++) {
        uint64_t cid = 0;
        int64_t sid = -1;
        uint8_t hbuf[4096], bbuf[4096];
        size_t hlen = 0, blen = 0;
        int32_t rc = kova_web_h3_server_poll_request(
            a->srv, 5000, &cid, &sid, hbuf, sizeof(hbuf), &hlen, bbuf, sizeof(bbuf), &blen);
        assert(rc == KOVA_WEB_OK && cid > 0 && sid >= 0 && hlen > 0);

        uint8_t rhdr[256];
        size_t rlen = 0;
        append_hdr(rhdr, &rlen, ":status", "200");
        append_hdr(rhdr, &rlen, "content-type", "text/plain");
        char reply[128];
        int n = snprintf(reply, sizeof(reply), "h3-echo-sid=%lld-len=%zu", (long long)sid, blen);
        assert(kova_web_h3_server_send_response(a->srv, cid, sid, rhdr, rlen,
                                                (const uint8_t *)reply, (size_t)n) == KOVA_WEB_OK);
    }
    for (int i = 0; i < 15; i++) {
        (void)kova_web_h3_server_drive(a->srv, 15);
    }
    a->ok = 1;
    return NULL;
}

static void test_h3_loopback(const char *cert, const char *key) {
    kova_web_h3_config_t scfg;
    memset(&scfg, 0, sizeof(scfg));
    scfg.quic.cert_file = cert;
    scfg.quic.key_file = key;
    scfg.qpack_max_dtable_capacity = 4096;
    scfg.qpack_blocked_streams = 100;
    scfg.max_field_section_size = 65536;

    int32_t err = 0;
    void *srv = kova_web_h3_server_bind("127.0.0.1", 0, &scfg, &err);
    assert(srv && err == KOVA_WEB_OK);
    uint16_t port = kova_web_h3_server_local_port(srv);
    assert(port > 0);

    h3_srv_args_t sargs = { .srv = srv, .ok = 0 };
    pthread_t tid;
    assert(pthread_create(&tid, NULL, h3_server_thread, &sargs) == 0);

    kova_web_h3_config_t ccfg;
    memset(&ccfg, 0, sizeof(ccfg));
    ccfg.quic.ca_file = cert;

    void *cl = kova_web_h3_client_connect("127.0.0.1", port, "localhost", &ccfg, &err);
    assert(cl && err == KOVA_WEB_OK);

    uint8_t req1[512], req2[512];
    size_t l1 = 0, l2 = 0;
    append_hdr(req1, &l1, ":method", "GET");
    append_hdr(req1, &l1, ":scheme", "https");
    append_hdr(req1, &l1, ":authority", "localhost");
    append_hdr(req1, &l1, ":path", "/hello");
    int64_t sid1 = kova_web_h3_client_submit_request(cl, req1, l1, NULL, 0, &err);
    assert(sid1 >= 0 && err == KOVA_WEB_OK);

    append_hdr(req2, &l2, ":method", "POST");
    append_hdr(req2, &l2, ":scheme", "https");
    append_hdr(req2, &l2, ":authority", "localhost");
    append_hdr(req2, &l2, ":path", "/echo");
    int64_t sid2 = kova_web_h3_client_submit_request(cl, req2, l2, (const uint8_t *)"h3-body", 7, &err);
    assert(sid2 > sid1 && err == KOVA_WEB_OK);

    uint8_t hbuf[4096], bbuf[4096];
    size_t hlen = 0, blen = 0;
    int64_t got_sid = -1;
    assert(kova_web_h3_client_poll_response(cl, sid1, 5000, &got_sid, hbuf, sizeof(hbuf), &hlen,
                                            bbuf, sizeof(bbuf) - 1, &blen) == KOVA_WEB_OK);
    bbuf[blen] = '\0';
    assert(got_sid == sid1 && blen > 0 && strstr((const char *)bbuf, "len=0") != NULL);

    assert(kova_web_h3_client_poll_response(cl, sid2, 5000, &got_sid, hbuf, sizeof(hbuf), &hlen,
                                            bbuf, sizeof(bbuf) - 1, &blen) == KOVA_WEB_OK);
    bbuf[blen] = '\0';
    assert(got_sid == sid2 && blen > 0 && strstr((const char *)bbuf, "len=7") != NULL);

    assert(kova_web_h3_client_shutdown(cl) == KOVA_WEB_OK);
    kova_web_h3_client_destroy(cl);

    pthread_join(tid, NULL);
    assert(sargs.ok == 1);
    kova_web_h3_server_destroy(srv);
    printf("[PASS] C ABI test_h3_loopback\n");
}

typedef struct {
    void *handle;
    int expect_accept_ok;
    int accepted_ok;
} tls_accept_args_t;

static void *h2_tls_accept_thread(void *arg) {
    tls_accept_args_t *a = (tls_accept_args_t *)arg;
    int32_t err = 0;
    void *c = kova_web_h2_listener_accept(a->handle, 3000, &err);
    if (c) {
        a->accepted_ok = 1;
        (void)kova_web_h2_conn_pump(c, 50);
        kova_web_h2_conn_destroy(c);
    } else {
        a->accepted_ok = 0;
    }
    return NULL;
}

static void *quic_accept_thread(void *arg) {
    tls_accept_args_t *a = (tls_accept_args_t *)arg;
    int32_t err = 0;
    void *c = kova_web_quic_endpoint_accept(a->handle, 2000, &err);
    if (c) {
        a->accepted_ok = 1;
        kova_web_quic_conn_destroy(c);
    } else {
        a->accepted_ok = 0;
    }
    return NULL;
}

typedef struct {
    void *srv;
    volatile int stop;
} h3_drive_args_t;

static void *h3_drive_thread(void *arg) {
    h3_drive_args_t *a = (h3_drive_args_t *)arg;
    while (!a->stop) {
        (void)kova_web_h3_server_drive(a->srv, 20);
    }
    return NULL;
}

static void generate_test_cert(const char *san, char *cert_out, size_t csz, char *key_out, size_t ksz, const char *tag) {
    snprintf(cert_out, csz, "/tmp/kova_abi_%s_cert_%d.pem", tag, (int)getpid());
    snprintf(key_out, ksz, "/tmp/kova_abi_%s_key_%d.pem", tag, (int)getpid());
    char cmd[1024];
    snprintf(cmd, sizeof(cmd),
             "openssl req -newkey rsa:2048 -nodes -x509 -days 1 "
             "-subj /CN=localhost -addext subjectAltName=%s "
             "-keyout '%s' -out '%s' >/dev/null 2>&1",
             san, key_out, cert_out);
    int rc = system(cmd);
    assert(rc == 0);
}

static void test_tls_san_and_mtls_enforcement(void) {
    char dns_cert[256], dns_key[256];
    char ip_cert[256], ip_key[256];
    generate_test_cert("DNS:localhost", dns_cert, sizeof(dns_cert), dns_key, sizeof(dns_key), "dnsonly");
    generate_test_cert("DNS:localhost,IP:127.0.0.1", ip_cert, sizeof(ip_cert), ip_key, sizeof(ip_key), "ipsan");

    int32_t err = 0;

    /* 1. H2 TLS: IP-SAN mismatch MUST be rejected when server_name is NULL */
    {
        kova_web_h2_config_t scfg;
        memset(&scfg, 0, sizeof(scfg));
        scfg.cert_file = dns_cert;
        scfg.key_file = dns_key;
        void *lst = kova_web_h2_listener_bind("127.0.0.1", 0, 1, &scfg, &err);
        assert(lst && err == KOVA_WEB_OK);
        uint16_t port = kova_web_h2_listener_local_port(lst);

        tls_accept_args_t a = { .handle = lst, .expect_accept_ok = 0, .accepted_ok = -1 };
        pthread_t tid;
        assert(pthread_create(&tid, NULL, h2_tls_accept_thread, &a) == 0);

        kova_web_h2_config_t ccfg;
        memset(&ccfg, 0, sizeof(ccfg));
        ccfg.ca_file = dns_cert;
        void *cli = kova_web_h2_client_connect_tls("127.0.0.1", port, NULL, &ccfg, &err);
        assert(cli == NULL && (err == KOVA_WEB_ERR_TLS || err == KOVA_WEB_ERR_HANDSHAKE));
        pthread_join(tid, NULL);
        kova_web_h2_listener_destroy(lst);
    }

    /* 2. QUIC: IP-SAN mismatch MUST be rejected when server_name is NULL */
    {
        kova_web_quic_config_t scfg;
        memset(&scfg, 0, sizeof(scfg));
        scfg.alpn = "kova-quic";
        scfg.cert_file = dns_cert;
        scfg.key_file = dns_key;
        void *sep = kova_web_quic_endpoint_bind("127.0.0.1", 0, 1, &scfg, &err);
        assert(sep && err == KOVA_WEB_OK);
        uint16_t port = kova_web_quic_endpoint_local_port(sep);

        tls_accept_args_t a = { .handle = sep, .expect_accept_ok = 0, .accepted_ok = -1 };
        pthread_t tid;
        assert(pthread_create(&tid, NULL, quic_accept_thread, &a) == 0);

        kova_web_quic_config_t ccfg;
        memset(&ccfg, 0, sizeof(ccfg));
        ccfg.alpn = "kova-quic";
        ccfg.ca_file = dns_cert;
        void *cep = kova_web_quic_endpoint_bind("127.0.0.1", 0, 0, &ccfg, &err);
        assert(cep && err == KOVA_WEB_OK);
        void *cconn = kova_web_quic_endpoint_connect(cep, "127.0.0.1", port, NULL, 2000, &err);
        assert(cconn == NULL);
        kova_web_quic_endpoint_destroy(cep);
        pthread_join(tid, NULL);
        kova_web_quic_endpoint_destroy(sep);
    }

    /* 3. H3: IP-SAN mismatch rejected; IP-SAN present succeeds with server_name == NULL */
    {
        kova_web_h3_config_t scfg;
        memset(&scfg, 0, sizeof(scfg));
        scfg.quic.cert_file = dns_cert;
        scfg.quic.key_file = dns_key;
        void *srv = kova_web_h3_server_bind("127.0.0.1", 0, &scfg, &err);
        assert(srv && err == KOVA_WEB_OK);
        uint16_t port = kova_web_h3_server_local_port(srv);

        h3_drive_args_t da = { .srv = srv, .stop = 0 };
        pthread_t tid;
        assert(pthread_create(&tid, NULL, h3_drive_thread, &da) == 0);

        kova_web_h3_config_t ccfg;
        memset(&ccfg, 0, sizeof(ccfg));
        ccfg.quic.ca_file = dns_cert;
        ccfg.quic.handshake_timeout_ms = 2000;
        void *cl = kova_web_h3_client_connect("127.0.0.1", port, NULL, &ccfg, &err);
        assert(cl == NULL);
        da.stop = 1;
        pthread_join(tid, NULL);
        kova_web_h3_server_destroy(srv);
    }
    {
        kova_web_h3_config_t scfg;
        memset(&scfg, 0, sizeof(scfg));
        scfg.quic.cert_file = ip_cert;
        scfg.quic.key_file = ip_key;
        void *srv = kova_web_h3_server_bind("127.0.0.1", 0, &scfg, &err);
        assert(srv && err == KOVA_WEB_OK);
        uint16_t port = kova_web_h3_server_local_port(srv);

        h3_drive_args_t da = { .srv = srv, .stop = 0 };
        pthread_t tid;
        assert(pthread_create(&tid, NULL, h3_drive_thread, &da) == 0);

        kova_web_h3_config_t ccfg;
        memset(&ccfg, 0, sizeof(ccfg));
        ccfg.quic.ca_file = ip_cert;
        ccfg.quic.handshake_timeout_ms = 3000;
        void *cl = kova_web_h3_client_connect("127.0.0.1", port, NULL, &ccfg, &err);
        assert(cl != NULL && err == KOVA_WEB_OK);
        kova_web_h3_client_destroy(cl);
        da.stop = 1;
        pthread_join(tid, NULL);
        kova_web_h3_server_destroy(srv);
    }

    /* 4. Server mTLS (ca_file set): rejects client without cert, accepts client with valid cert */
    {
        kova_web_h2_config_t scfg;
        memset(&scfg, 0, sizeof(scfg));
        scfg.cert_file = ip_cert;
        scfg.key_file = ip_key;
        scfg.ca_file = ip_cert;
        void *lst = kova_web_h2_listener_bind("127.0.0.1", 0, 1, &scfg, &err);
        assert(lst && err == KOVA_WEB_OK);
        uint16_t port = kova_web_h2_listener_local_port(lst);

        /* Without client cert -> server MUST reject */
        tls_accept_args_t a1 = { .handle = lst, .expect_accept_ok = 0, .accepted_ok = -1 };
        pthread_t tid1;
        assert(pthread_create(&tid1, NULL, h2_tls_accept_thread, &a1) == 0);
        kova_web_h2_config_t ccfg1;
        memset(&ccfg1, 0, sizeof(ccfg1));
        ccfg1.ca_file = ip_cert;
        void *cli1 = kova_web_h2_client_connect_tls("127.0.0.1", port, "localhost", &ccfg1, &err);
        if (cli1) {
            (void)kova_web_h2_conn_pump(cli1, 200);
            kova_web_h2_conn_destroy(cli1);
        }
        pthread_join(tid1, NULL);
        assert(a1.accepted_ok == 0);

        /* With valid client cert -> server MUST accept */
        tls_accept_args_t a2 = { .handle = lst, .expect_accept_ok = 1, .accepted_ok = -1 };
        pthread_t tid2;
        assert(pthread_create(&tid2, NULL, h2_tls_accept_thread, &a2) == 0);
        kova_web_h2_config_t ccfg2;
        memset(&ccfg2, 0, sizeof(ccfg2));
        ccfg2.ca_file = ip_cert;
        ccfg2.cert_file = ip_cert;
        ccfg2.key_file = ip_key;
        void *cli2 = kova_web_h2_client_connect_tls("127.0.0.1", port, "localhost", &ccfg2, &err);
        assert(cli2 != NULL && err == KOVA_WEB_OK);
        pthread_join(tid2, NULL);
        assert(a2.accepted_ok == 1);
        kova_web_h2_conn_destroy(cli2);
        kova_web_h2_listener_destroy(lst);
    }

    remove(dns_cert);
    remove(dns_key);
    remove(ip_cert);
    remove(ip_key);
    printf("[PASS] C ABI test_tls_san_and_mtls_enforcement\n");
}

int main(void) {
    test_h2_sansio_multiplex_and_goaway();

    const char *cert = getenv("KOVA_TEST_CERT");
    const char *key = getenv("KOVA_TEST_KEY");
    char cert_buf[256], key_buf[256];
    int created_tmp = 0;
    if (!cert || !key) {
        generate_test_cert("DNS:localhost,IP:127.0.0.1", cert_buf, sizeof(cert_buf), key_buf, sizeof(key_buf), "main");
        cert = cert_buf;
        key = key_buf;
        created_tmp = 1;
    }

    test_quic_loopback(cert, key);
    test_h3_loopback(cert, key);
    test_tls_san_and_mtls_enforcement();

    if (created_tmp) {
        remove(cert_buf);
        remove(key_buf);
    }
    printf("ALL C ABI TRANSPORT TESTS PASSED!\n");
    return 0;
}
