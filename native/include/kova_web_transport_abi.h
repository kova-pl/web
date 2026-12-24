/*
 * Kova Web Transport Private C ABI Seam
 *
 * Strictly backend-agnostic C99 ABI for HTTP/2, QUIC, and HTTP/3 transport
 * operations. Implementations behind this header may be swapped freely
 * without changing any public Kova module, type, method, or error variant.
 *
 * Memory & ownership contract:
 *   - All input pointers are borrowed solely for the duration of the call.
 *   - All returned opaque handles are owned by the caller and MUST be
 *     released with the matching `*_destroy` function.
 *   - Header blocks use a flat length-prefixed binary encoding:
 *       repeated [u32_le name_len][name_bytes][u32_le value_len][value_bytes]
 */

#ifndef KOVA_WEB_TRANSPORT_ABI_H
#define KOVA_WEB_TRANSPORT_ABI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* -------------------------------------------------------------------------
 * Common status / error codes (0 = success, < 0 = error)
 * ------------------------------------------------------------------------- */

#define KOVA_WEB_OK                      0
#define KOVA_WEB_ERR_INVALID            -1
#define KOVA_WEB_ERR_IO                 -2
#define KOVA_WEB_ERR_TLS                -3
#define KOVA_WEB_ERR_PROTOCOL           -4
#define KOVA_WEB_ERR_FLOW_CONTROL       -5
#define KOVA_WEB_ERR_STREAM_CLOSED      -6
#define KOVA_WEB_ERR_STREAM_RESET       -7
#define KOVA_WEB_ERR_GOAWAY             -8
#define KOVA_WEB_ERR_HEADER_TOO_LARGE   -9
#define KOVA_WEB_ERR_FRAME_TOO_LARGE    -10
#define KOVA_WEB_ERR_TIMED_OUT          -11
#define KOVA_WEB_ERR_CANCELED           -12
#define KOVA_WEB_ERR_CLOSED             -13
#define KOVA_WEB_ERR_WOULD_BLOCK        -14
#define KOVA_WEB_ERR_OUT_OF_MEMORY      -15
#define KOVA_WEB_ERR_HANDSHAKE          -16
#define KOVA_WEB_ERR_STREAM_LIMIT       -17
#define KOVA_WEB_ERR_DATAGRAM_TOO_LARGE -18
#define KOVA_WEB_ERR_DATAGRAM_UNSUPP    -19
#define KOVA_WEB_ERR_QPACK              -20
#define KOVA_WEB_ERR_BUFFER_TOO_SMALL   -21
#define KOVA_WEB_ERR_INTERNAL           -22

/* ABI version constant for sanity checking */
#define KOVA_WEB_TRANSPORT_ABI_VERSION  1

uint32_t kova_web_transport_abi_version(void);

/* -------------------------------------------------------------------------
 * HTTP/2 Transport ABI
 * ------------------------------------------------------------------------- */

#define KOVA_WEB_H2_EVT_NONE           0
#define KOVA_WEB_H2_EVT_HEADERS        1
#define KOVA_WEB_H2_EVT_DATA           2
#define KOVA_WEB_H2_EVT_STREAM_END     3
#define KOVA_WEB_H2_EVT_STREAM_RESET   4
#define KOVA_WEB_H2_EVT_GOAWAY         5
#define KOVA_WEB_H2_EVT_WINDOW_UPDATE  6
#define KOVA_WEB_H2_EVT_PING_ACK       7
#define KOVA_WEB_H2_EVT_CLOSED         8

#define KOVA_WEB_H2_FLAG_END_STREAM    1u

typedef struct kova_web_h2_config {
    uint32_t max_concurrent_streams;
    uint32_t initial_window_size;
    uint32_t initial_conn_window_size;
    uint32_t max_frame_size;
    uint32_t max_header_list_size;
    uint32_t reserved;
    int64_t  idle_timeout_ms;
    int64_t  request_timeout_ms;
    int32_t  insecure_skip_verify;
    int32_t  reserved2;
    const char *cert_file;
    const char *key_file;
    const char *ca_file;
} kova_web_h2_config_t;

/* Sans-IO session constructors */
void *kova_web_h2_conn_new_client(const kova_web_h2_config_t *cfg, int32_t *out_err);
void *kova_web_h2_conn_new_server(const kova_web_h2_config_t *cfg, int32_t *out_err);

/* Socket-backed client constructors (h2c prior-knowledge & TLS ALPN h2) */
void *kova_web_h2_client_connect_tcp(
    const char *host,
    uint16_t port,
    const kova_web_h2_config_t *cfg,
    int32_t *out_err);

void *kova_web_h2_client_connect_tls(
    const char *host,
    uint16_t port,
    const char *sni,
    const kova_web_h2_config_t *cfg,
    int32_t *out_err);

/* Socket-backed server listener */
void *kova_web_h2_listener_bind(
    const char *host,
    uint16_t port,
    int32_t use_tls,
    const kova_web_h2_config_t *cfg,
    int32_t *out_err);

uint16_t kova_web_h2_listener_local_port(void *listener);
void *kova_web_h2_listener_accept(void *listener, int64_t timeout_ms, int32_t *out_err);
void kova_web_h2_listener_destroy(void *listener);

/* Connection lifecycle and I/O */
void kova_web_h2_conn_destroy(void *conn);
int64_t kova_web_h2_conn_feed(void *conn, const uint8_t *data, size_t len, int32_t *out_err);
int64_t kova_web_h2_conn_drain(void *conn, uint8_t *out, size_t cap, int32_t *out_err);
int32_t kova_web_h2_conn_pump(void *conn, int64_t timeout_ms);
int32_t kova_web_h2_conn_is_closed(void *conn);
int64_t kova_web_h2_conn_alpn(void *conn, uint8_t *out, size_t cap);

/* Stream submission & control */
int32_t kova_web_h2_submit_request(
    void *conn,
    const uint8_t *hdr_block,
    size_t hdr_len,
    const uint8_t *body,
    size_t body_len,
    int32_t end_stream,
    int32_t *out_err);

int32_t kova_web_h2_submit_response(
    void *conn,
    int32_t stream_id,
    const uint8_t *hdr_block,
    size_t hdr_len,
    const uint8_t *body,
    size_t body_len,
    int32_t end_stream);

int32_t kova_web_h2_submit_data(
    void *conn,
    int32_t stream_id,
    const uint8_t *data,
    size_t len,
    int32_t end_stream);

int32_t kova_web_h2_reset_stream(void *conn, int32_t stream_id, uint32_t error_code);
int32_t kova_web_h2_goaway(
    void *conn,
    int32_t last_stream_id,
    uint32_t error_code,
    const uint8_t *debug,
    size_t debug_len);
int32_t kova_web_h2_ping(void *conn, uint64_t opaque_data);
int32_t kova_web_h2_consume_window(void *conn, int32_t stream_id, uint32_t bytes);

int32_t kova_web_h2_get_windows(
    void *conn,
    int32_t stream_id,
    int32_t *conn_send,
    int32_t *conn_recv,
    int32_t *stream_send,
    int32_t *stream_recv);

int32_t kova_web_h2_poll_event(
    void *conn,
    int64_t timeout_ms,
    int32_t *out_kind,
    int32_t *out_stream_id,
    uint32_t *out_flags_or_err,
    uint8_t *out_buf,
    size_t out_cap,
    size_t *out_len);

/* -------------------------------------------------------------------------
 * QUIC Transport ABI
 * ------------------------------------------------------------------------- */

typedef struct kova_web_quic_config {
    const char *alpn;
    const char *cert_file;
    const char *key_file;
    const char *ca_file;
    int32_t  insecure_skip_verify;
    int32_t  enable_datagrams;
    uint64_t max_idle_timeout_ms;
    uint64_t initial_max_data;
    uint64_t initial_max_stream_data_bidi;
    uint64_t initial_max_stream_data_uni;
    uint64_t initial_max_streams_bidi;
    uint64_t initial_max_streams_uni;
    uint64_t max_datagram_frame_size;
    int64_t  handshake_timeout_ms;
} kova_web_quic_config_t;

void *kova_web_quic_endpoint_bind(
    const char *host,
    uint16_t port,
    int32_t is_server,
    const kova_web_quic_config_t *cfg,
    int32_t *out_err);

uint16_t kova_web_quic_endpoint_local_port(void *ep);
void kova_web_quic_endpoint_destroy(void *ep);

void *kova_web_quic_endpoint_connect(
    void *ep,
    const char *host,
    uint16_t port,
    const char *server_name,
    int64_t timeout_ms,
    int32_t *out_err);

void *kova_web_quic_endpoint_accept(
    void *ep,
    int64_t timeout_ms,
    int32_t *out_err);

void kova_web_quic_conn_destroy(void *conn);
int32_t kova_web_quic_conn_drive(void *conn, int64_t timeout_ms);
int32_t kova_web_quic_conn_is_established(void *conn);
int32_t kova_web_quic_conn_is_closed(void *conn);
int64_t kova_web_quic_conn_alpn(void *conn, uint8_t *out, size_t cap);
int32_t kova_web_quic_conn_close(void *conn, uint64_t app_err, const char *reason);

int64_t kova_web_quic_open_bidi_stream(void *conn, int32_t *out_err);
int64_t kova_web_quic_open_uni_stream(void *conn, int32_t *out_err);

int64_t kova_web_quic_write_stream(
    void *conn,
    int64_t stream_id,
    const uint8_t *data,
    size_t len,
    int32_t fin,
    int32_t *out_err);

int64_t kova_web_quic_read_stream(
    void *conn,
    int64_t stream_id,
    int64_t timeout_ms,
    uint8_t *out,
    size_t cap,
    int32_t *out_fin,
    int32_t *out_err);

int32_t kova_web_quic_poll_stream(
    void *conn,
    int64_t timeout_ms,
    int64_t *out_stream_id,
    uint8_t *out,
    size_t cap,
    size_t *out_len,
    int32_t *out_fin);

int32_t kova_web_quic_reset_stream(void *conn, int64_t stream_id, uint64_t app_err);
int32_t kova_web_quic_stop_sending(void *conn, int64_t stream_id, uint64_t app_err);

int64_t kova_web_quic_max_datagram_size(void *conn);
int32_t kova_web_quic_send_datagram(void *conn, const uint8_t *data, size_t len);
int32_t kova_web_quic_recv_datagram(
    void *conn,
    int64_t timeout_ms,
    uint8_t *out,
    size_t cap,
    size_t *out_len);

/* -------------------------------------------------------------------------
 * HTTP/3 Transport ABI (QPACK + H3 framing over QUIC)
 * ------------------------------------------------------------------------- */

typedef struct kova_web_h3_config {
    kova_web_quic_config_t quic;
    uint64_t qpack_max_dtable_capacity;
    uint64_t qpack_blocked_streams;
    uint64_t max_field_section_size;
    int64_t  request_timeout_ms;
} kova_web_h3_config_t;

void *kova_web_h3_client_connect(
    const char *host,
    uint16_t port,
    const char *server_name,
    const kova_web_h3_config_t *cfg,
    int32_t *out_err);

void kova_web_h3_client_destroy(void *client);

int64_t kova_web_h3_client_submit_request(
    void *client,
    const uint8_t *hdr_block,
    size_t hdr_len,
    const uint8_t *body,
    size_t body_len,
    int32_t *out_err);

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
    size_t *body_len);

int32_t kova_web_h3_client_cancel_stream(void *client, int64_t stream_id, uint64_t app_err);
int32_t kova_web_h3_client_shutdown(void *client);

void *kova_web_h3_server_bind(
    const char *host,
    uint16_t port,
    const kova_web_h3_config_t *cfg,
    int32_t *out_err);

uint16_t kova_web_h3_server_local_port(void *server);
void kova_web_h3_server_destroy(void *server);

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
    size_t *body_len);

int32_t kova_web_h3_server_send_response(
    void *server,
    uint64_t conn_id,
    int64_t stream_id,
    const uint8_t *hdr_block,
    size_t hdr_len,
    const uint8_t *body,
    size_t body_len);

int32_t kova_web_h3_server_drive(void *server, int64_t timeout_ms);
int32_t kova_web_h3_server_goaway(void *server, uint64_t conn_id);

#ifdef __cplusplus
}
#endif

#endif /* KOVA_WEB_TRANSPORT_ABI_H */
