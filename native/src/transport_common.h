#ifndef KOVA_WEB_TRANSPORT_COMMON_H
#define KOVA_WEB_TRANSPORT_COMMON_H

#include "kova_web_transport_abi.h"

#include <gnutls/crypto.h>
#include <gnutls/gnutls.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/types.h>

typedef struct kova_buf {
    uint8_t *data;
    size_t len;
    size_t cap;
} kova_buf_t;

typedef struct kova_hdr_entry {
    const uint8_t *name;
    size_t name_len;
    const uint8_t *value;
    size_t value_len;
} kova_hdr_entry_t;

typedef struct kova_hdr_list {
    kova_hdr_entry_t *items;
    size_t count;
} kova_hdr_list_t;

typedef struct kova_shared_creds {
    pthread_mutex_t mu;
    int refcount;
    int require_client_cert;
    gnutls_certificate_credentials_t creds;
} kova_shared_creds_t;

void kova_tls_global_ensure(void);

uint64_t kova_now_ns(void);
int64_t kova_now_ms(void);
int kova_random_bytes(uint8_t *buf, size_t len);
char *kova_dup_opt_str(const char *s, int *out_oom);

void kova_buf_init(kova_buf_t *b);
void kova_buf_free(kova_buf_t *b);
void kova_buf_clear(kova_buf_t *b);
int kova_buf_reserve(kova_buf_t *b, size_t add);
int kova_buf_append(kova_buf_t *b, const uint8_t *src, size_t len);
int kova_buf_append_u32_le(kova_buf_t *b, uint32_t v);
void kova_buf_consume(kova_buf_t *b, size_t n);

int kova_hdr_block_append(
    kova_buf_t *dst,
    const uint8_t *name,
    size_t name_len,
    const uint8_t *value,
    size_t value_len);

int kova_hdr_block_parse(
    const uint8_t *block,
    size_t len,
    kova_hdr_list_t *out);

void kova_hdr_list_free(kova_hdr_list_t *list);

int kova_set_nonblocking(int fd);
int kova_resolve_addr(
    const char *host,
    uint16_t port,
    int socktype,
    struct sockaddr_storage *out_addr,
    socklen_t *out_addrlen);
int kova_tcp_connect(const char *host, uint16_t port, int64_t timeout_ms, int32_t *out_err);
int kova_tcp_listen(const char *host, uint16_t port, uint16_t *out_port, int32_t *out_err);
int kova_udp_bind(
    const char *host,
    uint16_t port,
    struct sockaddr_storage *out_addr,
    socklen_t *out_addrlen,
    uint16_t *out_port,
    int32_t *out_err);
int kova_poll_fd(int fd, short events, int64_t timeout_ms);
int kova_is_numeric_host(const char *host);

int kova_tls_creds_server(
    const char *cert_file,
    const char *key_file,
    const char *ca_file,
    gnutls_certificate_credentials_t *out_creds);

int kova_shared_creds_new_server(
    const char *cert_file,
    const char *key_file,
    const char *ca_file,
    kova_shared_creds_t **out);
void kova_shared_creds_retain(kova_shared_creds_t *sc);
void kova_shared_creds_release(kova_shared_creds_t *sc);

int kova_tls_creds_client(
    const char *ca_file,
    const char *cert_file,
    const char *key_file,
    int32_t insecure_skip_verify,
    gnutls_certificate_credentials_t *out_creds);

int kova_tls_handshake_fd(gnutls_session_t tls, int fd, int64_t timeout_ms);

static inline void kova_set_err(int32_t *out_err, int32_t code) {
    if (out_err) {
        *out_err = code;
    }
}

#endif /* KOVA_WEB_TRANSPORT_COMMON_H */
