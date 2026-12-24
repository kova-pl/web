#include "transport_common.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static pthread_once_t g_tls_once = PTHREAD_ONCE_INIT;

static void do_tls_global_init(void) {
    (void)gnutls_global_init();
}

void kova_tls_global_ensure(void) {
    pthread_once(&g_tls_once, do_tls_global_init);
}

uint32_t kova_web_transport_abi_version(void) {
    return KOVA_WEB_TRANSPORT_ABI_VERSION;
}

uint64_t kova_now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

int64_t kova_now_ms(void) {
    return (int64_t)(kova_now_ns() / 1000000ULL);
}

int kova_random_bytes(uint8_t *buf, size_t len) {
    kova_tls_global_ensure();
    return gnutls_rnd(GNUTLS_RND_RANDOM, buf, len) == 0 ? 0 : -1;
}

char *kova_dup_opt_str(const char *s, int *out_oom) {
    if (out_oom) *out_oom = 0;
    if (!s || !s[0]) return NULL;
    size_t n = strlen(s);
    char *p = (char *)malloc(n + 1);
    if (!p) {
        if (out_oom) *out_oom = 1;
        return NULL;
    }
    memcpy(p, s, n + 1);
    return p;
}

void kova_buf_init(kova_buf_t *b) {
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

void kova_buf_free(kova_buf_t *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

void kova_buf_clear(kova_buf_t *b) {
    b->len = 0;
}

int kova_buf_reserve(kova_buf_t *b, size_t add) {
    if (add > SIZE_MAX - b->len) {
        return -1;
    }
    size_t need = b->len + add;
    if (need <= b->cap) {
        return 0;
    }
    size_t ncap = b->cap ? b->cap : 256;
    while (ncap < need) {
        if (ncap > SIZE_MAX / 2) {
            ncap = need;
            break;
        }
        ncap *= 2;
    }
    uint8_t *nd = (uint8_t *)realloc(b->data, ncap);
    if (!nd) {
        return -1;
    }
    b->data = nd;
    b->cap = ncap;
    return 0;
}

int kova_buf_append(kova_buf_t *b, const uint8_t *src, size_t len) {
    if (len == 0) {
        return 0;
    }
    if (!src) {
        return -1;
    }
    if (kova_buf_reserve(b, len) != 0) {
        return -1;
    }
    memcpy(b->data + b->len, src, len);
    b->len += len;
    return 0;
}

int kova_buf_append_u32_le(kova_buf_t *b, uint32_t v) {
    uint8_t le[4];
    le[0] = (uint8_t)(v & 0xffu);
    le[1] = (uint8_t)((v >> 8) & 0xffu);
    le[2] = (uint8_t)((v >> 16) & 0xffu);
    le[3] = (uint8_t)((v >> 24) & 0xffu);
    return kova_buf_append(b, le, 4);
}

void kova_buf_consume(kova_buf_t *b, size_t n) {
    if (n == 0) {
        return;
    }
    if (n >= b->len) {
        b->len = 0;
        return;
    }
    memmove(b->data, b->data + n, b->len - n);
    b->len -= n;
}

int kova_hdr_block_append(
    kova_buf_t *dst,
    const uint8_t *name,
    size_t name_len,
    const uint8_t *value,
    size_t value_len) {
    if (name_len > UINT32_MAX || value_len > UINT32_MAX) {
        return -1;
    }
    if (kova_buf_append_u32_le(dst, (uint32_t)name_len) != 0) return -1;
    if (kova_buf_append(dst, name, name_len) != 0) return -1;
    if (kova_buf_append_u32_le(dst, (uint32_t)value_len) != 0) return -1;
    if (kova_buf_append(dst, value, value_len) != 0) return -1;
    return 0;
}

static uint32_t read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0]
        | ((uint32_t)p[1] << 8)
        | ((uint32_t)p[2] << 16)
        | ((uint32_t)p[3] << 24);
}

int kova_hdr_block_parse(const uint8_t *block, size_t len, kova_hdr_list_t *out) {
    out->items = NULL;
    out->count = 0;
    if (len == 0) {
        return 0;
    }
    if (!block) {
        return KOVA_WEB_ERR_INVALID;
    }
    size_t pos = 0;
    size_t count = 0;
    while (pos < len) {
        if (len - pos < 4) return KOVA_WEB_ERR_INVALID;
        uint32_t nlen = read_u32_le(block + pos);
        pos += 4;
        if (len - pos < nlen) return KOVA_WEB_ERR_INVALID;
        pos += nlen;
        if (len - pos < 4) return KOVA_WEB_ERR_INVALID;
        uint32_t vlen = read_u32_le(block + pos);
        pos += 4;
        if (len - pos < vlen) return KOVA_WEB_ERR_INVALID;
        pos += vlen;
        count++;
        if (count > 512) return KOVA_WEB_ERR_HEADER_TOO_LARGE;
    }
    if (count == 0) {
        return 0;
    }
    kova_hdr_entry_t *items = (kova_hdr_entry_t *)calloc(count, sizeof(kova_hdr_entry_t));
    if (!items) {
        return KOVA_WEB_ERR_OUT_OF_MEMORY;
    }
    pos = 0;
    for (size_t i = 0; i < count; i++) {
        uint32_t nlen = read_u32_le(block + pos);
        pos += 4;
        items[i].name = block + pos;
        items[i].name_len = nlen;
        pos += nlen;
        uint32_t vlen = read_u32_le(block + pos);
        pos += 4;
        items[i].value = block + pos;
        items[i].value_len = vlen;
        pos += vlen;
    }
    out->items = items;
    out->count = count;
    return 0;
}

void kova_hdr_list_free(kova_hdr_list_t *list) {
    free(list->items);
    list->items = NULL;
    list->count = 0;
}

int kova_set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return -1;
    return 0;
}

int kova_resolve_addr(
    const char *host,
    uint16_t port,
    int socktype,
    struct sockaddr_storage *out_addr,
    socklen_t *out_addrlen) {
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = socktype;
    char port_buf[16];
    snprintf(port_buf, sizeof(port_buf), "%u", (unsigned)port);
    struct addrinfo *res = NULL;
    int rv = getaddrinfo(host && host[0] ? host : "127.0.0.1", port_buf, &hints, &res);
    if (rv != 0 || !res) {
        return -1;
    }
    /* Prefer IPv4 if present for dual-stack loopback consistency when binding/connecting */
    struct addrinfo *chosen = res;
    for (struct addrinfo *rp = res; rp; rp = rp->ai_next) {
        if (rp->ai_family == AF_INET) {
            chosen = rp;
            break;
        }
    }
    memset(out_addr, 0, sizeof(*out_addr));
    memcpy(out_addr, chosen->ai_addr, chosen->ai_addrlen);
    *out_addrlen = (socklen_t)chosen->ai_addrlen;
    freeaddrinfo(res);
    return 0;
}

int kova_poll_fd(int fd, short events, int64_t timeout_ms) {
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = events;
    pfd.revents = 0;
    int64_t deadline = timeout_ms > 0 ? (kova_now_ms() + timeout_ms) : 0;
    for (;;) {
        int tmo;
        if (timeout_ms < 0) {
            tmo = -1;
        } else if (timeout_ms == 0) {
            tmo = 0;
        } else {
            int64_t rem = deadline - kova_now_ms();
            if (rem <= 0) return 0;
            tmo = rem > 2147483647 ? 2147483647 : (int)rem;
        }
        int rv = poll(&pfd, 1, tmo);
        if (rv < 0 && errno == EINTR) {
            continue;
        }
        return rv;
    }
}

int kova_tcp_connect(const char *host, uint16_t port, int64_t timeout_ms, int32_t *out_err) {
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    char port_buf[16];
    snprintf(port_buf, sizeof(port_buf), "%u", (unsigned)port);
    struct addrinfo *res = NULL;
    if (getaddrinfo(host && host[0] ? host : "127.0.0.1", port_buf, &hints, &res) != 0 || !res) {
        kova_set_err(out_err, KOVA_WEB_ERR_IO);
        return -1;
    }

    int64_t total_ms = timeout_ms > 0 ? timeout_ms : 5000;
    int64_t deadline = kova_now_ms() + total_ms;
    int last_err = KOVA_WEB_ERR_IO;

    for (struct addrinfo *rp = res; rp; rp = rp->ai_next) {
        int fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) continue;
        int one = 1;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifdef SO_NOSIGPIPE
        (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
        if (kova_set_nonblocking(fd) != 0) {
            close(fd);
            continue;
        }
        int rv = connect(fd, rp->ai_addr, rp->ai_addrlen);
        if (rv == 0) {
            freeaddrinfo(res);
            kova_set_err(out_err, KOVA_WEB_OK);
            return fd;
        }
        if (errno != EINPROGRESS) {
            close(fd);
            continue;
        }
        int64_t rem = deadline - kova_now_ms();
        if (rem <= 0) {
            close(fd);
            last_err = KOVA_WEB_ERR_TIMED_OUT;
            break;
        }
        int pr = kova_poll_fd(fd, POLLOUT, rem);
        if (pr <= 0) {
            close(fd);
            last_err = (pr == 0) ? KOVA_WEB_ERR_TIMED_OUT : KOVA_WEB_ERR_IO;
            if (pr == 0) break;
            continue;
        }
        int so_err = 0;
        socklen_t so_len = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) == 0 && so_err == 0) {
            freeaddrinfo(res);
            kova_set_err(out_err, KOVA_WEB_OK);
            return fd;
        }
        close(fd);
    }

    freeaddrinfo(res);
    kova_set_err(out_err, last_err);
    return -1;
}

int kova_tcp_listen(const char *host, uint16_t port, uint16_t *out_port, int32_t *out_err) {
    struct sockaddr_storage addr;
    socklen_t addrlen = 0;
    if (kova_resolve_addr(host, port, SOCK_STREAM, &addr, &addrlen) != 0) {
        kova_set_err(out_err, KOVA_WEB_ERR_IO);
        return -1;
    }
    int fd = socket(addr.ss_family, SOCK_STREAM, 0);
    if (fd < 0) {
        kova_set_err(out_err, KOVA_WEB_ERR_IO);
        return -1;
    }
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_NOSIGPIPE
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    if (bind(fd, (const struct sockaddr *)&addr, addrlen) != 0) {
        close(fd);
        kova_set_err(out_err, KOVA_WEB_ERR_IO);
        return -1;
    }
    if (listen(fd, 128) != 0) {
        close(fd);
        kova_set_err(out_err, KOVA_WEB_ERR_IO);
        return -1;
    }
    if (kova_set_nonblocking(fd) != 0) {
        close(fd);
        kova_set_err(out_err, KOVA_WEB_ERR_IO);
        return -1;
    }
    if (out_port) {
        struct sockaddr_storage bound;
        socklen_t blen = sizeof(bound);
        if (getsockname(fd, (struct sockaddr *)&bound, &blen) == 0) {
            if (bound.ss_family == AF_INET) {
                *out_port = ntohs(((struct sockaddr_in *)&bound)->sin_port);
            } else if (bound.ss_family == AF_INET6) {
                *out_port = ntohs(((struct sockaddr_in6 *)&bound)->sin6_port);
            }
        }
    }
    kova_set_err(out_err, KOVA_WEB_OK);
    return fd;
}

int kova_udp_bind(
    const char *host,
    uint16_t port,
    struct sockaddr_storage *out_addr,
    socklen_t *out_addrlen,
    uint16_t *out_port,
    int32_t *out_err) {
    struct sockaddr_storage addr;
    socklen_t addrlen = 0;
    if (kova_resolve_addr(host, port, SOCK_DGRAM, &addr, &addrlen) != 0) {
        kova_set_err(out_err, KOVA_WEB_ERR_IO);
        return -1;
    }
    int fd = socket(addr.ss_family, SOCK_DGRAM, 0);
    if (fd < 0) {
        kova_set_err(out_err, KOVA_WEB_ERR_IO);
        return -1;
    }
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(fd, (const struct sockaddr *)&addr, addrlen) != 0) {
        close(fd);
        kova_set_err(out_err, KOVA_WEB_ERR_IO);
        return -1;
    }
    if (kova_set_nonblocking(fd) != 0) {
        close(fd);
        kova_set_err(out_err, KOVA_WEB_ERR_IO);
        return -1;
    }
    struct sockaddr_storage bound;
    socklen_t blen = sizeof(bound);
    if (getsockname(fd, (struct sockaddr *)&bound, &blen) != 0) {
        close(fd);
        kova_set_err(out_err, KOVA_WEB_ERR_IO);
        return -1;
    }
    if (out_addr) *out_addr = bound;
    if (out_addrlen) *out_addrlen = blen;
    if (out_port) {
        if (bound.ss_family == AF_INET) {
            *out_port = ntohs(((struct sockaddr_in *)&bound)->sin_port);
        } else if (bound.ss_family == AF_INET6) {
            *out_port = ntohs(((struct sockaddr_in6 *)&bound)->sin6_port);
        }
    }
    kova_set_err(out_err, KOVA_WEB_OK);
    return fd;
}

int kova_is_numeric_host(const char *host) {
    if (!host || !host[0]) return 1;
    uint8_t dst[16];
    return inet_pton(AF_INET, host, dst) == 1 || inet_pton(AF_INET6, host, dst) == 1;
}

int kova_tls_creds_server(
    const char *cert_file,
    const char *key_file,
    const char *ca_file,
    gnutls_certificate_credentials_t *out_creds) {
    kova_tls_global_ensure();
    if (!cert_file || !cert_file[0] || !key_file || !key_file[0]) {
        return KOVA_WEB_ERR_INVALID;
    }
    gnutls_certificate_credentials_t creds = NULL;
    if (gnutls_certificate_allocate_credentials(&creds) != 0) {
        return KOVA_WEB_ERR_TLS;
    }
    if (gnutls_certificate_set_x509_key_file(creds, cert_file, key_file, GNUTLS_X509_FMT_PEM) != 0) {
        gnutls_certificate_free_credentials(creds);
        return KOVA_WEB_ERR_TLS;
    }
    if (ca_file && ca_file[0]) {
        if (gnutls_certificate_set_x509_trust_file(creds, ca_file, GNUTLS_X509_FMT_PEM) <= 0) {
            gnutls_certificate_free_credentials(creds);
            return KOVA_WEB_ERR_TLS;
        }
    }
    *out_creds = creds;
    return KOVA_WEB_OK;
}

int kova_shared_creds_new_server(
    const char *cert_file,
    const char *key_file,
    const char *ca_file,
    kova_shared_creds_t **out) {
    gnutls_certificate_credentials_t creds = NULL;
    int rc = kova_tls_creds_server(cert_file, key_file, ca_file, &creds);
    if (rc != KOVA_WEB_OK) return rc;
    kova_shared_creds_t *sc = (kova_shared_creds_t *)calloc(1, sizeof(kova_shared_creds_t));
    if (!sc) {
        gnutls_certificate_free_credentials(creds);
        return KOVA_WEB_ERR_OUT_OF_MEMORY;
    }
    pthread_mutex_init(&sc->mu, NULL);
    sc->refcount = 1;
    sc->require_client_cert = (ca_file && ca_file[0]) ? 1 : 0;
    sc->creds = creds;
    *out = sc;
    return KOVA_WEB_OK;
}

void kova_shared_creds_retain(kova_shared_creds_t *sc) {
    if (!sc) return;
    pthread_mutex_lock(&sc->mu);
    sc->refcount++;
    pthread_mutex_unlock(&sc->mu);
}

void kova_shared_creds_release(kova_shared_creds_t *sc) {
    if (!sc) return;
    pthread_mutex_lock(&sc->mu);
    int left = --sc->refcount;
    pthread_mutex_unlock(&sc->mu);
    if (left == 0) {
        if (sc->creds) gnutls_certificate_free_credentials(sc->creds);
        pthread_mutex_destroy(&sc->mu);
        free(sc);
    }
}

int kova_tls_creds_client(
    const char *ca_file,
    const char *cert_file,
    const char *key_file,
    int32_t insecure_skip_verify,
    gnutls_certificate_credentials_t *out_creds) {
    kova_tls_global_ensure();
    int has_cert = (cert_file && cert_file[0]) ? 1 : 0;
    int has_key = (key_file && key_file[0]) ? 1 : 0;
    if (has_cert != has_key) {
        return KOVA_WEB_ERR_INVALID;
    }
    gnutls_certificate_credentials_t creds = NULL;
    if (gnutls_certificate_allocate_credentials(&creds) != 0) {
        return KOVA_WEB_ERR_TLS;
    }
    if (has_cert && has_key) {
        if (gnutls_certificate_set_x509_key_file(creds, cert_file, key_file, GNUTLS_X509_FMT_PEM) != 0) {
            gnutls_certificate_free_credentials(creds);
            return KOVA_WEB_ERR_TLS;
        }
    }
    if (ca_file && ca_file[0]) {
        if (gnutls_certificate_set_x509_trust_file(creds, ca_file, GNUTLS_X509_FMT_PEM) <= 0) {
            gnutls_certificate_free_credentials(creds);
            return KOVA_WEB_ERR_TLS;
        }
    } else if (!insecure_skip_verify) {
        if (gnutls_certificate_set_x509_system_trust(creds) < 0) {
            gnutls_certificate_free_credentials(creds);
            return KOVA_WEB_ERR_TLS;
        }
    }
    *out_creds = creds;
    return KOVA_WEB_OK;
}

int kova_tls_handshake_fd(gnutls_session_t tls, int fd, int64_t timeout_ms) {
    int64_t deadline = kova_now_ms() + (timeout_ms > 0 ? timeout_ms : 5000);
    for (;;) {
        int rv = gnutls_handshake(tls);
        if (rv == GNUTLS_E_SUCCESS) {
            return KOVA_WEB_OK;
        }
        if (gnutls_error_is_fatal(rv)) {
            return KOVA_WEB_ERR_HANDSHAKE;
        }
        int64_t rem = deadline - kova_now_ms();
        if (rem <= 0) {
            return KOVA_WEB_ERR_TIMED_OUT;
        }
        short ev = gnutls_record_get_direction(tls) ? POLLOUT : POLLIN;
        int pr = kova_poll_fd(fd, ev, rem);
        if (pr == 0) {
            return KOVA_WEB_ERR_TIMED_OUT;
        }
        if (pr < 0) {
            return KOVA_WEB_ERR_IO;
        }
    }
}
