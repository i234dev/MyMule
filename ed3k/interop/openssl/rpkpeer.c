/*
 * rpkpeer: independent ed3k transport peer on libssl (OpenSSL >= 3.5).
 *
 * TLS 1.3 over TCP with the ed3k RPK profile (Protocol.md 4.1):
 *   - RFC 7250 raw public keys only (Ed25519), no X.509, mutual authentication;
 *   - key exchange X25519 only, signature algorithm Ed25519 only;
 *   - ALPN "ed3k/1", no SNI, no tickets.
 *
 * It never trusts "the handshake finished": afterwards it checks the negotiated
 * certificate types, the peer's raw key, TLS version, ALPN and group, and writes a
 * JSON report. See ../README.md for the command line and the report format.
 *
 * Written independently of the Go code; shares nothing with it, not even the node
 * ID function (BLAKE3 below is a minimal single-block implementation, checked
 * against the spec vector in the README).
 */
#include <errno.h>
#include <netdb.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/ssl.h>
#include <openssl/tls1.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

/* ------------------------------------------------------------------ BLAKE3 */

static const uint32_t B3_IV[8] = {0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
                                  0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19};
static const uint8_t B3_PERM[16] = {2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8};
#define B3_CHUNK_START 1u
#define B3_CHUNK_END 2u
#define B3_ROOT 8u
#define B3_DERIVE_KEY_CONTEXT 32u
#define B3_DERIVE_KEY_MATERIAL 64u

static uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void b3_g(uint32_t *s, int a, int b, int c, int d, uint32_t mx, uint32_t my)
{
    s[a] = s[a] + s[b] + mx; s[d] = rotr(s[d] ^ s[a], 16);
    s[c] = s[c] + s[d];      s[b] = rotr(s[b] ^ s[c], 12);
    s[a] = s[a] + s[b] + my; s[d] = rotr(s[d] ^ s[a], 8);
    s[c] = s[c] + s[d];      s[b] = rotr(s[b] ^ s[c], 7);
}

/* One block (len <= 64 bytes) of a single-block input, as the ROOT: first 32 bytes. */
static void b3_single_block(const uint32_t cv[8], const uint8_t *data, size_t len,
                            uint32_t flags, uint32_t out[8])
{
    uint8_t blk[64];
    uint32_t m[16], t[16], s[16];
    int r, i;

    memset(blk, 0, sizeof blk);
    memcpy(blk, data, len);
    for (i = 0; i < 16; i++)
        m[i] = (uint32_t)blk[4 * i] | (uint32_t)blk[4 * i + 1] << 8 |
               (uint32_t)blk[4 * i + 2] << 16 | (uint32_t)blk[4 * i + 3] << 24;
    for (i = 0; i < 8; i++) s[i] = cv[i];
    for (i = 0; i < 4; i++) s[8 + i] = B3_IV[i];
    s[12] = 0; s[13] = 0; s[14] = (uint32_t)len;
    s[15] = flags | B3_CHUNK_START | B3_CHUNK_END | B3_ROOT;
    for (r = 0; r < 7; r++) {
        b3_g(s, 0, 4, 8, 12, m[0], m[1]);
        b3_g(s, 1, 5, 9, 13, m[2], m[3]);
        b3_g(s, 2, 6, 10, 14, m[4], m[5]);
        b3_g(s, 3, 7, 11, 15, m[6], m[7]);
        b3_g(s, 0, 5, 10, 15, m[8], m[9]);
        b3_g(s, 1, 6, 11, 12, m[10], m[11]);
        b3_g(s, 2, 7, 8, 13, m[12], m[13]);
        b3_g(s, 3, 4, 9, 14, m[14], m[15]);
        if (r < 6) {
            for (i = 0; i < 16; i++) t[i] = m[B3_PERM[i]];
            memcpy(m, t, sizeof m);
        }
    }
    for (i = 0; i < 8; i++) out[i] = s[i] ^ s[i + 8];
}

/* node ID = BLAKE3 derive_key("ed3k v1 node id", pub)[0..16) */
static void node_id(const uint8_t pub[32], uint8_t id[16])
{
    static const char ctx[] = "ed3k v1 node id";
    uint32_t cv[8], out[8];
    int i;

    b3_single_block(B3_IV, (const uint8_t *)ctx, sizeof ctx - 1, B3_DERIVE_KEY_CONTEXT, cv);
    b3_single_block(cv, pub, 32, B3_DERIVE_KEY_MATERIAL, out);
    for (i = 0; i < 16; i++) id[i] = (uint8_t)(out[i / 4] >> (8 * (i % 4)));
}

/* ------------------------------------------------------------------ state */

struct state {
    int server;                 /* 1 server, 0 client */
    const char *neg;            /* negative mode or "" */
    uint8_t expect[32];
    int have_expect;
    uint8_t peer[32];
    int have_peer;
    int key_mismatch;           /* verify callback rejected the peer key */
    int not_rpk;                /* verify callback saw a peer without a raw key */
    int not_ed25519;
    int handshake_complete;
    char error[512];
    char alpn[64];
    char curve[64];
    char version[32];
    char ct_server[16];
    char ct_client[16];
};
static struct state G;

static void fail(const char *fmt, ...)
{
    va_list ap;
    if (G.error[0]) return; /* keep the first cause */
    va_start(ap, fmt);
    vsnprintf(G.error, sizeof G.error, fmt, ap);
    va_end(ap);
}

static void hex(const uint8_t *b, size_t n, char *out)
{
    static const char d[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; i++) { out[2 * i] = d[b[i] >> 4]; out[2 * i + 1] = d[b[i] & 15]; }
    out[2 * n] = 0;
}

static int unhex(const char *s, uint8_t *out, size_t n)
{
    size_t i;
    if (strlen(s) != 2 * n) return 0;
    for (i = 0; i < 2 * n; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return 0;
    }
    for (i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) return 0;
        out[i] = (uint8_t)v;
    }
    return 1;
}

static void json_str(FILE *f, const char *s)
{
    fputc('"', f);
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') { fputc('\\', f); fputc(c, f); }
        else if (c < 0x20) fprintf(f, "\\u%04x", c);
        else fputc(c, f);
    }
    fputc('"', f);
}

static void write_report(const char *path, int ok)
{
    char ph[65] = "", nh[33] = "";
    uint8_t id[16];
    FILE *f;

    if (G.have_peer) { hex(G.peer, 32, ph); node_id(G.peer, id); hex(id, 16, nh); }
    f = fopen(path, "w");
    if (!f) { perror("report"); return; }
    fprintf(f, "{\n  \"ok\": %s,\n  \"error\": ", ok ? "true" : "false");
    json_str(f, ok ? "" : (G.error[0] ? G.error : "unknown failure"));
    fprintf(f, ",\n  \"alpn\": "); json_str(f, G.alpn);
    fprintf(f, ",\n  \"curve\": "); json_str(f, G.curve);
    fprintf(f, ",\n  \"peer_pub\": "); json_str(f, ph);
    fprintf(f, ",\n  \"peer_node_id\": "); json_str(f, nh);
    fprintf(f, ",\n  \"cert_type_server\": "); json_str(f, G.ct_server);
    fprintf(f, ",\n  \"cert_type_client\": "); json_str(f, G.ct_client);
    fprintf(f, ",\n  \"version\": "); json_str(f, G.version);
    /* extra fields, specific to this peer */
    fprintf(f, ",\n  \"peer\": \"openssl\",\n  \"role\": \"%s\",\n  \"neg\": ", G.server ? "server" : "client");
    json_str(f, G.neg);
    fprintf(f, ",\n  \"handshake_complete\": %s,\n  \"openssl\": ", G.handshake_complete ? "true" : "false");
    json_str(f, OpenSSL_version(OPENSSL_VERSION));
    fprintf(f, "\n}\n");
    fclose(f);
}

static const char *ct_name(int t)
{
    switch (t) {
    case TLSEXT_cert_type_rpk: return "rpk";
    case TLSEXT_cert_type_x509: return "x509";
    default: return "other";
    }
}

/* ------------------------------------------------------------------ keys */

static EVP_PKEY *load_key(const char *path)
{
    uint8_t seed[32];
    char buf[256];
    size_t n, e;
    FILE *f = fopen(path, "rb");

    if (!f) { fail("cannot open key file %s: %s", path, strerror(errno)); return NULL; }
    n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = 0;
    if (n == 32) {
        memcpy(seed, buf, 32);
    } else {
        for (e = n; e > 0 && (buf[e - 1] == '\n' || buf[e - 1] == '\r' || buf[e - 1] == ' ' || buf[e - 1] == '\t'); e--) ;
        buf[e] = 0;
        if (!unhex(buf, seed, 32)) { fail("key file is neither 32 raw bytes nor 64 hex characters"); return NULL; }
    }
    return EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, 32);
}

/* raw 32-byte Ed25519 public key of pkey; 0 if it is not one */
static int raw_ed25519(EVP_PKEY *pk, uint8_t out[32])
{
    size_t len = 32;
    if (pk == NULL || EVP_PKEY_get_base_id(pk) != EVP_PKEY_ED25519) return 0;
    if (EVP_PKEY_get_raw_public_key(pk, out, &len) != 1 || len != 32) return 0;
    return 1;
}

/*
 * Verification of the peer's raw public key. With RPK and no DANE data libssl
 * reports X509_V_ERR_RPK_UNTRUSTED: trust is by identity, which we decide here,
 * during the handshake, so that a wrong server is rejected before a client sends
 * its own key (Protocol.md 4.1). Anything other than "untrusted raw key" is fatal.
 */
static int verify_cb(int ok, X509_STORE_CTX *ctx)
{
    int err = X509_STORE_CTX_get_error(ctx);
    EVP_PKEY *rpk = X509_STORE_CTX_get0_rpk(ctx);
    uint8_t k[32];

    if (rpk == NULL) { G.not_rpk = 1; return 0; }
    if (!raw_ed25519(rpk, k)) { G.not_ed25519 = 1; return 0; }
    memcpy(G.peer, k, 32);
    G.have_peer = 1;
    if (G.have_expect && memcmp(G.expect, k, 32) != 0) { G.key_mismatch = 1; return 0; }
    if (!ok && err != X509_V_ERR_RPK_UNTRUSTED) return 0;
    return 1;
}

static int alpn_select_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                          const unsigned char *in, unsigned int inlen, void *arg)
{
    static const unsigned char want[] = {6, 'e', 'd', '3', 'k', '/', '1'};
    (void)ssl; (void)arg;
    if (SSL_select_next_proto((unsigned char **)out, outlen, want, sizeof want, in, inlen) !=
        OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    return SSL_TLSEXT_ERR_OK;
}

static SSL_CTX *make_ctx(EVP_PKEY *key)
{
    SSL_CTX *ctx = SSL_CTX_new(G.server ? TLS_server_method() : TLS_client_method());
    unsigned char types[1];
    const char *sigalgs = "ed25519";

    if (!ctx) { fail("SSL_CTX_new failed"); return NULL; }
    if (!SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) ||
        !SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION)) { fail("cannot pin TLS 1.3"); goto bad; }

    /* certificate types: RPK only (x509 in the negative mode) */
    types[0] = strcmp(G.neg, "x509") == 0 ? TLSEXT_cert_type_x509 : TLSEXT_cert_type_rpk;
    if (!SSL_CTX_set1_server_cert_type(ctx, types, 1) ||
        !SSL_CTX_set1_client_cert_type(ctx, types, 1)) { fail("cannot set certificate types"); goto bad; }

    /* groups: X25519 only, unless the negative mode asks for the library default */
    if (strcmp(G.neg, "default-groups") != 0 && !SSL_CTX_set1_groups_list(ctx, "X25519")) {
        fail("cannot set groups"); goto bad;
    }
    /* signature algorithms: Ed25519 only (signature_algorithms; no _cert extension is set) */
    if (strcmp(G.neg, "extra-sigalgs") == 0) sigalgs = "ed25519:ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256";
    if (!SSL_CTX_set1_sigalgs_list(ctx, sigalgs) || !SSL_CTX_set1_client_sigalgs_list(ctx, sigalgs)) {
        fail("cannot set signature algorithms"); goto bad;
    }

    if (key && !SSL_CTX_use_PrivateKey(ctx, key)) { fail("cannot use the private key"); goto bad; }

    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET | SSL_OP_IGNORE_UNEXPECTED_EOF);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, verify_cb);
    if (G.server) {
        SSL_CTX_set_num_tickets(ctx, 0);
        SSL_CTX_set_alpn_select_cb(ctx, alpn_select_cb, NULL);
    } else {
        static const unsigned char alpn[] = {6, 'e', 'd', '3', 'k', '/', '1'};
        if (SSL_CTX_set_alpn_protos(ctx, alpn, sizeof alpn) != 0) { fail("cannot set ALPN"); goto bad; }
    }
    return ctx;
bad:
    SSL_CTX_free(ctx);
    return NULL;
}

/* ------------------------------------------------------------------ network */

static int split_addr(const char *addr, char *host, size_t hl, char *port, size_t pl)
{
    const char *c = strrchr(addr, ':');
    size_t n;
    if (!c || c == addr) return 0;
    n = (size_t)(c - addr);
    if (addr[0] == '[' && addr[n - 1] == ']') { addr++; n -= 2; }
    if (n >= hl || strlen(c + 1) >= pl) return 0;
    memcpy(host, addr, n); host[n] = 0;
    strcpy(port, c + 1);
    return 1;
}

static void set_timeout(int fd, int secs)
{
    struct timeval tv;
    tv.tv_sec = secs; tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

static int net_connect(const char *addr)
{
    char host[256], port[16];
    struct addrinfo hints, *res, *p;
    int fd = -1;

    if (!split_addr(addr, host, sizeof host, port, sizeof port)) { fail("bad -addr %s", addr); return -1; }
    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &res) != 0) { fail("cannot resolve %s", addr); return -1; }
    for (p = res; p; p = p->ai_next) {
        fd = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (fd < 0) continue;
        set_timeout(fd, 10);
        if (connect(fd, p->ai_addr, p->ai_addrlen) == 0) break;
        close(fd); fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) fail("cannot connect to %s: %s", addr, strerror(errno));
    return fd;
}

static int net_accept(const char *addr)
{
    char host[256], port[16];
    struct addrinfo hints, *res;
    int lfd, fd, one = 1;

    if (!split_addr(addr, host, sizeof host, port, sizeof port)) { fail("bad -addr %s", addr); return -1; }
    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;
    if (getaddrinfo(host[0] ? host : NULL, port, &hints, &res) != 0) { fail("cannot resolve %s", addr); return -1; }
    lfd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (lfd < 0) { freeaddrinfo(res); fail("socket: %s", strerror(errno)); return -1; }
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(lfd, res->ai_addr, res->ai_addrlen) != 0 || listen(lfd, 1) != 0) {
        freeaddrinfo(res); close(lfd); fail("cannot listen on %s: %s", addr, strerror(errno)); return -1;
    }
    freeaddrinfo(res);
    printf("listening %s\n", addr);
    fflush(stdout);
    set_timeout(lfd, 60);
    fd = accept(lfd, NULL, NULL);
    close(lfd);
    if (fd < 0) { fail("accept: %s", strerror(errno)); return -1; }
    set_timeout(fd, 10);
    return fd;
}

/* ------------------------------------------------------------------ checks */

static void ssl_error_text(char *out, size_t n)
{
    unsigned long e = ERR_peek_last_error();
    if (e) ERR_error_string_n(e, out, n); else snprintf(out, n, "no libssl error queued");
}

/* Rule 3: what the handshake negotiated, not that it finished. Returns 1 if all hold. */
static int post_checks(SSL *ssl)
{
    EVP_PKEY *rpk;
    uint8_t k[32];
    int ok = 1, st, ct, nid;
    const unsigned char *a;
    unsigned int alen = 0;
    X509 *x;

    snprintf(G.version, sizeof G.version, "%s", SSL_get_version(ssl));
    if (SSL_version(ssl) != TLS1_3_VERSION) { fail("negotiated %s, not TLS 1.3", G.version); ok = 0; }

    st = SSL_get_negotiated_server_cert_type(ssl);
    ct = SSL_get_negotiated_client_cert_type(ssl);
    snprintf(G.ct_server, sizeof G.ct_server, "%s", ct_name(st));
    snprintf(G.ct_client, sizeof G.ct_client, "%s", ct_name(ct));
    if (st != TLSEXT_cert_type_rpk) { fail("server certificate type is %s, not rpk", G.ct_server); ok = 0; }
    if (ct != TLSEXT_cert_type_rpk) { fail("client certificate type is %s, not rpk", G.ct_client); ok = 0; }

    x = SSL_get1_peer_certificate(ssl);
    if (x) { X509_free(x); fail("peer sent an X.509 certificate"); ok = 0; }

    rpk = SSL_get0_peer_rpk(ssl);
    if (!rpk || !raw_ed25519(rpk, k)) {
        fail("no Ed25519 raw public key from the peer"); ok = 0;
    } else {
        memcpy(G.peer, k, 32); G.have_peer = 1;
        if (G.have_expect && memcmp(G.expect, k, 32) != 0) { fail("peer key differs from the expected one"); ok = 0; }
    }

    SSL_get0_alpn_selected(ssl, &a, &alen);
    if (alen >= sizeof G.alpn) alen = sizeof G.alpn - 1;
    memcpy(G.alpn, a, alen); G.alpn[alen] = 0;
    if (strcmp(G.alpn, "ed3k/1") != 0) { fail("ALPN is \"%s\", not ed3k/1", G.alpn); ok = 0; }

    nid = SSL_get_negotiated_group(ssl);
    if (nid == NID_X25519) snprintf(G.curve, sizeof G.curve, "X25519");
    else snprintf(G.curve, sizeof G.curve, "%s", nid && OBJ_nid2sn(nid) ? OBJ_nid2sn(nid) : "unknown");
    if (nid != NID_X25519) { fail("group is %s, not X25519", G.curve); ok = 0; }
    return ok;
}

/*
 * A TLS 1.3 client finishes before the server has checked the client's key, so
 * give the server the chance to reject it: read until close_notify, silence or an
 * alert. An alert is a failure. (Proof of possession, CertificateVerify, is
 * checked by libssl itself on both sides; a bad one aborts SSL_accept/SSL_connect.)
 */
static int drain(SSL *ssl)
{
    char buf[256];
    int r, e;

    set_timeout(SSL_get_fd(ssl), 3);
    for (;;) {
        ERR_clear_error();
        r = SSL_read(ssl, buf, sizeof buf);
        if (r > 0) continue;
        e = SSL_get_error(ssl, r);
        if (e == SSL_ERROR_ZERO_RETURN) return 1;
        if (e == SSL_ERROR_SYSCALL && (errno == EAGAIN || errno == EWOULDBLOCK || errno == 0)) return 1;
        if (e == SSL_ERROR_WANT_READ) return 1;
        {
            char t[256];
            ssl_error_text(t, sizeof t);
            fail("after the handshake the peer aborted: %s", t);
        }
        return 0;
    }
}

/* ------------------------------------------------------------------ main */

static void usage(void)
{
    fprintf(stderr,
            "usage: rpkpeer -mode {tls-server|tls-client} -addr HOST:PORT -key SEEDFILE\n"
            "               [-expect-pub HEX64] -report JSON [-neg x509|no-client-key|extra-sigalgs|default-groups]\n");
    exit(2);
}

int main(int argc, char **argv)
{
    const char *mode = NULL, *addr = NULL, *keyf = NULL, *expect = NULL, *report = NULL;
    EVP_PKEY *key = NULL;
    SSL_CTX *ctx = NULL;
    SSL *ssl = NULL;
    int i, fd = -1, ok = 0, r;

    G.neg = "";
    for (i = 1; i + 1 < argc; i += 2) {
        if (!strcmp(argv[i], "-mode")) mode = argv[i + 1];
        else if (!strcmp(argv[i], "-addr")) addr = argv[i + 1];
        else if (!strcmp(argv[i], "-key")) keyf = argv[i + 1];
        else if (!strcmp(argv[i], "-expect-pub")) expect = argv[i + 1];
        else if (!strcmp(argv[i], "-report")) report = argv[i + 1];
        else if (!strcmp(argv[i], "-neg")) G.neg = argv[i + 1];
        else usage();
    }
    if (i != argc || !mode || !addr || !keyf || !report) usage();
    if (!strcmp(mode, "tls-server")) G.server = 1;
    else if (!strcmp(mode, "tls-client")) G.server = 0;
    else { fprintf(stderr, "rpkpeer: mode %s is not supported (TLS over TCP only)\n", mode); return 2; }

    if (expect && *expect) {
        if (!unhex(expect, G.expect, 32)) { fail("-expect-pub must be 64 hex characters"); goto done; }
        G.have_expect = 1;
    }
    key = load_key(keyf);
    if (!key) { if (!G.error[0]) fail("cannot load the Ed25519 key"); goto done; }
    ctx = make_ctx(strcmp(G.neg, "no-client-key") == 0 && !G.server ? NULL : key);
    if (!ctx) goto done;

    fd = G.server ? net_accept(addr) : net_connect(addr);
    if (fd < 0) goto done;
    ssl = SSL_new(ctx);
    if (!ssl) { fail("SSL_new failed"); goto done; }
    SSL_set_fd(ssl, fd);
    /* no SNI: SSL_set_tlsext_host_name is deliberately never called */

    r = G.server ? SSL_accept(ssl) : SSL_connect(ssl);
    if (r != 1) {
        char t[256];
        ssl_error_text(t, sizeof t);
        if (G.key_mismatch) fail("peer key differs from the expected one (rejected during the handshake)");
        else if (G.not_rpk) fail("peer presented no raw public key (X.509?): %s", t);
        else if (G.not_ed25519) fail("peer raw public key is not Ed25519: %s", t);
        else fail("handshake failed: %s", t);
        goto done;
    }
    G.handshake_complete = 1;
    ok = post_checks(ssl);
    if (ok && !drain(ssl)) ok = 0;
    if (ok) SSL_shutdown(ssl);

done:
    write_report(report, ok);
    if (ssl) SSL_free(ssl);
    if (ctx) SSL_CTX_free(ctx);
    if (key) EVP_PKEY_free(key);
    if (fd >= 0) close(fd);
    if (!ok) fprintf(stderr, "rpkpeer: FAIL: %s\n", G.error[0] ? G.error : "unknown failure");
    return ok ? 0 : 1;
}
