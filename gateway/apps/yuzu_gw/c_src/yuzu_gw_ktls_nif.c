/* yuzu_gw_ktls_nif -- OpenSSL runs the server side of a TLS handshake through memory
 * BIOs for an Erlang-owned TCP socket; when it is done the NIF derives the traffic keys,
 * programs kernel TLS (kTLS) on the socket itself, and frees every byte of OpenSSL
 * per-connection state. The socket then carries plaintext for the life of the
 * connection and no TLS library state is held for it. Used by the agent listener's
 * `tls => #{ktls => true}' (yuzu_grpc_listener, yuzu_gw_ktls); first written as the
 * N1 spike of 2026-10-28 (branch perf/gateway-idle-mem-ktls).
 *
 * What the NIF never does: read or write the socket. Erlang (yuzu_gw_ktls) reads whole
 * TLS records with gen_tcp and passes them to step/2, and sends what step/2 returns.
 * The only socket calls here are setsockopt/getsockopt on the fd inet:getfd/1 gives,
 * for TCP_ULP "tls", SOL_TLS TLS_RX and SOL_TLS TLS_TX (install/3).
 *
 * Secrets: the master secret (TLS 1.2) and the traffic secrets (TLS 1.3, captured by
 * the keylog callback) stay in this resource. They are turned into the two kernel
 * crypto_info structs in C and wiped (OPENSSL_cleanse) as soon as they are no longer
 * needed: the secrets when the keys are derived, each crypto_info when it has been
 * handed to the kernel, everything in the destructor. Nothing secret is ever made into
 * an Erlang term.
 *
 * Scope: TLS 1.2 ECDHE-{ECDSA,RSA}-AES256-GCM-SHA384 and TLS 1.3 TLS_AES_256_GCM_SHA384
 * only (the suites the kernel crypto_info below describes); ALPN must select h2 when
 * the client offers ALPN. The kernel cannot rekey before 6.14, so TLS 1.3 KeyUpdate
 * from the peer after the handover ends the connection (EIO).
 *
 * Client certificates: two postures only, the agent listener's two.
 *   witness = 0  none is requested (one-way TLS, verify_none).
 *   witness = 1  one is REQUESTED (CertificateRequest naming the CAs of cacertfile) but
 *                never required and never judged: the verify callback accepts any chain,
 *                as yuzu_grpc_listener's witness_verify/3 does on the OTP ssl path. OpenSSL
 *                still checks the client's CertificateVerify signature, so a presented
 *                leaf is proven to be held by the peer. The leaf's DER is copied out
 *                (step/2's `peer_cert') for the gateway to WITNESS to the server, which
 *                decides whether it is one the install issued. Nothing here authorizes.
 * There is no posture that verifies a chain (mutual TLS); yuzu_grpc_listener refuses
 * kTLS with one.
 *
 * Built with -DKTLS_FUZZ the erl_nif glue is left out and the core (ktls_* functions)
 * is linked into the fuzz/ASan driver in c_src/fuzz/.
 */
#include <errno.h>
#include <linux/tls.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>

/* EVP_Q_mac, SSL_get0_peer_certificate */
#if OPENSSL_VERSION_NUMBER < 0x30000000L
#error "the kTLS NIF needs OpenSSL 3.0 or later"
#endif

#ifndef SOL_TLS
#define SOL_TLS 282
#endif
#ifndef TCP_ULP
#define TCP_ULP 31
#endif

#define MAXLOG 8
#define LOGLEN 256

typedef struct {
    SSL_CTX *ctx;
} ktls_ctx;

enum { ST_HANDSHAKE = 0, ST_DONE = 1, ST_FAILED = 2 };

typedef struct {
    SSL *ssl;                 /* NULL once freed */
    int state;
    int nlog;
    char log[MAXLOG][LOGLEN]; /* keylog lines; secret, wiped after derivation */
    int have_tx, have_rx;     /* crypto_info derived and not yet installed */
    int tx_derived;           /* TLS 1.3: the transmit side was derived early (tx_ready) */
    struct tls12_crypto_info_aes_gcm_256 tx, rx;
    int version;              /* TLS1_2_VERSION / TLS1_3_VERSION once known */
    char alpn[16];
    char cipher[64];
    unsigned char *peer_der;  /* the client's leaf certificate (DER), not secret; or NULL */
    int peer_len;
} ktls_conn;

/* A client leaf larger than this is refused: agent certificates are about 1 KB. */
#define MAX_PEER_DER 65536

static int exidx = -1;

static void keylog_cb(const SSL *ssl, const char *line) {
    ktls_conn *c = SSL_get_ex_data(ssl, exidx);
    if (c && c->nlog < MAXLOG) snprintf(c->log[c->nlog++], LOGLEN, "%s", line);
}

static int alpn_cb(SSL *s, const unsigned char **out, unsigned char *outlen, const unsigned char *in,
                   unsigned int inlen, void *arg) {
    (void)s; (void)arg;
    static const unsigned char h2[] = {2, 'h', '2'};
    unsigned char *o;
    if (SSL_select_next_proto(&o, outlen, h2, sizeof h2, in, inlen) == OPENSSL_NPN_NEGOTIATED) {
        *out = o;
        return SSL_TLSEXT_ERR_OK;
    }
    return SSL_TLSEXT_ERR_ALERT_FATAL; /* no_application_protocol, as ssl does */
}

/* witness = 1: request, never judge (see the header). */
static int witness_verify_cb(int preverify_ok, X509_STORE_CTX *store) {
    (void)preverify_ok; (void)store;
    return 1;
}

/* ktls_ctx_init: 0 on success, else -1 with err filled. cacert is read only when
 * witness is 1 (the CA names the CertificateRequest carries). */
static int ktls_ctx_init(ktls_ctx *x, const char *cert, const char *key, const char *ciphers12, int ver,
                         const char *cacert, int witness, char *err, size_t errlen) {
    ERR_clear_error();
    x->ctx = SSL_CTX_new(TLS_server_method());
    if (!x->ctx) goto fail;
    int v = ver == 13 ? TLS1_3_VERSION : TLS1_2_VERSION;
    if (!SSL_CTX_set_min_proto_version(x->ctx, v) || !SSL_CTX_set_max_proto_version(x->ctx, v)) goto fail;
    if (ver != 13 && SSL_CTX_set_cipher_list(x->ctx, ciphers12) != 1) goto fail;
    if (SSL_CTX_set_ciphersuites(x->ctx, "TLS_AES_256_GCM_SHA384") != 1) goto fail;
    if (SSL_CTX_set1_groups_list(x->ctx, "X25519:P-256:P-384") != 1) goto fail;
    SSL_CTX_set_options(x->ctx, SSL_OP_NO_TICKET | SSL_OP_NO_RENEGOTIATION | SSL_OP_CIPHER_SERVER_PREFERENCE |
                                    SSL_OP_NO_COMPRESSION);
    SSL_CTX_set_num_tickets(x->ctx, 0);
    SSL_CTX_set_session_cache_mode(x->ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_mode(x->ctx, SSL_MODE_RELEASE_BUFFERS);
    if (witness) {
        STACK_OF(X509_NAME) *names = cacert ? SSL_load_client_CA_file(cacert) : NULL;
        if (!names) goto fail;
        SSL_CTX_set_client_CA_list(x->ctx, names); /* takes ownership */
        static const unsigned char sid[] = "yuzu_gw_ktls";
        if (SSL_CTX_set_session_id_context(x->ctx, sid, sizeof sid - 1) != 1) goto fail;
        SSL_CTX_set_verify(x->ctx, SSL_VERIFY_PEER, witness_verify_cb);
    } else {
        SSL_CTX_set_verify(x->ctx, SSL_VERIFY_NONE, NULL);
    }
    SSL_CTX_set_keylog_callback(x->ctx, keylog_cb);
    SSL_CTX_set_alpn_select_cb(x->ctx, alpn_cb, NULL);
    if (SSL_CTX_use_certificate_chain_file(x->ctx, cert) != 1) goto fail;
    if (SSL_CTX_use_PrivateKey_file(x->ctx, key, SSL_FILETYPE_PEM) != 1) goto fail;
    if (SSL_CTX_check_private_key(x->ctx) != 1) goto fail;
    return 0;
fail:;
    unsigned long e = ERR_get_error();
    if (e) ERR_error_string_n(e, err, errlen); else snprintf(err, errlen, "ctx_init");
    ERR_clear_error();
    if (x->ctx) SSL_CTX_free(x->ctx);
    x->ctx = NULL;
    return -1;
}

static void drop_peer(ktls_conn *c) {
    OPENSSL_free(c->peer_der);
    c->peer_der = NULL;
    c->peer_len = 0;
}

static void ktls_conn_wipe(ktls_conn *c) {
    if (c->ssl) SSL_free(c->ssl);
    c->ssl = NULL;
    drop_peer(c);
    OPENSSL_cleanse(c->log, sizeof c->log);
    OPENSSL_cleanse(&c->tx, sizeof c->tx);
    OPENSSL_cleanse(&c->rx, sizeof c->rx);
    c->nlog = 0;
    c->have_tx = c->have_rx = 0;
}


static int ktls_conn_init(ktls_conn *c, ktls_ctx *x) {
    memset(c, 0, sizeof *c);
    c->ssl = SSL_new(x->ctx);
    if (!c->ssl) return -1;
    BIO *r = BIO_new(BIO_s_mem()), *w = BIO_new(BIO_s_mem());
    if (!r || !w) {
        BIO_free(r); BIO_free(w);
        SSL_free(c->ssl); c->ssl = NULL;
        return -1;
    }
    SSL_set_ex_data(c->ssl, exidx, c);
    SSL_set_bio(c->ssl, r, w);
    SSL_set_accept_state(c->ssl);
    return 0;
}

/* ---------------------------------------------------------------- key derivation */

static int hmac384(const unsigned char *k, size_t kl, const unsigned char *d, size_t dl, unsigned char out[48]) {
    size_t n = 0;
    return EVP_Q_mac(NULL, "HMAC", NULL, "SHA384", NULL, k, kl, d, dl, out, 48, &n) != NULL && n == 48 ? 0 : -1;
}

/* RFC 5246 PRF with SHA-384 */
static int prf384(const unsigned char *secret, size_t sl, const char *label, const unsigned char *seed,
                  size_t seedl, unsigned char *out, size_t outl) {
    unsigned char s[128], a[48], buf[48 + 128], blk[48];
    size_t ll = strlen(label), n = ll + seedl, done = 0;
    int rc = -1;
    if (n > sizeof s) return -1;
    memcpy(s, label, ll);
    memcpy(s + ll, seed, seedl);
    if (hmac384(secret, sl, s, n, a)) goto out;
    while (done < outl) {
        memcpy(buf, a, 48);
        memcpy(buf + 48, s, n);
        if (hmac384(secret, sl, buf, 48 + n, blk)) goto out;
        size_t take = outl - done < 48 ? outl - done : 48;
        memcpy(out + done, blk, take);
        done += take;
        if (hmac384(secret, sl, a, 48, a)) goto out;
    }
    rc = 0;
out:
    OPENSSL_cleanse(a, sizeof a); OPENSSL_cleanse(buf, sizeof buf); OPENSSL_cleanse(blk, sizeof blk);
    return rc;
}

/* RFC 8446 7.1 HKDF-Expand-Label, SHA-384, empty context, len <= 48 */
static int hkdf_label(const unsigned char *secret, size_t sl, const char *label, unsigned char *out, size_t len) {
    unsigned char info[64], blk[48];
    size_t ll = 6 + strlen(label), n = 0;
    if (len > 48 || ll > 40) return -1;
    info[n++] = (unsigned char)(len >> 8);
    info[n++] = (unsigned char)len;
    info[n++] = (unsigned char)ll;
    memcpy(info + n, "tls13 ", 6); n += 6;
    memcpy(info + n, label, ll - 6); n += ll - 6;
    info[n++] = 0;
    info[n++] = 1;
    int rc = hmac384(secret, sl, info, n, blk);
    if (!rc) memcpy(out, blk, len);
    OPENSSL_cleanse(blk, sizeof blk);
    return rc;
}

static int unhex(const char *h, unsigned char *out, size_t max, size_t *outl) {
    size_t n = 0;
    while (h[0] && h[1] && h[0] != ' ' && n < max) {
        unsigned int v;
        if (sscanf(h, "%2x", &v) != 1) return -1;
        out[n++] = (unsigned char)v;
        h += 2;
    }
    *outl = n;
    return n ? 0 : -1;
}

/* the secret of the keylog line whose label is Label */
static int keylog_secret(ktls_conn *c, const char *label, unsigned char *out, size_t *outl) {
    size_t ll = strlen(label);
    for (int i = 0; i < c->nlog; i++) {
        const char *l = c->log[i];
        if (strncmp(l, label, ll) == 0 && l[ll] == ' ') {
            const char *sp = strchr(l + ll + 1, ' ');
            if (sp) return unhex(sp + 1, out, 64, outl);
        }
    }
    return -1;
}

static void fill_info(struct tls12_crypto_info_aes_gcm_256 *ci, int ver, const unsigned char key[32],
                      const unsigned char salt[4], const unsigned char iv[8], uint64_t seq) {
    memset(ci, 0, sizeof *ci);
    ci->info.version = (unsigned short)ver;
    ci->info.cipher_type = TLS_CIPHER_AES_GCM_256;
    memcpy(ci->key, key, 32);
    memcpy(ci->salt, salt, 4);
    memcpy(ci->iv, iv, 8);
    for (int i = 7; i >= 0; i--) { ci->rec_seq[i] = (unsigned char)seq; seq >>= 8; }
}

static int tls13_dir(ktls_conn *c, const char *label, struct tls12_crypto_info_aes_gcm_256 *ci) {
    unsigned char secret[64], key[32], iv[12];
    size_t sl;
    int rc = -1;
    if (keylog_secret(c, label, secret, &sl) || sl != 48) goto out;
    if (hkdf_label(secret, sl, "key", key, 32) || hkdf_label(secret, sl, "iv", iv, 12)) goto out;
    /* application traffic keys are fresh: sequence 0 (no tickets are sent) */
    fill_info(ci, TLS_1_3_VERSION, key, iv, iv + 4, 0);
    rc = 0;
out:
    OPENSSL_cleanse(secret, sizeof secret); OPENSSL_cleanse(key, sizeof key); OPENSSL_cleanse(iv, sizeof iv);
    return rc;
}

static int derive12(ktls_conn *c) {
    unsigned char master[48], seed[64], kb[72];
    static const unsigned char one[8] = {0, 0, 0, 0, 0, 0, 0, 1};
    SSL_SESSION *sess = SSL_get_session(c->ssl);
    int rc = -1;
    if (!sess || SSL_SESSION_get_master_key(sess, master, sizeof master) != 48) goto out;
    if (SSL_get_server_random(c->ssl, seed, 32) != 32 || SSL_get_client_random(c->ssl, seed + 32, 32) != 32)
        goto out;
    if (prf384(master, 48, "key expansion", seed, 64, kb, sizeof kb)) goto out;
    /* client_key | server_key | client_iv(4) | server_iv(4). Server view: TX = server.
     * The Finished in each direction used sequence 0, so data starts at 1. The 8-byte
     * explicit nonce only has to be unique on TX; on RX it is read from each record. */
    fill_info(&c->tx, TLS_1_2_VERSION, kb + 32, kb + 68, one, 1);
    fill_info(&c->rx, TLS_1_2_VERSION, kb, kb + 64, one, 1);
    c->have_tx = c->have_rx = 1;
    rc = 0;
out:
    OPENSSL_cleanse(master, sizeof master); OPENSSL_cleanse(kb, sizeof kb);
    return rc;
}

static int suite_ok(const SSL *ssl) {
    const char *n = SSL_get_cipher_name(ssl);
    return n && (!strcmp(n, "ECDHE-ECDSA-AES256-GCM-SHA384") || !strcmp(n, "ECDHE-RSA-AES256-GCM-SHA384") ||
                 !strcmp(n, "TLS_AES_256_GCM_SHA384"));
}

/* ---------------------------------------------------------------- step */

enum { STEP_ERROR = -1, STEP_CONTINUE = 0, STEP_TX_READY = 1, STEP_DONE = 2 };

static void fail(ktls_conn *c, char *err, size_t errlen, const char *what) {
    unsigned long e = ERR_get_error();
    if (e) ERR_error_string_n(e, err, errlen); else snprintf(err, errlen, "%s", what);
    ERR_clear_error();
    c->state = ST_FAILED;
    /* the alert OpenSSL wrote stays in the wbio for the caller to send; secrets go now */
    OPENSSL_cleanse(c->log, sizeof c->log);
    OPENSSL_cleanse(&c->tx, sizeof c->tx);
    OPENSSL_cleanse(&c->rx, sizeof c->rx);
    c->nlog = 0;
    c->have_tx = c->have_rx = 0;
    drop_peer(c);
}

/* The client's leaf, copied out of OpenSSL before it is freed: 0, or -1. */
static int take_peer(ktls_conn *c) {
    X509 *pc = SSL_get0_peer_certificate(c->ssl);
    if (!pc) return 0;
    int l = i2d_X509(pc, NULL);
    if (l <= 0 || l > MAX_PEER_DER) return -1;
    unsigned char *p = OPENSSL_malloc((size_t)l);
    if (!p) return -1;
    unsigned char *q = p;
    if (i2d_X509(pc, &q) != l) { OPENSSL_free(p); return -1; }
    c->peer_der = p;
    c->peer_len = l;
    return 0;
}

/* Feed one TLS record. What OpenSSL wants sent is left in the wbio: the caller sizes
 * it with ktls_out_pending and takes it with ktls_take_out before the next step. */
static int ktls_step(ktls_conn *c, const unsigned char *in, size_t inl, char *err, size_t errlen) {
    if (c->state != ST_HANDSHAKE || !c->ssl) { snprintf(err, errlen, "not_in_handshake"); return STEP_ERROR; }
    ERR_clear_error();
    if (inl && BIO_write(SSL_get_rbio(c->ssl), in, (int)inl) != (int)inl) {
        fail(c, err, errlen, "bio_write"); return STEP_ERROR;
    }
    int r = SSL_do_handshake(c->ssl);
    if (r == 1) {
        if (BIO_ctrl_pending(SSL_get_rbio(c->ssl)) || SSL_has_pending(c->ssl)) {
            fail(c, err, errlen, "bytes_after_handshake"); return STEP_ERROR;
        }
        if (!suite_ok(c->ssl)) { fail(c, err, errlen, "suite_not_ktls"); return STEP_ERROR; }
        c->version = SSL_version(c->ssl);
        snprintf(c->cipher, sizeof c->cipher, "%s", SSL_get_cipher_name(c->ssl));
        const unsigned char *a = NULL; unsigned int al = 0;
        SSL_get0_alpn_selected(c->ssl, &a, &al);
        if (!a) al = 0; /* the client sent no ALPN (fuzz finding 2026-10-28: memcpy from NULL) */
        if (al >= sizeof c->alpn) al = sizeof c->alpn - 1;
        if (al) memcpy(c->alpn, a, al);
        c->alpn[al] = 0;
        if (take_peer(c)) { fail(c, err, errlen, "peer_cert"); return STEP_ERROR; }
        int d;
        if (c->version == TLS1_2_VERSION) d = derive12(c);
        else {
            d = tls13_dir(c, "CLIENT_TRAFFIC_SECRET_0", &c->rx);
            if (!d && !c->tx_derived) d = tls13_dir(c, "SERVER_TRAFFIC_SECRET_0", &c->tx);
            if (!d) { c->have_rx = 1; if (!c->tx_derived) c->have_tx = 1; c->tx_derived = 1; }
        }
        if (d) { fail(c, err, errlen, "derive"); return STEP_ERROR; }
        /* Keep the wbio (our last flight) until it has been taken; then free. */
        c->state = ST_DONE;
        OPENSSL_cleanse(c->log, sizeof c->log);
        c->nlog = 0;
        return STEP_DONE;
    }
    int e = SSL_get_error(c->ssl, r);
    if (e != SSL_ERROR_WANT_READ) { fail(c, err, errlen, "handshake"); return STEP_ERROR; }
    /* TLS 1.3: once our Finished is written (the server traffic secret is in the keylog)
     * nothing more goes out under handshake keys, so the transmit side can be handed to
     * the kernel now, while the socket is certainly ESTABLISHED. */
    if (!c->tx_derived && SSL_version(c->ssl) == TLS1_3_VERSION) {
        unsigned char s[64]; size_t sl;
        int have = keylog_secret(c, "SERVER_TRAFFIC_SECRET_0", s, &sl) == 0;
        OPENSSL_cleanse(s, sizeof s);
        if (have) {
            if (tls13_dir(c, "SERVER_TRAFFIC_SECRET_0", &c->tx)) { fail(c, err, errlen, "derive"); return STEP_ERROR; }
            c->have_tx = c->tx_derived = 1;
            return STEP_TX_READY;
        }
    }
    return STEP_CONTINUE;
}

/* bytes to send, copied into buf (malloc'd by caller via the size first) */
static size_t ktls_out_pending(ktls_conn *c) { return c->ssl ? BIO_ctrl_pending(SSL_get_wbio(c->ssl)) : 0; }
static void ktls_take_out(ktls_conn *c, unsigned char *p, size_t n) {
    if (n && c->ssl) BIO_read(SSL_get_wbio(c->ssl), p, (int)n);
    if (c->state == ST_DONE && c->ssl) { SSL_free(c->ssl); c->ssl = NULL; } /* the handover */
}

/* ---------------------------------------------------------------- install */

enum { INST_ULP = 0, INST_RX = 1, INST_TX = 2 };

/* TCP_ULP "tls" on an ESTABLISHED socket: 0 when the kernel accepts it, else an errno
 * (ENOENT: no tls module, and it could not be loaded). */
static int ktls_set_ulp(int fd) {
    if (setsockopt(fd, SOL_TCP, TCP_ULP, "tls", 4) != 0) return errno;
    char ulp[16] = {0};
    socklen_t ul = sizeof ulp;
    if (getsockopt(fd, SOL_TCP, TCP_ULP, ulp, &ul) != 0) return errno;
    return strcmp(ulp, "tls") ? EPROTO : 0;
}

/* 0 or an errno; EALREADY / ENOKEY for misuse */
static int ktls_install(ktls_conn *c, int fd, int which) {
    if (which == INST_ULP) return ktls_set_ulp(fd);
    int *have = which == INST_RX ? &c->have_rx : &c->have_tx;
    struct tls12_crypto_info_aes_gcm_256 *ci = which == INST_RX ? &c->rx : &c->tx;
    if (!*have) return ENOKEY;
    int rc = setsockopt(fd, SOL_TLS, which == INST_RX ? TLS_RX : TLS_TX, ci, sizeof *ci) != 0 ? errno : 0;
    OPENSSL_cleanse(ci, sizeof *ci);
    *have = 0;
    return rc;
}

#ifndef KTLS_FUZZ
/* ---------------------------------------------------------------- erl_nif glue */
#include <erl_nif.h>

static ErlNifResourceType *ctx_rt, *conn_rt;
static ERL_NIF_TERM a_ok, a_error, a_continue, a_tx_ready, a_done, a_ulp, a_rx, a_tx, a_undefined, a_true,
    a_false;

static ERL_NIF_TERM mk_bin(ErlNifEnv *env, const void *p, size_t n) {
    ERL_NIF_TERM t;
    memcpy(enif_make_new_binary(env, n, &t), p, n);
    return t;
}
static ERL_NIF_TERM mk_err(ErlNifEnv *env, const char *s) {
    return enif_make_tuple2(env, a_error, mk_bin(env, s, strlen(s)));
}
static void ctx_dtor(ErlNifEnv *env, void *obj) { (void)env; ktls_ctx *x = obj; if (x->ctx) SSL_CTX_free(x->ctx); }
static void conn_dtor(ErlNifEnv *env, void *obj) { (void)env; ktls_conn_wipe(obj); }

static int path_arg(ErlNifEnv *env, ERL_NIF_TERM t, char *buf, size_t max) {
    ErlNifBinary b;
    if (!enif_inspect_iolist_as_binary(env, t, &b) || b.size == 0 || b.size >= max || memchr(b.data, 0, b.size))
        return 0;
    memcpy(buf, b.data, b.size);
    buf[b.size] = 0;
    return 1;
}

/* ctx_new(CertFile, KeyFile, Ciphers12, Ver, CaCertFile, Witness) -> {ok, Ctx} | {error, Reason}
 * CaCertFile is read only when Witness is true. */
static ERL_NIF_TERM ctx_new(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    char cert[4096], key[4096], ciphers[1024], cacert[4096], err[256];
    int ver, witness;
    if (enif_is_identical(argv[5], a_true)) witness = 1;
    else if (enif_is_identical(argv[5], a_false)) witness = 0;
    else return enif_make_badarg(env);
    if (!path_arg(env, argv[0], cert, sizeof cert) || !path_arg(env, argv[1], key, sizeof key) ||
        !path_arg(env, argv[2], ciphers, sizeof ciphers) || !enif_get_int(env, argv[3], &ver) ||
        (ver != 12 && ver != 13) || (witness && !path_arg(env, argv[4], cacert, sizeof cacert)))
        return enif_make_badarg(env);
    ktls_ctx *x = enif_alloc_resource(ctx_rt, sizeof *x);
    x->ctx = NULL;
    if (ktls_ctx_init(x, cert, key, ciphers, ver, witness ? cacert : NULL, witness, err, sizeof err)) {
        enif_release_resource(x);
        return mk_err(env, err);
    }
    ERL_NIF_TERM t = enif_make_resource(env, x);
    enif_release_resource(x);
    return enif_make_tuple2(env, a_ok, t);
}

/* conn_new(Ctx) -> {ok, Conn} | {error, Reason} */
static ERL_NIF_TERM conn_new(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    ktls_ctx *x;
    if (!enif_get_resource(env, argv[0], ctx_rt, (void **)&x) || !x->ctx) return enif_make_badarg(env);
    ktls_conn *c = enif_alloc_resource(conn_rt, sizeof *c);
    if (ktls_conn_init(c, x)) {
        enif_release_resource(c);
        return mk_err(env, "ssl_new");
    }
    ERL_NIF_TERM t = enif_make_resource(env, c);
    enif_release_resource(c);
    return enif_make_tuple2(env, a_ok, t);
}

/* step(Conn, Record) -> {continue, Out} | {tx_ready, Out} | {done, Out, Info} | {error, Reason, Alert}
 * Dirty CPU (one ECDHE/ECDSA operation per handshake runs in here). */
static ERL_NIF_TERM step(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    ktls_conn *c;
    ErlNifBinary in;
    char err[256];
    if (!enif_get_resource(env, argv[0], conn_rt, (void **)&c) || !enif_inspect_binary(env, argv[1], &in))
        return enif_make_badarg(env);
    int r = ktls_step(c, in.data, in.size, err, sizeof err);
    ERL_NIF_TERM out;
    size_t n = ktls_out_pending(c);
    if (r == STEP_ERROR) {
        /* {error, Reason, Alert}: the alert (if any, a few bytes) is for the peer */
        if (n > 64) n = 0;
        ktls_take_out(c, enif_make_new_binary(env, n, &out), n);
        ktls_conn_wipe(c);
        return enif_make_tuple3(env, a_error, mk_bin(env, err, strlen(err)), out);
    }
    ktls_take_out(c, enif_make_new_binary(env, n, &out), n);
    if (r == STEP_CONTINUE) return enif_make_tuple2(env, a_continue, out);
    if (r == STEP_TX_READY) return enif_make_tuple2(env, a_tx_ready, out);
    ERL_NIF_TERM m = enif_make_new_map(env);
    const char *v = c->version == TLS1_3_VERSION ? "TLSv1.3" : "TLSv1.2";
    enif_make_map_put(env, m, enif_make_atom(env, "version"), mk_bin(env, v, strlen(v)), &m);
    enif_make_map_put(env, m, enif_make_atom(env, "cipher"), mk_bin(env, c->cipher, strlen(c->cipher)), &m);
    enif_make_map_put(env, m, enif_make_atom(env, "alpn"), mk_bin(env, c->alpn, strlen(c->alpn)), &m);
    ERL_NIF_TERM pc = c->peer_der ? mk_bin(env, c->peer_der, (size_t)c->peer_len) : a_undefined;
    drop_peer(c);
    enif_make_map_put(env, m, enif_make_atom(env, "peer_cert"), pc, &m);
    return enif_make_tuple3(env, a_done, out, m);
}

/* install(Conn, Fd, ulp | rx | tx) -> ok | {error, Errno} */
static ERL_NIF_TERM install(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    ktls_conn *c;
    int fd, which;
    if (!enif_get_resource(env, argv[0], conn_rt, (void **)&c) || !enif_get_int(env, argv[1], &fd) || fd < 0)
        return enif_make_badarg(env);
    if (enif_is_identical(argv[2], a_ulp)) which = INST_ULP;
    else if (enif_is_identical(argv[2], a_rx)) which = INST_RX;
    else if (enif_is_identical(argv[2], a_tx)) which = INST_TX;
    else return enif_make_badarg(env);
    if (which != INST_ULP && c->state == ST_FAILED) return mk_err(env, "failed");
    int e = ktls_install(c, fd, which);
    if (!e) return a_ok;
    return enif_make_tuple2(env, a_error, enif_make_int(env, e));
}

/* probe_ulp(Fd) -> ok | {error, Errno}: can this kernel take TCP_ULP "tls" on an
 * ESTABLISHED socket? The listener asks once at start, on a loopback pair of its own. */
static ERL_NIF_TERM probe_ulp(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    int fd;
    if (!enif_get_int(env, argv[0], &fd) || fd < 0) return enif_make_badarg(env);
    int e = ktls_set_ulp(fd);
    return e ? enif_make_tuple2(env, a_error, enif_make_int(env, e)) : a_ok;
}

/* wipe(Conn) -> ok: free OpenSSL and wipe every secret now, not at GC */
static ERL_NIF_TERM wipe(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argc;
    ktls_conn *c;
    if (!enif_get_resource(env, argv[0], conn_rt, (void **)&c)) return enif_make_badarg(env);
    ktls_conn_wipe(c);
    c->state = ST_FAILED;
    return a_ok;
}

static int load(ErlNifEnv *env, void **priv, ERL_NIF_TERM info) {
    (void)priv; (void)info;
    ctx_rt = enif_open_resource_type(env, NULL, "yuzu_gw_ktls_ctx", ctx_dtor, ERL_NIF_RT_CREATE, NULL);
    conn_rt = enif_open_resource_type(env, NULL, "yuzu_gw_ktls_conn", conn_dtor, ERL_NIF_RT_CREATE, NULL);
    exidx = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
    a_ok = enif_make_atom(env, "ok");
    a_error = enif_make_atom(env, "error");
    a_continue = enif_make_atom(env, "continue");
    a_tx_ready = enif_make_atom(env, "tx_ready");
    a_done = enif_make_atom(env, "done");
    a_ulp = enif_make_atom(env, "ulp");
    a_rx = enif_make_atom(env, "rx");
    a_tx = enif_make_atom(env, "tx");
    a_undefined = enif_make_atom(env, "undefined");
    a_true = enif_make_atom(env, "true");
    a_false = enif_make_atom(env, "false");
    return ctx_rt && conn_rt && exidx >= 0 ? 0 : 1;
}

static ErlNifFunc funcs[] = {
    {"ctx_new", 6, ctx_new, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"conn_new", 1, conn_new, 0},
    {"step", 2, step, ERL_NIF_DIRTY_JOB_CPU_BOUND},
    {"install", 3, install, 0},
    {"wipe", 1, wipe, 0},
    {"probe_ulp", 1, probe_ulp, 0},
};

ERL_NIF_INIT(yuzu_gw_ktls_nif, funcs, load, NULL, NULL, NULL)
#endif
