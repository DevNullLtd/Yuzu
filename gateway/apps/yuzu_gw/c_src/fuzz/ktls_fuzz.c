/* libFuzzer + ASan/UBSan harness for the kTLS handshake core (first written 2026-10-28).
 *
 *   clang -g -O1 -fsanitize=fuzzer,address,undefined -DKTLS_FUZZ -DMODE=1 \
 *         ktls_fuzz.c -o fuzz_raw -lssl -lcrypto
 *   KTLS_CERT=cert.pem KTLS_KEY=key.pem ./fuzz_raw -max_total_time=600 corpus/
 *   (KTLS_CA, optional: the CA file of the witnessing contexts; default KTLS_CERT)
 *
 * The first input byte selects: bit 0 a TLS 1.3 server (else 1.2); bit 3 a witnessing
 * server (it requests a client certificate, see the NIF header). MODE 2 also reads bit 1
 * (client offers only http/1.1), bit 2 (client offers no ALPN) and bit 4 (the client
 * presents KTLS_CERT/KTLS_KEY as its certificate).
 *
 * MODE 1 (raw): the input is what a peer sends; it is cut into TLS records exactly as
 *   yuzu_gw_ktls:recv_record/2 cuts them (5-byte header, length <= 18432, version 3.x)
 *   and each record goes to ktls_step, as the NIF's step/2 would pass it, at most 32.
 * MODE 2 (client): a real OpenSSL client (TLS 1.2 or 1.3 per the first byte, ALPN h2
 *   or another list) talks to the server core through memory; the rest of the input is
 *   a stream of mutations applied to the client's records on the way (pass, flip a
 *   byte, truncate, drop, duplicate, inject garbage), so the deep states (key exchange,
 *   Finished, key derivation, the TLS 1.3 tx_ready split) are reached with damaged
 *   input. When the server finishes, both directions' crypto_info must be present and
 *   ktls_install on a non-socket must fail with an errno without crashing, and a client
 *   leaf must have been captured exactly when the server witnesses and the client sent one.
 * Every path ends with ktls_conn_wipe, as the NIF destructor does; LeakSanitizer then
 * checks no OpenSSL state survives a connection.
 */
#include "../yuzu_gw_ktls_nif.c"
#include <stdlib.h>
#include <unistd.h>

#ifndef MODE
#define MODE 1
#endif

static ktls_ctx g12, g13, w12, w13; /* w*: witnessing */
/* how far inputs got, printed at exit: continue, tx_ready, done, error */
static unsigned long n_res[4], n_runs;
static void report(void) {
    fprintf(stderr, "ktls_fuzz: runs=%lu steps continue=%lu tx_ready=%lu done=%lu error=%lu\n", n_runs,
            n_res[0], n_res[1], n_res[2], n_res[3]);
}
static SSL_CTX *cctx12, *cctx13, *cctx12c, *cctx13c; /* *c: presents a certificate */

static void init_once(void) {
    static int done;
    if (done) return;
    done = 1;
    atexit(report);
    const char *cert = getenv("KTLS_CERT"), *key = getenv("KTLS_KEY"), *ca = getenv("KTLS_CA");
    const char *s12 = "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384";
    char err[256] = "";
    exidx = SSL_get_ex_new_index(0, NULL, NULL, NULL, NULL);
    if (!ca) ca = cert;
    if (!cert || !key || ktls_ctx_init(&g12, cert, key, s12, 12, NULL, 0, err, sizeof err) ||
        ktls_ctx_init(&g13, cert, key, "x", 13, NULL, 0, err, sizeof err) ||
        ktls_ctx_init(&w12, cert, key, s12, 12, ca, 1, err, sizeof err) ||
        ktls_ctx_init(&w13, cert, key, "x", 13, ca, 1, err, sizeof err)) {
        fprintf(stderr, "set KTLS_CERT/KTLS_KEY (ctx: %s)\n", err);
        abort();
    }
    cctx12 = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_max_proto_version(cctx12, TLS1_2_VERSION);
    cctx13 = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(cctx13, TLS1_3_VERSION);
    SSL_CTX_set_verify(cctx12, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_verify(cctx13, SSL_VERIFY_NONE, NULL);
    cctx12c = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_max_proto_version(cctx12c, TLS1_2_VERSION);
    cctx13c = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(cctx13c, TLS1_3_VERSION);
    SSL_CTX_set_verify(cctx12c, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_verify(cctx13c, SSL_VERIFY_NONE, NULL);
    if (SSL_CTX_use_certificate_chain_file(cctx12c, cert) != 1 ||
        SSL_CTX_use_PrivateKey_file(cctx12c, key, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_certificate_chain_file(cctx13c, cert) != 1 ||
        SSL_CTX_use_PrivateKey_file(cctx13c, key, SSL_FILETYPE_PEM) != 1) {
        fprintf(stderr, "client certificate: KTLS_CERT/KTLS_KEY\n");
        abort();
    }
}

static ktls_ctx *server_ctx(int sel) {
    int v13 = sel & 1, w = sel & 8;
    return w ? (v13 ? &w13 : &w12) : (v13 ? &g13 : &g12);
}

/* what the Erlang side does with a step result: take the output, then carry on */
static int feed(ktls_conn *c, const unsigned char *rec, size_t n, unsigned char **out, size_t *outl) {
    char err[256];
    int r = ktls_step(c, rec, n, err, sizeof err);
    n_res[r == STEP_ERROR ? 3 : r]++;
    size_t p = ktls_out_pending(c);
    if (r == STEP_ERROR && p > 64) p = 0;
    unsigned char *b = malloc(p ? p : 1);
    ktls_take_out(c, b, p);
    if (out) { *out = b; *outl = p; } else free(b);
    if (r == STEP_ERROR) ktls_conn_wipe(c);
    return r;
}

static void check_done(ktls_conn *c, int witness, int client_cert) {
    if (c->peer_der && !witness) abort();             /* captured without being asked */
    if (!c->peer_der && witness && client_cert) abort();  /* sent and proven, not captured */
    if (!c->have_rx) abort();                       /* derived */
    if (c->version == TLS1_2_VERSION && !c->have_tx) abort();
    if (ktls_install(c, -1, INST_RX) == 0) abort();  /* EBADF, and the key is wiped */
    if (c->have_rx) abort();
    if (ktls_install(c, -1, INST_RX) != ENOKEY) abort();
}

#if MODE == 1
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
    init_once();
    n_runs++;
    if (!n) return 0;
    ktls_conn c;
    int sel = d[0];
    if (ktls_conn_init(&c, server_ctx(sel))) return 0;
    d++; n--;
    for (int i = 0; i < 32 && n >= 5; i++) {
        size_t len = ((size_t)d[3] << 8) | d[4];
        if (d[1] != 3 || len > 18432 || n < 5 + len) break;   /* recv_record refuses */
        int r = feed(&c, d, 5 + len, NULL, NULL);
        d += 5 + len; n -= 5 + len;
        if (r == STEP_ERROR) break;
        /* a raw peer cannot know a server random, so it never finishes; the check
         * still runs with "client certificate unknown" (only the first clause applies) */
        if (r == STEP_DONE) { check_done(&c, sel & 8, 0); break; }
    }
    ktls_conn_wipe(&c);
    return 0;
}
#else
/* client -> server bytes, cut into records, mutated by the fuzz stream */
typedef struct { const uint8_t *d; size_t n; } stream;
static int take(stream *s) { if (!s->n) return -1; s->n--; return *s->d++; }

int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
    init_once();
    n_runs++;
    stream s = {d, n};
    int first = take(&s);
    if (first < 0) return 0;
    int v13 = first & 1;
    ktls_conn c;
    int ccert = first & 16;
    if (ktls_conn_init(&c, server_ctx(first))) return 0;
    SSL *cl = SSL_new(ccert ? (v13 ? cctx13c : cctx12c) : (v13 ? cctx13 : cctx12));
    BIO *crb = BIO_new(BIO_s_mem()), *cwb = BIO_new(BIO_s_mem());
    SSL_set_bio(cl, crb, cwb);
    SSL_set_connect_state(cl);
    if (first & 2) SSL_set_alpn_protos(cl, (const unsigned char *)"\x08http/1.1", 9);
    else if (!(first & 4)) SSL_set_alpn_protos(cl, (const unsigned char *)"\x02h2\x08http/1.1", 12);
    unsigned char buf[65536];
    size_t have = 0;                 /* client bytes not yet cut into records */
    int server_state = STEP_CONTINUE, rounds = 0, records = 0;
    while (rounds++ < 16 && server_state != STEP_ERROR && server_state != STEP_DONE) {
        SSL_do_handshake(cl);
        int got = BIO_read(cwb, buf + have, (int)(sizeof buf - have));
        if (got > 0) have += (size_t)got;
        if (!have) break;
        size_t off = 0;
        while (off + 5 <= have && records < 32 && server_state != STEP_ERROR && server_state != STEP_DONE) {
            size_t len = ((size_t)buf[off + 3] << 8) | buf[off + 4];
            if (off + 5 + len > have) break;
            unsigned char rec[18432 + 5 + 64];
            size_t rl = 5 + len > 18432 + 5 ? 18432 + 5 : 5 + len;
            memcpy(rec, buf + off, rl);
            off += 5 + len;
            int op = take(&s), dup = 0;
            switch (op < 0 ? 0 : op % 8) {
            case 1: { int p = take(&s); if (p >= 0) rec[(size_t)p % rl] ^= (unsigned char)(take(&s) | 1); } break;
            case 2: { int p = take(&s); if (p >= 0 && rl > 5) { rl = 5 + (size_t)p % (rl - 5); rec[3] = (unsigned char)((rl - 5) >> 8); rec[4] = (unsigned char)(rl - 5); } } break;
            case 3: continue;                                  /* drop */
            case 4: dup = 1; break;
            case 5: { int k = take(&s); for (int j = 0; j < (k < 0 ? 0 : k % 64); j++) rec[5 + (size_t)j % (rl > 5 ? rl - 5 : 1)] = (unsigned char)take(&s); } break;
            default: break;
            }
            for (int t = 0; t <= dup && server_state != STEP_ERROR && server_state != STEP_DONE; t++) {
                if (rec[1] != 3) { server_state = STEP_ERROR; break; }   /* recv_record refuses */
                unsigned char *out; size_t ol;
                records++;
                server_state = feed(&c, rec, rl, &out, &ol);
                if (ol) BIO_write(crb, out, (int)ol);
                free(out);
            }
        }
        memmove(buf, buf + off, have - off);
        have -= off;
    }
    if (server_state == STEP_DONE) check_done(&c, first & 8, ccert);
    ktls_conn_wipe(&c);
    SSL_free(cl);
    return 0;
}
#endif
