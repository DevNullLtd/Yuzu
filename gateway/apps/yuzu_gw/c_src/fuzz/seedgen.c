/* seedgen (2026-10-28): writes real client->server byte streams as mode-1 seeds.
 * Each seed is one selector byte (ktls_fuzz.c's bits) then every record the client
 * sent in a complete handshake against the server core, so mode 1 starts from inputs
 * that reach key exchange and Finished (the Finished then fails: the server random of
 * the replay differs).   seedgen <outdir>   (KTLS_CERT / KTLS_KEY set) */
#define LLVMFuzzerTestOneInput unused_entry
#define MODE 2
#include "ktls_fuzz.c"
#undef LLVMFuzzerTestOneInput

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    init_once();
    const char *alpn[] = {"\x02h2", "\x02h2\x08http/1.1", "", "\x08http/1.1", "\x02h2", ""};
    int k = 0;
    for (int v13 = 0; v13 < 2; v13++)
        for (int a = 0; a < 6; a++) {
            /* a = 4, 5: a witnessing server, and a client that presents a certificate */
            int w = a >= 4, sel = v13 | (w ? 8 | 16 : 0);
            ktls_conn c;
            ktls_conn_init(&c, server_ctx(sel));
            SSL *cl = SSL_new(w ? (v13 ? cctx13c : cctx12c) : (v13 ? cctx13 : cctx12));
            BIO *crb = BIO_new(BIO_s_mem()), *cwb = BIO_new(BIO_s_mem());
            SSL_set_bio(cl, crb, cwb);
            SSL_set_connect_state(cl);
            if (alpn[a][0]) SSL_set_alpn_protos(cl, (const unsigned char *)alpn[a], (unsigned)strlen(alpn[a]));
            unsigned char sent[65536], buf[65536];
            size_t sl = 1;
            sent[0] = (unsigned char)sel;
            int st = STEP_CONTINUE;
            for (int round = 0; round < 8 && st != STEP_ERROR && st != STEP_DONE; round++) {
                SSL_do_handshake(cl);
                int got = BIO_read(cwb, buf, sizeof buf);
                if (got <= 0) break;
                memcpy(sent + sl, buf, (size_t)got); sl += (size_t)got;
                for (size_t off = 0; off + 5 <= (size_t)got && st != STEP_ERROR && st != STEP_DONE;) {
                    size_t len = ((size_t)buf[off + 3] << 8) | buf[off + 4];
                    unsigned char *out; size_t ol;
                    st = feed(&c, buf + off, 5 + len, &out, &ol);
                    if (ol) BIO_write(crb, out, (int)ol);
                    free(out);
                    off += 5 + len;
                }
            }
            char path[512];
            snprintf(path, sizeof path, "%s/seed-%d", argv[1], k++);
            FILE *f = fopen(path, "wb"); fwrite(sent, 1, sl, f); fclose(f);
            fprintf(stderr, "%s: v13=%d alpn=%d bytes=%zu final=%d\n", path, v13, a, sl, st);
            ktls_conn_wipe(&c);
            SSL_free(cl);
        }
    return 0;
}
