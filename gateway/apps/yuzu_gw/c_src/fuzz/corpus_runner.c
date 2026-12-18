/* corpus_runner (2026-10-28): replays fuzz corpus files through the harness without
 * libFuzzer, for a gcov line-coverage report of the NIF core:
 *   gcc --coverage -DKTLS_FUZZ -DMODE=2 corpus_runner.c -o run_m2 -lssl -lcrypto
 *   ./run_m2 corpus2/<files>; gcov -o . run_m2-corpus_runner  */
#include "ktls_fuzz.c"

int main(int argc, char **argv) {
    static unsigned char buf[1 << 20];
    for (int i = 1; i < argc; i++) {
        FILE *f = fopen(argv[i], "rb");
        if (!f) continue;
        size_t n = fread(buf, 1, sizeof buf, f);
        fclose(f);
        LLVMFuzzerTestOneInput(buf, n);
    }
    return 0;
}
