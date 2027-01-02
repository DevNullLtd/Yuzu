// A process that replaces its own program, for test_connection_evidence.cpp. A standalone binary
// because macOS kills a copied system program. Arguments: <mode> <other file>. It writes one byte
// to stdout when it is ready, and keeps the sockets it inherited.
#ifdef _WIN32
int main() { return 0; }
#else
#include <cstdio>
#include <string_view>
#include <unistd.h>

int main(int argc, char** argv) {
    if (argc == 3) {
        const std::string_view mode{argv[1]};
        if (mode == "swap" && std::rename(argv[2], argv[0]) != 0)
            return 1;
        if (::write(STDOUT_FILENO, "r", 1) != 1)
            return 1;
        if (mode == "exec_other" || mode == "exec_same_path") {
            ::usleep(999999);
            if (mode == "exec_same_path" && std::rename(argv[2], argv[0]) != 0)
                return 1;
            ::execl(mode == "exec_other" ? argv[2] : argv[0], argv[0], static_cast<char*>(nullptr));
            return 1;
        }
    }
    ::sleep(30);
    return 0;
}
#endif
