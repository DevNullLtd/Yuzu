# ClusterFuzzLite builder image. base-builder ships the instrumented clang
# toolchain + $LIB_FUZZING_ENGINE; build.sh compiles the harnesses, and the three
# C libraries the full-parser targets parse with, directly with that toolchain
# (no meson/vcpkg inside this container, see .clusterfuzzlite/README.md). This
# image only fetches sources; it compiles nothing.
FROM gcr.io/oss-fuzz-base/base-builder@sha256:7e051ff2f22c7ab9bd4714427ad92165b216436b8477579ec8fb92ed65a9c8c3

# nlohmann/json (header-only) for the guardian_rule_spec target — pinned tag,
# matches the major.minor line vcpkg resolves for the server build.
RUN git clone --depth 1 --branch v3.12.0 https://github.com/nlohmann/json.git "$SRC/nlohmann_json"

# spdlog (header-only here), pinned to the version vcpkg resolves.
RUN git clone --depth 1 --branch v1.17.0 https://github.com/gabime/spdlog.git "$SRC/spdlog"

# OpenSSL, SQLite (the amalgamation of the autoconf archive) and libxml2 sources, at the versions this repo builds
# through vcpkg (vcpkg.json), each checked against its SHA-256. build.sh compiles them.
RUN set -eu; \
    fetch() { \
      mkdir -p "$SRC/$1"; \
      curl -fsSL -o /tmp/source.tar.gz "$2"; \
      echo "$3  /tmp/source.tar.gz" | sha256sum -c -; \
      tar -xzf /tmp/source.tar.gz -C "$SRC/$1" --strip-components=1; \
      rm /tmp/source.tar.gz; \
    }; \
    fetch openssl https://github.com/openssl/openssl/archive/openssl-3.6.5.tar.gz \
      f3091b7ccb41a11d877b7406b7afc9dd9c5003d299c6bb33cff882127bc06c91; \
    fetch sqlite https://sqlite.org/2026/sqlite-autoconf-3540100.tar.gz \
      926ef8d3eab93fbf6e06011901273eec076b25594a4e1cdadd50c987f4f6d64e; \
    fetch libxml2 https://github.com/GNOME/libxml2/archive/v2.15.4.tar.gz \
      bb01bd9ac9a7403f9706816fd6d3e7888041d32b0211075feb20e755d2a9f29d

# $SRC/Yuzu — EXACT repo-name case. ClusterFuzzLite bind-mounts the PR
# checkout at $SRC/<github-repo-name> ("Yuzu"), shadowing this COPY; a
# lowercase path here leaves the container building the image-time copy
# instead of the PR (first run failed exactly that way — "no such file
# /src/yuzu/tests/fuzz/...").
COPY . "$SRC/Yuzu"
COPY .clusterfuzzlite/build.sh "$SRC/build.sh"
WORKDIR "$SRC/Yuzu"
