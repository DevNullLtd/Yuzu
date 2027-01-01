#!/bin/bash -eu
# ClusterFuzzLite build script — compiles each libFuzzer harness directly with
# the OSS-Fuzz-provided instrumented toolchain ($CC/$CXX/$CXXFLAGS/
# $LIB_FUZZING_ENGINE). Deliberately NO meson/vcpkg in here: a target needs
# in-tree sources, the STL, header-only nlohmann and spdlog, and at most
# OpenSSL, SQLite or libxml2, which this script compiles from the sources the
# Dockerfile fetched. A from-source vcpkg bootstrap inside this container would
# be minutes of fragility for zero extra coverage.
#
# KEEP IN SYNC with tests/fuzz/meson.build (same harness list, same extra
# sources). Drift is caught by the cflite-pr.yml build job on any PR touching
# these paths. A new or changed source here also needs its family glob in
# BOTH workflows' paths: lists (cflite-pr.yml + cflite-batch.yml) — the
# filters are what decide whether fuzzing runs at all on a source change.

# EXACT repo-name case — CFLite mounts the checkout at $SRC/Yuzu (see the
# Dockerfile comment).
SRC_DIR="$SRC/Yuzu"
INC="-I$SRC_DIR/server/core/src -I$SRC_DIR/agents/shared -I$SRC_DIR/common/include -I$SRC/nlohmann_json/include"
STD="-std=c++23"

# OpenSSL, SQLite and libxml2 as static libraries under $WORK, compiled with the toolchain's own flags, so they carry
# the same sanitizer and coverage instrumentation as the targets. The feature sets mirror the vcpkg ports this repo
# builds (vcpkg.json: no shared OpenSSL, apps or modules; SQLite's two column/notify options; libxml2 without iconv
# or zlib).
DEPS="$WORK/deps"
JOBS="$(nproc 2>/dev/null || getconf _NPROCESSORS_ONLN)"
mkdir -p "$DEPS/include" "$DEPS/lib" "$WORK/openssl"

(
  cd "$WORK/openssl"
  CC="$CC" CXX="$CXX" CFLAGS="$CFLAGS" CXXFLAGS="$CXXFLAGS" "$SRC/openssl/Configure" \
    --prefix="$DEPS" --libdir=lib no-shared no-module no-apps no-tests no-docs enable-ec_nistp_64_gcc_128
  make -j"$JOBS" build_libs >"$WORK/openssl-build.log"
  make install_dev >>"$WORK/openssl-build.log"
)

# shellcheck disable=SC2086 — $CFLAGS is a flag list by contract
$CC $CFLAGS -DSQLITE_OS_UNIX=1 -DSQLITE_ENABLE_COLUMN_METADATA=1 -DSQLITE_ENABLE_UNLOCK_NOTIFY=1 \
  -c "$SRC/sqlite/sqlite3.c" -o "$WORK/sqlite3.o"
ar rcs "$DEPS/lib/libsqlite3.a" "$WORK/sqlite3.o"
cp "$SRC/sqlite/sqlite3.h" "$DEPS/include/"

cmake -S "$SRC/libxml2" -B "$WORK/libxml2" -DCMAKE_C_COMPILER="$CC" -DCMAKE_C_FLAGS="$CFLAGS" \
  -DCMAKE_BUILD_TYPE= -DBUILD_SHARED_LIBS=OFF -DCMAKE_INSTALL_PREFIX="$DEPS" -DCMAKE_INSTALL_LIBDIR=lib \
  -DLIBXML2_WITH_ICONV=OFF -DLIBXML2_WITH_ZLIB=OFF -DLIBXML2_WITH_PROGRAMS=OFF -DLIBXML2_WITH_TESTS=OFF \
  -DLIBXML2_WITH_PYTHON=OFF >"$WORK/libxml2-build.log"
cmake --build "$WORK/libxml2" -j "$JOBS" >>"$WORK/libxml2-build.log"
cmake --install "$WORK/libxml2" >>"$WORK/libxml2-build.log"

build_target() {
  local name="$1"; shift
  # shellcheck disable=SC2086 — $CXXFLAGS is a flag list by contract
  $CXX $CXXFLAGS $STD $INC "$@" -o "$OUT/$name" $LIB_FUZZING_ENGINE
  # Seed corpus (optional per target).
  local corpus="$SRC_DIR/tests/fuzz/corpus/$name"
  if [ -d "$corpus" ]; then
    zip -j "$OUT/${name}_seed_corpus.zip" "$corpus"/* >/dev/null
  fi
}

build_target fuzz_preflight_parse \
  "$SRC_DIR/tests/fuzz/fuzz_preflight_parse.cpp"

build_target fuzz_component_zip \
  "$SRC_DIR/tests/fuzz/fuzz_component_zip.cpp"

build_target fuzz_binary_header_pe \
  "$SRC_DIR/tests/fuzz/fuzz_binary_header_pe.cpp"

build_target fuzz_binary_header_elf \
  "$SRC_DIR/tests/fuzz/fuzz_binary_header_elf.cpp"

build_target fuzz_binary_header_macho \
  "$SRC_DIR/tests/fuzz/fuzz_binary_header_macho.cpp"

build_target fuzz_binary_version \
  "$SRC_DIR/tests/fuzz/fuzz_binary_version.cpp"

build_target fuzz_component_native \
  "$SRC_DIR/tests/fuzz/fuzz_component_native.cpp"

build_target fuzz_deployment_parse \
  "$SRC_DIR/tests/fuzz/fuzz_deployment_parse.cpp"

build_target fuzz_yaml_scan \
  "$SRC_DIR/tests/fuzz/fuzz_yaml_scan.cpp" \
  "$SRC_DIR/server/core/src/yaml_scan.cpp"

build_target fuzz_guardian_rule_spec \
  "$SRC_DIR/tests/fuzz/fuzz_guardian_rule_spec.cpp" \
  "$SRC_DIR/server/core/src/guardian_rule_spec.cpp" \
  "$SRC_DIR/server/core/src/guardian_resilience_schema.cpp" \
  "$SRC_DIR/server/core/src/guardian_schema_registry.cpp"

build_target fuzz_file_search_cursor \
  "$SRC_DIR/tests/fuzz/fuzz_file_search_cursor.cpp"

build_target fuzz_file_search_names \
  "$SRC_DIR/tests/fuzz/fuzz_file_search_names.cpp"

build_target fuzz_file_search_glob \
  "$SRC_DIR/tests/fuzz/fuzz_file_search_glob.cpp"

build_target fuzz_file_search_regex \
  "$SRC_DIR/tests/fuzz/fuzz_file_search_regex.cpp"

# The frame codec takes the typed result enums and stream budgets from the SDK header.
build_target fuzz_session_bridge_wire \
  "-I$SRC_DIR/sdk/include" \
  "$SRC_DIR/tests/fuzz/fuzz_session_bridge_wire.cpp"

# file_search_volumes.hpp includes the shared file_search headers and the walker (agents/shared) by bare
# name, so this harness needs the two include paths tests/fuzz/meson.build gives it.
build_target fuzz_file_search_volume_cursor \
  "-I$SRC_DIR/agents/shared" \
  "-I$SRC_DIR/agents/plugins/files/src" \
  "$SRC_DIR/tests/fuzz/fuzz_file_search_volume_cursor.cpp"

# The sealed cursor of the certificates actions: certificates_cursor.hpp over the sealed token (agents/shared, already
# on the include path above), so this harness needs the include path tests/fuzz/meson.build gives it.
build_target fuzz_cert_cursor \
  "-I$SRC_DIR/agents/plugins/certificates/src" \
  "$SRC_DIR/tests/fuzz/fuzz_cert_cursor.cpp"

# The sealed cursor and the operator root parsers of the components actions (agents/shared, already on the include
# path above).
build_target fuzz_component_cursor \
  "$SRC_DIR/tests/fuzz/fuzz_component_cursor.cpp"

build_target fuzz_ntfs_usn \
  "$SRC_DIR/tests/fuzz/fuzz_ntfs_usn.cpp"

# The mount-table parsers of agents/shared/network_fstype.hpp and the stream readers (strict, and listed with keep_mounts)
# of agents/shared/mount_table_read.hpp (with posix_secure_read.hpp on Linux), already on the include path above.
build_target fuzz_mount_entries \
  "$SRC_DIR/tests/fuzz/fuzz_mount_entries.cpp"

# The pure closure of the certificate extractor (cert_der.hpp, cert_object.hpp under agents/shared, already
# on the include path above). No libcrypto.
build_target fuzz_cert_der \
  "$SRC_DIR/tests/fuzz/fuzz_cert_der.cpp"

# The pure decoders of the certificate relatives and firmware certificates (agents/shared, already on the include
# path above). No libcrypto. They take their value bounds from cert_rows.hpp, which reaches yuzu/string_utils.hpp
# through row_field.hpp, so this harness needs the SDK include path tests/fuzz/meson.build gives it.
build_target fuzz_cert_relatives \
  "-I$SRC_DIR/sdk/include" \
  "$SRC_DIR/tests/fuzz/fuzz_cert_relatives.cpp"

# The pure layout readers of the keystore scan (JKS, JCEKS, BKS): no libcrypto and no SQLite, like fuzz_cert_der.
# certificates_keystore_java.hpp includes cert_der.hpp by bare name, so this harness needs the agents/shared include
# path (the certificates/src path mirrors tests/fuzz/meson.build and is not needed: the harness includes the readers
# by relative path).
build_target fuzz_cert_keystore \
  "-I$SRC_DIR/agents/shared" \
  "-I$SRC_DIR/agents/plugins/certificates/src" \
  "$SRC_DIR/tests/fuzz/fuzz_cert_keystore.cpp"

# The carried-certificate readers (cert_cms.hpp, cert_jwk.hpp under agents/shared). cert_jwk.hpp needs nlohmann
# json (on the include path above) and, through cert_rows.hpp and row_field.hpp, <yuzu/string_utils.hpp> from the
# SDK include directory. It uses no libcrypto and no libxml2.
build_target fuzz_cert_carried \
  "-I$SRC_DIR/sdk/include" \
  "$SRC_DIR/tests/fuzz/fuzz_cert_carried.cpp"

# The outbound REST engine's pack parser and response evaluator. This target links no OpenSSL: the stand-in headers of
# tests/fuzz/openssl_stub take the place of the SHA-256 calls two of its headers make. secure_zero.hpp is an SDK header.
build_target fuzz_outbound_response \
  "-I$SRC_DIR/tests/fuzz/openssl_stub" \
  "-I$SRC_DIR/sdk/include" \
  "$SRC_DIR/tests/fuzz/fuzz_outbound_response.cpp" \
  "$SRC_DIR/server/core/src/outbound_pack.cpp" \
  "$SRC_DIR/server/core/src/outbound_request_definition.cpp" \
  "$SRC_DIR/server/core/src/outbound_conditions.cpp" \
  "$SRC_DIR/server/core/src/outbound_outcome_rules.cpp" \
  "$SRC_DIR/server/core/src/outbound_strict_json.cpp" \
  "$SRC_DIR/server/core/src/outbound_retry_after.cpp"

# The full-parser certificate targets: the plugin's own headers, which reach the SDK and agent-core headers, the three
# libraries above and header-only spdlog.
CERT_PARSER="-I$SRC_DIR/agents/plugins/certificates/src -I$SRC_DIR/agents/core/include -I$SRC_DIR/sdk/include -I$SRC/spdlog/include -I$DEPS/include -I$DEPS/include/libxml2"
CRYPTO="$DEPS/lib/libcrypto.a -lpthread -ldl"

# The whole OpenPGP keyring read (parse_key_file and decode_object).
build_target fuzz_cert_openpgp \
  $CERT_PARSER \
  "$SRC_DIR/tests/fuzz/fuzz_cert_openpgp.cpp" \
  $CRYPTO

# The whole SSH public key read (parse_key_file and decode_ssh).
build_target fuzz_cert_ssh \
  $CERT_PARSER \
  "$SRC_DIR/tests/fuzz/fuzz_cert_ssh.cpp" \
  $CRYPTO

# The whole GnuPG keybox read (parse_key_file and decode_object).
build_target fuzz_cert_keybox \
  $CERT_PARSER \
  "$SRC_DIR/tests/fuzz/fuzz_cert_keybox.cpp" \
  $CRYPTO

# The whole p11-kit file read (parse_cert_file with a .p11-kit name).
build_target fuzz_cert_p11kit \
  $CERT_PARSER \
  "$SRC_DIR/tests/fuzz/fuzz_cert_p11kit.cpp" \
  $CRYPTO

# The libxml2 profile read (certificates_profiles.hpp).
build_target fuzz_cert_profiles \
  $CERT_PARSER \
  "$SRC_DIR/tests/fuzz/fuzz_cert_profiles.cpp" \
  "$DEPS/lib/libxml2.a" -lm $CRYPTO

# The PKCS#12 and PKCS#7 reads of the scan, over OpenSSL.
build_target fuzz_cert_pkcs12 \
  $CERT_PARSER \
  "$SRC_DIR/tests/fuzz/fuzz_cert_pkcs12.cpp" \
  $CRYPTO

# The NSS certificate database read (read_cert9), SQLite over an in-memory image.
build_target fuzz_cert_nss \
  $CERT_PARSER \
  "$SRC_DIR/tests/fuzz/fuzz_cert_nss.cpp" \
  "$DEPS/lib/libsqlite3.a"

# The configuration parsers of the protocols action.
build_target fuzz_cert_protocols \
  $CERT_PARSER \
  "$SRC_DIR/tests/fuzz/fuzz_cert_protocols.cpp" \
  "$DEPS/lib/libxml2.a" -lm
