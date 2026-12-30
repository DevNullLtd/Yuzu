#!/bin/bash -eu
# ClusterFuzzLite build script — compiles each libFuzzer harness directly with
# the OSS-Fuzz-provided instrumented toolchain ($CC/$CXX/$CXXFLAGS/
# $LIB_FUZZING_ENGINE). Deliberately NO meson/vcpkg in here: the fuzz targets
# are closure-light (in-tree sources, the STL, and nlohmann where a target parses JSON), and a from-source vcpkg bootstrap
# inside this container would be minutes of fragility for zero extra coverage.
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

build_target fuzz_ntfs_usn \
  "$SRC_DIR/tests/fuzz/fuzz_ntfs_usn.cpp"

# The mount-table parsers of agents/shared/network_fstype.hpp and the stream readers (strict, and listed with keep_mounts)
# of agents/shared/mount_table_read.hpp (with posix_secure_read.hpp on Linux), already on the include path above.
build_target fuzz_mount_entries \
  "$SRC_DIR/tests/fuzz/fuzz_mount_entries.cpp"

# The pure closure of the certificate extractor (cert_der.hpp, cert_object.hpp under agents/shared, already
# on the include path above). No libcrypto: this container has no OpenSSL.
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

# The outbound REST engine's pack parser and response evaluator. This container has no OpenSSL: the stand-in headers
# of tests/fuzz/openssl_stub take the place of the SHA-256 calls two of its headers make. secure_zero.hpp is an SDK
# header.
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
