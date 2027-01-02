# libFuzzer harnesses over the closure-light untrusted-input parsers.
# Built only with -Dbuild_fuzzers=true and a clang toolchain (libFuzzer is a
# clang runtime; gcc/MSVC configure with the option off, they just can't build
# these targets). Sanitizer flags are set here directly rather than via
# b_sanitize so a plain debug configure can still add fuzzers without
# reconfiguring the whole tree.
#
# ClusterFuzzLite builds the SAME harness sources via a direct-compile
# .clusterfuzzlite/build.sh (no meson/vcpkg inside the OSS-Fuzz container) —
# when adding a harness or a source file here, mirror it there. Drift is
# caught by the cflite-pr.yml build on the PR.
#
# The `fuzz` test suite runs each harness for a bounded number of random
# inputs (plus the checked-in seed corpus) as a cheap regression net:
#   meson test -C build-<os> --suite fuzz

cpp = meson.get_compiler('cpp')
if cpp.get_id() != 'clang'
  error('-Dbuild_fuzzers=true requires a clang toolchain (libFuzzer); got ' + cpp.get_id())
endif

fuzz_args = ['-fsanitize=fuzzer,address,undefined', '-fno-sanitize-recover=all']

server_src_inc = include_directories('../../server/core/src', '../../agents/shared')

# The full-parser certificate targets read through the plugin's own headers, which reach the SDK and agent-core headers.
# Mirror these -I paths and libraries in .clusterfuzzlite/build.sh.
cert_parser_inc = [include_directories('../../agents/plugins/certificates/src', '../../agents/core/include', '../../sdk/include')]
fuzz_openssl_dep = dependency('openssl', version: '>=3.0', include_type: 'system')

fuzz_targets = {
  'fuzz_preflight_parse': {
    'sources': files('fuzz_preflight_parse.cpp'),
    'deps': [],
  },
  'fuzz_component_zip': {
    'sources': files('fuzz_component_zip.cpp'),
    'deps': [],
  },
  'fuzz_binary_header_pe': {
    'sources': files('fuzz_binary_header_pe.cpp'),
    'deps': [],
  },
  'fuzz_binary_header_elf': {
    'sources': files('fuzz_binary_header_elf.cpp'),
    'deps': [],
  },
  'fuzz_binary_header_macho': {
    'sources': files('fuzz_binary_header_macho.cpp'),
    'deps': [],
  },
  'fuzz_binary_version': {
    'sources': files('fuzz_binary_version.cpp'),
    'deps': [],
  },
  'fuzz_component_native': {
    'sources': files('fuzz_component_native.cpp'),
    'deps': [],
  },
  'fuzz_deployment_parse': {
    'sources': files('fuzz_deployment_parse.cpp'),
    'deps': [],
  },
  'fuzz_yaml_scan': {
    'sources': files('fuzz_yaml_scan.cpp', '../../server/core/src/yaml_scan.cpp'),
    'deps': [],
  },
  'fuzz_guardian_rule_spec': {
    'sources': files(
      'fuzz_guardian_rule_spec.cpp',
      '../../server/core/src/guardian_rule_spec.cpp',
      '../../server/core/src/guardian_resilience_schema.cpp',
      '../../server/core/src/guardian_schema_registry.cpp',
    ),
    'deps': [nlohmann_dep],
  },
  'fuzz_file_search_cursor': {
    'sources': files('fuzz_file_search_cursor.cpp'),
    'deps': [],
  },
  'fuzz_file_search_names': {
    'sources': files('fuzz_file_search_names.cpp'),
    'deps': [],
  },
  'fuzz_file_search_glob': {
    'sources': files('fuzz_file_search_glob.cpp'),
    'deps': [],
  },
  'fuzz_file_search_regex': {
    'sources': files('fuzz_file_search_regex.cpp'),
    'deps': [],
  },
  'fuzz_session_bridge_wire': {
    'sources': files('fuzz_session_bridge_wire.cpp'),
    'deps': [],
    # The frame codec takes the typed result enums and stream budgets from the SDK header.
    # Mirror this -I path in .clusterfuzzlite/build.sh.
    'inc': [include_directories('../../sdk/include')],
  },
  'fuzz_file_search_volume_cursor': {
    'sources': files('fuzz_file_search_volume_cursor.cpp'),
    'deps': [],
    # file_search_volumes.hpp includes the shared file_search headers and the walker (agents/shared) by
    # bare name. Mirror these -I paths in .clusterfuzzlite/build.sh.
    'inc': [include_directories(
      '../../agents/shared',
      '../../agents/plugins/files/src',
    )],
  },
  # The sealed cursor of the certificates actions: certificates_cursor.hpp (agents/plugins/certificates/src) over the
  # sealed token (agents/shared, found through server_src_inc). Mirror this -I path in .clusterfuzzlite/build.sh.
  'fuzz_cert_cursor': {
    'sources': files('fuzz_cert_cursor.cpp'),
    'deps': [],
    'inc': [include_directories('../../agents/plugins/certificates/src')],
  },
  # The sealed cursor and the operator root parsers of the components actions: component_cursor.hpp and
  # component_root.hpp (agents/plugins/components/src, included by relative path) over agents/shared, found
  # through server_src_inc.
  'fuzz_component_cursor': {
    'sources': files('fuzz_component_cursor.cpp'),
    'deps': [],
  },
  'fuzz_ntfs_usn': {
    'sources': files('fuzz_ntfs_usn.cpp'),
    'deps': [],
  },
  # The mount-table parsers of agents/shared/network_fstype.hpp (mount_entries and the strict
  # rule) and the readers of agents/shared/mount_table_read.hpp (the strict stream reader, and the listed reader with
  # keep_mounts held against an independent kept table): agents/shared only, found through server_src_inc.
  'fuzz_mount_entries': {
    'sources': files('fuzz_mount_entries.cpp'),
    'deps': [],
  },
  # The pure closure of the certificate extractor: cert_der.hpp and cert_object.hpp (agents/shared, found
  # through server_src_inc). No libcrypto.
  'fuzz_cert_der': {
    'sources': files('fuzz_cert_der.cpp'),
    'deps': [],
  },
  # The pure decoders of the certificate relatives and firmware certificates (revocation list, OCSP response,
  # request, attribute certificate, card verifiable certificate, trust list, timestamp token, the SignedData
  # content walk, EFI signature lists): agents/shared only, no libcrypto. They take their value bounds from
  # cert_rows.hpp, which reaches yuzu/string_utils.hpp (sdk/include) through row_field.hpp. Mirror this -I path
  # in .clusterfuzzlite/build.sh.
  'fuzz_cert_relatives': {
    'sources': files('fuzz_cert_relatives.cpp'),
    'deps': [],
    'inc': [include_directories('../../sdk/include')],
  },
  # The pure layout readers of the keystore scan (JKS, JCEKS, BKS): certificates_keystore_{java,bks}.hpp include
  # cert_der.hpp by bare name and no OpenSSL or SQLite. Only agents/shared is needed for that (the harness includes
  # the two readers by relative path, and bks.hpp finds java.hpp beside itself); the certificates/src path is
  # harmless and mirrored in .clusterfuzzlite/build.sh, which no local leg can re-verify.
  'fuzz_cert_keystore': {
    'sources': files('fuzz_cert_keystore.cpp'),
    'deps': [],
    'inc': [include_directories(
      '../../agents/shared',
      '../../agents/plugins/certificates/src',
    )],
  },
  # The carried-certificate readers: cert_cms.hpp (on cert_der.hpp only) and cert_jwk.hpp, both agents/shared and
  # found through server_src_inc. cert_jwk.hpp needs nlohmann json and, through cert_rows.hpp and row_field.hpp,
  # <yuzu/string_utils.hpp> from the SDK include directory. It uses no libcrypto and no libxml2.
  # Mirror this -I path in .clusterfuzzlite/build.sh.
  'fuzz_cert_carried': {
    'sources': files('fuzz_cert_carried.cpp'),
    'deps': [nlohmann_dep],
    'inc': [include_directories('../../sdk/include')],
  },
  # The outbound REST engine's pack parser and response evaluator. Two of its headers call OpenSSL's SHA-256; the
  # stand-in headers of openssl_stub take its place here and in the container build. secure_zero.hpp is an SDK header.
  # Mirror the sources and both -I paths in .clusterfuzzlite/build.sh.
  'fuzz_outbound_response': {
    'sources': files(
      'fuzz_outbound_response.cpp',
      '../../server/core/src/outbound_pack.cpp',
      '../../server/core/src/outbound_request_definition.cpp',
      '../../server/core/src/outbound_conditions.cpp',
      '../../server/core/src/outbound_outcome_rules.cpp',
      '../../server/core/src/outbound_strict_json.cpp',
      '../../server/core/src/outbound_retry_after.cpp',
    ),
    'deps': [nlohmann_dep],
    'inc': [include_directories('openssl_stub', '../../sdk/include', '../../common/include')],
  },
  # The whole OpenPGP keyring read (parse_key_file and decode_object): certificates_ssh_openpgp.hpp and what it
  # includes. libcrypto for the fingerprint digest.
  'fuzz_cert_openpgp': {
    'sources': files('fuzz_cert_openpgp.cpp'),
    'deps': [spdlog_dep, fuzz_openssl_dep],
    'inc': cert_parser_inc,
  },
  # The whole SSH public key read (parse_key_file over the three line grammars, and decode_ssh).
  'fuzz_cert_ssh': {
    'sources': files('fuzz_cert_ssh.cpp'),
    'deps': [spdlog_dep, fuzz_openssl_dep],
    'inc': cert_parser_inc,
  },
  # The whole GnuPG keybox read (parse_key_file and decode_object).
  'fuzz_cert_keybox': {
    'sources': files('fuzz_cert_keybox.cpp'),
    'deps': [spdlog_dep, fuzz_openssl_dep],
    'inc': cert_parser_inc,
  },
  # The whole p11-kit file read (parse_cert_file with a .p11-kit name and decode_object).
  'fuzz_cert_p11kit': {
    'sources': files('fuzz_cert_p11kit.cpp'),
    'deps': [spdlog_dep, fuzz_openssl_dep],
    'inc': cert_parser_inc,
  },
  # The libxml2 profile read (certificates_profiles.hpp), with the document guard that overwrites the tree's text.
  'fuzz_cert_profiles': {
    'sources': files('fuzz_cert_profiles.cpp'),
    'deps': [spdlog_dep, fuzz_openssl_dep, libxml2_dep],
    'inc': cert_parser_inc,
  },
  # The PKCS#12 and PKCS#7 reads of the scan (certificates_keystore_pkcs.hpp) over OpenSSL, with a small derivation
  # budget.
  'fuzz_cert_pkcs12': {
    'sources': files('fuzz_cert_pkcs12.cpp'),
    'deps': [spdlog_dep, fuzz_openssl_dep],
    'inc': cert_parser_inc,
  },
  # The NSS certificate database read (read_cert9): SQLite over an in-memory image, no file.
  'fuzz_cert_nss': {
    'sources': files('fuzz_cert_nss.cpp'),
    # a database is pages: the smoke run replays the seed whole
    'max_len': '65536',
    'deps': [sqlite3_dep],
    'inc': cert_parser_inc,
  },
  # The configuration parsers of the protocols action (protocols_parsers_*.hpp); libxml2 for the two XML readers.
  'fuzz_cert_protocols': {
    'sources': files('fuzz_cert_protocols.cpp'),
    'deps': [libxml2_dep],
    'inc': cert_parser_inc,
  },
}

foreach name, spec : fuzz_targets
  exe = executable(
    name,
    spec['sources'],
    include_directories: [server_src_inc] + spec.get('inc', []),
    cpp_args: fuzz_args,
    link_args: fuzz_args,
    dependencies: spec['deps'],
    build_by_default: true,
  )
  corpus = meson.current_source_dir() / 'corpus' / name
  test(
    name + ' smoke',
    exe,
    # -runs=0 = deterministic seed replay: execute every checked-in corpus
    # entry under ASan/UBSan and exit — no mutation, so nothing is ever
    # written back into the source-tree corpus. Random exploration is
    # ClusterFuzzLite's job (cflite-pr.yml), not the unit suite's.
    args: ['-runs=0', '-max_len=' + spec.get('max_len', '4096'), corpus],
    # detect_container_overflow=0: prebuilt libFuzzer runtimes (homebrew
    # LLVM on macOS, apt clang on Linux) are compiled without ASan
    # container annotations, so libFuzzer's OWN std::vector use trips a
    # container-overflow false positive when the corpus dir grows (seen
    # macOS 2026-07: crash in fuzzer::ListFilesInDirRecursive, not in
    # Yuzu code). CFLite builds runtime + harness consistently and keeps
    # the check enabled there.
    env: ['ASAN_OPTIONS=detect_container_overflow=0'],
    suite: 'fuzz',
    timeout: 120,
  )
endforeach
