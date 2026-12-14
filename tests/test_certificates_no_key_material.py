#!/usr/bin/env python3
"""Lexical tripwire: certificate discovery never opens, decodes or exports a private key, on any OS.

A store can say a key is associated with a certificate (a property, a provider name, a keychain attribute),
and that metadata is all that leaves the device. This gate pins the sources that read the stores, so a later
change cannot add a call that opens a key. A keystore password reaches the readers only as the one pointer the
`scan` action reads, once, by the reference its parameter names (ADR-3010 D10c, ADR-3011): rule 6.

Best-effort text pins read through cpp_lex_helper.lex (comments removed, adjacent string literals
joined): a name built at run time or reached by indirection is not caught. Over every regular file under
agents/plugins/certificates/src (no extension list: any list is a bypass list), the two agent-core reads
the plugin uses (win_cert_store_read, keychain_read) and the shared extractor headers:
  1. OpenSSL: the decoders on the allow-list are the only PEM_* names and the only names with a d2i or i2d
     segment, wherever in the name it sits (the X509 certificate decoders); no EVP_PKEY,
     RSA/DSA/DH/EC/ECDSA/ECDH, PKCS5/7/8/12, OSSL_STORE, OSSL_DECODER, ENGINE, CMS or ASN1_item_* / ASN1_ITEM_* name
     (the keystore reader's one ASN1_item_d2i_ex of ASN1_ITEM_rptr(PKCS12) excepted); no OSSL_LIB_CTX_load_config
     or OSSL_LIB_CTX_set0_default; no public-key accessor of a certificate, spelled in any case; no identifier
     spelled private key other than the one macOS metadata helper;
  2. Windows: no NCrypt, CryptAcquire*, CryptExportKey and kin, PFX*, CertSaveStore or
     CertSetCertificateContextProperty; CertGetCertificateContextProperty only in win_cert_store_read.cpp
     and only for property id CERT_KEY_PROV_INFO_PROP_ID (the key association, read as a struct and
     flattened) or the variable `id` that follows `if (!cert_prop_readable(id))`; the twelve refused
     property ids (key handles, transfers, smart-card data, PIN data) are named only inside static_assert
     statements that tie the refusal table to the SDK, and the table in win_cert_store_read.hpp is exactly
     those twelve by their SDK values; the store is opened read-only;
  3. macOS: no SecKey*, SecIdentity*, SecKeychainItem*, SecAccess*, no kSecReturnData or
     kSecReturnPersistentRef, no kSecClassIdentity or password class, no SecItem export, import, add,
     update or delete; kSecClassKey appears once, in private_key_hashes, which asks for attributes only
     (no reference, no data); no `security` subcommand other than find-certificate is a literal;
  4. a keystore reader is named, not trusted (the `scan` action, ADR-3010). Each name of the OpenSSL families
     above that a keystore reader needs is allowed in ONE file (PER_FILE_ALLOWED: certificates_keystore_pkcs.hpp)
     and flagged in every other, and nothing else of the families is allowed in it: no PKCS12_parse, no
     PKCS12_decrypt_skey, no PKCS8_decrypt, no EVP_PKCS82PKEY, no d2i_PrivateKey, no EVP_PKEY. The three
     key-derivation entry points (PKCS12_verify_mac, PKCS12_pbe_crypt_ex, PKCS12_key_gen_utf8_ex: DERIVATIONS) are
     allowed only inside a `budgeted_*` wrapper whose body asks `.admit(` BEFORE the call, and PKCS12_pbe_crypt_ex
     only with a library context argument; their context-free forms (PKCS12_pbe_crypt, PKCS12_item_decrypt_d2i*,
     PKCS5_PBKDF2_HMAC, EVP_PBE_*) are never allowed. No provider is ever loaded (no OSSL_PROVIDER_*, no
     ossl_*provider*): the reader works in a private context with what the default provider carries. The default
     keystore password literal appears once, in the one constant, and that constant is named in one file. No
     certificates source but the walk sets `paged_dirs`: certificates_discover.hpp declares it and copies it into the
     walker's limits, certificates_walk.hpp sets it (and must, in code), and no other file spells it. SQLite is opened only on `:memory:` and only
     certificates_keystore_nss.hpp deserializes an image: it never opens a path, and no NSS key table is named.
     The extension literals of the candidate table (.p12, .pfx, .jks, .keystore) are allowed in
     certificates_scan.hpp ONLY (PER_FILE_LITERALS), and the private key labels and `.key` never are;
  4b. the walk's own files (certificates_walk*): no std::thread, std::async, bounded_call, std::filesystem or password
     name, and no file under tests/unit names read_walk_volumes or make_walk_leg (the two functions only a shell
     defines), so no unit test can read the build host's mount table or walk its disks;
  4c. wipes and wiring that no unit test can read (each pinned in code, a comment or a string does not count): in
     file_reader every buffer a read returns (the sniff, the read, the second read, and each read of a signed image's
     header or signature region) is followed, as the next statement, by its WipeOnExit guard, each signature region's
     two buffers are declared with their guard before they are filled, run_slice declares its per-object WipeBytesOnExit before the per-object
     try, and parse_profile_file owns the unwrapped property list and the parsed profile by a guard that is the next statement
     after each, WipeProfileOnExit cleansing every payload buffer of the profile in its destructor; the six shells that build a file leg for discover or scan (discover and scan on Linux, macOS and Windows)
     build it through `paced(..., ctx.pace)`; run_walk spells the one-walk slot, the stop, the pace hook taken
     from the governor, the busy answer and the walk's cursor label, and walk_stages applies the leg wrappers and the
     source pacing (no unit test links the plugin file);
  5. every OS: no string literal naming a private key PEM label or a key or key-store file extension, no
     PKCS#11 call (C_Login, C_GetAttributeValue, C_Sign*, ...), no dlopen or dlsym (a PKCS#11 module is
     never loaded);
  6. the content sniff reads text and decodes nothing (ADR-3010 D10b: "parses nothing"): the bodies of
     `ssh_key_line_start` (cert_ssh.hpp) and `sniff_magic` (certificates_scan.hpp) name no decoder, parser,
     splitter or base64 decode;
  7. the bytes of a file the owner and link rule refuses are wiped (ADR-3010 D4: "held in a buffer that is wiped and
     never parsed"): in file_reader's `process` (certificates_discover.hpp) the guard `WipeOnExit wipe_sniff{sniff.bytes}`
     is declared after the sniff read and before the first `stamp_refused(sniff.stamp)` refusal, and `WipeOnExit
     wipe_read{read.bytes}` after the whole read and before `stamp_refused(f.stamp)`. The buffers are locals of
     `process`, so no behavioural test can read them after the return: the order is pinned on the text;
  7b. the decoded body of a PEM relative block (a request's can hold a challenge password) and the base64 text it
     was decoded from are wiped on every exit (ADR-3010 D10c): in add_pem_relatives (certificates_scan.hpp) the
     scan `shc::PemScan scan = shc::scan_pem_relatives(...)` is followed, as the next statement, by a
     cd::WipePemBodiesOnExit bound to it; in scan_pem_labelled_into (cert_object.hpp) `std::string stripped;` is
     followed, as the next statement, by a WipeTextOnExit bound to it, the first statement is a
     WipePemBodiesOnThrow bound to the `PemScan&` parameter (a throw anywhere below zeroes the bodies the scan
     holds), and every block is framed in place, `PemBlock& b = scan.blocks.emplace_back();` exactly once and no
     by-value PemBlock local (a body is never held outside the scan the guard covers). The locals are ones no test
     can read once the function has returned: the order is pinned on the text;
  7c. no runtime socket (ADR-3010 container source): no file under the plugin source names `docker.sock`,
     `containerd.sock`, `podman.sock`, `sockaddr_un` or `AF_UNIX`, in code or in a string. A container store is read from
     its own metadata files (certificates_container_layers.hpp), never by asking a daemon.

  6. the keystore password (ADR-3011): `yuzu_ctx_get_secret(` appears exactly once under the plugin source, in
     certificates_plugin.cpp inside run_slice_action, and the C++ wrapper `get_secret(` nowhere; the identifier
     `operator_password` is named in the files that hand it down and read it, and no statement that names it (or
     the resolved `pw` of a reader) formats, logs, throws, stores or copies it; every OPENSSL_utf82uni call is
     owned on the next line by a PlainDeleter built with the length it returned; the digest of a Java store and the
     derived key and HMAC of a BKS store are each owned by a cd::WipeOnExit bound to that buffer in the statement
     after its declaration, and PlainDeleter cleanses the length it holds before it frees; and
     `run_slice_contained` has no catch of its own and one run_contained( call (the recovery whose log line a test
     captures).

  9. one wiping type (agents/shared/secret_bytes.hpp): SecretBuffer's destructor wipes the whole capacity under a null
     check, its copy operations are deleted, `zero_fill` is named only in the two destructors (anywhere under
     agents/), and the test hook `wiped_hook` is loaded only in SecretBuffer's destructor and stored nowhere under
     agents/ (a decoy inside `#if 0` does not count: the rule reads the live text);
  9b. the bounded reader holds what it reads in that type (fs_read.hpp): `Chunk::bytes` and the buffer of
     `stamped_chunk` spell SecretBytes, so a chunk cannot be a plain string;

  8. no object is ever fetched (a certificate, a revocation list, a signed relative and a firmware variable all
     carry URLs: an issuer, a distribution point, an OCSP responder, a timestamp authority): no file the gate reads
     names a network client or a socket call (libcurl, an http client, name resolution, WinHttp or WinInet,
     URLSession, an OpenSSL HTTP or OCSP request, `connect(` or `socket(`). A decoder reports a URL as text and
     nothing opens it; the shared decoders and every source of the plugin are held to this, whatever file name a
     later object type brings.

`python3 tests/test_certificates_no_key_material.py` scans the tree; `--selftest` plants each forbidden
spelling in a snippet and requires it be named, and requires a comment or a string that merely mentions a
name not to be.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cpp_lex_helper as lexh  # noqa: E402

PLUGIN_DIR = ROOT / "agents/plugins/certificates/src"
WIN_READ_CPP = ROOT / "agents/core/src/win_cert_store_read.cpp"
WIN_READ_HPP = ROOT / "agents/core/include/yuzu/agent/win_cert_store_read.hpp"
KEYCHAIN_CPP = ROOT / "agents/core/src/keychain_read.cpp"
KEYCHAIN_HPP = ROOT / "agents/core/include/yuzu/agent/keychain_read.hpp"
SHARED_NAMES = ("cert_der.hpp", "cert_object.hpp", "cert_rows.hpp", "cert_filter.hpp", "cert_x509.hpp",
                "cert_ssh_blob.hpp", "cert_ssh.hpp", "cert_openpgp.hpp", "cert_keybox.hpp",
                "secret_bytes.hpp", "sealed_token.hpp", "cert_revocation.hpp", "cert_request.hpp", "cert_cvc.hpp", "cert_cms.hpp",
                "cert_signed_relatives.hpp", "cert_efi_siglist.hpp", "cert_jwk.hpp")
WIN_READ = WIN_READ_CPP.name

# The SSH and OpenPGP fixtures hold PUBLIC material only and say where they came from.
FIXTURES = ROOT / "tests/unit/cert_ssh_openpgp_fixtures.hpp"
FIXTURE_FORBIDDEN = re.compile(r"PRIVATE KEY|private-keys-v1\.d|SECRET KEY|SECRET SUBKEY", re.I)
FIXTURE_PROVENANCE = (re.compile(r"debian:[\w.-]+@sha256:[0-9a-f]{64}"), re.compile(r"GnuPG \d+\.\d+\.\d+"),
                      re.compile(r"OpenSSH_\d+\.\d+"))


def fixture_findings(text: str) -> list[str]:
    out = [f"{FIXTURES.name}: names {m.group(0)!r} (the fixtures hold public material only)"
           for m in FIXTURE_FORBIDDEN.finditer(text)]
    for rx in FIXTURE_PROVENANCE:
        if not rx.search(text):
            out.append(f"{FIXTURES.name}: does not record its provenance ({rx.pattern})")
    return out


KEYCHAIN = KEYCHAIN_CPP.name

# ---- 1. OpenSSL ----
# Every PEM_* name, and every name with a d2i or i2d segment anywhere in it (d2i_X509, ASN1_item_d2i_ex): a `\b`
# before d2i_ cannot match after an underscore, so the segment is found by its own boundaries instead.
OPENSSL_DECODER = re.compile(r"\bPEM_\w+\b|\b\w*?(?<![A-Za-z0-9])(?:d2i|i2d)(?![A-Za-z0-9])\w*")
OPENSSL_DECODER_ALLOWED = {"PEM_read_bio_X509", "d2i_X509", "d2i_X509_AUX"}
OPENSSL_KEY_FAMILY = re.compile(
    r"\b(?:EVP_PKEY\w*|EVP_(?:Sign|Verify|Open|Seal|Decrypt|Encrypt|Cipher|CIPHER|DigestSign|DigestVerify|"
    r"PBE|BytesToKey|KDF|MAC|KEYEXCH|KEM|ASYM_CIPHER|SIGNATURE|PKCS)\w*|RSA_\w+|DSA_\w+|DH_\w+|EC_\w+|ECDSA_\w+|ECDH_\w+|PKCS5_\w+|PKCS7_\w+|PKCS8_\w+|"
    r"PKCS12_\w+|OSSL_(?:STORE|DECODER|ENCODER|PROVIDER)\w*|OSSL_LIB_CTX_(?:load_config|set0_default)|ENGINE_\w+|CMS_\w+|"
    r"ASN1_(?:item|ITEM)_\w+|"
    r"X509_(?i:get\w*pubkey|pubkey\w*|check_private_key|req_\w+))\b")
# A keystore reader's names, per file: nothing else of the same family is allowed in it, and none of these in any
# other file. certificates_keystore_pkcs.hpp reads certificates (PKCS#7, PKCS#12) and verifies the integrity values of
# the Java keystores; it opens no key.
KEYSTORE_FILE = "certificates_keystore_pkcs.hpp"
PER_FILE_ALLOWED = {
    KEYSTORE_FILE: {"d2i_PKCS7", "PKCS7_free", "PKCS7_ENC_CONTENT", "i2d_X509", "PKCS12_free", "PKCS12_MAC_ID",
                    "PKCS12_mac_present", "PKCS12_get0_mac", "PKCS12_unpack_authsafes"},
}
# Names allowed in KEYSTORE_FILE only under a CHECK (asn1_item_findings): the one decode of the outer PKCS12 structure
# in the private context. ASN1_item_d2i_ex takes the item to decode as an argument, so which item it is judged.
PER_FILE_CHECKED = {
    KEYSTORE_FILE: {"ASN1_item_d2i_ex", "ASN1_ITEM_rptr"},
}
# The key-derivation entry points: allowed in KEYSTORE_FILE only, and only inside a `budgeted_*` wrapper that asks
# `.admit(` first. Every context-free form is banned outright (it would run in the process's global context).
DERIVATIONS = ("PKCS12_verify_mac", "PKCS12_pbe_crypt_ex", "PKCS12_key_gen_utf8_ex")
# Never loaded, anywhere: the reader works in a private context on the default provider only (ruling 2026-12-04).
PROVIDER_LOWER = re.compile(r"\bossl_\w*provider\w*\b")
PAGED_DIRS = re.compile(r"\bpaged_dirs\b")
PAGED_DIRS_FILES = {"certificates_discover.hpp",  # the member and its copy into the walker's limits
                    "certificates_walk.hpp"}      # the one root that sets it
PAGED_DIRS_SETTER = ("certificates_walk.hpp", re.compile(r"\bpaged_dirs\s*=\s*true\b"))
SQLITE_OPEN = re.compile(r"\bsqlite3_open\w*\b")
SQLITE_OPEN_MEMORY = re.compile(r'sqlite3_open_v2\s*\(\s*":memory:"')
SQLITE_DESERIALIZE = re.compile(r"\bsqlite3_deserialize\b")
NSS_KEY_LITERAL = re.compile(r"nssPrivate|key[34]\.db|key4|key3", re.I)
NSS_FILE = "certificates_keystore_nss.hpp"
DEFAULT_PASSWORD = "changeit"
DEFAULT_PASSWORD_IDENT = re.compile(r"\bkDefaultPassword\b")
# The candidate table of `scan` names the extensions of keystores it reads or recognises, never a key file. The
# files that may spell PKCS#12 in a literal (a format token, a table description) are listed: a private key label
# is never allowed in any.
PER_FILE_LITERALS = {
    "certificates_scan.hpp": {".p12", ".pfx", ".jks", ".keystore"},
}
# certificates_profiles.hpp compares the profile payload type token com.apple.security.pkcs12 in place.
PKCS12_TEXT_FILES = {"certificates_scan.hpp", "cert_rows.hpp", KEYSTORE_FILE, "certificates_profiles.hpp"}
PRIVATE_KEY_IDENT = re.compile(r"\b\w*[Pp]rivate_?[Kk]ey\w*\b")
PRIVATE_KEY_IDENT_ALLOWED = {"private_key_hashes"}

# The ABI-seam containment of `discover`, `scan` and `walk` is the shared template (certificates_contained.hpp): a test
# captures the template's log line (a fixed line with no exception text), so the recovery lives there and nowhere else.
PLUGIN_FILE = "certificates_plugin.cpp"
SLICE_CONTAINED = re.compile(r"\bint\s+run_slice_contained\s*\([^)]*\)\s*noexcept\s*\{")

# The one keystore password a scan delivers (ADR-3010 D10c, ADR-3011): a `const char*` named `operator_password`,
# handed from the action to the keystore readers and nowhere else. Its identifier is allowed in these files only, and
# no statement that names it (or the resolved `pw` of a reader) formats, logs, throws, stores, returns it in a row or
# builds a std::string from it. The UTF-16BE form a JKS digest needs is OpenSSL's own conversion, owned on the next
# line by a PlainDeleter built with the length the call returned (a cleanse that cannot be a no-op).
OPERATOR_PASSWORD = re.compile(r"(?<![\w:])operator_password\b")
RESOLVED_PASSWORD = re.compile(r"\bpw\b")
OPERATOR_FILES = {"certificates_plugin.cpp", "certificates_scan.hpp", "certificates_scan_linux.cpp",
                  "certificates_scan_macos.cpp", "certificates_scan_win.cpp", KEYSTORE_FILE}
PASSWORD_FORBIDDEN = re.compile(
    r"\b(?:spdlog|fmt|format|format_to|snprintf|sprintf|printf|write_output|text_prop|throw|trailer_row|"
    r"coverage_row|cursor_row|static|thread_local|std::to_string|std::ostringstream|std::stringstream)\b")
UTF82UNI = re.compile(r"\bOPENSSL_utf82uni\s*\(")

# ---- 2. Windows ----
WIN_KEY_API = re.compile(
    r"\b(?:NCrypt\w+|CryptAcquire\w+|CryptReleaseContext|CryptExportKey|CryptGetUserKey|CryptImportKey|"
    r"CryptGetKeyParam|CryptDecrypt|CryptEncrypt|CryptSignHash\w*|CryptExportPKCS8\w*|CryptImportPKCS8|"
    r"CryptUIWiz(?:Export|Import)\w*|PFX\w+|CertSaveStore|CertSetCertificateContextProperty|"
    r"CertAddCertificateContextToStore|CertAddEncodedCertificateToStore)\b")
GET_PROP = re.compile(r"\bCertGetCertificateContextProperty\b")
GET_PROP_CALL = re.compile(r"CertGetCertificateContextProperty\s*\(\s*[^,()]*,\s*([^,()]*?)\s*,")
ENUM_PROPS = re.compile(r"\bCertEnumCertificateContextProperties\b")
PROP_ID_SYMBOL = re.compile(r"\bCERT_\w+_PROP_ID\b")
PROP_ID_READ = "CERT_KEY_PROV_INFO_PROP_ID"
READABLE_GUARD = "if (!cert_prop_readable(id))"
# The refusal table by SDK symbol: the constant's name, its value, the symbol. Kept here in full so a
# change to the header's table is a reviewed change to this file.
REFUSED_PROP_IDS = {
    "kKeyProvHandle": (1, "CERT_KEY_PROV_HANDLE_PROP_ID"),
    "kKeyContext": (5, "CERT_KEY_CONTEXT_PROP_ID"),
    "kKeySpec": (6, "CERT_KEY_SPEC_PROP_ID"),
    "kSmartCardData": (16, "CERT_SMART_CARD_DATA_PROP_ID"),
    "kFortezzaData": (18, "CERT_FORTEZZA_DATA_PROP_ID"),
    "kSmartCardRootInfo": (76, "CERT_SMART_CARD_ROOT_INFO_PROP_ID"),
    "kNcryptKeyHandle": (78, "CERT_NCRYPT_KEY_HANDLE_PROP_ID"),
    "kHcryptProvOrNcryptKeyHandle": (79, "CERT_HCRYPTPROV_OR_NCRYPT_KEY_HANDLE_PROP_ID"),
    "kScardPinId": (90, "CERT_SCARD_PIN_ID_PROP_ID"),
    "kScardPinInfo": (91, "CERT_SCARD_PIN_INFO_PROP_ID"),
    "kNcryptKeyHandleTransfer": (99, "CERT_NCRYPT_KEY_HANDLE_TRANSFER_PROP_ID"),
    "kHcryptProvTransfer": (100, "CERT_HCRYPTPROV_TRANSFER_PROP_ID"),
}
READ_PROP_ID = ("kKeyProvInfo", 2, PROP_ID_READ)  # read, not refused

# ---- 3. macOS ----
MAC_KEY_API = re.compile(
    r"\b(?:SecKey(?!chain)\w*|SecIdentity\w*|SecKeychainItem\w*|SecKeychainFind\w+|SecAccess\w*|SecACL\w*|"
    r"SecTrustedApplication\w*|SecCertificateCopy(?:Key|PublicKey)|SecItem(?:Export|Import|Add|Update|Delete)|"
    r"kSecClass(?:Identity|GenericPassword|InternetPassword)|kSecReturn(?:Data|PersistentRef)|"
    r"kSecValue(?:Data|PersistentRef)|"
    r"kSecAttrAccessible\w*)\b")
CLASS_KEY = re.compile(r"\bkSecClassKey\b")
KEY_HASH_FN = re.compile(r"\bprivate_key_hashes\s*\([^)]*\)\s*\{")
# kSecMatchLimitAll is a VALUE of the kSecMatchLimit key. As the dictionary key it names no match limit, the
# query returns one item and every other certificate's key reads `none` (a wrong answer, not an unknown one).
MATCH_LIMIT_AS_KEY = re.compile(r"\bCFDictionarySetValue\s*\(\s*[^,]*,\s*kSecMatchLimitAll\b")
SECURITY_SUBCOMMANDS_BANNED = {
    "find-identity", "find-key", "find-generic-password", "find-internet-password", "export", "import",
    "dump-keychain", "unlock-keychain", "create-keychain", "delete-keychain", "add-generic-password",
    "add-internet-password", "set-key-partition-list", "-g", "-G",
}

# ---- 4. every OS ----
LITERAL = re.compile(r'"([^"\n]*)"')
KEY_LITERAL_PART = re.compile(r"PRIVATE KEY|(?i:PKCS ?#?12)")  # the PEM label is upper case; an extension name is not
PRIVATE_KEY_LABEL = re.compile(r"PRIVATE KEY")
KEY_FILE_LITERALS = {".p12", ".pfx", ".pkcs12", ".key", ".p8", ".jks", ".keystore"}
# The protocols report REFUSES to read key stores by name: its refusal predicate has to spell the names it
# refuses, so the two key-file rules (key label, key-file extension) do not apply INSIDE that one function body
# of that one file. Nowhere else: the same literal anywhere else in that file, or in a function of that name in
# any other file, is still a finding (self_check holds both). Every other rule still applies inside it.
REFUSAL_FILE = "protocols_legs.hpp"
REFUSAL_FUNCTION = re.compile(r"\bnames_secret\s*\([^)]*\)\s*\{")
# ADR-3010 container source: the stores are read from their own metadata files, so no source names a runtime socket or a
# local socket of any kind.
RUNTIME_SOCKET = re.compile(r"docker\.sock|containerd\.sock|podman\.sock|\bsockaddr_un\b|\bAF_UNIX\b")
PKCS11_CALL = re.compile(r"\bC_(?:Login|Initialize|FindObjects\w*|GetAttributeValue|Sign\w*|Decrypt\w*|"
                         r"WrapKey|UnwrapKey|OpenSession)\b|\bdlopen\b|\bdlsym\b")


def _statement_of(code: str, pos: int) -> str:
    """The text of the statement or block header holding `pos`, from the previous ; { or } to it."""
    start = max(code.rfind(";", 0, pos), code.rfind("{", 0, pos), code.rfind("}", 0, pos)) + 1
    lines = [ln for ln in code[start:pos].splitlines() if not ln.lstrip().startswith("#")]  # drop #ifdef lines
    return "\n".join(lines).strip()


def _function_span(code: str, header: re.Pattern) -> tuple[int, int] | None:
    """The (start, end) offsets of the body between the braces of the first function whose header matches."""
    m = header.search(code)
    if not m:
        return None
    depth, i = 1, m.end()
    while i < len(code) and depth:
        depth += {"{": 1, "}": -1}.get(code[i], 0)
        i += 1
    return m.end(), i - 1


def _function_body(code: str, header: re.Pattern) -> str:
    """The text between the braces of the first function whose header matches, or empty."""
    m = header.search(code)
    if not m:
        return ""
    depth, i = 1, m.end()
    while i < len(code) and depth:
        depth += {"{": 1, "}": -1}.get(code[i], 0)
        i += 1
    return code[m.end():i - 1]


def _matching_brace(code: str, open_at: int) -> int:
    depth, i = 0, open_at
    while i < len(code):
        depth += {"{": 1, "}": -1}.get(code[i], 0)
        if depth == 0:
            return i
        i += 1
    return len(code) - 1


def _call_args(code: str, name_at: int) -> list[str]:
    """The top-level arguments of the call whose name starts at `name_at`."""
    start = code.index("(", name_at)
    depth, i, args, cur = 0, start, [], []
    while i < len(code):
        c = code[i]
        depth += {"(": 1, ")": -1}.get(c, 0)
        if depth == 0:
            args.append("".join(cur).strip())
            return args
        if c == "," and depth == 1:
            args.append("".join(cur).strip())
            cur = []
        elif i > start:
            cur.append(c)
        i += 1
    return args


def derivation_findings(name: str, ident: str) -> list[str]:
    """Every key-derivation entry point sits in a `budgeted_*` function that asks `.admit(` first, and a
    PKCS12_pbe_crypt_ex is given a library context."""
    out = []
    wrappers = []  # (name, body start, body end) of each DEFINITION of a budgeted_* function
    for m in re.finditer(r"\b(budgeted_\w+)\s*\(", ident):
        close = _matching_paren(ident, m.end() - 1)
        rest = ident[close + 1:].lstrip()
        if rest.startswith("{"):
            body_at = ident.index("{", close)
            wrappers.append((m.group(1), body_at, _matching_brace(ident, body_at)))
    for call in re.finditer(r"\b(" + "|".join(DERIVATIONS) + r")\s*\(", ident):
        inside = [w for w in wrappers if w[1] < call.start() < w[2]]
        if not inside:
            out.append(f"{name}: {call.group(1)} is called outside a budgeted_* wrapper (key-derivation work is "
                       "bounded in total: KdfBudget::admit first)")
            continue
        _, body_at, _ = inside[0]
        admit_at = ident.find(".admit(", body_at)
        if admit_at == -1 or admit_at > call.start():
            out.append(f"{name}: {call.group(1)} is called before the wrapper's .admit( (budget first)")
        if call.group(1) == "PKCS12_pbe_crypt_ex":
            args = _call_args(ident, call.start())
            if len(args) < 10 or args[-2] in ("nullptr", "NULL", "0"):
                out.append(f"{name}: PKCS12_pbe_crypt_ex is called without a library context (the global context "
                           "is never used)")
    return out


def _matching_paren(code: str, open_at: int) -> int:
    depth, i = 0, open_at
    while i < len(code):
        depth += {"(": 1, ")": -1}.get(code[i], 0)
        if depth == 0:
            return i
        i += 1
    return len(code) - 1


def asn1_item_findings(name: str, ident: str) -> list[str]:
    """The keystore reader's one ASN1_item_d2i_ex decodes a PKCS12 and nothing else: a call whose item argument is
    anything but ASN1_ITEM_rptr(PKCS12), a second call, or an ASN1_ITEM_rptr of another item is a finding."""
    out = []
    calls = list(re.finditer(r"\bASN1_item_d2i_ex\s*\(", ident))
    if len(calls) > 1:
        out.append(f"{name}: ASN1_item_d2i_ex is called {len(calls)} times (the one call decodes the PKCS12)")
    for call in calls:
        args = _call_args(ident, call.start())
        item = re.sub(r"\s+", "", args[3]) if len(args) > 3 else ""
        if item != "ASN1_ITEM_rptr(PKCS12)":
            out.append(f"{name}: ASN1_item_d2i_ex decodes {item!r}: only ASN1_ITEM_rptr(PKCS12) is allowed")
    for m in re.finditer(r"\bASN1_ITEM_rptr\s*\(([^)]*)\)", ident):
        if re.sub(r"\s+", "", m.group(1)) != "PKCS12":
            out.append(f"{name}: ASN1_ITEM_rptr({m.group(1).strip()}): only the PKCS12 item is named")
    return out


def containment_findings(name: str, ident: str) -> list[str]:
    """`run_slice_contained` hands the slice to the shared `run_contained` template: no catch of its own and
    exactly one call (the recovery that logs a fixed line is the header template a test can capture)."""
    body = _function_body(ident, SLICE_CONTAINED)
    if not body:
        return [f"{name}: run_slice_contained not found (the containment of discover, scan and walk: update this gate)"]
    out = []
    if re.search(r"\bcatch\b", body):
        out.append(f"{name}: run_slice_contained holds a catch (the recovery is run_contained in "
                   "certificates_contained.hpp, the one template a test captures)")
    calls = len(re.findall(r"\brun_contained\s*\(", body))
    if calls != 1:
        out.append(f"{name}: run_slice_contained calls run_contained {calls} times (exactly one)")
    return out


def _whole_statement(code: str, pos: int) -> str:
    """The statement or block header holding `pos`, from the previous ; { or } to the next one."""
    start = max(code.rfind(";", 0, pos), code.rfind("{", 0, pos), code.rfind("}", 0, pos)) + 1
    ends = [i for i in (code.find(c, pos) for c in ";{}") if i != -1]
    return code[start:min(ends) if ends else len(code)]


def operator_password_findings(name: str, ident: str) -> list[str]:
    """The delivered keystore password stays a pointer: named in the files that hand it down and read it, and in no
    statement that could copy, format, log, throw or keep it."""
    out = []
    names = [(m.start(), "operator_password") for m in OPERATOR_PASSWORD.finditer(ident)]
    if name == KEYSTORE_FILE:
        names += [(m.start(), "pw") for m in RESOLVED_PASSWORD.finditer(ident)]
    if names and name not in OPERATOR_FILES:
        out.append(f"{name}: names operator_password (the delivered keystore password is read by the scan action "
                   f"and handed to the keystore readers only: {', '.join(sorted(OPERATOR_FILES))})")
        return out
    seen = set()
    for pos, ident_name in names:
        text = _whole_statement(ident, pos)
        for m in PASSWORD_FORBIDDEN.finditer(text):
            key = (text, m.group(0))
            if key not in seen:
                seen.add(key)
                out.append(f"{name}: a statement that names {ident_name} also names {m.group(0)} (the password is "
                           "never formatted, logged, thrown, stored or put in a row)")
    for pattern in (rf"std::string(?:_view)?\s*[({{][^;]*(?<![\w:])operator_password\b",
                    rf"std::string(?:_view)?\s+\w+\s*[({{=][^;]*(?<![\w:])operator_password\b"):
        for m in re.finditer(pattern, ident):
            out.append(f"{name}: builds a std::string from operator_password (no copy of the password is ever made)")
    if name == KEYSTORE_FILE:
        for m in re.finditer(r"std::string(?:_view)?\s*[({][^;]*\bpw\b|std::string(?:_view)?\s+\w+\s*[({=][^;]*\bpw\b", ident):
            out.append(f"{name}: builds a std::string from the resolved password pw (no copy of the password is ever made)")
    return out


def utf16_owner_findings(name: str, ident: str) -> list[str]:
    """Every OPENSSL_utf82uni call is followed, in the next statement, by a std::unique_ptr whose PlainDeleter is built
    with the length the call wrote (the identifier of its fourth argument inside the deleter's braces), over the
    pointer the call wrote."""
    out = []
    for m in UTF82UNI.finditer(ident):
        args = _call_args(ident, m.start())
        if len(args) != 4:
            out.append(f"{name}: OPENSSL_utf82uni is called with {len(args)} arguments (four)")
            continue
        pointer, length = args[2].lstrip("&").strip(), args[3].lstrip("&").strip()
        close = _matching_paren(ident, ident.index("(", m.start()))
        semi = ident.find(";", close)
        end = ident.find(";", semi + 1)
        nxt = ident[semi + 1:end] if semi != -1 and end != -1 else ""
        owner = re.search(r"std::unique_ptr\s*<[^>]*PlainDeleter\s*>", nxt)
        braces = re.search(r"PlainDeleter\s*\{(.*)\}\s*\)\s*$", nxt, re.S)
        if not owner or not braces:
            out.append(f"{name}: OPENSSL_utf82uni is not followed by a std::unique_ptr with a PlainDeleter built "
                       "with the returned length (the UTF-16 form of a password is owned on the next line)")
        elif not re.search(rf"\b{re.escape(length)}\b", braces.group(1)) or not re.search(rf"\b{re.escape(pointer)}\b", nxt[:braces.start()]):
            out.append(f"{name}: the PlainDeleter after OPENSSL_utf82uni is not built from {length} over {pointer} "
                       "(the length the call wrote)")
    return out


# What the keystore reader derives from the password and wipes (ADR-3010 D10c, "each digest and each derived key are
# wiped on every exit, a throw included"): the SHA-1 digest of a Java store, the derived key and the HMAC of a BKS store.
WIPED_BUFFERS = (("verify_java_integrity", "md"), ("budgeted_bks_mac", "key"), ("budgeted_bks_mac", "mac"))
PLAIN_DELETER = re.compile(r"\bstruct\s+PlainDeleter\s*\{")
PLAIN_DELETER_CALL = re.compile(r"\boperator\(\)\s*\([^)]*\)[^{;]*\{")
CLEANSE_THEN_FREE = re.compile(r"OPENSSL_cleanse\s*\(\s*p\s*,\s*length\s*\)\s*;\s*OPENSSL_free\s*\(\s*p\s*\)\s*;")


def wipe_guard_findings(src: str) -> list[str]:
    """The text the password derives is wiped by a destructor: each buffer of WIPED_BUFFERS is owned, in the statement
    after its declaration, by a cd::WipeOnExit bound to that same buffer, and PlainDeleter's call operator cleanses the
    length it holds before it frees."""
    ident = lexh.lex(src, keep_strings=False)
    out = []
    for fn, buf in WIPED_BUFFERS:
        body = _function_body(ident, re.compile(rf"\b{fn}\s*\([^)]*\)\s*\{{"))
        decl = re.search(rf"\bstd::string\s+{buf}\s*\([^;]*;", body)
        if not decl:
            out.append(f"{KEYSTORE_FILE}: {fn} declares no std::string {buf} (the buffer the gate pins: update this gate)")
            continue
        end = body.find(";", decl.end())
        following = body[decl.end():end] if end != -1 else ""
        if not re.fullmatch(rf"\s*const\s+cd::WipeOnExit\s+\w+\s*\{{\s*{buf}\s*\}}\s*", following):
            out.append(f"{KEYSTORE_FILE}: {fn}: {buf} is not owned by a cd::WipeOnExit bound to {buf} in the "
                       "statement after its declaration (a digest or key derived from the password is wiped on every exit)")
    call = _function_body(_function_body(ident, PLAIN_DELETER), PLAIN_DELETER_CALL)
    if not CLEANSE_THEN_FREE.search(call):
        out.append(f"{KEYSTORE_FILE}: PlainDeleter's call operator does not OPENSSL_cleanse(p, length) and then "
                   "OPENSSL_free(p) (the UTF-16 form and the decrypted bytes are cleansed to the length the owner holds)")
    return out


RUN_SLICE_ACTION = re.compile(r"\bint\s+run_slice_action\s*\([^)]*\)\s*\{")


def secret_call_findings(sources: dict[str, str]) -> list[str]:
    """The one secret read of the plugin: exactly one `yuzu_ctx_get_secret(` call, in run_slice_action, and no use of
    the C++ wrapper (a second call site is a second place a password could be kept or copied)."""
    out, calls = [], []
    for name, text in sources.items():
        ident = lexh.lex(text, keep_strings=False)
        calls.extend((name, ident, m.start()) for m in re.finditer(r"\byuzu_ctx_get_secret\s*\(", ident))
        for m in re.finditer(r"\bget_secret\s*\(", ident):
            out.append(f"{name}: calls the wrapper get_secret( (the one secret read is yuzu_ctx_get_secret in run_slice_action)")
    if len(calls) != 1:
        out.append(f"yuzu_ctx_get_secret( is called {len(calls)} times under the certificates plugin source (exactly one)")
    for name, ident, pos in calls:
        span = _function_span(ident, RUN_SLICE_ACTION) if name == PLUGIN_FILE else None
        if span is None or not (span[0] <= pos < span[1]):
            out.append(f"{name}: yuzu_ctx_get_secret( outside run_slice_action of {PLUGIN_FILE} (the one secret read)")
    return out


def password_constant_findings(src: str) -> list[str]:
    """Once the keystore file holds the default-password constant, its literal appears exactly once (whole-file rule)."""
    code = lexh.lex(src)
    if "kDefaultPassword" not in lexh.lex(src, keep_strings=False):
        return []
    n = code.count(f'"{DEFAULT_PASSWORD}"')
    return [] if n == 1 else [f"{KEYSTORE_FILE}: the default keystore password literal must appear exactly once "
                              f"(the one constant), found {n}"]


# The walk's files (certificates_walk.hpp and its shells) start no thread, take no throwing filesystem call and know no
# password: the blocking OS calls it makes are the agent-core bounded reads, and the file legs it reuses (ADR-3008 D5).
WALK_FILE_PREFIX = "certificates_walk"
WALK_BANNED = (
    (re.compile(r"\bstd::(?:thread|jthread|async)\b"), "a thread or an async task (a detached thread in a plugin is a use-after-unload)"),
    (re.compile(r"\bbounded_call\b"), "bounded_call (a plugin-local bounded call is frozen: ADR-3008 D5)"),
    (re.compile(r"\bstd::filesystem\b|\bfilesystem::"), "std::filesystem (its exceptions carry paths; the walk uses the shared walker)"),
    (re.compile(r"\w*[Pp]assword\w*"), "a password name (the walk has no password parameter and never calls the secret plane)"),
)
# The two functions only a shell defines: no unit test names them, so none can run the real mount table on its host.
WALK_SEAMS = re.compile(r"\b(?:read_walk_volumes|make_walk_leg)\b")
UNIT_TESTS = ROOT / "tests" / "unit"


def walk_file_findings(name: str, src: str) -> list[str]:
    if not name.startswith(WALK_FILE_PREFIX):
        return []
    ident = lexh.lex(src, keep_strings=False)
    return [f"{name}: names {m.group(0)} ({why})" for rx, why in WALK_BANNED for m in rx.finditer(ident)]


def walk_seam_findings(name: str, src: str) -> list[str]:
    """A unit test that names a shell function of the walk: it could run the real mount table or a real leg."""
    ident = lexh.lex(src, keep_strings=False)
    return [f"{name}: names {m.group(0)} (a unit test never reaches a walk shell: it would read the build host's disks)"
            for m in WALK_SEAMS.finditer(ident)]


def paged_dirs_pin_findings(name: str, src: str) -> list[str]:
    """The walk header must set paged_dirs in code: a comment or a string that says so does not count."""
    if name != PAGED_DIRS_SETTER[0]:
        return []
    if PAGED_DIRS_SETTER[1].search(lexh.lex(src, keep_strings=False)):
        return []
    return [f"{name}: does not set paged_dirs (the disk walk is the one root that pages a directory over the cap)"]


# ---- 4c. wipes and wiring no unit test reaches ----
DISCOVER_FILE = "certificates_discover.hpp"
WALK_HEADER = "certificates_walk.hpp"
READ_RESULT_DECL = re.compile(r"\brd::ReadResult\s+(\w+)\s*=")
PACED_SHELLS = ("certificates_discover_linux.cpp", "certificates_discover_macos.cpp", "certificates_discover_win.cpp",
                "certificates_scan_linux.cpp", "certificates_scan_macos.cpp", "certificates_scan_win.cpp")
FILE_LEG_CALL = re.compile(r"\bmake_(?:posix|win)_file_leg\s*\(")
PACED_LEG = re.compile(r"\bpaced\s*\(\s*(?:cd::)?make_(?:posix|win)_file_leg\s*\(.*\)\s*,\s*ctx\.pace\s*\)", re.S)
RUN_WALK = re.compile(r"\bint\s+run_walk\s*\([^)]*\)\s*\{")
WALK_STAGES = re.compile(r"\binline\s+std::vector<cd::Stage>\s+walk_stages\s*\([^)]*\)\s*\{")
RUN_WALK_PINS = (
    (re.compile(r"\bcw::with_walk_slot\s*\("), "the one-walk slot (with_walk_slot)"),
    (re.compile(r"\bcw::walk_stop\s*\("), "the stop (walk_stop: the deadline or the governor's yield)"),
    (re.compile(r"\bplatform\.stop\s*=\s*stop\b"), "the stop handed to the file legs (platform.stop = stop)"),
    (re.compile(r"\benv\.stop\s*=\s*stop\b"), "the stop handed to the driver (env.stop = stop)"),
    (re.compile(r"\bplatform\.pace\s*=[^;]*\bgovernor\.pace\s*\("), "the pace hook taken from the governor"),
    (re.compile(r"\bwalk\.links_are_gaps\s*=\s*true\b"), "the Windows link gap (walk.links_are_gaps = true)"),
    (re.compile(r"\benv\.busy_reason\s*=[^;]*\bcw::walk_busy\s*\("), "the busy answer before any plan (busy_reason = walk_busy)"),
    (re.compile(r"\benv\.cursor\s*=\s*cw::kWalkCursor\b"), "the walk's own cursor label (env.cursor = kWalkCursor)"),
    (re.compile(r"\benv\.stages\s*=\s*cw::walk_stages\s*\("), "the stages (env.stages = walk_stages)"),
)
WALK_STAGES_PINS = (
    (re.compile(r"\bpaced_sources\s*\("), "the pace before every source read of the discover and scan stages"),
    (re.compile(r"\bcd::paced\s*\("), "the pace before every listing and read of a unit"),
    (re.compile(r"\bpruned\s*\("), "the user-directory and refused-mount retype of a unit's listings"),
)


def _statement_end(ident: str, at: int) -> int:
    """The offset just past the `;` that ends the statement starting at `at` (parens, brackets and braces nested)."""
    depth = 0
    for i in range(at, len(ident)):
        c = ident[i]
        depth += {"(": 1, "[": 1, "{": 1, ")": -1, "]": -1, "}": -1}.get(c, 0)
        if c == ";" and depth == 0:
            return i + 1
    return len(ident)


def read_wipe_guard_findings(name: str, src: str) -> list[str]:
    """ADR-3010 D10c: every buffer a read returns is wiped on every exit after it. In file_reader each read result
    (the sniff, the read, the second read and the range read of a signed image) is followed, as the very next
    statement, by its WipeOnExit guard, so a
    return, a cut or a throw between the read and the guard cannot exist; run_slice declares the per-object guard
    before the per-object try. No test can read a buffer a function frees at its own exit, so the text is the pin."""
    if name != DISCOVER_FILE:
        return []
    ident = lexh.lex(src, keep_strings=False)
    out = []
    decls = list(READ_RESULT_DECL.finditer(ident))
    if len(decls) != 4:
        out.append(f"{name}: expected 4 read results in file_reader (the sniff, the read, the second read and the "
                   f"range read of a signed image), found {len(decls)} (update this gate)")
    for m in decls:
        rest = ident[_statement_end(ident, m.end()):].lstrip()
        if not re.match(rf"const\s+WipeOnExit\s+\w+\s*\{{\s*{m.group(1)}\.bytes\s*\}}\s*;", rest):
            out.append(f"{name}: the read result `{m.group(1)}` is not followed, as the next statement, by its "
                       f"WipeOnExit guard (a cut or a throw before the guard leaves the bytes unwiped)")
    item = re.search(r"\bItem&\s+item\s*=\s*chunk\.items\[", ident)
    if not item:
        out.append(f"{name}: run_slice's per-object loop is not found (update this gate)")
    else:
        tail = ident[item.end():]
        guard = re.search(r"\bWipeBytesOnExit\s+\w+\s*\{\s*item\.bytes\s*\}", tail)
        first_try = re.search(r"\btry\b", tail)
        if not guard or not first_try or guard.start() > first_try.start():
            out.append(f"{name}: run_slice does not declare WipeBytesOnExit{{item.bytes}} before the per-object try")
    return out


RANGE_BLOB_NAMES = ("first", "second")


def range_blob_findings(name: str, src: str) -> list[str]:
    """ADR-3010 D10f and D10c: the two reads of a signature region land in buffers that are declared with their wipe
    guard, as the next statement and before anything fills them, so a stop, a changed file or a throw between the reads
    leaves nothing unwiped. The text is the pin: no test can read a local after the function returns."""
    if name != DISCOVER_FILE:
        return []
    ident = lexh.lex(src, keep_strings=False)
    out = []
    for blob in RANGE_BLOB_NAMES:
        declared = re.search(rf"\bstd::string\s+{blob}\s*;\s*const\s+WipeOnExit\s+\w+\s*\{{\s*{blob}\s*\}}\s*;", ident)
        filled = re.search(rf"\bread_into\s*\([^;]*,\s*{blob}\s*\)", ident)
        if not declared or not filled or filled.start() < declared.end():
            out.append(f"{name}: the signature region buffer `{blob}` is not declared with its WipeOnExit guard as the "
                       "next statement and before read_into fills it")
    return out


LAYER_READS_FILE = "certificates_scan.hpp"


def layer_read_wipe_findings(name: str, src: str) -> list[str]:
    """ADR-3010 D10f and D10c: layer_store_fs.read_small reads a metadata file once and, when it came from more than
    one chunk call, a second time to compare. Each of the two results (`read`, `again`) is followed, as the very next
    statement, by its WipeOnExit guard, so a stop, a change or a throw between the reads leaves nothing unwiped. The
    text is the pin: no test can read a local after the function returns."""
    if name != LAYER_READS_FILE:
        return []
    ident = lexh.lex(src, keep_strings=False)
    decls = list(re.finditer(r"\brd::ReadResult\s+(\w+)\s*=", ident))
    out = []
    if sorted(m.group(1) for m in decls) != ["again", "read"]:
        out.append(f"{name}: expected the two read results `read` and `again` in layer_store_fs, found "
                   f"{[m.group(1) for m in decls]} (update this gate)")
    for m in decls:
        rest = ident[_statement_end(ident, m.end()):].lstrip()
        if not re.match(rf"const\s+(?:cd::)?WipeOnExit\s+\w+\s*\{{\s*{m.group(1)}\.bytes\s*\}}\s*;", rest):
            out.append(f"{name}: the layer read result `{m.group(1)}` is not followed, as the next statement, by its "
                       "WipeOnExit guard (a cut or a throw before the guard leaves the metadata unwiped)")
    return out


PROFILE_SCAN_FILE = "certificates_scan.hpp"
PARSE_PROFILE_FILE = re.compile(r"\bparse_profile_file\s*\([^)]*\)\s*\{")
WIPE_PROFILE_STRUCT = re.compile(r"\bstruct\s+WipeProfileOnExit\s*\{")
PROFILE_CLEANSE = re.compile(r"~WipeProfileOnExit\s*\(\s*\)\s*\{\s*for\s*\([^)]*?(\w+)\s*:\s*profile\.certs\s*\)\s*"
                             r"OPENSSL_cleanse\s*\(\s*\1\.bytes\.data\s*\(\s*\)\s*,\s*\1\.bytes\.size\s*\(\s*\)\s*\)\s*;\s*\}")
PROFILE_BUFFERS = (  # (what it is, its declaration, the guard that must be the next statement)
    ("the unwrapped property list of a signed profile", r"\bstd::string\s+unwrapped\s*;",
     r"const\s+cd::WipeOnExit\s+\w+\s*\{\s*unwrapped\s*\}\s*;"),
    ("the parsed profile (every payload buffer)", r"\bprofiles::Profile\s+profile\s*=[^;]*;",
     r"const\s+WipeProfileOnExit\s+\w+\s*\{\s*profile\s*\}\s*;"),
)


def profile_wipe_findings(name: str, src: str) -> list[str]:
    """ADR-3010 D10c: the plaintext of a profile is wiped on every exit. In parse_profile_file the unwrapped property
    list and the parsed profile are each owned, as the very next statement after the declaration, by a guard, so a return
    or a throw after the buffer exists cannot skip the wipe; WipeProfileOnExit's destructor cleanses every payload buffer
    to its own size. No test can read a buffer a function frees at its own exit, so the text is the pin."""
    if name != PROFILE_SCAN_FILE:
        return []
    ident = lexh.lex(src, keep_strings=False)
    body = _function_body(ident, PARSE_PROFILE_FILE)
    if not body:
        return [f"{name}: parse_profile_file is not found (renamed? update this gate)"]
    out = []
    for what, declaration, guard in PROFILE_BUFFERS:
        decl = re.search(declaration, body)
        if not decl or not re.match(guard, body[decl.end():].lstrip()):
            out.append(f"{name}: {what} is not owned, as the next statement after its declaration, by its wipe guard "
                       "(a return or a throw between them leaves the plaintext unwiped)")
    struct = _function_body(ident, WIPE_PROFILE_STRUCT)
    if not PROFILE_CLEANSE.search(struct):
        out.append(f"{name}: WipeProfileOnExit's destructor does not OPENSSL_cleanse(c.bytes.data(), c.bytes.size()) for "
                   "every c in profile.certs")
    return out


PEM_SCAN_FILE = "certificates_scan.hpp"
PEM_STRIP_FILE = "cert_object.hpp"
PEM_SCAN_DECL = re.compile(r"\bshc::PemScan\s+(\w+)\s*=(?=\s*shc::scan_pem_relatives\s*\()")
PEM_STRIPPED_DECL = re.compile(r"\bstd::string\s+(stripped)(?=\s*;)")
PEM_INTO_HEADER = re.compile(r"\bvoid\s+scan_pem_labelled_into\s*\(\s*PemScan\s*&\s*(\w+)\s*,[^)]*\)\s*\{")
PEM_BLOCK_LOCAL = re.compile(r"\bPemBlock\s+\w+\s*[;{=(]")


def pem_wipe_guard_findings(name: str, src: str) -> list[str]:
    """ADR-3010 D10c: the decoded body of a PEM relative block and the base64 text it was decoded from are wiped on
    every exit. add_pem_relatives holds the scan of its blocks and declares its WipePemBodiesOnExit as the very next
    statement; scan_pem_labelled_into declares its WipeTextOnExit as the very next statement after `std::string
    stripped;`, opens with a WipePemBodiesOnThrow bound to its `PemScan&` parameter, and frames every block in place
    (exactly one `PemBlock& b = <scan>.blocks.emplace_back();`, no by-value PemBlock local), so a decoded body is only
    ever held by the scan the guard covers. So a return, a cut, a refusal or a throw after the acquire cannot skip the
    wipe. No test can read a buffer a function frees at its own exit, so the text is the pin."""
    if name not in (PEM_SCAN_FILE, PEM_STRIP_FILE):
        return []
    ident = lexh.lex(src, keep_strings=False)
    decl, guard = (PEM_SCAN_DECL, "cd::WipePemBodiesOnExit") if name == PEM_SCAN_FILE else (PEM_STRIPPED_DECL, "WipeTextOnExit")
    decls = list(decl.finditer(ident))
    if len(decls) != 1:
        return [f"{name}: expected 1 declaration for the {guard} pin, found {len(decls)} (update this gate)"]
    rest = ident[_statement_end(ident, decls[0].end()):].lstrip()
    out = []
    if not re.match(rf"const\s+{re.escape(guard)}\s+\w+\s*\{{\s*{decls[0].group(1)}\s*\}}\s*;", rest):
        out.append(f"{name}: `{decls[0].group(1)}` is not followed, as the next statement, by its {guard} guard (a cut or a "
                   "throw before the guard leaves the decoded PEM body unwiped)")
    if name == PEM_STRIP_FILE:
        out.extend(pem_scan_into_findings(name, ident))
    return out


def pem_scan_into_findings(name: str, ident: str) -> list[str]:
    """scan_pem_labelled_into (cert_object.hpp): its first statement is the WipePemBodiesOnThrow bound to its PemScan&
    parameter, and every block is framed in place, so no decoded body is held outside the scan the guard covers."""
    header = PEM_INTO_HEADER.search(ident)
    if not header:
        return [f"{name}: scan_pem_labelled_into is not found (renamed? update this gate)"]
    scan_param = header.group(1)
    body = _function_body(ident, PEM_INTO_HEADER)
    out = []
    if not re.match(rf"\s*const\s+WipePemBodiesOnThrow\s+\w+\s*\{{\s*{scan_param}\s*\}}\s*;", body):
        out.append(f"{name}: the first statement of scan_pem_labelled_into is not its WipePemBodiesOnThrow guard bound to "
                   f"`{scan_param}` (a throw while the scan fills would leave the decoded bodies unwiped)")
    in_place = re.findall(rf"\bPemBlock\s*&\s*\w+\s*=\s*{scan_param}\.blocks\.emplace_back\s*\(\s*\)\s*;", body)
    if len(in_place) != 1 or PEM_BLOCK_LOCAL.search(body):
        out.append(f"{name}: scan_pem_labelled_into must frame its blocks with exactly one `PemBlock& b = {scan_param}.blocks."
                   "emplace_back();` and no by-value PemBlock local (a decoded body held outside the scan escapes the guard)")
    return out


def shell_pace_findings(name: str, src: str) -> list[str]:
    """ADR-3010 D12: the governor paces every listing and read. The six shells that build a file leg for discover or
    scan build it through `paced(..., ctx.pace)`, so a walk's discover and scan stages are paced (no unit test links
    a shell). The walk's own shells are paced by walk_stages and are not named here."""
    if name not in PACED_SHELLS:
        return []
    ident = lexh.lex(src, keep_strings=False)
    calls = [m for m in FILE_LEG_CALL.finditer(ident) if not ident[_matching_paren(ident, ident.index("(", m.start())) + 1:].lstrip().startswith("{")]
    if not calls:
        return [f"{name}: builds no file leg (renamed? update this gate)"]
    out = []
    for m in calls:
        start = max(ident.rfind(";", 0, m.start()), ident.rfind("{", 0, m.start()), ident.rfind("}", 0, m.start())) + 1
        statement = ident[start:_statement_end(ident, m.start())]
        if not PACED_LEG.search(statement):
            out.append(f"{name}: a file leg is built without `paced(..., ctx.pace)` (the walk's governor would not "
                       "pace this source's listings and reads)")
    return out


def _span_findings(name: str, ident: str, header: re.Pattern, pins, what: str) -> list[str]:
    body = _function_body(ident, header)
    if not body:
        return [f"{name}: {what} is not found (renamed? update this gate)"]
    return [f"{name}: {what} does not spell {why} in code" for rx, why in pins if not rx.search(body)]


def wiring_findings(name: str, src: str) -> list[str]:
    """The lines that join the walk's tested helpers sit in the plugin file and in walk_stages: deleting one leaves
    every unit test green, so each is pinned in code (a comment or a string does not count)."""
    if name not in (PLUGIN_FILE, WALK_HEADER):
        return []
    ident = lexh.lex(src, keep_strings=False)
    if name == PLUGIN_FILE:
        return _span_findings(name, ident, RUN_WALK, RUN_WALK_PINS, "run_walk")
    return _span_findings(name, ident, WALK_STAGES, WALK_STAGES_PINS, "walk_stages")


def findings(name: str, src: str) -> list[str]:
    """One message per violation in one source file's text (comments removed)."""
    code = lexh.lex(src)
    ident = lexh.lex(src, keep_strings=False)
    out = []
    checked = PER_FILE_CHECKED.get(name, set())
    for m in OPENSSL_DECODER.finditer(ident):
        if m.group(0) not in OPENSSL_DECODER_ALLOWED | PER_FILE_ALLOWED.get(name, set()) | checked:
            out.append(f"{name}: names {m.group(0)} (only the X509 certificate decoders are allowed)")
    for m in OPENSSL_KEY_FAMILY.finditer(ident):
        if m.group(0) in PER_FILE_ALLOWED.get(name, set()) | checked:
            continue
        if name == KEYSTORE_FILE and m.group(0) in DERIVATIONS:
            continue # judged by derivation_findings: only inside a budgeted wrapper
        out.append(f"{name}: names {m.group(0)} (no key, no public-key accessor, no key container)")
    for m in PROVIDER_LOWER.finditer(ident):
        out.append(f"{name}: names {m.group(0)} (no provider is ever loaded: the reader uses the default provider "
                   "in a private context)")
    out.extend(operator_password_findings(name, ident))
    out.extend(utf16_owner_findings(name, ident))
    if name == PLUGIN_FILE:
        out.extend(containment_findings(name, ident))
    if name == KEYSTORE_FILE:
        out.extend(derivation_findings(name, ident))
        out.extend(asn1_item_findings(name, ident))
    for m in PAGED_DIRS.finditer(ident):
        if name not in PAGED_DIRS_FILES:
            out.append(f"{name}: names paged_dirs (only {', '.join(sorted(PAGED_DIRS_FILES))} spell it: an over-cap "
                       "directory is partial unless the root is the walk's disk root)")
    for m in SQLITE_OPEN.finditer(code):
        if not (name == NSS_FILE and SQLITE_OPEN_MEMORY.match(code, m.start())):
            out.append(f"{name}: names {m.group(0)} (SQLite is opened on :memory: only, in {NSS_FILE}: it never opens a path)")
    if name != NSS_FILE:
        for m in SQLITE_DESERIALIZE.finditer(ident):
            out.append(f"{name}: names sqlite3_deserialize (only {NSS_FILE} reads an NSS image)")
    for m in DEFAULT_PASSWORD_IDENT.finditer(ident):
        if name != KEYSTORE_FILE:
            out.append(f"{name}: names kDefaultPassword (only {KEYSTORE_FILE} holds the default keystore password)")
    for m in PRIVATE_KEY_IDENT.finditer(ident):
        if m.group(0) not in PRIVATE_KEY_IDENT_ALLOWED:
            out.append(f"{name}: names {m.group(0)} (an identifier spelled private key)")
    for m in WIN_KEY_API.finditer(ident):
        out.append(f"{name}: names {m.group(0)} (no key API, no store export or write)")
    for m in MAC_KEY_API.finditer(ident):
        out.append(f"{name}: names {m.group(0)} (no key, identity or password item, no keychain write)")
    for m in PKCS11_CALL.finditer(ident):
        out.append(f"{name}: names {m.group(0)} (no PKCS#11 module is loaded or called)")
    for m in RUNTIME_SOCKET.finditer(code):
        out.append(f"{name}: names {m.group(0)} (a container store is read from its own metadata files: no runtime "
                   "socket is named or opened)")
    refusal = _function_span(code, REFUSAL_FUNCTION) if name == REFUSAL_FILE else None
    for m in LITERAL.finditer(code):
        text = m.group(1)
        in_refusal_list = refusal is not None and refusal[0] <= m.start() < refusal[1]
        if not in_refusal_list and (PRIVATE_KEY_LABEL.search(text) or (KEY_LITERAL_PART.search(text) and name not in PKCS12_TEXT_FILES)):
            out.append(f"{name}: string literal {text!r} names a private key label or a PKCS#12 container")
        if DEFAULT_PASSWORD in text and not (name == KEYSTORE_FILE and text == DEFAULT_PASSWORD):
            out.append(f"{name}: string literal {text!r} holds the default keystore password (one constant, in {KEYSTORE_FILE})")
        if NSS_KEY_LITERAL.search(text):
            out.append(f"{name}: string literal {text!r} names an NSS key database (the reader reads certificates only)")
        if not in_refusal_list and text in KEY_FILE_LITERALS - PER_FILE_LITERALS.get(name, set()):
            out.append(f"{name}: string literal {text!r} names a key or key-store file extension")
        if text in SECURITY_SUBCOMMANDS_BANNED:
            out.append(f"{name}: string literal {text!r} is a `security` subcommand or flag that reads secrets")
    # a refused property id is named only in a static_assert, in every file; the one read id anywhere
    for m in PROP_ID_SYMBOL.finditer(ident):
        if m.group(0) == PROP_ID_READ:
            continue
        if not _statement_of(ident, m.start()).startswith("static_assert"):
            out.append(f"{name}: names {m.group(0)} outside a static_assert (a refused property id is never "
                       "requested, sized or copied)")
    # CertGetCertificateContextProperty and the enumeration live in win_cert_store_read.cpp only
    if name != WIN_READ:
        for m in GET_PROP.finditer(ident):
            out.append(f"{name}: names CertGetCertificateContextProperty (only {WIN_READ} reads a property)")
        for m in ENUM_PROPS.finditer(ident):
            out.append(f"{name}: names CertEnumCertificateContextProperties (only {WIN_READ} lists properties)")
    else:
        guard_at = ident.find(READABLE_GUARD)
        for m in GET_PROP.finditer(ident):
            call = GET_PROP_CALL.match(ident, m.start())
            arg = call.group(1) if call else None
            if arg == PROP_ID_READ:
                continue
            if arg == "id" and guard_at != -1 and guard_at < m.start():
                continue
            out.append(f"{name}: CertGetCertificateContextProperty is called with {arg!r}: only "
                       f"{PROP_ID_READ}, or `id` after `{READABLE_GUARD}`")
        if "CERT_STORE_READONLY_FLAG" not in ident:
            out.append(f"{name}: the store is not opened with CERT_STORE_READONLY_FLAG")
    for m in MATCH_LIMIT_AS_KEY.finditer(ident):
        out.append(f"{name}: kSecMatchLimitAll is the dictionary KEY (it is the value of kSecMatchLimit)")
    # macOS: kSecClassKey once, in the attributes-only association helper
    keys = list(CLASS_KEY.finditer(ident))
    if name == KEYCHAIN:
        body = _function_body(ident, KEY_HASH_FN)
        if len(keys) != 1:
            out.append(f"{name}: kSecClassKey must appear exactly once (found {len(keys)})")
        elif "kSecClassKey" not in body:
            out.append(f"{name}: kSecClassKey is outside private_key_hashes")
        if body and "kSecReturnAttributes" not in body:
            out.append(f"{name}: private_key_hashes does not ask for attributes only")
        for banned in ("kSecReturnRef", "kSecReturnData", "kSecReturnPersistentRef"):
            if banned in body:
                out.append(f"{name}: private_key_hashes asks for {banned} (attributes only)")
    elif keys:
        out.append(f"{name}: names kSecClassKey (only {KEYCHAIN} asks about keys, for attributes)")
    return out


def table_findings(header_text: str) -> list[str]:
    """The refusal table of win_cert_store_read.hpp against REFUSED_PROP_IDS (names, values, SDK symbols)."""
    out = []
    consts = {m.group(1): (int(m.group(2)), m.group(3))
              for m in re.finditer(r"inline constexpr std::uint32_t (k\w+)\s*=\s*(\d+);\s*//\s*(CERT_\w+_PROP_ID)",
                                   header_text)}
    for name, (value, symbol) in {**REFUSED_PROP_IDS, READ_PROP_ID[0]: READ_PROP_ID[1:]}.items():
        if consts.get(name) != (value, symbol):
            out.append(f"{WIN_READ_HPP.name}: prop_id::{name} must be {value} // {symbol}, found {consts.get(name)}")
    for name in sorted(set(consts) - set(REFUSED_PROP_IDS) - {READ_PROP_ID[0]}):
        out.append(f"{WIN_READ_HPP.name}: prop_id::{name} is not a known property id")
    m = re.search(r"kRefusedCertPropIds\[\]\s*=\s*\{(.*?)\};", header_text, re.S)
    listed = re.findall(r"prop_id::(k\w+)", m.group(1)) if m else []
    if sorted(listed) != sorted(REFUSED_PROP_IDS) or len(listed) != len(set(listed)):
        out.append(f"{WIN_READ_HPP.name}: kRefusedCertPropIds must list exactly the twelve refused ids once "
                   f"each, found {sorted(listed)}")
    return out


# ---- 6. the sniff decodes nothing ----
SNIFF_FUNCTIONS = {
    "cert_ssh.hpp": (re.compile(r"\bssh_key_line_start\s*\([^)]*\)\s*\{"),
                     re.compile(r"\b(?:try_read_key|decode_key_blob|decode_ssh|base64_decode|parse_ssh_text|"
                                r"read_known_hosts_prefix|parse_key_options)\b")),
    "certificates_scan.hpp": (re.compile(r"\bsniff_magic\s*\([^)]*\)\s*\{"),
                              re.compile(r"\b(?:parse_\w+|decode_\w+|split_\w+|dearmor_\w+|frame_\w+|scan_pem|"
                                         r"base64_decode|try_read_key)\b")),
}


def sniff_findings(name: str, src: str) -> list[str]:
    """The sniff function of a file (if it holds one) names no decoder; a file that must hold one and does not is named."""
    if name not in SNIFF_FUNCTIONS:
        return []
    header, banned = SNIFF_FUNCTIONS[name]
    code = lexh.lex(src, keep_strings=False)
    if not header.search(code):
        return [f"{name}: the sniff function is missing (the gate would pass over nothing: update it)"]
    body = _function_body(code, header)
    return [f"{name}: the content sniff names {m.group(0)} (the sniff reads text and decodes nothing)"
            for m in banned.finditer(body)]


# ---- 7. the bytes of a refused file are wiped ----
PROCESS_START = re.compile(r"const auto process = \[&\]\(")
PROCESS_END = re.compile(r"const auto visit = \[&\]\(")
WIPE_ORDER = (  # (the read, its guard, the refusal that returns before the parser)
    ("rd::ReadResult sniff =", "const WipeOnExit wipe_sniff{sniff.bytes};", "stamp_refused(sniff.stamp)"),
    ("rd::ReadResult read = read_whole();", "const WipeOnExit wipe_read{read.bytes};", "stamp_refused(f.stamp)"),
)


def wipe_findings(name: str, src: str) -> list[str]:
    """In process(): each read is followed by its wipe guard, and the guard by the refusal that returns early."""
    if name != DISCOVER_FILE:
        return []
    code = re.sub(r"\s+", " ", lexh.lex(src, keep_strings=False))
    start, end = PROCESS_START.search(code), PROCESS_END.search(code)
    if not start or not end or end.start() < start.end():
        return [f"{name}: file_reader's process is missing (the gate would pass over nothing: update it)"]
    body = code[start.end():end.start()]
    out = []
    for read, guard, refusal in WIPE_ORDER:
        r, g, f = body.find(read), body.find(guard), body.find(refusal)
        if r < 0 or g < 0 or f < 0:
            out.append(f"{name}: process does not hold `{read}`, `{guard}` and `{refusal}` (update this gate)")
        elif body.count(guard) != 1 or not r < g < f:
            out.append(f"{name}: `{guard}` must be declared after `{read}` and before the refusal `{refusal}`, "
                       "so a refused file's bytes are wiped on that return")
    return out


# ---- 8. no URL in an object is ever fetched ----
FETCH_BANNED = re.compile(
    r"\b(?:curl\w*|CURL\w*|\w*[Hh]ttp_?[Cc]lient\w*|getaddrinfo|gethostbyname\w*|WinHttp\w*|WinInet\w*|InternetOpen\w*|"
    r"InternetConnect\w*|URLSession\w*|NSURL\w*|CFURL\w*|OSSL_HTTP\w*|OCSP_sendreq\w*|X509_load_http|X509_CRL_load_http|"
    r"BIO_(?:new|do|set)_\w*connect\w*)\b|\b(?:connect|socket)\s*\(")


def fetch_findings(name: str, src: str) -> list[str]:
    """No file this gate reads names a network client: an object's URLs are text, never an address to open."""
    ident = lexh.lex(src, keep_strings=False)
    return [f"{name}: names {''.join(m.group(0).split())} (an object's URL is reported as text and never fetched)"
            for m in FETCH_BANNED.finditer(ident)]


SECRET_HEADER_NAME = "secret_bytes.hpp"
SECRET_BUFFER_DTOR = re.compile(r"~SecretBuffer\s*\(\s*\)\s*\{")
SECRET_VALUE_DTOR = re.compile(r"~SecretValue\s*\(\s*\)\s*\{")
SECRET_ZERO_FILL = re.compile(r"\bzero_fill\b")
SECRET_HOOK_LOAD = re.compile(r"\bwiped_hook\s*\.\s*load\s*\(")
SECRET_HOOK_STORE = re.compile(r"\bwiped_hook\s*(?:\.\s*(?:store|exchange|compare_exchange_\w+)\s*\(|=(?!=))")
SECRET_COPY_DELETED = (re.compile(r"SecretBuffer\s*\(\s*const\s+SecretBuffer\s*&\s*\)\s*=\s*delete\s*;"),
                       re.compile(r"operator\s*=\s*\(\s*const\s+SecretBuffer\s*&\s*\)\s*=\s*delete\s*;"))


def secret_type_findings(src: str) -> list[str]:
    """The one wiping type is what it says (ADR-3010 D10c): the destructor wipes the whole capacity under a null check,
    nothing copies it, zero_fill is named only in its two destructors and the test hook is loaded only in the first."""
    code = lexh.live_text(src)  # a decoy inside `#if 0` is not live text
    out = []
    body = _function_body(code, SECRET_BUFFER_DTOR)
    if not body:
        return [f"{SECRET_HEADER_NAME}: no live SecretBuffer destructor"]
    if not re.search(r"\bif\s*\(\s*p_\s*\)", body):
        out.append(f"{SECRET_HEADER_NAME}: the SecretBuffer destructor does not test the block for null before it wipes")
    m = SECRET_ZERO_FILL.search(body)
    if not m:
        out.append(f"{SECRET_HEADER_NAME}: the SecretBuffer destructor does not call zero_fill")
    elif [re.sub(r"\s+", "", a) for a in _call_args(body, m.start())] != ["p_.get()", "0", "cap_"]:
        out.append(f"{SECRET_HEADER_NAME}: the SecretBuffer destructor wipes something other than p_.get(), 0, cap_ "
                   "(the whole capacity, not the size)")
    if not SECRET_HOOK_LOAD.search(body):
        out.append(f"{SECRET_HEADER_NAME}: the SecretBuffer destructor does not load wiped_hook (the tests see no wipe)")
    for rx in SECRET_COPY_DELETED:
        if not rx.search(code):
            out.append(f"{SECRET_HEADER_NAME}: SecretBuffer has a copy operation (both must be = delete)")
            break
    rest = code
    for rx in (SECRET_BUFFER_DTOR, SECRET_VALUE_DTOR):
        span = _function_span(rest, rx)
        if span:
            rest = rest[:span[0]] + rest[span[1]:]
    if len(SECRET_ZERO_FILL.findall(rest)) != 1:
        out.append(f"{SECRET_HEADER_NAME}: zero_fill is named outside the two destructors and its one declaration")
    if len(SECRET_HOOK_LOAD.findall(code)) != 1:
        out.append(f"{SECRET_HEADER_NAME}: wiped_hook is loaded other than once, in the SecretBuffer destructor")
    if SECRET_HOOK_STORE.search(code):
        out.append(f"{SECRET_HEADER_NAME}: wiped_hook is stored in the header (only the test seams store it)")
    return out


SECRET_HOOK_SEAM = "agents/core/src/file_content_read.cpp"  # the one test seam that stores the hook


def secret_site_findings(name: str, src: str) -> list[str]:
    """Any other file under agents/: no wipe call of its own, no load of the hook and no store to it, except the one
    store of the agent-core test seam."""
    code = lexh.live_text(src)
    out = []
    if SECRET_ZERO_FILL.search(code):
        out.append(f"{name}: names zero_fill (only the two destructors in {SECRET_HEADER_NAME} wipe)")
    stores = len(SECRET_HOOK_STORE.findall(code))
    if stores and (name != SECRET_HOOK_SEAM or stores != 1):
        out.append(f"{name}: stores wiped_hook {stores} time(s) (the one store is {SECRET_HOOK_SEAM}'s test seam)")
    if SECRET_HOOK_LOAD.search(code):
        out.append(f"{name}: loads wiped_hook (only the SecretBuffer destructor does)")
    return out


def secret_tree_findings() -> list[str]:
    out = []
    for path in sorted((ROOT / "agents").rglob("*")):
        if path.suffix not in (".hpp", ".cpp", ".h", ".cc", ".mm") or path.name == SECRET_HEADER_NAME:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if "zero_fill" in text or "wiped_hook" in text:
            out.extend(secret_site_findings(str(path.relative_to(ROOT)), text))
    seam = ROOT / SECRET_HOOK_SEAM
    if not seam.is_file() or not SECRET_HOOK_STORE.search(lexh.live_text(seam.read_text(encoding="utf-8"))):
        out.append(f"{SECRET_HOOK_SEAM}: holds no store to wiped_hook (the test seam moved? update this gate)")
    return out


FS_READ_FILE = ROOT / "agents/shared/fs_read.hpp"
FS_READ_ROWS = (  # (what, where it sits, the spelling it must have)
    ("Chunk::bytes", re.compile(r"\bstruct\s+Chunk\s*\{"), re.compile(r"\bSecretBytes\s+bytes\s*;")),
    ("the buffer stamped_chunk reads into", re.compile(r"\bstamped_chunk\s*\([^)]*\)\s*\{"),
     re.compile(r"std::optional<\s*(?:yuzu::shared::)?SecretBytes\s*>\s*bytes\b")),
)


def fs_read_type_findings(src: str) -> list[str]:
    """The bounded reader owns what it reads in the wiping type: each row of FS_READ_ROWS spells SecretBytes."""
    code = lexh.live_text(src)
    out = []
    for what, header, need in FS_READ_ROWS:
        body = _function_body(code, header)
        if not body:
            out.append(f"{FS_READ_FILE.name}: holds no {what} (renamed? update this gate)")
        elif not need.search(body):
            out.append(f"{FS_READ_FILE.name}: {what} is not a SecretBytes")
    return out


def scanned_files() -> list[pathlib.Path]:
    plugin = sorted(p for p in PLUGIN_DIR.rglob("*") if p.is_file())
    return plugin + [WIN_READ_CPP, WIN_READ_HPP, KEYCHAIN_CPP, KEYCHAIN_HPP] + [ROOT / "agents/shared" / n for n in SHARED_NAMES]


def scan() -> list[str]:
    out = []
    files = scanned_files()
    names = {p.name for p in files}
    # non-vacuity: the sources this gate is about exist, and the shells and reads are among what it read
    for need in ("certificates_scan.hpp", "certificates_keystore_pkcs.hpp", "certificates_keystore_java.hpp",
                 "certificates_keystore_bks.hpp", "certificates_keystore_nss.hpp", "certificates_file_leg.hpp",
                 "certificates_scan_win.cpp", "certificates_scan_linux.cpp", "certificates_scan_macos.cpp",
                 "certificates_discover.hpp", "certificates_discover_win.cpp", "certificates_discover_linux.cpp",
                 "certificates_discover_macos.cpp", "certificates_plugin.cpp", "certificates_walk.hpp", WIN_READ, KEYCHAIN,
                 *SHARED_NAMES):
        if need not in names:
            out.append(f"{need}: expected among the scanned files and missing (renamed? update this gate)")
    refusal_src = next((p for p in files if p.name == REFUSAL_FILE and p.is_file()), None)
    if refusal_src is not None and _function_span(lexh.lex(refusal_src.read_text(encoding="utf-8")),
                                                  REFUSAL_FUNCTION) is None:
        out.append(f"{REFUSAL_FILE}: no longer holds names_secret (the exemption would cover nothing: update "
                   "this gate)")
    out.extend(secret_tree_findings())
    if FS_READ_FILE.is_file():
        out.extend(fs_read_type_findings(FS_READ_FILE.read_text(encoding="utf-8")))
    else:
        out.append(f"{FS_READ_FILE.name}: not found")
    for path in files:
        if not path.is_file():
            out.append(f"{path.name}: not found")
            continue
        if path.name == SECRET_HEADER_NAME:
            out.extend(secret_type_findings(path.read_text(encoding="utf-8")))
        out.extend(findings(path.name, path.read_text(encoding="utf-8")))
        out.extend(paged_dirs_pin_findings(path.name, path.read_text(encoding="utf-8")))
        out.extend(walk_file_findings(path.name, path.read_text(encoding="utf-8")))
        out.extend(read_wipe_guard_findings(path.name, path.read_text(encoding="utf-8")))
        out.extend(range_blob_findings(path.name, path.read_text(encoding="utf-8")))
        out.extend(layer_read_wipe_findings(path.name, path.read_text(encoding="utf-8")))
        out.extend(profile_wipe_findings(path.name, path.read_text(encoding="utf-8")))
        out.extend(pem_wipe_guard_findings(path.name, path.read_text(encoding="utf-8")))
        out.extend(shell_pace_findings(path.name, path.read_text(encoding="utf-8")))
        out.extend(wiring_findings(path.name, path.read_text(encoding="utf-8")))
        out.extend(sniff_findings(path.name, path.read_text(encoding="utf-8")))
        out.extend(wipe_findings(path.name, path.read_text(encoding="utf-8")))
        out.extend(fetch_findings(path.name, path.read_text(encoding="utf-8")))
        if path.name == KEYSTORE_FILE:
            out.extend(password_constant_findings(path.read_text(encoding="utf-8")))
            out.extend(wipe_guard_findings(path.read_text(encoding="utf-8")))
    out.extend(secret_call_findings({p.name: p.read_text(encoding="utf-8") for p in files
                                     if p.is_file() and p.parent == PLUGIN_DIR}))
    if FIXTURES.is_file():
        out.extend(fixture_findings(FIXTURES.read_text(encoding="utf-8")))
    else:
        out.append(f"{FIXTURES.name}: not found")
    for path in sorted(UNIT_TESTS.rglob("*.cpp")):
        out.extend(walk_seam_findings(str(path.relative_to(ROOT)), path.read_text(encoding="utf-8")))
    if WIN_READ_HPP.is_file():
        out.extend(table_findings(WIN_READ_HPP.read_text(encoding="utf-8")))
    if WIN_READ_CPP.is_file():
        text = lexh.lex(WIN_READ_CPP.read_text(encoding="utf-8"), keep_strings=False)
        for need in ("CertEnumCertificateContextProperties", "cert_prop_readable", "CERT_STORE_READONLY_FLAG",
                     "CERT_STORE_OPEN_EXISTING_FLAG", PROP_ID_READ):
            if need not in text:
                out.append(f"{WIN_READ}: no longer names {need} (the gate would pass over nothing)")
        for name, (_, symbol) in REFUSED_PROP_IDS.items():
            if not re.search(rf"static_assert\(\s*prop_id::{name}\s*==\s*{symbol}\s*\)", text):
                out.append(f"{WIN_READ}: no static_assert ties prop_id::{name} to {symbol}")
    return out


# ---- self test ----

WIN_READ_GOOD = (
    "static_assert(prop_id::kKeySpec == CERT_KEY_SPEC_PROP_ID);\n"
    "void read_props() {\n"
    "  CertGetCertificateContextProperty(current, CERT_KEY_PROV_INFO_PROP_ID, nullptr, &cb);\n"
    "  if (!cert_prop_readable(id)) continue;\n"
    "  CertGetCertificateContextProperty(current, id, nullptr, &cb);\n"
    "  CertOpenStore(P, 0, 0, F | CERT_STORE_READONLY_FLAG, n);\n"
    "}\n")
KEYCHAIN_GOOD = (
    "std::set<std::string> private_key_hashes(SecKeychainRef keychain) {\n"
    "  CFDictionarySetValue(q, kSecClass, kSecClassKey);\n"
    "  CFDictionarySetValue(q.get(), kSecMatchLimit, kSecMatchLimitAll);\n"
    "  CFDictionarySetValue(q, kSecReturnAttributes, kCFBooleanTrue);\n"
    "}\n"
    "void other() { CFDictionarySetValue(q, kSecReturnRef, kCFBooleanTrue); }\n")


def self_check() -> list[str]:
    errs = []
    # every banned spelling, written out here and not read back from the regexes, so a typo in one regex
    # alternative leaves its name unflagged and fails
    banned_calls = (
        "PEM_read_bio_PrivateKey", "PEM_read_PrivateKey", "PEM_read_bio_RSAPrivateKey", "PEM_read_bio_PKCS8",
        "PEM_write_bio_PrivateKey", "d2i_PrivateKey", "d2i_AutoPrivateKey", "d2i_PKCS8_PRIV_KEY_INFO",
        "d2i_PKCS12", "d2i_X509_REQ", "i2d_PrivateKey", "i2d_PKCS8PrivateKey_bio", "i2d_X509_REQ",
        "PEM_read_bio_X509_REQ", "EVP_PKEY_new", "EVP_PKEY_get_raw_private_key", "EVP_PKEY_free",
        "EVP_PKEY_get_bn_param", "EVP_DecryptInit_ex", "EVP_CIPHER_fetch", "EVP_SignFinal",
        "EVP_DigestSignInit", "EVP_BytesToKey", "RSA_new", "DSA_new", "DH_new", "EC_KEY_new", "EC_GROUP_new",
        "ECDSA_sign", "ECDH_compute_key", "PKCS5_PBKDF2_HMAC", "PKCS7_decrypt", "PKCS8_decrypt",
        "PKCS12_parse", "PKCS12_create", "OSSL_STORE_open", "OSSL_DECODER_CTX_new_for_pkey", "ENGINE_by_id",
        "CMS_decrypt", "X509_get_pubkey", "X509_get0_pubkey", "X509_PUBKEY_get", "X509_check_private_key",
        "X509_REQ_get_pubkey", "has_private_key", "load_private_key",
        "EVP_PKCS82PKEY", "PKCS12_decrypt_skey", "ASN1_item_d2i", "ASN1_item_d2i_ex", "ASN1_item_i2d", "ASN1_item_new",
        "ASN1_ITEM_rptr", "ASN1_item_d2i_bio", "PEM_ASN1_read_bio", "PEM_X509_INFO_read_bio", "PEM_read_bio_X509_AUX",
        "PEM_do_header", "X509_get_X509_PUBKEY", "X509_get0_X509_PUBKEY", "OSSL_LIB_CTX_load_config",
        "OSSL_LIB_CTX_set0_default", "SSL_d2i_SESSION", "SSL_i2d_SESSION", "ASN1_d2i_bio", "ASN1_i2d_fp",
        "NCryptOpenKey", "NCryptExportKey", "NCryptOpenStorageProvider", "CryptAcquireContextW",
        "CryptAcquireCertificatePrivateKey", "CryptReleaseContext", "CryptExportKey", "CryptGetUserKey",
        "CryptImportKey", "CryptGetKeyParam", "CryptDecrypt", "CryptEncrypt", "CryptSignHash",
        "CryptExportPKCS8", "CryptImportPKCS8", "CryptUIWizExport", "PFXExportCertStoreEx",
        "PFXImportCertStore", "CertSaveStore", "CertSetCertificateContextProperty",
        "CertAddCertificateContextToStore", "CertAddEncodedCertificateToStore",
        "SecKeyCopyExternalRepresentation", "SecKeyCreateWithData", "SecKeyCopyPublicKey",
        "SecIdentityCopyPrivateKey", "SecIdentityCopyCertificate", "SecKeychainItemExport",
        "SecKeychainItemCopyContent", "SecKeychainFindGenericPassword", "SecKeychainFindInternetPassword",
        "SecAccessCreate", "SecACLCopyContents", "SecTrustedApplicationCreateFromPath",
        "SecCertificateCopyKey", "SecCertificateCopyPublicKey", "SecItemExport", "SecItemImport",
        "SecItemAdd", "SecItemUpdate", "SecItemDelete", "kSecClassIdentity", "kSecClassGenericPassword",
        "kSecClassInternetPassword", "kSecReturnData", "kSecReturnPersistentRef", "kSecValueData",
        "kSecValueData", "kSecValuePersistentRef", "kSecAttrAccessibleAlways", "C_Login", "C_Initialize", "C_FindObjectsInit",
        "C_GetAttributeValue", "C_Sign", "C_SignInit", "C_Decrypt", "C_WrapKey", "C_UnwrapKey",
        "C_OpenSession", "dlopen", "dlsym",
    )
    for name in banned_calls:
        if not findings("self", f"auto r = {name}(x);"):
            errs.append(f"self-check: did not flag the banned name {name!r}")
    banned_literals = (
        '"-----BEGIN PRIVATE KEY-----"', '"-----BEGIN RSA PRIVATE KEY-----"', '"ENCRYPTED PRIVATE KEY"',
        '"pkcs12"', '"PKCS#12"', '".p12"', '".pfx"', '".pkcs12"', '".key"', '".p8"', '".jks"', '".keystore"',
        '"find-identity"', '"find-key"', '"find-generic-password"', '"find-internet-password"', '"export"',
        '"import"', '"dump-keychain"', '"unlock-keychain"', '"create-keychain"', '"delete-keychain"',
        '"add-generic-password"', '"add-internet-password"', '"set-key-partition-list"', '"-g"', '"-G"',
    )
    for lit in banned_literals:
        if not findings("self", f"const char* a[] = {{{lit}}};"):
            errs.append(f"self-check: did not flag the literal {lit}")
    # a keystore reader's names: allowed in its own file, flagged in every other, and nothing else of the family
    # is allowed in it (positive controls first, so the negatives cannot pass on a gate that flags everything)
    for file, names in PER_FILE_ALLOWED.items():
        for name in sorted(names):
            if findings(file, f"auto r = {name}(x);"):
                errs.append(f"self-check: flagged {name!r} in {file}, where it is allowed")
            if not findings("elsewhere.hpp", f"auto r = {name}(x);"):
                errs.append(f"self-check: did not flag {name!r} outside {file}")
        for bad in ("PKCS7_decrypt", "PKCS7_sign", "PKCS12_parse", "PKCS8_decrypt", "d2i_PrivateKey", "d2i_PKCS12",
                    "i2d_PrivateKey", "EVP_PKEY_new", "PEM_read_bio_PrivateKey"):
            if not findings(file, f"auto r = {bad}(x);"):
                errs.append(f"self-check: did not flag {bad!r} inside {file}")
    for file, lits in PER_FILE_LITERALS.items():
        for lit in sorted(lits):
            if findings(file, f'const char* a[] = {{"{lit}"}};'):
                errs.append(f"self-check: flagged the literal {lit!r} in {file}, where it is allowed")
            if not findings("elsewhere.hpp", f'const char* a[] = {{"{lit}"}};'):
                errs.append(f"self-check: did not flag the literal {lit!r} outside {file}")
        for never in ('"-----BEGIN PRIVATE KEY-----"', '".key"', '".p8"', '".pkcs12"', '"BEGIN ENCRYPTED PRIVATE KEY"'):
            if not findings(file, f"const char* a[] = {{{never}}};"):
                errs.append(f"self-check: did not flag {never} inside {file}")
    # a PKCS#12 spelling is allowed where a table or a format token needs it, and only there; a key label never is
    for file in sorted(PKCS12_TEXT_FILES):
        if findings(file, 'const char* a[] = {"pkcs12", "PKCS#12 friendly name"};'):
            errs.append(f"self-check: flagged a PKCS#12 spelling in {file}, where it is allowed")
        for never in ('"-----BEGIN PRIVATE KEY-----"', '".pkcs12"'):
            if not findings(file, f"const char* a[] = {{{never}}};"):
                errs.append(f"self-check: did not flag {never} inside {file}, where only a PKCS#12 spelling is allowed")
    if not findings("elsewhere.hpp", 'const char* a[] = {"pkcs12"};'):
        errs.append("self-check: did not flag a PKCS#12 spelling outside the files that may use one")
    # key-derivation work: an entry point only inside a budgeted_* wrapper that asks .admit( first (a positive
    # control first, then every way the exemption could be widened)
    wrapper_good = ("inline int budgeted_verify_mac(Budget& b, PKCS12* p) {\n"
                    "  const auto v = b.admit(1);\n"
                    "  if (v != 0) return v;\n"
                    "  return PKCS12_verify_mac(p, nullptr, 0);\n"
                    "}\n")
    crypt_good = ("inline int budgeted_decrypt(Budget& b, Ctx* ctx) {\n"
                  "  const auto v = b.admit(1);\n"
                  "  return PKCS12_pbe_crypt_ex(alg, pw, -1, in, n, &out, &len, 0, ctx, nullptr) ? v : 0;\n"
                  "}\n")
    for good in (wrapper_good, crypt_good):
        if findings(KEYSTORE_FILE, good):
            errs.append(f"self-check: flagged the good wrapper shape: {findings(KEYSTORE_FILE, good)}")
    derivation_bad = (
        "void f() { PKCS12_verify_mac(p, nullptr, 0); }\n",
        wrapper_good.replace("  const auto v = b.admit(1);\n  if (v != 0) return v;\n", ""),
        wrapper_good.replace("budgeted_verify_mac", "verify_mac"),
        wrapper_good.replace("  const auto v = b.admit(1);\n  if (v != 0) return v;\n  return PKCS12_verify_mac(p, nullptr, 0);",
                             "  const auto r = PKCS12_verify_mac(p, nullptr, 0);\n  const auto v = b.admit(1);\n  return r;"),
        crypt_good.replace("0, ctx, nullptr)", "0, nullptr, nullptr)"),
        crypt_good.replace("PKCS12_pbe_crypt_ex(alg, pw, -1, in, n, &out, &len, 0, ctx, nullptr)", "PKCS12_pbe_crypt(alg, pw, -1, in, n, &out, &len, 0)"),
        wrapper_good.replace("PKCS12_verify_mac", "PKCS12_item_decrypt_d2i_ex"),
        wrapper_good.replace("PKCS12_verify_mac", "PKCS5_PBKDF2_HMAC"),
        wrapper_good.replace("PKCS12_verify_mac", "EVP_PBE_CipherInit_ex"),
        wrapper_good.replace("PKCS12_verify_mac", "OSSL_PROVIDER_load"),
        wrapper_good.replace("PKCS12_verify_mac", "OSSL_PROVIDER_add_builtin"),
        wrapper_good.replace("PKCS12_verify_mac", "ossl_legacy_provider_init"),
    )
    for bad in derivation_bad:
        if not findings(KEYSTORE_FILE, bad):
            errs.append(f"self-check: did not flag {bad!r} in {KEYSTORE_FILE}")
    # one banned name per snippet, so no name can mask another: a key API is flagged inside the keystore file too
    for name in ("PKCS12_decrypt_skey", "EVP_PKCS82PKEY", "d2i_AutoPrivateKey", "d2i_PrivateKey", "PKCS8_decrypt",
                 "PKCS12_parse", "ASN1_item_d2i", "ASN1_item_i2d", "ASN1_item_new", "ASN1_ITEM_new", "ASN1_item_d2i_bio",
                 "PEM_ASN1_read_bio", "PEM_X509_INFO_read_bio", "X509_get_X509_PUBKEY", "OSSL_LIB_CTX_load_config",
                 "OSSL_LIB_CTX_set0_default", "OSSL_LIB_CTX_new_from_dispatch"):
        snippet = f"void g() {{ {name}(a, b, c); }}\n"
        if name == "OSSL_LIB_CTX_new_from_dispatch":
            continue  # not a banned name: the positive control below
        if not findings(KEYSTORE_FILE, snippet):
            errs.append(f"self-check: did not flag {name!r} alone in {KEYSTORE_FILE}")
    if findings(KEYSTORE_FILE, "void g() { auto* c = OSSL_LIB_CTX_new(); OSSL_LIB_CTX_free(c); }\n"):
        errs.append("self-check: flagged OSSL_LIB_CTX_new/free, the private context the reader needs")
    # the one ASN1_item_d2i_ex: of the PKCS12 item only (positive control first, then each way to widen it)
    asn1_good = ("void f() {\n  auto* p = ASN1_item_d2i_ex(nullptr, &in, n, ASN1_ITEM_rptr(PKCS12), ctx.get(), nullptr);\n}\n")
    if findings(KEYSTORE_FILE, asn1_good):
        errs.append(f"self-check: flagged the one PKCS12 decode: {findings(KEYSTORE_FILE, asn1_good)}")
    if not findings("elsewhere.hpp", asn1_good):
        errs.append("self-check: did not flag ASN1_item_d2i_ex outside the keystore file")
    for bad in (asn1_good.replace("PKCS12", "PKCS8_PRIV_KEY_INFO"),
                asn1_good.replace("PKCS12", "EVP_PKEY"),
                asn1_good.replace("ASN1_ITEM_rptr(PKCS12)", "item"),
                asn1_good + asn1_good,
                asn1_good + "void h() { auto* i = ASN1_ITEM_rptr(RSAPrivateKey); }\n"):
        if not findings(KEYSTORE_FILE, bad):
            errs.append(f"self-check: did not flag {bad!r} in {KEYSTORE_FILE}")
    for name in DERIVATIONS:  # the wrapper's own exemption does not travel to another file
        if not findings("elsewhere.hpp", wrapper_good.replace("PKCS12_verify_mac", name)):
            errs.append(f"self-check: did not flag {name} inside a wrapper in another file")
    # the default password: one literal, in the one file; the constant named there only
    default_good = f'inline constexpr std::string_view kDefaultPassword = "{DEFAULT_PASSWORD}";\n'
    if findings(KEYSTORE_FILE, default_good):
        errs.append(f"self-check: flagged the one default-password constant: {findings(KEYSTORE_FILE, default_good)}")
    if password_constant_findings(default_good):
        errs.append("self-check: flagged the one default-password constant as a count")
    for bad in (default_good + default_good, 'inline constexpr std::string_view kDefaultPassword = "x";\n'):
        if not password_constant_findings(bad):
            errs.append(f"self-check: did not flag the default-password count of {bad!r}")
    for bad_file, bad in (("certificates_scan.hpp", default_good), ("certificates_scan.hpp", "auto p = kDefaultPassword;\n"),
                          ("certificates_plugin.cpp", f'log("tried {DEFAULT_PASSWORD}");\n')):
        if not findings(bad_file, bad):
            errs.append(f"self-check: did not flag {bad!r} in {bad_file}")
    # the containment of discover, scan and walk: the shared template only (a positive control first, then each mutation)
    contained_good = ("int run_slice_contained(Ctx& ctx, Params p, bool scan) noexcept {\n"
                      "  return run_contained([&] { return run_slice_action(ctx, p, scan); }, [&] {}, [&] {}, \"x\");\n"
                      "}\n")
    if findings(PLUGIN_FILE, contained_good):
        errs.append(f"self-check: flagged the good containment shape: {findings(PLUGIN_FILE, contained_good)}")
    for bad in (contained_good.replace("  return run_contained(", "  try { return run_contained(").replace(
                    "\"x\");\n", "\"x\"); } catch (const std::exception& e) { spdlog::warn(\"{}\", e.what()); return 1; }\n"),
                contained_good.replace("run_contained(", "run_slice_action_only("),
                contained_good.replace("  return run_contained(", "  run_contained([] {}, [] {}, [] {}, \"y\");\n  return run_contained(")):
        if not findings(PLUGIN_FILE, bad):
            errs.append(f"self-check: did not flag the containment mutation {bad!r}")
    # the delivered keystore password stays a pointer (a positive control first, then every forbidden spelling)
    pointer_good = ("void f(const char* operator_password) {\n"
                    "  const char* pw = password_of(candidate, operator_password);\n"
                    "  // operator_password is never logged: spdlog::warn(operator_password)\n"
                    "  auto doc = \"operator_password never throw std::string(operator_password)\";\n"
                    "  return OpenedWith::operator_password;\n"
                    "}\n")
    for good_file in sorted(OPERATOR_FILES):
        snippet = (contained_good if good_file == PLUGIN_FILE else "") + pointer_good  # the plugin file must hold its containment
        if findings(good_file, snippet):
            errs.append(f"self-check: flagged the good pointer use in {good_file}: {findings(good_file, snippet)}")
    if not findings("certificates_discover.hpp", pointer_good.replace("  // operator_password", "  g(operator_password); //")):
        errs.append("self-check: did not flag operator_password in certificates_discover.hpp")
    for other in ("certificates_protocols.hpp", "certificates_plugin_other.cpp", "certificates_keystore_nss.hpp"):
        if not findings(other, "void g(const char* operator_password) {}\n"):
            errs.append(f"self-check: did not flag operator_password in {other}")
    spellings = (
        'spdlog::info("x {}", operator_password);', 'auto s = std::format("{}", operator_password);',
        'ctx.write_output(operator_password);', 'auto p = text_prop("k", operator_password);',
        'throw std::runtime_error(operator_password);', 'auto r = trailer_row(operator_password);',
        'auto r = coverage_row(operator_password);', 'static const char* kept = operator_password;',
        'thread_local const char* kept = operator_password;', 'std::string copy(operator_password);',
        'std::string copy = operator_password;', 'auto copy = std::string(operator_password);',
        'std::string_view v{operator_password};', 'auto n = std::to_string(operator_password);',
        'snprintf(buf, 9, "%s", operator_password);',
    )
    for bad in spellings:
        for bad_file in (PLUGIN_FILE, "certificates_scan.hpp", KEYSTORE_FILE):
            prefix = contained_good if bad_file == PLUGIN_FILE else ""  # the containment rule is judged elsewhere
            if not findings(bad_file, prefix + f"void g(const char* operator_password) {{ {bad} }}\n"):
                errs.append(f"self-check: did not flag {bad!r} in {bad_file}")
        if not findings(KEYSTORE_FILE, f"void g(const char* pw) {{ {bad.replace('operator_password', 'pw')} }}\n"):
            errs.append(f"self-check: did not flag {bad.replace('operator_password', 'pw')!r} (the resolved pw) in {KEYSTORE_FILE}")
    # the UTF-16BE form of a password: the call's next statement owns it with the length it wrote
    utf16_good = ("void f(const char* pw) {\n"
                  "  unsigned char* raw = nullptr;\n"
                  "  int len = 0;\n"
                  "  OPENSSL_utf82uni(pw, -1, &raw, &len);\n"
                  "  const std::unique_ptr<unsigned char, detail::PlainDeleter> wide(\n"
                  "      raw, detail::PlainDeleter{len > 0 ? static_cast<std::size_t>(len) : 0});\n"
                  "}\n")
    if findings(KEYSTORE_FILE, utf16_good):
        errs.append(f"self-check: flagged the good UTF-16 owner: {findings(KEYSTORE_FILE, utf16_good)}")
    owner_line = utf16_good[utf16_good.index("  const std::unique_ptr"):utf16_good.index("}\n", utf16_good.index("  const std::unique_ptr"))]
    for what, bad in (("the deleter removed", utf16_good.replace(owner_line, "  use(raw);\n")),
                      ("PlainDeleter{0}", utf16_good.replace("PlainDeleter{len > 0 ? static_cast<std::size_t>(len) : 0}", "PlainDeleter{0}")),
                      ("a length the call did not write", utf16_good.replace("PlainDeleter{len > 0 ? static_cast<std::size_t>(len) : 0}", "PlainDeleter{other}")),
                      ("a unique_ptr with no PlainDeleter", utf16_good.replace("detail::PlainDeleter>", "detail::MdCtxDeleter>")),
                      ("a foreign pointer", utf16_good.replace("wide(\n      raw,", "wide(\n      other,"))):
        if not findings(KEYSTORE_FILE, bad):
            errs.append(f"self-check: did not flag the UTF-16 owner mutation: {what}")
    # the wipe of what the password derives: a positive control, then each guard removed, a guard bound to another
    # buffer, and the cleanse removed, given another length, or put after the free
    wipe_good = ("namespace detail {\n"
                 "struct PlainDeleter {\n"
                 "  std::size_t length;\n"
                 "  void operator()(unsigned char* p) const noexcept {\n"
                 "    if (p != nullptr) {\n"
                 "      OPENSSL_cleanse(p, length);\n"
                 "      OPENSSL_free(p);\n"
                 "    }\n"
                 "  }\n"
                 "};\n"
                 "}\n"
                 "inline OpenedWith verify_java_integrity(const JavaStore& store, const char* operator_password) {\n"
                 "  std::string md(EVP_MAX_MD_SIZE, '\\0'); // the digest\n"
                 "  const cd::WipeOnExit wipe_md{md};\n"
                 "  return OpenedWith::not_verified;\n"
                 "}\n"
                 "inline KdfBudget::Verdict budgeted_bks_mac(KdfBudget& budget, const BksStore& store, const char* pw,\n"
                 "                                           bool& matched) {\n"
                 "  std::string key(key_len, '\\0');\n"
                 "  const cd::WipeOnExit wipe_key{key};\n"
                 "  std::string mac(EVP_MAX_MD_SIZE, '\\0');\n"
                 "  const cd::WipeOnExit wipe_mac{mac};\n"
                 "  return verdict;\n"
                 "}\n")
    if wipe_guard_findings(wipe_good):
        errs.append(f"self-check: flagged the good wipe guards: {wipe_guard_findings(wipe_good)}")
    for what, bad in (("the digest guard removed", wipe_good.replace("  const cd::WipeOnExit wipe_md{md};\n", "")),
                      ("the derived key guard removed", wipe_good.replace("  const cd::WipeOnExit wipe_key{key};\n", "")),
                      ("the MAC guard removed", wipe_good.replace("  const cd::WipeOnExit wipe_mac{mac};\n", "")),
                      ("the digest guard bound to another buffer", wipe_good.replace("wipe_md{md}", "wipe_md{store}")),
                      ("the derived key guard bound to the MAC", wipe_good.replace("wipe_key{key}", "wipe_key{mac}")),
                      ("the MAC guard bound to the derived key", wipe_good.replace("wipe_mac{mac}", "wipe_mac{key}")),
                      ("the digest guard moved off the declaration",
                       wipe_good.replace("  const cd::WipeOnExit wipe_md{md};\n", "  use(md);\n  const cd::WipeOnExit wipe_md{md};\n")),
                      ("the cleanse removed", wipe_good.replace("      OPENSSL_cleanse(p, length);\n", "")),
                      ("a cleanse of another length", wipe_good.replace("OPENSSL_cleanse(p, length)", "OPENSSL_cleanse(p, 0)")),
                      ("the cleanse after the free", wipe_good.replace("      OPENSSL_cleanse(p, length);\n      OPENSSL_free(p);\n",
                                                                         "      OPENSSL_free(p);\n      OPENSSL_cleanse(p, length);\n")),
                      ("the digest buffer renamed", wipe_good.replace("std::string md(", "std::string digest("))):
        if not wipe_guard_findings(bad):
            errs.append(f"self-check: did not flag the wipe mutation: {what}")
    # the one secret read: a positive control, then a second call, a call elsewhere and the wrapper
    action_good = ("int run_slice_action(Ctx* c, Ctx& ctx, Params p, bool scan) {\n"
                   "  const char* s = yuzu_ctx_get_secret(c, ref);\n"
                   "}\n")
    if secret_call_findings({PLUGIN_FILE: action_good, "certificates_scan.hpp": "// yuzu_ctx_get_secret( in a comment\n"}):
        errs.append(f"self-check: flagged the one secret read: {secret_call_findings({PLUGIN_FILE: action_good})}")
    for what, sources in (
            ("a second call in the same function",
             {PLUGIN_FILE: action_good.replace("}\n", "  auto t = yuzu_ctx_get_secret(c, other);\n}\n")}),
            ("a call in another file", {PLUGIN_FILE: action_good, "certificates_scan.hpp": "auto t = yuzu_ctx_get_secret(c, k);\n"}),
            ("a call outside run_slice_action", {PLUGIN_FILE: "void other() { yuzu_ctx_get_secret(c, r); }\n" + action_good}),
            ("no call at all", {PLUGIN_FILE: "int run_slice_action(Ctx* c, Ctx& ctx, Params p, bool scan) {}\n"}),
            ("the wrapper", {PLUGIN_FILE: action_good + "void g() { auto v = PluginContext{c}.get_secret(r); }\n"})):
        if not secret_call_findings(sources):
            errs.append(f"self-check: did not flag the secret read mutation: {what}")
    # paging is spelled in the file source only, and SQLite only on :memory: in the NSS reader
    if not findings("certificates_scan.hpp", "root.paged_dirs = true;\n"):
        errs.append("self-check: did not flag paged_dirs")
    if not findings("certificates_discover_linux.cpp", "root.paged_dirs = true;\n"):
        errs.append("self-check: did not flag paged_dirs in a discover shell")
    if findings("certificates_discover.hpp", "limits.paged_dirs = root.paged_dirs;\n"):
        errs.append("self-check: flagged paged_dirs in the file source, the one file that spells it")
    # the walk's files: no thread, no async, no bounded_call, no std::filesystem, no password name. Each spelling is
    # flagged in code and is not flagged in a line comment, a block comment or a string
    for spelling in ("std::thread t([] {});", "auto f = std::async(g);", "bounded_call(op);", "std::filesystem::path p;",
                     "void use(const std::string& password);"):
        code = f"void f() {{ {spelling} }}\n"
        if not walk_file_findings("certificates_walk_linux.cpp", code):
            errs.append(f"self-check: did not flag {spelling!r} in a walk file")
        if walk_file_findings("certificates_scan.hpp", code):
            errs.append(f"self-check: applied the walk rules to a file that is not a walk file: {spelling!r}")
        for hidden in (f"// {spelling}\n", f"/* {spelling} */\n", f'auto s = "{spelling.replace(chr(34), "")}";\n'):
            if walk_file_findings("certificates_walk.hpp", hidden):
                errs.append(f"self-check: flagged {spelling!r} in a comment or a string: {hidden!r}")
    # no unit test names a walk shell function: in code it is flagged, in a comment or a string it is not
    for seam in ("read_walk_volumes", "make_walk_leg"):
        if not walk_seam_findings("test_x.cpp", f"auto v = {seam}();\n"):
            errs.append(f"self-check: did not flag a unit test naming {seam}")
        for hidden in (f"// {seam}\n", f"/* {seam} */\n", f'auto s = "{seam}";\n'):
            if walk_seam_findings("test_x.cpp", hidden):
                errs.append(f"self-check: flagged {seam} in a comment or a string: {hidden!r}")
    # the walk header sets it, and must: a comment or a string that says so is not the code
    walk_sets = "void f(FileRoot& fr) { fr.paged_dirs = true; }\n"
    if findings("certificates_walk.hpp", walk_sets) or paged_dirs_pin_findings("certificates_walk.hpp", walk_sets):
        errs.append("self-check: flagged the walk header setting paged_dirs")
    for absent in ("void f(FileRoot& fr) {}\n", "// fr.paged_dirs = true;\n", "/* paged_dirs = true */\n",
                   'auto s = "paged_dirs = true";\n', "void f(FileRoot& fr) { fr.paged_dirs = false; }\n"):
        if not paged_dirs_pin_findings("certificates_walk.hpp", absent):
            errs.append(f"self-check: did not flag the walk header without a code setting of paged_dirs: {absent!r}")
    if paged_dirs_pin_findings("certificates_scan.hpp", "void f() {}\n"):
        errs.append("self-check: required the paged_dirs setting in a file that is not the walk header")
    # 4c. the wipe guards of file_reader and run_slice: each read result is followed, as the next statement, by its guard
    wipe_good = (
        "ReadFn file_reader(FileRoot root, FileLeg leg) {\n"
        "  const auto process = [&](int admit) -> bool {\n"
        "    rd::ReadResult sniff = rd::read_bounded([&](std::uint64_t off, std::size_t n) { return leg.read_chunk(p, off, n); },\n"
        "                                            0, budget_of(1, 1), leg.now, leg.stop);\n"
        "    const WipeOnExit wipe_sniff{sniff.bytes};\n"
        "    if (sniff.stop == 1) return cut(path);\n"
        "    rd::ReadResult read = read_whole();\n"
        "    const WipeOnExit wipe_read{read.bytes};\n"
        "    rd::ReadResult again = read_whole();\n"
        "    const WipeOnExit wipe_again{again.bytes};\n"
        "    return true;\n"
        "  };\n"
        "}\n"
        "class RangeReader {\n"
        "  bool read_into(std::uint64_t offset, std::size_t len, std::string& out) {\n"
        "    rd::ReadResult r = rd::read_bounded(a, offset, b, leg_.now, leg_.stop, stamp_);\n"
        "    const WipeOnExit wipe{r.bytes};\n"
        "    return true;\n"
        "  }\n"
        "};\n"
        "SliceResult run_slice(const SliceEnv& env) {\n"
        "  for (std::size_t ii = 0; ii < chunk.items.size(); ++ii) {\n"
        "    Item& item = chunk.items[ii];\n"
        "    if (env.stop && env.stop()) { break; }\n"
        "    const WipeBytesOnExit wipe_item{item.bytes};\n"
        "    try { decode(item); } catch (...) {}\n"
        "  }\n"
        "}\n")
    if read_wipe_guard_findings(DISCOVER_FILE, wipe_good):
        errs.append(f"self-check: flagged the good wipe-guard shape: {read_wipe_guard_findings(DISCOVER_FILE, wipe_good)}")
    if read_wipe_guard_findings("certificates_scan.hpp", "int x;\n"):
        errs.append("self-check: applied the wipe-guard rule to another file")
    wipe_bad = (
        wipe_good.replace("    const WipeOnExit wipe_sniff{sniff.bytes};\n", ""),                       # a guard removed
        wipe_good.replace("    const WipeOnExit wipe_read{read.bytes};\n", ""),
        wipe_good.replace("    const WipeOnExit wipe_again{again.bytes};\n", ""),
        wipe_good.replace("    const WipeOnExit wipe_read{read.bytes};\n", "    // const WipeOnExit wipe_read{read.bytes};\n"),  # a comment only
        wipe_good.replace("    const WipeOnExit wipe_again{again.bytes};\n",
                          '    auto s = "const WipeOnExit wipe_again{again.bytes};";\n'),                  # a string only
        wipe_good.replace("    rd::ReadResult read = read_whole();\n    const WipeOnExit wipe_read{read.bytes};\n",
                          "    rd::ReadResult read = read_whole();\n    if (read.stop == 2) return cut(path);\n"
                          "    const WipeOnExit wipe_read{read.bytes};\n"),                              # a return between read and guard
        wipe_good.replace("wipe_read{read.bytes}", "wipe_read{sniff.bytes}"),                           # a guard of another buffer
        wipe_good.replace("    const WipeBytesOnExit wipe_item{item.bytes};\n    try", "    try"),             # the object guard removed
        wipe_good.replace("    const WipeBytesOnExit wipe_item{item.bytes};\n    try { decode(item); } catch (...) {}\n",
                          "    try { decode(item); } catch (...) {}\n    const WipeBytesOnExit wipe_item{item.bytes};\n"),  # after the try
        wipe_good.replace("    rd::ReadResult again = read_whole();\n    const WipeOnExit wipe_again{again.bytes};\n", ""),  # a read result gone
        wipe_good.replace("    const WipeOnExit wipe{r.bytes};\n", ""),                                 # the range read's guard removed
        wipe_good.replace("    const WipeOnExit wipe{r.bytes};\n    return true;", "    return true;"),       # the same, spelled differently
        wipe_good.replace("    const WipeOnExit wipe{r.bytes};\n", "    if (r.stop == 1) return false;\n    const WipeOnExit wipe{r.bytes};\n"),  # a return between
        wipe_good.replace("    rd::ReadResult r = rd::read_bounded(a, offset, b, leg_.now, leg_.stop, stamp_);\n    const WipeOnExit wipe{r.bytes};\n", ""),  # the range read gone
    )
    for bad in wipe_bad:
        if not read_wipe_guard_findings(DISCOVER_FILE, bad):
            errs.append(f"self-check: did not flag a mutated wipe-guard shape: {bad!r}")
    # 4c. the decoded body of a PEM relative block and its base64 text: each is followed, as the next statement, by its guard
    scan_good = ("inline void add_pem_relatives(const std::string& text, cd::ParsedFile& out) {\n"
                 "  shc::PemScan scan = shc::scan_pem_relatives(text);\n"
                 "  const cd::WipePemBodiesOnExit wipe_bodies{scan};\n"
                 "  for (const shc::PemBlock& block : scan.blocks) { out.objects.push_back(x); }\n"
                 "}\n")
    strip_good = ("template <class Accept>\nvoid scan_pem_labelled_into(PemScan& scan, std::string_view text, Accept accept) {\n"
                  "  const WipePemBodiesOnThrow wipe_bodies{scan};\n"
                  "  PemBlock& block = scan.blocks.emplace_back();\n"
                  "  std::string stripped;\n"
                  "  const WipeTextOnExit wipe_stripped{stripped};\n"
                  "  stripped.reserve(end - body_start);\n"
                  "}\n")
    for file, good in ((PEM_SCAN_FILE, scan_good), (PEM_STRIP_FILE, strip_good)):
        if pem_wipe_guard_findings(file, good):
            errs.append(f"self-check: flagged the good PEM wipe shape of {file}: {pem_wipe_guard_findings(file, good)}")
    if pem_wipe_guard_findings("certificates_discover.hpp", "int x;\n"):
        errs.append("self-check: applied the PEM wipe rule to another file")
    pem_bad = (
        (PEM_SCAN_FILE, scan_good.replace("  const cd::WipePemBodiesOnExit wipe_bodies{scan};\n", "")),                 # guard removed
        (PEM_SCAN_FILE, scan_good.replace("  const cd::WipePemBodiesOnExit wipe_bodies{scan};\n",
                                          "  // const cd::WipePemBodiesOnExit wipe_bodies{scan};\n")),                   # a comment only
        (PEM_SCAN_FILE, scan_good.replace("  const cd::WipePemBodiesOnExit wipe_bodies{scan};\n",
                                          '  auto s = "const cd::WipePemBodiesOnExit wipe_bodies{scan};";\n')),         # a string only
        (PEM_SCAN_FILE, scan_good.replace("  const cd::WipePemBodiesOnExit wipe_bodies{scan};\n",
                                          "  if (text.empty()) return;\n  const cd::WipePemBodiesOnExit wipe_bodies{scan};\n")),  # a return first
        (PEM_SCAN_FILE, scan_good.replace("wipe_bodies{scan}", "wipe_bodies{other}")),                                   # a guard of another scan
        (PEM_SCAN_FILE, scan_good + "inline void again(const std::string& t) {\n  shc::PemScan second = shc::scan_pem_relatives(t);\n}\n"),  # a second scan, unguarded
        (PEM_STRIP_FILE, strip_good.replace("  const WipeTextOnExit wipe_stripped{stripped};\n", "")),
        (PEM_STRIP_FILE, strip_good.replace("  const WipeTextOnExit wipe_stripped{stripped};\n",
                                            "  // const WipeTextOnExit wipe_stripped{stripped};\n")),
        (PEM_STRIP_FILE, strip_good.replace("  const WipeTextOnExit wipe_stripped{stripped};\n  stripped.reserve(end - body_start);\n",
                                            "  stripped.reserve(end - body_start);\n  const WipeTextOnExit wipe_stripped{stripped};\n")),  # after the reserve
        (PEM_STRIP_FILE, strip_good.replace("wipe_stripped{stripped}", "wipe_stripped{other}")),
        (PEM_STRIP_FILE, strip_good.replace("std::string stripped;", "std::string text;")),                              # the declaration gone
        (PEM_STRIP_FILE, strip_good.replace("  const WipePemBodiesOnThrow wipe_bodies{scan};\n", "")),                    # the scan guard removed
        (PEM_STRIP_FILE, strip_good.replace("  const WipePemBodiesOnThrow wipe_bodies{scan};\n",
                                            "  // const WipePemBodiesOnThrow wipe_bodies{scan};\n")),                  # a comment only
        (PEM_STRIP_FILE, strip_good.replace("  const WipePemBodiesOnThrow wipe_bodies{scan};\n",
                                            '  auto s = "const WipePemBodiesOnThrow wipe_bodies{scan};";\n')),        # a string only
        (PEM_STRIP_FILE, strip_good.replace("  const WipePemBodiesOnThrow wipe_bodies{scan};\n",
                                            "  std::size_t at = 0;\n  const WipePemBodiesOnThrow wipe_bodies{scan};\n")),  # not the first statement
        (PEM_STRIP_FILE, strip_good.replace("wipe_bodies{scan}", "wipe_bodies{other}")),                                # a guard of another name
        (PEM_STRIP_FILE, strip_good.replace("  PemBlock& block = scan.blocks.emplace_back();\n",
                                            "  PemBlock block;\n  block.der = std::move(*decoded);\n"
                                            "  scan.blocks.push_back(std::move(block));\n")),                            # a by-value block, decoded then pushed
        (PEM_STRIP_FILE, strip_good.replace("  PemBlock& block = scan.blocks.emplace_back();\n",
                                            "  PemBlock& block = scan.blocks.emplace_back();\n  PemBlock& again = scan.blocks.emplace_back();\n")),  # a second one
        (PEM_STRIP_FILE, strip_good.replace("scan_pem_labelled_into", "scan_pem_labelled")),                             # the function renamed
    )
    for file, bad in pem_bad:
        if not pem_wipe_guard_findings(file, bad):
            errs.append(f"self-check: did not flag a mutated PEM wipe shape of {file}: {bad!r}")
    # 4c. the shells that build a file leg for discover or scan build it through paced(..., ctx.pace)
    shell_good = {
        "certificates_discover_linux.cpp": "std::vector<Source> build_platform_plan(const PlatformCtx& ctx) {\n"
                                          "  const FileLeg leg = paced(make_posix_file_leg(mounts, ctx.stop), ctx.pace);\n}\n",
        "certificates_discover_macos.cpp": "std::vector<Source> build_platform_plan(const PlatformCtx& ctx) {\n"
                                           "  plan.push_back(f(mounts ? std::optional<FileLeg>(paced(make_posix_file_leg(m, ctx.stop), ctx.pace)) : std::nullopt));\n}\n",
        "certificates_discover_win.cpp": "Source ssh_source(const PlatformCtx& ctx) {\n"
                                         "  return f(p ? std::optional<FileLeg>(paced(make_win_file_leg(ctx.stop), ctx.pace)) : std::nullopt);\n}\n",
        "certificates_scan_linux.cpp": "std::vector<cd::Source> build_scan_plan(const cd::PlatformCtx& ctx) {\n"
                                       "  const cd::FileLeg leg = cd::paced(cd::make_posix_file_leg(std::move(mounts), ctx.stop), ctx.pace);\n}\n",
        "certificates_scan_macos.cpp": "std::vector<cd::Source> build_scan_plan(const cd::PlatformCtx& ctx) {\n"
                                       "  const cd::FileLeg leg =\n      cd::paced(cd::make_posix_file_leg(f(), ctx.stop), ctx.pace);\n}\n",
        "certificates_scan_win.cpp": "cd::FileLeg make_win_file_leg(std::function<bool()> stop) {\n  return {};\n}\n"
                                     "std::vector<cd::Source> build_scan_plan(const cd::PlatformCtx& ctx) {\n"
                                     "  const cd::FileLeg leg = cd::paced(cd::make_win_file_leg(ctx.stop), ctx.pace);\n}\n",
    }
    for shell, good in shell_good.items():
        if shell_pace_findings(shell, good):
            errs.append(f"self-check: flagged the good {shell}: {shell_pace_findings(shell, good)}")
        unpaced = good.replace("paced(", "(").replace(", ctx.pace)", ")") if "cd::paced(" not in good else good.replace("cd::paced(", "(").replace(", ctx.pace)", ")")
        for bad in (unpaced,                                                                             # no wrapper
                    good.replace(", ctx.pace)", ", {})"),                                                # a wrapper with no hook
                    good.replace("paced(", "// paced(") if False else "// " + good.splitlines()[-2].strip() + "\n"
                    + "\n".join(good.splitlines()[:-2] + ["  const auto leg = make_posix_file_leg(m, ctx.stop);", "}"]),  # comment + bare call
                    good.replace("ctx.pace", "other.pace"),
                    "int none;\n"):                                                                      # no leg at all
            if not shell_pace_findings(shell, bad):
                errs.append(f"self-check: did not flag a mutated {shell}: {bad!r}")
    if shell_pace_findings("certificates_walk_linux.cpp", "const auto leg = make_posix_file_leg(m, s);\n"):
        errs.append("self-check: applied the shell pace rule to a walk shell (walk_stages paces those)")
    # 4c. run_walk and walk_stages spell the lines that join the tested helpers
    run_walk_good = (
        "int run_walk(yuzu::CommandContext& ctx, yuzu::Params params) {\n"
        "  return cw::with_walk_slot(slot, [&](bool in_progress) {\n"
        "    const auto stop = [&governor] { return cw::walk_stop(governor, fsr::Clock::now()); };\n"
        "    walk.platform = slice_platform(governor.deadline());\n"
        "    walk.platform.stop = stop;\n"
        "    walk.platform.pace = [&governor] { governor.pace(); };\n"
        "    walk.links_are_gaps = true;\n"
        "    env.stop = stop;\n"
        "    env.cursor = cw::kWalkCursor;\n"
        "    env.busy_reason = [&] { return cw::walk_busy(in_progress, [&] { return load.precheck(sleep); }); };\n"
        "    env.stages = cw::walk_stages(walk, a, b, c, d);\n"
        "  });\n"
        "}\n")
    if wiring_findings(PLUGIN_FILE, run_walk_good):
        errs.append(f"self-check: flagged the good run_walk: {wiring_findings(PLUGIN_FILE, run_walk_good)}")
    for line in (ln for ln in run_walk_good.splitlines() if any(rx.search(ln) for rx, _ in RUN_WALK_PINS)):
        if "with_walk_slot" in line:
            removed = run_walk_good.replace(line + "\n", "  return [&](bool in_progress) {\n")
        else:
            removed = run_walk_good.replace(line + "\n", "")
        if not wiring_findings(PLUGIN_FILE, removed):
            errs.append(f"self-check: did not flag run_walk without {line.strip()!r}")
        for hidden in (run_walk_good.replace(line, "// " + line.strip()), run_walk_good.replace(line, "/* " + line.strip() + " */"),
                       run_walk_good.replace(line, '  auto note = "' + line.strip().replace('"', "") + '";')):
            if "with_walk_slot" in line:
                continue  # the opening line changes the function's shape: covered by the removal above
            if not wiring_findings(PLUGIN_FILE, hidden):
                errs.append(f"self-check: counted a comment or a string as run_walk's {line.strip()!r}")
    if wiring_findings(PLUGIN_FILE, "int other() { return 0; }\n") == []:
        errs.append("self-check: did not flag a plugin file with no run_walk")
    stages_good = (
        "[[nodiscard]] inline std::vector<cd::Stage> walk_stages(const WalkCtx& ctx, PlanFn d, PlanFn s) {\n"
        "  auto p = paced_sources(plan(), pace);\n"
        "  plan.push_back(disk_source(unit, cd::paced(pruned(leg, all), ctx.platform.pace), links));\n"
        "  return stages;\n"
        "}\n")
    if wiring_findings(WALK_HEADER, stages_good):
        errs.append(f"self-check: flagged the good walk_stages: {wiring_findings(WALK_HEADER, stages_good)}")
    for bad in (stages_good.replace("paced_sources(plan(), pace)", "plan()"), stages_good.replace("cd::paced(pruned(leg, all), ctx.platform.pace)", "pruned(leg, all)"),
                stages_good.replace("pruned(leg, all)", "leg"), stages_good.replace("paced_sources(plan(), pace)", "/* paced_sources(plan(), pace) */ plan()")):
        if not wiring_findings(WALK_HEADER, bad):
            errs.append(f"self-check: did not flag a mutated walk_stages: {bad!r}")
    sqlite_good = 'sqlite3_open_v2(":memory:", &raw, F, nullptr);\nsqlite3_deserialize(db, "main", p, n, n, f);\n'
    if findings(NSS_FILE, sqlite_good):
        errs.append(f"self-check: flagged the good SQLite shape: {findings(NSS_FILE, sqlite_good)}")
    for bad_file, bad in ((NSS_FILE, 'sqlite3_open_v2(path.c_str(), &raw, F, nullptr);'), (NSS_FILE, 'sqlite3_open(path, &raw);'),
                          (NSS_FILE, 'const char* q = "select a11 from nssPrivate";'), ("certificates_scan.hpp", sqlite_good),
                          ("certificates_scan.hpp", 'auto n = "key4.db";')):
        if not findings(bad_file, bad):
            errs.append(f"self-check: did not flag {bad!r} in {bad_file}")
    # no runtime socket: each spelling is named wherever it sits, in a path literal or in code, in the plugin's files; a
    # comment that mentions one, the store's own directory and the store sources' ids are not
    for token, bad in (("docker.sock", 'const char* s = "/var/run/docker.sock";'),
                       ("containerd.sock", 'const char* s = "/run/containerd/containerd.sock";'),
                       ("podman.sock", 'const char* s = "/run/podman/" "podman.sock";'),
                       ("sockaddr_un", "struct sockaddr_un addr{};"),
                       ("AF_UNIX", "int fd = socket(AF_UNIX, SOCK_STREAM, 0);")):
        for bad_file in ("certificates_scan.hpp", "certificates_container_layers.hpp", "certificates_scan_linux.cpp"):
            if not any(token in f for f in findings(bad_file, bad)):
                errs.append(f"self-check: did not name the runtime socket {token!r} in {bad!r} in {bad_file}")
    for good in ("// the daemon's docker.sock is never opened\n", "/* AF_UNIX sockaddr_un */ int x = 0;\n",
                 'const char* root = "/var/lib/docker";\n', 'auto id = "scan:container_layers:docker_overlay2";\n',
                 'const char* s = "/var/lib/containers/storage";\n'):
        if findings("certificates_scan.hpp", good):
            errs.append(f"self-check: flagged a spelling that is no runtime socket: {good!r}: {findings('certificates_scan.hpp', good)}")
    # the refusal predicate of the protocols report: the key-file literals are allowed inside names_secret() of
    # protocols_legs.hpp and nowhere else (positive controls: still flagged outside it, in another file, and
    # for every other rule inside it)
    inside = 'inline bool names_secret(std::string_view p) { return p == "pkcs12" || p.ends_with(".key"); }'
    if findings(REFUSAL_FILE, inside):
        errs.append(f"self-check: flagged the refusal list inside names_secret: {findings(REFUSAL_FILE, inside)}")
    if len(findings("somewhere_else.hpp", inside)) != 2:
        errs.append("self-check: did not flag the key-file literals in a names_secret function of another file")
    outside = inside + ' inline const char* leak() { return ".key"; }'
    if len(findings(REFUSAL_FILE, outside)) != 1:
        errs.append("self-check: did not flag a key-file literal outside names_secret in the refusal file")
    other_rule = 'inline bool names_secret(std::string_view p) { return p == "find-identity" || p == ".key"; }'
    if len(findings(REFUSAL_FILE, other_rule)) != 1:
        errs.append("self-check: stopped flagging a `security` subcommand literal inside names_secret")
    two_functions = 'inline void other() {} inline bool names_secret(std::string_view p) { return p == ".key"; }'
    if findings(REFUSAL_FILE, two_functions):
        errs.append("self-check: the exemption does not cover a names_secret that is not the first function")
    # a refused property id outside a static_assert, and the read id anywhere
    for symbol in tuple(s for _, s in REFUSED_PROP_IDS.values()):
        if not findings("self", f"auto id = {symbol};"):
            errs.append(f"self-check: did not flag {symbol} outside a static_assert")
        if findings("self", f"static_assert(prop_id::kX == {symbol});"):
            errs.append(f"self-check: flagged {symbol} inside a static_assert")
    if findings("self", f"auto id = {PROP_ID_READ};"):
        errs.append(f"self-check: flagged {PROP_ID_READ}")
    # the property reader: only win_cert_store_read.cpp, only the two shapes
    for bad in ("CertGetCertificateContextProperty(c, 1, 0, &n);",
                "CertGetCertificateContextProperty(c, prop, 0, &n);",
                "CertEnumCertificateContextProperties(c, 0);"):
        if not findings("somewhere.cpp", bad):
            errs.append(f"self-check: did not flag {bad!r} outside {WIN_READ}")
    if findings(WIN_READ, WIN_READ_GOOD):
        errs.append(f"self-check: flagged the good {WIN_READ} shape: {findings(WIN_READ, WIN_READ_GOOD)}")
    win_bad = (
        WIN_READ_GOOD.replace("  if (!cert_prop_readable(id)) continue;\n", ""),
        WIN_READ_GOOD.replace("current, id,", "current, CERT_KEY_CONTEXT_PROP_ID,"),
        WIN_READ_GOOD.replace("current, id,", "current, other,"),
        WIN_READ_GOOD.replace(" | CERT_STORE_READONLY_FLAG", ""),
        WIN_READ_GOOD + "auto a = CERT_NCRYPT_KEY_HANDLE_PROP_ID;\n",
        WIN_READ_GOOD + "NCryptOpenKey(p, &k, n, 0, 0);\n",
    )
    for bad in win_bad:
        if not findings(WIN_READ, bad):
            errs.append(f"self-check: did not flag {bad!r} as {WIN_READ}")
    # the macOS key query
    if findings(KEYCHAIN, KEYCHAIN_GOOD):
        errs.append(f"self-check: flagged the good {KEYCHAIN} shape: {findings(KEYCHAIN, KEYCHAIN_GOOD)}")
    mac_bad = (
        KEYCHAIN_GOOD + "void more() { q(kSecClassKey); }\n",
        KEYCHAIN_GOOD.replace("kSecMatchLimit, kSecMatchLimitAll", "kSecMatchLimitAll, kSecMatchLimitAll"),
        KEYCHAIN_GOOD + "void again() { CFDictionarySetValue(query.get(), kSecMatchLimitAll, kSecMatchLimitAll); }\n",
        KEYCHAIN_GOOD.replace("kSecClassKey", "kSecClassCertificate"),
        KEYCHAIN_GOOD.replace("kSecReturnAttributes", "kSecReturnRef", 1).replace("  CFDictionarySetValue(q, kSecReturnRef, kCFBooleanTrue);\n}\nvoid", "}\nvoid", 1),
        KEYCHAIN_GOOD.replace("kSecReturnAttributes, kCFBooleanTrue);\n",
                              "kSecReturnAttributes, kCFBooleanTrue);\n  CFDictionarySetValue(q, kSecReturnRef, kCFBooleanTrue);\n"),
    )
    for bad in mac_bad:
        if not findings(KEYCHAIN, bad):
            errs.append(f"self-check: did not flag {bad!r} as {KEYCHAIN}")
    if not findings("elsewhere.cpp", "q(kSecClassKey);"):
        errs.append("self-check: did not flag kSecClassKey outside keychain_read.cpp")
    # the table: a wrong value, a missing id, an extra id, a symbol that does not match
    table_ok = "".join(f"inline constexpr std::uint32_t {n} = {v}; // {s}\n"
                       for n, (v, s) in {**REFUSED_PROP_IDS, READ_PROP_ID[0]: READ_PROP_ID[1:]}.items())
    table_ok += "inline constexpr std::uint32_t kRefusedCertPropIds[] = {\n" + \
        "".join(f"  prop_id::{n},\n" for n in REFUSED_PROP_IDS) + "};\n"
    if table_findings(table_ok):
        errs.append(f"self-check: flagged the good table: {table_findings(table_ok)}")
    table_bad = (
        table_ok.replace("kKeyContext = 5;", "kKeyContext = 51;"),
        table_ok.replace("// CERT_KEY_SPEC_PROP_ID", "// CERT_KEY_SPAC_PROP_ID"),
        table_ok.replace("  prop_id::kKeySpec,\n", ""),
        table_ok.replace("  prop_id::kKeySpec,\n", "  prop_id::kKeySpec,\n  prop_id::kKeySpec,\n"),
        table_ok.replace("kKeyProvInfo = 2;", "kKeyProvInfo = 3;"),
        table_ok + "inline constexpr std::uint32_t kNewHandle = 200; // CERT_NEW_HANDLE_PROP_ID\n",
        table_ok.replace("  prop_id::kKeySpec,\n", "  prop_id::kKeySpec,\n  prop_id::kKeyProvInfo,\n"),
    )
    for bad in table_bad:
        if not table_findings(bad):
            errs.append("self-check: did not flag a mutated refusal table")
    # a comment or a string that only mentions a name is not a call
    good_shapes = (
        "// NCryptOpenKey is never called\nint x;",
        "/* PEM_read_bio_PrivateKey, EVP_PKEY_new */ int y;",
        'auto d = "no EVP_PKEY, no SecKeyCopyExternalRepresentation, no CryptAcquireContextW";',
        'auto e = "CERT_KEY_CONTEXT_PROP_ID is refused";',
        "auto c = PEM_read_bio_X509(b, nullptr, nullptr, nullptr);",
        "auto c = d2i_X509(nullptr, &p, n); auto a = d2i_X509_AUX(nullptr, &p, n);",
        "auto h = X509_digest(c, EVP_sha1(), md, &len); EVP_MD_CTX* ctx;",
        "SecKeychainRef k; SecKeychainOpen(p, &k); SecItemCopyMatching(q, &r);",
        'const char* a[] = {"security", "find-certificate", "-a", "-p"};',
        "auto n = private_key_hashes(k);",
        "// -----BEGIN PRIVATE KEY----- appears in a comment\nint z;",
    )
    for good in good_shapes:
        if findings("self", good):
            errs.append(f"self-check: flagged {good!r}: {findings('self', good)}")
    # the sniff: a function that only reads text is clean; a decoder, a parser, a splitter or a base64 decode in it is named
    ssh_sniff_good = ("bool ssh_key_line_start(std::string_view text) {\n  if (detail::token_leads_with_name(t, n)) return true;\n"
                      "  return false;\n}\n")
    scan_sniff_good = ("Magic sniff_magic(std::string_view b) {\n  if (shc::keybox_magic(b)) return Magic::keybox;\n"
                       "  return shc::ssh_key_line_start(b) ? Magic::ssh : Magic::none;\n}\n")
    for name, good in (("cert_ssh.hpp", ssh_sniff_good), ("certificates_scan.hpp", scan_sniff_good)):
        if sniff_findings(name, good):
            errs.append(f"self-check: flagged the good sniff of {name}: {sniff_findings(name, good)}")
        if not sniff_findings(name, "int unrelated;\n"):
            errs.append(f"self-check: did not flag a missing sniff function in {name}")
        if sniff_findings(name, "// try_read_key in a comment\n" + good):
            errs.append(f"self-check: flagged a comment in {name}")
    for name, good, bad_call in (("cert_ssh.hpp", ssh_sniff_good, "sb::try_read_key(line, 0)"),
                                 ("cert_ssh.hpp", ssh_sniff_good, "sb::decode_key_blob(x)"),
                                 ("cert_ssh.hpp", ssh_sniff_good, "yuzu::shared::base64_decode(token)"),
                                 ("certificates_scan.hpp", scan_sniff_good, "parse_scan_file(n, b)"),
                                 ("certificates_scan.hpp", scan_sniff_good, "split_openpgp_keyring(s, 1)"),
                                 ("certificates_scan.hpp", scan_sniff_good, "dearmor_public_blocks(t, o, bl)")):
        planted = good.replace("  return false;\n}\n", f"  (void){bad_call};\n  return false;\n}}\n").replace(
            "  return shc::ssh_key_line_start(b)", f"  (void){bad_call};\n  return shc::ssh_key_line_start(b)")
        if not sniff_findings(name, planted):
            errs.append(f"self-check: did not flag {bad_call} in the sniff of {name}")
    # the four SSH and OpenPGP decoder headers are read by this gate, and a signature check or a key call planted in any
    # of them is named: the decoders read signatures and never verify one, and no key is ever built (ADR-3010 D9)
    for header in ("cert_ssh_blob.hpp", "cert_ssh.hpp", "cert_openpgp.hpp", "cert_keybox.hpp"):
        if header not in SHARED_NAMES:
            errs.append(f"self-check: {header} is not among the files this gate reads")
        for bad in ("EVP_DigestVerifyFinal(ctx, sig, n);", "EVP_VerifyFinal(ctx, sig, n, key);", "EVP_PKEY_new();",
                    "RSA_verify(t, d, n, s, sn, r);", "ECDSA_do_verify(d, n, sig, key);", "EVP_DigestVerify(ctx, s, n, d, m);"):
            if not findings(header, f"void f() {{ {bad} }}\n"):
                errs.append(f"self-check: did not flag {bad!r} planted in {header}")
        if findings(header, "// EVP_DigestVerifyFinal is never called here\nvoid f() {}\n"):
            errs.append(f"self-check: flagged a comment in {header}")
    # the wipe order: the real shape is clean; a guard removed, declared after its refusal or declared twice is named
    wipe_good = ("const auto process = [&](const std::string& name) -> bool {\n"
                 "  rd::ReadResult sniff = rd::read_bounded(a, 0, b);\n"
                 "  const WipeOnExit wipe_sniff{sniff.bytes};\n"
                 "  if (stamp_refused(sniff.stamp)) return emit_gap(p, g);\n"
                 "  rd::ReadResult read = read_whole();\n"
                 "  const WipeOnExit wipe_read{read.bytes};\n"
                 "  if (stamp_refused(f.stamp)) return emit_gap(p, g);\n"
                 "};\nconst auto visit = [&](const std::string& dir) {};\n")
    if wipe_findings(DISCOVER_FILE, wipe_good):
        errs.append(f"self-check: flagged the good wipe order: {wipe_findings(DISCOVER_FILE, wipe_good)}")
    if wipe_findings("elsewhere.hpp", "int x;"):
        errs.append("self-check: wipe pin applied to a file it is not about")
    if not wipe_findings(DISCOVER_FILE, "int unrelated;\n"):
        errs.append("self-check: did not flag a missing process()")
    wipe_bad = (
        wipe_good.replace("  const WipeOnExit wipe_sniff{sniff.bytes};\n", ""),
        wipe_good.replace("  const WipeOnExit wipe_read{read.bytes};\n", ""),
        wipe_good.replace("  const WipeOnExit wipe_sniff{sniff.bytes};\n  if (stamp_refused(sniff.stamp)) return emit_gap(p, g);\n",
                          "  if (stamp_refused(sniff.stamp)) return emit_gap(p, g);\n  const WipeOnExit wipe_sniff{sniff.bytes};\n"),
        wipe_good.replace("  const WipeOnExit wipe_read{read.bytes};\n  if (stamp_refused(f.stamp)) return emit_gap(p, g);\n",
                          "  if (stamp_refused(f.stamp)) return emit_gap(p, g);\n  const WipeOnExit wipe_read{read.bytes};\n"),
        wipe_good.replace("  const WipeOnExit wipe_read{read.bytes};\n", "  const WipeOnExit wipe_read{read.bytes};\n  const WipeOnExit wipe_read{read.bytes};\n"),
        wipe_good.replace("  const WipeOnExit wipe_sniff{sniff.bytes};", "  // const WipeOnExit wipe_sniff{sniff.bytes};"),
        wipe_good.replace("rd::ReadResult sniff = ", "rd::ReadResult sniff2 = "),
    )
    for bad in wipe_bad:
        if not wipe_findings(DISCOVER_FILE, bad):
            errs.append(f"self-check: did not flag a mutated wipe order: {bad!r}")
    # the two buffers of a signature region: declared with their guard as the next statement, before read_into fills them
    blob_good = ("const auto read_signatures = [&](int format) -> bool {\n"
                 "  std::string first;\n"
                 "  const WipeOnExit wipe_first{first};\n"
                 "  if (!ranges.read_into(range.offset, len, first)) return emit_gap(path, g);\n"
                 "  std::string second;\n"
                 "  const WipeOnExit wipe_second{second};\n"
                 "  if (!ranges.read_into(range.offset, len, second)) return emit_gap(path, g);\n"
                 "  return true;\n"
                 "};\n")
    if range_blob_findings(DISCOVER_FILE, blob_good):
        errs.append(f"self-check: flagged the good range buffers: {range_blob_findings(DISCOVER_FILE, blob_good)}")
    if range_blob_findings("elsewhere.hpp", "int x;\n"):
        errs.append("self-check: the range buffer rule was applied to a file it is not about")
    blob_bad = (
        blob_good.replace("  const WipeOnExit wipe_first{first};\n", ""),                                     # a guard removed
        blob_good.replace("  const WipeOnExit wipe_second{second};\n", ""),
        blob_good.replace("  const WipeOnExit wipe_second{second};\n", "  // const WipeOnExit wipe_second{second};\n"),  # a comment only
        blob_good.replace("  std::string first;\n  const WipeOnExit wipe_first{first};\n",
                          "  std::string first;\n  int gap = 0;\n  const WipeOnExit wipe_first{first};\n"),  # not the next statement
        blob_good.replace("  std::string second;\n  const WipeOnExit wipe_second{second};\n  if (!ranges.read_into(range.offset, len, second)) return emit_gap(path, g);\n",
                          "  if (!ranges.read_into(range.offset, len, second)) return emit_gap(path, g);\n  std::string second;\n  const WipeOnExit wipe_second{second};\n"),  # filled first
        blob_good.replace("  std::string first;\n", "  std::string first2;\n"),                                # another name
        "int unrelated;\n",                                                                                   # the reads are gone
    )
    for bad in blob_bad:
        if not range_blob_findings(DISCOVER_FILE, bad):
            errs.append(f"self-check: did not flag mutated range buffers: {bad!r}")
    # the layer metadata reads: each of the two results is followed, as the next statement, by its guard
    layer_good = (
        "inline layers::StoreFs layer_store_fs(const cd::FileLeg& leg, std::function<bool()> stop) {\n"
        "  fs.read_small = [leg](std::string_view path, std::size_t cap) {\n"
        "    cd::rd::ReadResult read = read_whole();\n"
        "    const cd::WipeOnExit wipe{read.bytes};\n"
        "    if (chunk_calls > 1) {\n"
        "      cd::rd::ReadResult again = read_whole();\n"
        "      const cd::WipeOnExit wipe_again{again.bytes};\n"
        "    }\n"
        "  };\n"
        "}\n")
    if layer_read_wipe_findings(LAYER_READS_FILE, layer_good):
        errs.append(f"self-check: flagged the good layer read guards: {layer_read_wipe_findings(LAYER_READS_FILE, layer_good)}")
    if layer_read_wipe_findings("elsewhere.hpp", "int x;\n"):
        errs.append("self-check: applied the layer read rule to another file")
    layer_bad = (
        layer_good.replace("      const cd::WipeOnExit wipe_again{again.bytes};\n", ""),                      # the second guard gone
        layer_good.replace("    const cd::WipeOnExit wipe{read.bytes};\n", ""),                               # the first guard gone
        layer_good.replace("      const cd::WipeOnExit wipe_again{again.bytes};\n",
                           "      // const cd::WipeOnExit wipe_again{again.bytes};\n"),                       # a comment only
        layer_good.replace("      const cd::WipeOnExit wipe_again{again.bytes};\n",
                           "      if (again.stop == 1) return out;\n      const cd::WipeOnExit wipe_again{again.bytes};\n"),  # a return between
        layer_good.replace("wipe_again{again.bytes}", "wipe_again{read.bytes}"),                              # a guard of the other buffer
        layer_good.replace("      cd::rd::ReadResult again = read_whole();\n      const cd::WipeOnExit wipe_again{again.bytes};\n", ""),  # the second read gone
        layer_good + "  cd::rd::ReadResult third = read_whole();\n",                                         # a third, unguarded read
    )
    for bad in layer_bad:
        if not layer_read_wipe_findings(LAYER_READS_FILE, bad):
            errs.append(f"self-check: did not flag mutated layer read guards: {bad!r}")
    # a profile's plaintext: the property list a signed profile unwraps to and the parsed payloads are owned by a guard as
    # the next statement, and the payload guard's destructor cleanses each buffer to its size
    profile_good = ("struct WipeProfileOnExit {\n"
                    "  profiles::Profile& profile;\n"
                    "  ~WipeProfileOnExit() {\n"
                    "    for (profiles::ProfileCert& c : profile.certs)\n"
                    "      OPENSSL_cleanse(c.bytes.data(), c.bytes.size());\n"
                    "  }\n"
                    "};\n"
                    "inline cd::ParsedFile parse_profile_file(const std::string& name, std::string& bytes, KdfBudget& budget,\n"
                    "                                         std::string& scratch) {\n"
                    "  cd::ParsedFile out;\n"
                    "  std::string unwrapped;\n"
                    "  const cd::WipeOnExit wipe_unwrapped{unwrapped};\n"
                    "  unwrapped.assign(a, b);\n"
                    "  profiles::Profile profile = profiles::parse_profile(plist);\n"
                    "  const WipeProfileOnExit wipe_profile{profile};\n"
                    "  if (profile.binary_plist) return out;\n"
                    "  return out;\n"
                    "}\n")
    if profile_wipe_findings(PROFILE_SCAN_FILE, profile_good):
        errs.append(f"self-check: flagged the good profile guards: {profile_wipe_findings(PROFILE_SCAN_FILE, profile_good)}")
    if profile_wipe_findings("elsewhere.hpp", "int x;\n"):
        errs.append("self-check: the profile wipe rule was applied to a file it is not about")
    profile_bad = (
        profile_good.replace("  const cd::WipeOnExit wipe_unwrapped{unwrapped};\n", ""),                         # a guard removed
        profile_good.replace("  const WipeProfileOnExit wipe_profile{profile};\n", ""),
        profile_good.replace("  const cd::WipeOnExit wipe_unwrapped{unwrapped};\n", "  // const cd::WipeOnExit wipe_unwrapped{unwrapped};\n"),  # a comment only
        profile_good.replace("  const WipeProfileOnExit wipe_profile{profile};\n", '  auto s = "const WipeProfileOnExit wipe_profile{profile};";\n'),  # a string only
        profile_good.replace("wipe_unwrapped{unwrapped}", "wipe_unwrapped{scratch}"),                                 # bound to another buffer
        profile_good.replace("wipe_profile{profile}", "wipe_profile{out}"),
        profile_good.replace("  std::string unwrapped;\n  const cd::WipeOnExit wipe_unwrapped{unwrapped};\n",
                             "  std::string unwrapped;\n  if (a) return out;\n  const cd::WipeOnExit wipe_unwrapped{unwrapped};\n"),  # not the next statement
        profile_good.replace("  profiles::Profile profile = profiles::parse_profile(plist);\n  const WipeProfileOnExit wipe_profile{profile};\n",
                             "  profiles::Profile profile = profiles::parse_profile(plist);\n  if (a) return out;\n  const WipeProfileOnExit wipe_profile{profile};\n"),
        profile_good.replace("    for (profiles::ProfileCert& c : profile.certs)\n      OPENSSL_cleanse(c.bytes.data(), c.bytes.size());\n", ""),  # the cleanse removed
        profile_good.replace("OPENSSL_cleanse(c.bytes.data(), c.bytes.size())", "OPENSSL_cleanse(c.bytes.data(), 0)"),   # another length
        profile_good.replace("OPENSSL_cleanse(c.bytes.data(), c.bytes.size())", "OPENSSL_cleanse(c.bytes.data(), c.bytes.size() - 1)"),
        profile_good.replace("OPENSSL_cleanse(c.bytes.data(), c.bytes.size());", "// OPENSSL_cleanse(c.bytes.data(), c.bytes.size());"),  # a comment only
        profile_good.replace("for (profiles::ProfileCert& c : profile.certs)", "for (profiles::ProfileCert& c : other)"),  # another range
        profile_good.replace("parse_profile_file", "parse_profile_text"),                                          # the function renamed
        profile_good.replace("struct WipeProfileOnExit", "struct WipeProfile"),                                      # the guard renamed
    )
    for bad in profile_bad:
        if not profile_wipe_findings(PROFILE_SCAN_FILE, bad):
            errs.append(f"self-check: did not flag mutated profile guards: {bad!r}")
    # no object is fetched: each spelling is named in a plugin source and in a shared header (a later object type's
    # header is read by name, so a new header must be listed in SHARED_NAMES: the non-vacuity check names a missing one)
    fetch_plants = ("curl_easy_perform(h);", "CURLcode rc = curl_global_init(0);", "yuzu::http_client c;", "HttpClient c;",
                    "getaddrinfo(host, port, &h, &r);", "gethostbyname(host);", "WinHttpOpen(a, 0, 0, 0, 0);",
                    "InternetOpenA(a, 0, 0, 0, 0);", "[NSURLSession sharedSession];", "URLSession s;",
                    "OSSL_HTTP_get(u, 0, 0, 0, 0, 0, 0, 0, 0);", "OCSP_sendreq_bio(b, p, r);", "X509_load_http(u, 0, 0, 0);",
                    "connect(fd, addr, len);", "::connect (fd, addr, len);", "int fd = socket(2, 1, 0);")
    for name in ("certificates_scan.hpp", "certificates_discover_linux.cpp", "cert_revocation.hpp", "cert_new_object.hpp"):
        for plant in fetch_plants:
            if not fetch_findings(name, f"void f() {{ {plant} }}\n"):
                errs.append(f"self-check: did not flag {plant!r} planted in {name}")
        for good in ("// the distribution point is never fetched: curl, getaddrinfo, connect(fd) and WinHttp stay out\n"
                     "void f() { const char* s = \"curl getaddrinfo socket(\"; (void)s; }\n",
                     "void f() { reconnect(1); disconnect(2); blocked_by_socket_count = 3; urlsession_note = 4; }\n",
                     "void f() { r.emplace_back(\"crl.distribution_point\", url_text); }\n"):
            if fetch_findings(name, good):
                errs.append(f"self-check: flagged {good!r} in {name}: {fetch_findings(name, good)}")
    for header in ("cert_revocation.hpp", "cert_request.hpp", "cert_cvc.hpp", "cert_cms.hpp", "cert_signed_relatives.hpp",
                   "cert_efi_siglist.hpp"):
        if header not in SHARED_NAMES:
            errs.append(f"self-check: {header} is not among the files this gate reads")
    provenance = ("// debian:trixie-slim@sha256:" + "a" * 64 + " GnuPG 2.4.7 OpenSSH_10.5p1\n")
    if fixture_findings(provenance):
        errs.append(f"self-check: flagged good fixture text: {fixture_findings(provenance)}")
    for bad in (provenance + "// the secret key of x", provenance + "// private-keys-v1.d", provenance + "-----BEGIN PGP PRIVATE KEY BLOCK-----"):
        if not fixture_findings(bad):
            errs.append(f"self-check: did not flag fixture text {bad!r}")
    if not fixture_findings("// nothing recorded\n"):
        errs.append("self-check: did not flag fixtures with no provenance")
    # the one wiping type (a positive control first, then each mutation, then the decoy and the site rules)
    secret_good = (
        "template <typename Byte> class SecretBuffer {\n"
        "public:\n"
        "  SecretBuffer(const SecretBuffer&) = delete;\n"
        "  SecretBuffer& operator=(const SecretBuffer&) = delete;\n"
        "  ~SecretBuffer() {\n"
        "    if (p_) {\n"
        "      detail::zero_fill(p_.get(), 0, cap_);\n"
        "      if (const auto h = detail::wiped_hook.load(std::memory_order_relaxed)) h(p_.get(), cap_);\n"
        "    }\n"
        "  }\n"
        "};\n"
        "template <typename T> struct SecretValue { ~SecretValue() { detail::zero_fill(&value, 0, sizeof(T)); } };\n"
        "inline void* (*const volatile zero_fill)(void*, int, std::size_t) = std::memset;\n"
        "inline constinit std::atomic<WipedHook> wiped_hook{nullptr};\n")
    if secret_type_findings(secret_good):
        errs.append(f"self-check: flagged the good wiping type: {secret_type_findings(secret_good)}")
    for what, bad in (
            ("a destructor that wipes size_", secret_good.replace("0, cap_);", "0, size_);")),
            ("a destructor with no null check", secret_good.replace("if (p_) {", "{")),
            ("a second zero_fill call site", secret_good.replace("public:\n", "public:\n  void f() { detail::zero_fill(p_.get(), 0, 1); }\n")),
            ("a store to wiped_hook", secret_good + "void arm() { wiped_hook.store(nullptr); }\n"),
            ("an assignment to wiped_hook", secret_good + "void arm() { wiped_hook = nullptr; }\n"),
            ("a second load of wiped_hook", secret_good + "void peek() { wiped_hook.load(); }\n"),
            ("a copy constructor", secret_good.replace("SecretBuffer(const SecretBuffer&) = delete;", "SecretBuffer(const SecretBuffer&);")),
            ("a copy assignment", secret_good.replace("operator=(const SecretBuffer&) = delete;", "operator=(const SecretBuffer&);")),
            ("the correct destructor only inside #if 0", "#if 0\n" + secret_good + "#endif\n"),
            ("a decoy #if 0 beside a broken live destructor",
             "#if 0\n" + secret_good + "#endif\n" + secret_good.replace("0, cap_);", "0, size_);"))):
        if not secret_type_findings(bad):
            errs.append(f"self-check: did not flag the wiping type with {what}")
    for what, name, bad in (("a zero_fill call", "agents/x.cpp", "void f() { zero_fill(p, 0, n); }\n"),
                            ("a store to the hook", "agents/x.cpp", "void f() { wiped_hook.store(&fn); }\n"),
                            ("an assignment to the hook", "agents/x.cpp", "void f() { wiped_hook = &fn; }\n"),
                            ("a load of the hook", "agents/x.cpp", "auto h = wiped_hook.load();\n"),
                            ("a store to the hook in the seam file's neighbour", "agents/core/src/file_content_read.hpp",
                             "void f(WipedHook h) noexcept { wiped_hook.store(h); }\n"),
                            ("two stores in the seam file", SECRET_HOOK_SEAM, "void f() { wiped_hook.store(a); wiped_hook.store(b); }\n")):
        if not secret_site_findings(name, bad):
            errs.append(f"self-check: did not flag {what} outside the wiping type")
    if secret_site_findings(SECRET_HOOK_SEAM, "void f(WipedHook h) noexcept { wiped_hook.store(h); }\n"):
        errs.append("self-check: flagged the one store of the test seam")
    if secret_site_findings("agents/x.cpp", "// zero_fill wiped_hook.store(f)\n#if 0\nzero_fill(p);\n#endif\n"):
        errs.append("self-check: flagged a comment or a dead branch that names the wipe")
    # the reader's types (a positive control, then a plain string, then a decoy)
    fs_read_good = (
        "struct Chunk {\n  ReadStatus status{};\n  yuzu::shared::SecretBytes bytes;\n};\n"
        "template <class A, class B>\nChunk stamped_chunk(A&& stamp, B&& read, std::size_t asked) {\n"
        "  std::optional<yuzu::shared::SecretBytes> bytes = read();\n  return {};\n}\n")
    if fs_read_type_findings(fs_read_good):
        errs.append(f"self-check: flagged the good reader types: {fs_read_type_findings(fs_read_good)}")
    for what, bad in (
            ("a plain Chunk::bytes", fs_read_good.replace("yuzu::shared::SecretBytes bytes;", "std::string bytes;")),
            ("a plain stamped_chunk buffer", fs_read_good.replace("std::optional<yuzu::shared::SecretBytes> bytes", "std::optional<std::string> bytes")),
            ("the type only inside #if 0", fs_read_good.replace("yuzu::shared::SecretBytes bytes;", "#if 0\n  yuzu::shared::SecretBytes bytes;\n#endif\n  std::string bytes;")),
            ("a renamed stamped_chunk", fs_read_good.replace("stamped_chunk", "stamped_chunk_x"))):
        if not fs_read_type_findings(bad):
            errs.append(f"self-check: did not flag the reader types with {what}")
    return errs


def main(argv: list[str]) -> int:
    if "--selftest" in argv:
        errs = self_check()
        for e in errs:
            print(e, file=sys.stderr)
        print("test_certificates_no_key_material --selftest:", "FAILED" if errs else "OK")
        return 1 if errs else 0
    errs = scan()
    for e in errs:
        print(e, file=sys.stderr)
    print("test_certificates_no_key_material:", "FAILED" if errs else f"OK ({len(scanned_files())} files)")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
