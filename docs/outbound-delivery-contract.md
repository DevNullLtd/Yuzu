# Outbound delivery contract

Routed doc for the **outbound REST engine** row in `.claude/routed-concerns-security-posture.md`
(PR 1.1). Loaded by `security-guardian` + `architect` on the files that row names. This is the
stub that PR 1.1a creates; PR 1.1b and PR 1.1c extend it. Every bound the engine enforces is
listed here so the pack parser (PR 1.2) uses the same numbers and never restates them.

## The rule

Every caller must pass a variable through the encoder for the position it lands in. No caller
exists in PR 1.1a and nothing enforces this yet. A variable must never reach the scheme, host,
port, a header name or the structure of a body: those are pack or connection constants, and the
encoders have no function for a variable in any of those places.

## Wire keys

- Charset `A-Za-z0-9-_` (`kWireKeyCharset`, `is_wire_key_byte`).
- Length 1 to 64 bytes (`kMaxWireKeyLen`, `is_wire_key`). Empty and 65 bytes are refused.
- Owner: `server/core/src/outbound_encoders.hpp`. Users include it and never redefine it.

## Strict JSON

Owner: `server/core/src/outbound_strict_json.hpp` (`parse_strict`, `pointer_get`).

- Maximum nesting depth 32 (`kMaxJsonDepth`, equal to `mcp::kMcpMaxJsonDepth`).
- Maximum structural values 100,000 (`kMaxJsonValues`, equal to `kJsonValuesDefault`).
- The caller supplies the byte cap. Checks run in this order: byte cap, value count, depth,
  UTF-8 (a raw NUL byte (0x00) anywhere in the text is refused, an escaped NUL (\u0000) in a
  string is refused, and unpaired surrogate escapes are refused), then one strict parse.
- A duplicate object key at any depth, a byte-order mark, comments, a trailing comma and
  trailing data are refused. Integers are held exactly in int64 or uint64, else refused;
  doubles are allowed and overflow is refused.

## Encoder rules

Owner: `server/core/src/outbound_encoders.hpp`.

- Path segment: unreserved bytes (RFC 3986 section 2.3) kept, every other byte `%HH` with
  uppercase hex. Refused: empty, `/`, `\`, `.`, any `..`, any input `%HH` triplet, C0 and DEL,
  malformed UTF-8.
- Query value: empty allowed; the same encoding, space is `%20` and never `+`; a pre-encoded
  `%41` becomes `%2541`; control bytes and malformed UTF-8 refused.
- Query name (a constant): non-empty, unreserved bytes only.
- Header value: every control byte including HTAB, every byte of 0x80 or above, and leading or
  trailing space are refused.
- Header name: `is_token`, an RFC 9110 token (tchar), 1 to 256 bytes.
- Path join and prefix check: no decode rounds. Refused: empty segment (so a trailing `/`), raw
  or encoded dot segment, raw non-unreserved byte, malformed triplet, encoded `/` or `\`,
  encoded control byte, any `%25HH`, lowercase hex, a needlessly encoded unreserved byte. The
  prefix is compared segment by segment and case-sensitively.

## Neutrality floor

Code and tests of the engine (`server/core/src/outbound_*`, `tests/unit/server/test_outbound_*`,
`tests/unit/server/outbound_*`) must hold none of the names or tokens listed here.
`tests/test_outbound_seam_lexical.py` (check 7) fails on any of them, case-insensitive,
comments and string literals included; it checks no other word:

- names (whole word): servicenow, service-now, salesforce, stripe, zendesk, okta, jira,
  atlassian, microsoft graph, msgraph, github, gitlab, pagerduty, twilio, datadog, splunk,
  sendgrid, hubspot, workday, freshdesk, opsgenie;
- tokens (substring): hooks.slack.com, sysparm_, /api/now, sys_id, /services/data, sobjects.

Not listed: bare "slack" and the word "vendor". One allow-listed hit: the word "microsoft graph"
in `server/core/src/outbound_http_client.hpp`. Vendor-shaped recordings belong under `content/`
and in the 1.11 contract suite, which are outside this floor.

## Files

- `server/core/src/outbound_encoders.hpp`
- `server/core/src/outbound_strict_json.hpp`, `server/core/src/outbound_strict_json.cpp`
- `tests/unit/server/test_outbound_encoders.cpp`, `tests/unit/server/test_outbound_strict_json.cpp`
- `tests/test_outbound_seam_lexical.py`
