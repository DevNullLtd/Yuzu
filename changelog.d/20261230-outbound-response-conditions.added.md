- **Outbound packs: conditions on a response, and a value from a list.** A response rule can carry
  `when`: up to four conditions that compare a value of the vendor's answer (`eq`, `ne`, `lt`, `le`,
  `gt`, `ge`, `in`) or the number of list elements that match. An answer the conditions cannot be read
  from is never recorded as delivered or refused: the request waits for an operator or for its check
  request. An extraction can read a value from the first matching element of a list
  (`first_element`). Both need `registry_version` 7 in the pack.
- **Outbound packs state registry version 6 or 7.** The server accepts both, and a pack may use only
  what its stated version has. The shipped ServiceNow pack states version 6. See
  `docs/outbound-pack-format.md`.
