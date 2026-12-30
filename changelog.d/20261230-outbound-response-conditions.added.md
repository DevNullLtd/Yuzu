- **Outbound packs: conditions on a response, and a value from a list.** A response rule can carry
  `when`: up to four conditions that compare a value of the vendor's answer (`eq`, `ne`, `lt`, `le`,
  `gt`, `ge`, `in`) or the number of list elements that match. When the
  conditions cannot be read from a complete answer to a mutation, the request waits for an operator
  or for its check request, on a 2xx status too, and a rule with conditions may call a 2xx answer
  `ambiguous`. A 2xx answer to a mutation that no rule matches, or that arrives cut short, over the
  size cap or encoded after the whole request was written, ends `delivered` with the reason
  `delivered_reference_unknown`. An extraction can read a value from the first matching element of a
  list (`first_element`). Both need `registry_version` 7 in the pack.
- **Outbound packs state registry version 6 or 7.** The server accepts both, and a pack may use only
  what its stated version has. The shipped ServiceNow pack states version 6. See
  `docs/outbound-pack-format.md`.
