- **Approve and reject answer a person-mapping fault with a retryable `503` or a final `409`.** When
  the person mapping behind an approval could not be read, `POST /api/approvals/{id}/approve`
  and `/reject` answer `503` with `retry_after_ms` `5000` and the ticket is unchanged (a failed
  read of the excluded accounts refuses approve only; a failed read of the submitter's mapping
  refuses both). When the mapping can never be decided (an ambiguous SCIM link, more than 32 `#`
  splits in a name, or an invalid name), approve answers `409` with `retry_after_ms` null and the
  request should be rejected (when only the reviewer's own account is
  undecidable and the request is otherwise approvable, the answer says another reviewer may
  approve); reject goes ahead and its audit detail records
  `person_mapping_undecidable=<cause>`. An MCP redemption in the same state is refused
  `-32003` with no retry hint (audit reason `mapping_undecidable`) and does not consume the ticket (a file search
  job's redemption, over REST or `create_file_search_job`, answers its uniform `approval_refused`). The `409` and MCP
  remediation texts differ by side (the reviewer, or the submitter or an excluded reviewer) and by
  cause (an ambiguous link, or an account name that cannot be resolved). The Approvals page
  hides Approve and offers Reject when only Approve is held back. The continuation cover of a
  multi-slice read also refuses a reviewer the mapping places on the submitter's person, and an
  unreadable mapping is the retryable store error. A cover refused because the mapping can never be
  decided is counted and its MCP audit row adds `person_mapping_undecidable=<cause>`. A schedule
  firing an approved ticket applies the same check: a ticket that fails it is retired without firing, the
  occurrence writes an `instruction.schedule_fired` `denied` row (detail
  `approval_person_mapping_refused`) and asks for a fresh approval unless the occurrence is already covered, and a mapping that cannot be
  read holds the occurrence. A client that retried every failure unchanged
  must stop on the `409`. An ambiguous account link has
  no supported repair in this release (see "An ambiguous account link" in the server
  administration guide).
