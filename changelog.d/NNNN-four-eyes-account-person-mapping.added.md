- **Four-eyes: accounts are mapped to people, and approvals compare people.** Two accounts of one
  person now count as one human for approvals: neither can approve the other's request. Every
  approval decision in `ApprovalManager` and the approvals page's controls compare people. A mapped
  account is compared by person and an unmapped account by account name; person ids are compared
  byte for byte. Two accounts are one human when any person id of one equals any person id of the
  other. A person comes from a SCIM link (an OIDC or SAML identity linked to a SCIM user) or is set
  by an administrator, and both count: the list read marks an account `shadowed` when it has a
  hand-set person, a live link and the two differ. The mapping lives in a new PostgreSQL store
  (`account_person_store`) whose construction fails closed. Every change raises a mapping version
  drawn from one sequence, and every SCIM link change is recorded in a
  never-pruned `link_change_history` table by two `ENABLE ALWAYS` row triggers on the SCIM link
  tables, and two more refuse a `TRUNCATE` of either table (the server has no update or delete path on the history; a database role with write privilege
  can still change it, and a guard trigger is a possible later hardening); the server refuses to start when a trigger, a table, the sequence or a function is
  missing or a trigger is not `ENABLE ALWAYS` (a restore with `pg_restore --disable-triggers`
  does this: see "Account-to-person store: link triggers" in the server administration guide).
  Administrators read and change the mapping through `GET /api/v1/account-persons`,
  `PUT /api/v1/account-persons` and `POST /api/v1/account-persons/clear` (MFA step-up on the
  writes), the MCP tools `list_account_persons`, `set_account_person` and
  `clear_account_person` (approval-gated at the supervised tier), and a new Person column on the
  Users and roles page. All three are administrator only in both RBAC states, and one
  administrator can set or clear any account's person, their own accounts included. Every change
  is audited (`account_person.set`, `account_person.cleared`) in the same transaction as the
  change; the list read is audited as `account_person.list`. A write that fails in the store
  before the `COMMIT` answers `503` or an MCP `-32603` saying nothing was changed, and its audit
  row reads `refused: store_unavailable outcome_unknown=false`. An unacknowledged `COMMIT` says the
  change "may or may not have been applied" (read the mapping before repeating), with
  `outcome_unknown=true`. A refused audit row says nothing was changed.
  Three metrics count the work: `yuzu_server_account_person_unresolved_total{reason}`,
  `yuzu_server_account_person_write_total{op,result}` and
  `yuzu_server_approval_person_mapping_refused_total{op,reason}`. An account with no person keeps the
  existing name comparison on existing approval requests. An account hand-set to a SCIM person and
  an SSO identity that was never hand-set read as two people after the identity provider moves
  that identity to another SCIM user; `link_change_history` records the move, and setting both
  accounts by hand to one person closes it for those two names (an identity signed in under a new
  name must be mapped again unless its SCIM link gives it the same id).
