- **Four-eyes: accounts are mapped to people, and approvals compare people.** Two accounts of one
  person now count as one human for approvals: neither can approve the other's request. Every
  approval decision in `ApprovalManager` and the approvals page's controls compare people. A person comes from a
  SCIM link (an OIDC or SAML identity linked to a SCIM user, which takes precedence) or is set by an
  administrator. The mapping lives in a new PostgreSQL store (`account_person_store`) whose
  construction fails closed, including when a SCIM link trigger is missing; every change raises a
  mapping version drawn from one sequence. Administrators read and change it through
  `GET /api/v1/account-persons`, `PUT /api/v1/account-persons` and
  `POST /api/v1/account-persons/clear` (MFA step-up on the writes), the MCP tools
  `list_account_persons`, `set_account_person` and `clear_account_person` (approval-gated at the
  supervised tier), and a new Person column on the Users and roles page. All three are
  administrator only in both RBAC states. Every change is audited (`account_person.set`,
  `account_person.cleared`) in the same transaction as the change; the list read is audited as
  `account_person.list`. An account with no person keeps the existing name comparison on
  existing approval requests.
