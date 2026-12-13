- **Breaking - a policy fragment runs only the actions it was approved for (#8695).** Storing a
  fragment (`POST /api/policy-fragments`, and each fragment in `POST /api/product-packs`) checks the
  caller against every instruction the fragment names, the same dry run a dispatch makes, and
  records each instruction's `plugin.action` with the approver (`approved_by`, `approved_at`). An
  instruction that does not exist, or names no action, is a `400`; a caller who may not run one
  gets a `403`; a check that cannot be answered is a `503` with `retry_after_ms`, audited as
  `error` (`authorization_unavailable`), never as `denied`. Each refused pack fragment has its own
  `policy_fragment.create` audit row (`source=product_pack`).
  At every policy dispatch the evaluator compares the instruction's current action with the
  recorded one: a different action is refused as `instruction_pair_mismatch`, a fragment with no
  record as `snapshot_missing` (devices `blocked`, a `409` on `/evaluate` and `/remediate` with
  that A4 `reason` and the fragment's re-approve path), and a deleted instruction records `error`
  (`instruction_missing`, a `409`). `POST /api/policy-fragments/{id}/reapprove` replaces the
  record under an account authorised for every instruction; it is compare-and-set, writes an
  `attempted` audit row before the change and refuses (`503`, `audit_unavailable`) when that row
  cannot be stored. `POST /api/policies/{id}/remediate` checks the operator against the fix
  instruction and reaches only devices the operator can see. New alerts:
  `YuzuPolicyInstructionPairMismatch`, `YuzuPolicySnapshotMissing`, `YuzuPolicyInstructionMissing`,
  `YuzuPolicyErrorVerdictWriteFailed` and `YuzuPolicyErrorVerdictWriteRetrying`.
