- **A retention delete tests a row's age again on its new version.** The shared capped delete
  repeats its age test on the row it is about to remove, whatever the plan. Without the repeat, PostgreSQL 16.10
  and 17.6 remove a row that another transaction updates while a delete planned as a Tid Scan waits for it, even
  when the update makes the row not due (observed; 16.11, 16.15 and 18.4 keep it).
  Two of the prunes that use it age a column that a live update can move: the offline endpoint prune (a
  re-registration refreshes the last-seen time) and the outbound request prune (an operator's replay turns an
  old `dead` request back into a `pending` one). In the others, no update of an aged row moves its timestamp.
  It needs no PostgreSQL setting and no particular minor version.
