- **A retention delete tests a row's age again on its new version.** On PostgreSQL 16.10 and 17.6 a capped
  retention delete that was planned as a Tid Scan removed a row that another transaction had updated while
  the delete waited for it, even when the update made the row no longer due (observed; 16.11, 16.15 and 18.4
  kept it). The shared delete now repeats its age test on the row it is about to remove, whatever the plan.
  Two of the prunes that use it age a column that a live update can move: the offline endpoint prune (a
  re-registration refreshes the last-seen time) and the outbound request prune (an operator's replay turns an
  old `dead` request back into a `pending` one). In the others, no update of an aged row moves its timestamp.
  No PostgreSQL upgrade or setting is needed.
