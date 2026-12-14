- **A second rotate of the same API token by the same owner no longer fails with a spurious
  409.** When two rotate calls for one human-owned token overlapped (a double-click, a second
  tab, or a client retry), the call that lost the race could be refused with "rotation grace
  window elapsed; confirm or revoke" for a rotation minted milliseconds earlier, instead of
  receiving the same successor secret. The store now records the successor secret for the
  grace window before the rotation commits, while it still holds the per-principal rotation
  lock, and removes it again if the commit fails, so every overlapping call by the same owner
  gets the identical secret. No third credential was ever minted; the two-credential ceiling
  and the one-time-reveal rules are unchanged. Engine-principal rotation is unchanged.
