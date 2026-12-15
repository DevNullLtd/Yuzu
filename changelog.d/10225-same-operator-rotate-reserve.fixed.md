- **A second rotate of the same API token by the same owner no longer fails with a spurious
  409.** When two rotate calls for one human-owned token overlapped (a double-click, a second
  tab, or a client retry), the call that lost the race could be refused with "rotation grace
  window elapsed; confirm or revoke" for a rotation minted milliseconds earlier, instead of
  receiving the same successor secret. Every overlapping call by the same owner on the same server
  replica now gets the identical secret. The two-credential ceiling and the one-time-reveal rules are unchanged.
  Engine-principal rotation is unchanged.
