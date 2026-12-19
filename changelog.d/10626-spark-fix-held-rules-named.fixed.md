- **A stuck Guardian fix write now also names the rules refused a write behind it (not active yet).**
  On the Spark path, a registry or service write that does not finish within 10 seconds already
  sent `guard.unhealthy` for its own rule. A rule that is refused a write behind it (the same rule
  after an edit, or another rule on the same key or service that was waiting to be fixed) now sends
  the same event, and sends it again after a later drift report while the hold lasts. Rules that
  were not refused a write are not named, and a read that hangs before any write starts is not
  reported. The fleet gauge still counts writes, not rules. No release enables the Spark path yet,
  so behaviour is unchanged.
