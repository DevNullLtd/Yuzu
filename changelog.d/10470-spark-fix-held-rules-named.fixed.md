- **A stuck Guardian fix write now names every rule it holds (not active yet).** On the Spark
  path, a registry or service write that does not finish within 10 seconds already sent
  `guard.unhealthy` for its own rule. A rule refused a write behind it (the same rule after an
  edit, or another rule on the same key or service) now sends the same event, once, so the events
  list shows each unfixed rule and not only the first. The fleet gauge still counts writes, not
  rules. No release enables the Spark path yet, so behaviour is unchanged.
