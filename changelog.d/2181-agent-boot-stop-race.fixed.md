- **An agent stopped during startup no longer races its own startup.** A `SIGTERM` or
  service stop arriving in the first moments after the agent daemon launched could run
  Guardian and DEX-observer shutdown concurrently with their own initialisation (#2181).
  A stop that arrives before startup has published those components now skips them, and
  the agent's own exit path stops them once startup returns, so such a stop still exits
  cleanly.
