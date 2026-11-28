- **An agent stopped during startup no longer races its own startup.** A `SIGTERM` or
  service stop arriving in the first moments after the agent daemon launched could run
  Guardian and DEX-observer shutdown concurrently with their own initialisation (found by
  ThreadSanitizer, #2181). Shutdown now waits for startup to publish those components and
  the agent's own exit path stops them instead, so such a stop still exits cleanly.
