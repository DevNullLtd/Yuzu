- **Agent core has a time-limited SQLite store (`BoundedStore`, ADR-3008).** One agent-core thread per open
  store owns the connection and every call on it has a deadline and a stop. No plugin uses it in this build.
