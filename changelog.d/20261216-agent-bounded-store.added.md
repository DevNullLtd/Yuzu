- **Agent core has a SQLite store whose calls have deadlines (`BoundedStore`, ADR-3008).** One agent-core
  thread per open store owns the connection, and a stop ends a waiting call. No plugin uses it in this build.
