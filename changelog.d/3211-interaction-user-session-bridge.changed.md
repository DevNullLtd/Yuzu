- **Plugin ABI 5.** `YuzuPluginDescriptor` gains a session-action table, a session-collector table
  and a list of storage keys, appended after the existing fields (a plugin built against ABI 1-4
  still loads unchanged), and the host adds `yuzu_ctx_time_left_ms`. The agent refuses a plugin whose
  session tables are not valid (`invalid session declaration`), and `__bridge__` is now a reserved
  plugin name.
