# Resource Ledger — per-command secret delivery (ADR-3011, #9310)

Range: `origin/dev..HEAD` (branch `feat/agent-secret-delivery`)

Recorded by: Doomgoose

## Summary

The diff adds no thread, subprocess, socket, `FILE*`, `sqlite3*`, OpenSSL object, BCrypt handle,
mapped library, lock or temp path to the product. It adds six owners of secret plaintext (two on the
agent, four on the server), one `thread_local` pointer, one pooled Postgres lease taken per call, one
`bool` under an existing lock, one hook closure and one shared atomic tally on a secret-bearing
`ClassifiedCommand`. Every plaintext owner this diff adds wipes its bytes when its own scope ends, on
every exit including a plugin or parse throw. The one exception is an allocation failure while a
plaintext-bearing message is being built or handed to its owner on the server (the
`ClassifiedCommand` constructor, or `attach_dispatch_secrets` after the copy): that message is freed
unwiped. It is tracked in issue #9521. The agent's bag
also wipes the moment the plugin call returns (it is in memory from the command's arrival until then,
through any queue wait and stagger or delay up to 600 seconds), and reserves its whole capacity
before the first add so a short secret is never left behind by a relocation. gRPC and protobuf buffers are outside this ledger's reach (ADR-3011 Residuals). None
is shared across threads except the agent's bag, which is read-only until the task wipes it on the
thread that owns it.

## Table 1 — new owned state

| Resource | Type | Owner | Scope | Notes |
|---|---|---|---|---|
| `CommandSecrets` bag | `std::vector<std::pair<std::string, std::string>>` of secret plaintext | a local `CommandSecrets` in the agent's read loop, made into one `std::shared_ptr<CommandSecrets>` only at the submit, and only when a command carries secrets | read loop iteration, then the task lambda that was handed a copy of the `shared_ptr` | Wiped by a `WipeCommandSecretsOnExit` guard the moment the plugin call returns, on a throw as well (before the output is flushed or any response is written; no hand `wipe()` call remains in `agent.cpp`), and destroyed (and wiped by `zero()`) when the last copy goes: on a stop, a refusal, a dedup replay, a full queue (`submit` fails) or after the task ends. It reserves its full capacity (16) before the first add, so no relocation leaves a short value in freed storage. Read-only until the task wipes it, so the pool thread reads it without a lock. Values are copied in, then the source string is `secure_zero`ed (a move would leave plaintext in a short string). |
| `DeliveredSecret` values in the received `CommandRequest` | protobuf `bytes` | the read loop's `cmd` | until `take_command_secrets` returns | Zeroed in place and `clear_secrets()` by a scope guard inside `take_command_secrets` on every exit (a verdict valid or not, a throw part-way), and the take runs before the stop check and the dedup claim; the task lambda copies `cmd` only after that, so no queued copy carries a value. |
| `ScopedCommandSecrets` scope and its `g_scope` | RAII object holding a plugin name copy, a non-owning pointer to the bag and the previous scope pointer; `thread_local const ScopedCommandSecrets*` | `std::optional<ScopedCommandSecrets>` in `execute_command_task` | one `target->execute` call on one pool thread | Installed immediately before the plugin call and destroyed at the end of the block around it, before the wipe guard runs (the destructor restores the previous pointer, so a nested scope restores correctly). The thread-local lives in `libyuzu_agent_core`, never in a header. A plugin that kept the `get_secret` pointer past `execute` would read a freed string: the SDK documents this and the example plugin does not. |
| `SecureBuffer` from `open_secret_for_dispatch` | move-only zeroizing buffer | local in `attach_dispatch_secrets` (inside the `std::expected` the opener returned) | one call | Wiped by its destructor on every return, including the NUL, empty and refusal paths. The value is copied once into the wire message and nowhere else. |
| `DeliveredSecret` value in `ClassifiedCommand::cmd_` | protobuf `bytes` | `ClassifiedCommand` | the dispatch, until the command is destroyed | `~ClassifiedCommand` calls `wipe_secrets`. Copy and move construction are kept (a copy wipes its own values when it dies); copy and move assignment are deleted and `static_assert`ed, because an assignment would replace a secret-bearing message without the wipe. `build_classified_command` returns the command by move so no second plaintext copy outlives the call. gRPC and protobuf serialisation buffers are outside this ledger's reach (ADR-3011 Residuals). |
| `PgPool::Lease` in `open_secret_for_dispatch` | RAII pooled connection | local in the method | one call, bounded 1500 ms wait (`kReadTimeout`) | A lease timeout is `Unavailable`, never `NotFound`. One statement; the result set holds the hex of the sealed blob only (ciphertext, not plaintext). |
| `ClassifiedCommand::secret_refusals_` | `std::shared_ptr<std::atomic<std::size_t>>` | `ClassifiedCommand`, allocated only for a command that carries a secret | the dispatch: every copy of the command shares it | Incremented by `refuse_secret_route` (relaxed `fetch_add`, from under `stream_mu` on the gateway branch: no lock taken) and read once by the dispatch site after the fan-out to write ONE aggregate `command.dispatch_withheld` row. Holds a count only, never a value. |
| `AgentSession::stream_identity_bound` | `bool` | `AgentSession` | the current stream | Written by `set_stream` in the same `stream_mu` hold as the stream pointer, cleared by `clear_connection_fields`, `detach_stream` and `clear_stream`, read by `deliver()` in the same hold as the stream. No new lock. |
| audit hook on `plugin_config_secret_codec_` | `std::function` capturing `this` | the codec | server lifetime | Set where the audit store exists; cleared first in `stop()`, before the codec is destroyed (pinned by `test_secret_delivery_wiring_lexical.py`). |
| `yuzu_server_secret_delivery_refused_total{reason}`, `yuzu_agent_commands_refused_bad_secret_total` | metrics counters | the metrics registries | process lifetime | Both created at 0 at start. |

## Table 2 — pre-existing resources this diff touches without changing ownership

| Resource | Owner | This diff's interaction |
|---|---|---|
| `AgentSession::stream_mu` | `AgentSession` | One extra field is read and written under the existing hold; the lock order (`write_mu` → `stream_mu` → `gw_pending_mu_`) is unchanged. |
| `gw_pending_` and `gw_pending_mu_` | `AgentRegistry` | Three push sites now refuse a secret-bearing command before taking the queue lock; nothing is added to the queue for such a command. |
| `PluginConfigStore::secret_codec_` | `PluginConfigStore` | `decrypt` is called from the new method; the codec audits and counts its own failures. |
| `audit_store_` | `ServerImpl` | One `plugin_secret.deliver` row per delivering dispatch through the existing `log`; a failed write refuses the dispatch. |
| `libyuzu_agent_core` shared library | agent build | One source file added to its list (`command_secrets.cpp`). |

## Tests and tooling

Unit tests add Catch2 locals only (fake streams, lambdas, a protobuf message, a loaded example
plugin through `LocalDispatcher`); no real socket or process. The Postgres cases use the existing
pre-migrated template database. `scripts/integration-test.sh` adds one agent process
(`SECRET_AGENT_PID`, terminated by the existing teardown and by its own stop), a Python REST driver
and a data-only database dump under the run's work directory, removed with it on success.
