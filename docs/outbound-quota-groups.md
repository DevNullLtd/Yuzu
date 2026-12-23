# Outbound quota groups

A quota group is a set of connections that draw on one vendor allowance. The sender keeps, per
group, whether the whole group is on hold after a throttle answer, and, for a pack that declares
which response headers carry a request budget, how many sends the vendor will still accept in the
current window. The engine is one in-memory object, `OutboundQuotaGroups`
(`server/core/src/outbound_quota_groups.{hpp,cpp}`), a member of the sender. It reduces load on a
vendor; it is not a safety control. The database is the truth for what was sent, and the sender's
own rules for ambiguous sends do not depend on it ([sender](outbound-sender.md)).

The engine is pure of I/O and of any clock: the caller passes `now`. It is thread-safe (one mutex,
held only for map lookups and integer updates, never across a send, a store call or any other call
out) and bounded (below). It writes no counter: the sender counts, and the engine only names the
series and creates them (see Metrics).

## The group key

A connection's group key is the text of its `quota_group` field when that is not empty
([connections](outbound-connections.md)). A connection with no `quota_group` is alone in a group
whose key is `c:<connection id>`; a colon cannot occur in a group name, so the two forms never
collide. The key is data an administrator states. It is never derived from the host or the port.

## The group hold

A throttle answer holds the whole group for the larger of the backoff and the vendor's stated
time: every connection of the group meets the hold at its next claim and the claim is given back
unsent. The hold has three rules.

- **It only extends.** A second throttle with a shorter time changes nothing, and an answer read
  later never lowers a hold.
- **It is held at 72 hours** (`kRetryAfterHorizonCap`). A vendor that asks for longer holds the group
  for 72 hours.
- **It applies to every scope** of the group, including a send that declares no budget.

The wait of a held admission is the time left on the hold. An entry whose hold has ended is dropped
when it is next met. `held(group, now)` answers whether a group is held at `now`, by the same test
`admit` makes first; it changes nothing. The sender uses it to leave the connections of a held group
out of the claim ([sender](outbound-sender.md)).

## Budgets, buckets and learning

A pack that declares `throttle` headers ([pack format](outbound-pack-format.md)) gets a budget. A
budget is kept per bucket. A bucket is the group and a scope text: the definition id for a pack
that keeps one budget per definition, the empty text for one budget per group (a later caller may
choose a scope text of its own, for example a token request). A pack that declares nothing never
makes a bucket, so its sends are only ever held back by a group hold.

A bucket is in one of three states.

| State | Meaning | What `admit` does |
|---|---|---|
| Unknown | nothing is learned yet, or the window just ended | one send at a time goes; any other waits 1 second (`learning`) |
| Unlimited | the last answer applied carried no budget header | every send goes |
| Budgeted | the window the vendor declared is running | a send goes while a unit is left; otherwise it waits until the window ends, at least 1 second (`budget_exhausted`) |

An answer is read into a reading with up to three fields: a limit, a remaining count and the time to
the reset. What the engine does with it:

- **A count and a reset** (a remaining count, or a limit, and a reset) make the bucket Budgeted until
  the reset, held at 72 hours from the answer. With a remaining count, the units left are that count less the sends that are in
  flight or kept (below). With only a limit, the units left are the limit less the sends the engine
  itself has let go in the window, so the vendor's other consumers are not seen.
- **No field at all** (the answer carried none of the declared headers) makes the bucket Unlimited.
  An answer that carried a declared header the reader could not use is not passed to the engine as
  an answer: its ticket ends unobserved (below), and what was learned stays.
- **Anything in between** (a count with no reset, or a reset with no count) is ignored: the bucket
  keeps its state. The exception is a throttled answer that carries a readable reset: the sender
  reads it as a remaining count of zero, so the budget is used up until that reset (at most 72
  hours), whether or not the answer also carries a Retry-After and whatever count it states.
- When `now` reaches the end of a Budgeted window, the bucket goes back to Unknown and the next
  send learns the new window.

## Tickets

`admit` returns a ticket for a send it lets go. A ticket is move-only and is in one of four states.

| State | How it gets there | What happens to the unit |
|---|---|---|
| Reserved | `admit` let the send go | the ticket's destructor gives the unit back, so a refusal on any path between admission and the send, and an exception, never leak a unit |
| Sent | `mark_sent`, just before the transport call | the unit stays taken. A Sent ticket that is destroyed without an answer is an ambiguous send: it may have reached the vendor |
| Observed | `observe` | the answer is applied (below) |
| Empty | no bucket (a pack that declares nothing, or a full table) | nothing to give back |

`observe(ticket, reading, reached_vendor, now)` ends a ticket.

- **`reached_vendor` is false** (the send never left): the unit is given back and the reading is
  not applied.
- **An answer was read:** the reading is applied if it is newer, by admission order, than the last
  one applied. An answer that arrives late, or from a window that has already ended, is not applied.
- **No reading** is the same as a reading with no field: an answer with no budget header.

An ambiguous send keeps its unit. It is also counted against the window until a newer answer covers
it, so a count that was made before that send does not let the engine go past the vendor's budget.

The engine must outlive its tickets.

## Fairness and concurrency

Up to four sender workers call the engine at the same time, and the claim takes the oldest due
request first across the whole queue. Inside a group the admission order is therefore the claim
order: a request that waited longer goes first, and a connection with a large old backlog goes ahead
of a younger request on another connection of the group. There is no round-robin and no weighted
share.

The tests run seeded random schedules of admissions, cancellations, late and lost answers and clock
steps against a fake vendor with a fixed budget per window. In every schedule, once the engine has
read an answer of a window, the vendor sees no more requests in that window than its budget, with
and without a remaining count, when the engine is the vendor's only consumer. Before an answer of a
window is read, one send at a time goes, so no two sends are out together.

## Bounds

At most 1024 groups are held and 4096 buckets are tracked. When a table is full of live entries, a
key not yet tracked is not tracked: a group that cannot be held is not held, and a send whose bucket
cannot be made is not budgeted. A live entry is a hold that has not ended, a bucket with a send in
flight, or a bucket whose window is still running; the others are dropped when room is needed.

## Metrics

Three counters describe the decisions on the quota engine. The sender writes them; the engine holds
their names (`OutboundQuotaGroups::kDeferredMetric`, `kObservationsMetric`, `kGroupHoldsMetric`) and
`seed_metrics` creates every series at zero. They are listed in the
[metrics reference](user-manual/metrics.md) (`yuzu_server_outbound_quota_deferred_total`,
`yuzu_server_outbound_quota_observations_total`, `yuzu_server_outbound_quota_group_holds_total`).
None carries a group, connection, pack or definition label, and no header text is recorded.

## Call point for other callers

`admit(group, scope, budgeted, now)` takes the group key and a scope text. A caller other than the
request sender (for example a token request or a probe) draws on the same group hold, and, when it
passes `budgeted`, on the bucket of its scope. With one budget per group, a caller that passes the
empty scope shares the bucket of the requests.

## Known limits

- **The state is in memory on the leader.** After a restart or a change of leader the first answers
  learn each window again, and a request can meet one more throttle answer before the group is held
  again. The number of sends that can meet a throttle in that time is bounded by the workers: one
  learning send per bucket for a pack that declares a budget, and up to four in flight for a pack
  that does not.
- **A window whose answers are all lost is not budgeted.** While the engine has read no answer of a
  window, it lets one send at a time go; if each of those sends ends without an answer, each lets
  the next go, and together they can pass the vendor's budget for that window. The group hold
  applies once the vendor throttles.
- **The vendor's other consumers are not counted** when a pack declares only a limit. A vendor that
  enforces late can still answer a throttle; the group hold then applies.
- **A vendor's reset time is read against the server's clock.** A difference of a few seconds moves
  the end of a hold or of a window by that much. A reset is read in whole seconds.
- **Duplicate or garbled budget headers are ignored.** They do not change what the engine has
  learned; the unit of that send stays spent until a newer answer is applied or the window ends.
- **A hold never exceeds 72 hours**, whatever the vendor asks.
- **A throttle answer holds every connection of the group.** One answer delays every request queued
  on the group's connections. The group is the administrator's choice.
- **The structured RateLimit headers are not read.** A pack declares header names; the engine reads
  only those.
- **A connection moved to another group stays left out of claims until the old group's hold ends**,
  at most 72 hours: the sender learns a connection's group only from an attempt, and a left-out
  connection is not attempted. The sender's table of connections lives as long as the sender (one per
  server process), holds at most 4096 connections and is never cleared or evicted; a connection
  beyond that is never left out, so its held-group requests are claimed and given back.
- **A give-back costs a claim and a release.** Work behind a held group or an exhausted budget is
  given back unsent until the wait ends; the known limits in [the sender](outbound-sender.md) say
  which connections the claim leaves out and what the attempt counter does.
- **Fairness is by age.** The engine adds no share between the connections of a group.
