---
status: accepted
date: 2026-12-31
owner: Nathan Dornbrook
deciders: >-
  Nathan Dornbrook (platform owner; ruling of 2026-12-31 about PR #11169: grant on by default, risk
  accepted, opt-outs kept; ruling 2027-01-02: tracing also runs when no PID is named,
  single-tenant hosts only; acceptance of 2027-01-02, recorded below).
effective: On merge of PR #11169
related: ["3009-cap-sys-ptrace-on-the-packaged-linux-agent", "3008-bounded-os-calls-in-agent-core"]
---

# ADR-0083: Grant `CAP_PERFMON` to the packaged Linux agent

This is the security review record and the risk acceptance for the grant. The text on kernel
addresses, on Debian and Ubuntu, and on who can read stored rows was added on 2027-01-02, after
the first ruling. The owner has since accepted the grant, who can read stored results and the
single-tenant scope again (next section).

## Risk acceptance (2027-01-02)

The platform owner accepted the following during the governance review of PR #11169:

- **`CAP_PERFMON` is on by default.** The product already holds considerable privilege, and the
  alternative the owner weighed is eBPF access.
- **Stored results are readable with `Response:Read`.** The owner's basis is that a person given
  `Response:Read` in Yuzu is already a system administrator. The code does not enforce that: the
  built-in Viewer and Operator roles hold `Response:Read`, and with RBAC off every signed-in user
  can read stored rows. Give Yuzu accounts accordingly.
- **Single-tenant installations only.** Multi-tenant installations need a different design (see
  "Multi-tenant and container hosts").

## Decision

Add `CAP_PERFMON` to the ambient and bounding sets of the packaged systemd
unit alongside `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE`. This amends the
capability list in D1 of [ADR-3009](3009-cap-sys-ptrace-on-the-packaged-linux-agent.md),
the opt-outs in its D4 (five, each listed in the upgrade guide) and the mask in its
Verification section (`0000004000080004`). The rest of that ADR stands. Keep the dedicated service account, startup
clearing of inheritable and ambient sets, `NoNewPrivileges` and the existing
three-call deny list. Leave kernel settings and host security policy unchanged.

The ordinary Rocky 9 account reported `perf_unavailable`. A separate privileged
collector could isolate the grant but would require another service and a
trusted interface for task selection and results. The platform owner chose
the existing agent process to minimize deployment and implementation work.

## Security review

**What the grant allows.** Every in-process plugin receives privileged
[perf monitoring access](https://docs.kernel.org/admin-guide/perf-security.html)
for the daemon's lifetime, even when no collection runs. With it, code in the
agent process can:

- open kernel and system-wide events, on every CPU and for every account's processes;
- sample the user registers and part of the user stack of any process
  (`PERF_SAMPLE_REGS_USER`, `PERF_SAMPLE_STACK_USER`), which can hold credentials;
- do both on a mainline kernel whatever `kernel.perf_event_paranoid` is set to,
  because the capability bypasses that setting. Debian and Ubuntu patch the kernel to
  ask for `CAP_SYS_ADMIN` at level 3 or higher on Debian and level 4 on Ubuntu, which
  are their defaults. There the grant is expected to give the collector nothing and
  the answer says `perf_unavailable`. This was not measured. `CAP_SYS_ADMIN` is not
  granted to work around it;
- receive kernel addresses in event records, which weakens kernel address
  randomization for code in the agent;
- use up monitoring resources.

`CAP_PERFMON` replaces the ptrace access check for perf events, so the memory
sampling does not depend on `CAP_SYS_PTRACE`. Dropping `CAP_SYS_PTRACE` alone
would leave a way to read other accounts' memory. The documented opt-out for
that capability therefore drops both. The syscall deny list does not cover
`perf_event_open`. With `CAP_SYS_PTRACE` held as well, the sampling of other
processes adds no class of user data that ADR-3009 did not already accept. Kernel
events and kernel addresses are new with this grant.

Ordinary executed children lose the grant. ADR-3009 describes the fork and
file-capability exceptions. Neither `CAP_SYS_ADMIN` nor `CAP_BPF` is granted.

**What the shipped collector does with it.** `processes.connections` opens one
tracepoint, `sock:inet_sock_set_state`, on every CPU, only for a request with a
positive window, and for at most five seconds. It asks for the
process and thread ID, the time and the tracepoint record, never for registers or
a stack. An in-kernel filter passes TCP attempts, establishments and closes only.
It also asks for the kernel's notice that a process started another program, with that
program's name, so that a connection is not credited to a program that did not make
it. The kernel sends fork and exit notices with these; the collector ignores them.
The window limit, the fields asked for and the filter are constants that unit tests
check (`tests/unit/test_connection_evidence.cpp`).
When the request names a PID, records of other processes reach the agent's memory
and are dropped there: no row is written for them. When it names none, the answer
holds the sockets in the agent's own network namespace and, from the trace, the outgoing
attempts that any process started in the window. Kernel socket addresses are compared in memory and never
returned. Callers cannot choose an event. These limits hold for the collector, not
for other code in the process.

Tracing the named task alone was rejected. The kernel reports a completed
connection from its receive path, usually in another task, so with a remote peer
that method returned the attempt and never the establishment, and it missed
every connection made by a worker thread (measured below).

**Tracing without a PID (2027-01-02).** An operator who does not yet know which
process is calling cannot name one, so the platform owner ruled that a request
without a PID also traces. What that means:

- A caller with fleet-wide `Execution:Execute` and `Infrastructure:Read` can see who connected to what,
  for every account, including connections too short for a snapshot to catch. The
  snapshot lists every process's current sockets to the same caller. The
  action has one securable, one risk tier and no approval gate, with or without a PID.
- The stored answer is an ordinary response row. Anyone with `Response:Read` can read
  it, which includes accounts that cannot run the action.
- The securable is `Infrastructure`, as for the other live connection reads, and not
  the `Inventory` of the plugin's process listings.
- The row limit is shared by all processes. A busy host fills it before the window
  ends, and the answer says `+incomplete`.

This was reviewed for a host whose processes all belong to one tenant, with the
agent in the host's own namespaces. It does not hold for the hosts below.

**Limits.** A missing tracefs format or ID, a local syscall filter or host policy
can still prevent capture. The snapshot remains, coverage says `perf_unavailable`,
and the agent log names the step that failed. Reading the format and ID files of the
packaged agent depends on `CAP_DAC_READ_SEARCH`: without it there is no trace.

Coverage says `+incomplete` when a buffer overflowed or came within 512 bytes of full
(the kernel reports a loss only with the next record, so a full buffer is treated as
one), when a record could not be read, when the set of online CPUs changed during the
window, or when a row limit was reached. After a loss no outcome is matched to an
attempt from before it. Unfiltered Linux Netlink destruction events have no
attributed PID.

A process can start a second program during the window and keep its PID. A lost notice
would hide that, so the collector also compares the program's path and file before
and after.
A process that changes program and back, with its notices lost, is not detected.

**Opting out.** Options 1, 3, 4 and 5 in the [upgrade guide](../user-manual/upgrading.md)
remove the grant.

## Multi-tenant and container hosts

**The decision to trace without a PID must be changed before the agent runs with
this capability on a kernel shared by several tenants.** A perf tracepoint belongs
to the kernel, not to a container, network namespace or tenant:

- **Agent on a container host.** It reports the outgoing attempts of every container
  there that began in the window, with host PIDs. Netlink and the socket snapshot cover only the agent's own
  network namespace, so these rows have no matching snapshot. Two containers can
  use the same private addresses, and a row does not say which one it came from.
- **Agent inside a container.** With this capability and readable tracefs it
  receives the events of the host and of every other container on that kernel. The
  kernel gives PID 0 for a process outside the agent's PID namespace. The collector
  drops those rows and marks the answer `+incomplete`. That depends on a private PID
  namespace: with the host's PID namespace nothing is dropped. The records still
  reach the agent's memory, and the grant lets any plugin read them.
- **Virtual machines.** A trace covers one kernel. An agent in a guest sees that
  guest only, and an agent on the hypervisor does not see inside its guests. It does
  see connections made by host processes for them, such as user-mode networking or a
  proxy. Sandboxes with their own kernel behave like guests.

Until this changes, treat the following as the supported scope:

- Grant `CAP_PERFMON` only where one tenant owns every workload on the kernel.
- Do not add it to an agent container. No image or compose file in this repository
  does. Without it the answer says `perf_unavailable`.
- On a shared host use opt-out 1 in the upgrade guide. Opt-out 5 alone keeps
  `CAP_SYS_PTRACE`, which also crosses tenants.

Before support for such hosts, a further decision must cover:

1. a boundary applied to each event, such as the cgroup or network namespace of the
   connecting process, that fails closed when it cannot be read;
2. the container or tenant on every row, so that equal addresses stay distinct;
3. who may ask for a whole-host trace there. Fleet-wide `Infrastructure:Read` is
   too broad when the device carries several tenants;
4. whether the grant moves to a separate collector, because a filter in the
   collector does not limit other code in the agent process;
5. detection of a shared kernel, so that tracing is refused and not merely advised
   against.

## Verification

On Rocky Linux 9 (kernel 5.14.0-687), a temporary network-isolated unit using the
packaged capability and filter directives loaded the processes plugin. The
daemon's effective, permitted and bounding masks were `0000004000080004`, with
empty inheritable and ambient sets, NoNewPrivs 1 and Seccomp 2.

On the same host, 20 connections were counted by a one-task event and by an
all-CPU event at the same time:

| Connection made by | Peer | One task: attempts / established | All CPUs: attempts / established |
|---|---|---|---|
| main thread | loopback | 20 / 20 | 20 / 20 |
| worker thread | loopback | 0 / 0 | 20 / 20 |
| main thread | remote | 20 / 0 | 20 / 20 |
| worker thread | remote | 0 / 0 | 20 / 20 |

Tracing without a PID was checked on the same kernel on 2027-01-02, with the
collector holding only `CAP_PERFMON` and `CAP_DAC_READ_SEARCH`. One caller's 100
attempts and 100 establishments were all reported with its PID while a second
process was connecting. 50 connections by one caller, by placement:

| Collector | Caller | Reported |
|---|---|---|
| host namespaces | another network namespace | 50, with the caller's host PID |
| own network namespace, host PID namespace | host | 50, with the caller's host PID |
| own network and PID namespaces | host | 0, answer marked `+incomplete` |

The 3,072 event rows filled after about 1.5 s at 1,000 connections per second and
0.3 s at 5,000. At 200 per second they lasted the 4 s window, but the limit of 1,024
close rows was reached. Collector CPU stayed below 150 ms per request, because a full
table ends the window.

None of these checks installed the package, used a container runtime or ran on a
4.18 kernel.
