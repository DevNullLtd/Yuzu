---
status: accepted
date: 2026-12-31
owner: Nathan Dornbrook
deciders: >-
  Nathan Dornbrook (platform owner; ruling on PR #11169, 2026-12-31: grant on by default, risk
  below accepted, opt-outs kept).
effective: On merge of PR #11169
related: ["3009-cap-sys-ptrace-on-the-packaged-linux-agent", "3008-bounded-os-calls-in-agent-core"]
---

# ADR-0082: Grant `CAP_PERFMON` to the packaged Linux agent

This is the security review record and the risk acceptance for the grant.

## Decision

Add `CAP_PERFMON` to the ambient and bounding sets of the packaged systemd
unit alongside `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE`. This amends the
capability list in D1 of [ADR-3009](3009-cap-sys-ptrace-on-the-packaged-linux-agent.md);
the rest of that ADR stands. Keep the dedicated service account, startup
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
- do both whatever `kernel.perf_event_paranoid` is set to, because the capability
  bypasses that setting;
- use up monitoring resources.

`CAP_PERFMON` replaces the ptrace access check for perf events, so the memory
sampling does not depend on `CAP_SYS_PTRACE`. Dropping `CAP_SYS_PTRACE` alone
would leave a way to read other accounts' memory. The documented opt-out for
that capability therefore drops both. The syscall deny list does not cover
`perf_event_open`. With `CAP_SYS_PTRACE` held as well, the sampling adds no
class of data that ADR-3009 did not already accept.

Ordinary executed children lose the grant. ADR-3009 describes the fork and
file-capability exceptions. Neither `CAP_SYS_ADMIN` nor `CAP_BPF` is granted.

**What the shipped collector does with it.** `processes.connections` opens one
tracepoint, `sock:inet_sock_set_state`, on every CPU, only for a request that
names a PID and a positive window, and for at most five seconds. It asks for the
process and thread ID, the time and the tracepoint record, never for registers or
a stack. An in-kernel filter passes TCP attempts, establishments and closes only.
Records of other processes reach the agent's memory and are dropped there: no row
is written for them. Kernel socket addresses are compared in memory and never
returned. Callers cannot choose an event. These limits hold for the collector, not
for other code in the process.

Tracing the named task alone was rejected. The kernel reports a completed
connection from its receive path, usually in another task, so with a remote peer
that method returned the attempt and never the establishment, and it missed
every connection made by a worker thread (measured below).

**Limits.** A missing tracefs format or ID, a local syscall filter or host policy
can still prevent capture. The snapshot remains, and coverage says
`perf_unavailable`. A busy host can overflow a buffer; coverage then says
`+incomplete`. Unfiltered Linux Netlink destruction events have no attributed PID.

**Opting out.** Options 1, 3, 4 and 5 in the [upgrade guide](../user-manual/upgrading.md)
remove the grant.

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

These checks do not measure completeness or sustained load and did not install
the package.
