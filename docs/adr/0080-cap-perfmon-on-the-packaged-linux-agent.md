---
status: proposed
date: 2026-12-29
owner: Nathan Dornbrook
effective: On merge of PR 11169, subject to review
---

# ADR-0080 — Grant CAP_PERFMON to the packaged Linux agent

## Decision

Add `CAP_PERFMON` to the ambient and bounding sets of the packaged systemd
unit alongside `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE`. This amends the
capability list in [ADR-3009](3009-cap-sys-ptrace-on-the-packaged-linux-agent.md).
Keep the dedicated service account, startup clearing of inheritable and
ambient sets, `NoNewPrivileges` and the existing three-call deny list.
Leave kernel settings and host security policy unchanged.

The ordinary Rocky 9 account reported `perf_unavailable`. A separate privileged
collector could isolate the grant but would require another service and a
trusted interface for task selection and results. The platform owner chose
the existing agent process to minimize deployment and implementation work.

## Security review

All in-process plugins receive privileged [perf monitoring access](https://docs.kernel.org/admin-guide/perf-security.html)
for the daemon's lifetime, even with collection disabled. Existing file and
process reads already expose sensitive data. The additional authority can
also expose kernel activity and system-wide events. Compromised plugin code
could use other events or exhaust monitoring resources. The syscall deny
list does not restrict perf event selection. Ordinary executed children lose
the grants. ADR-3009 describes the fork and file-capability exceptions.

The shipped collector requests only `sock:inet_sock_set_state` for one task
during a bounded window. It validates the trace format, uses a close-on-exec
descriptor and emits socket observations without kernel pointers. Callers
cannot select arbitrary events or request stacks. These limits apply to
the collector, not to other code in the process. Neither `CAP_SYS_ADMIN`
nor `CAP_BPF` is granted.

A missing tracefs format or ID, a local syscall filter or host policy can
still prevent capture. The snapshot remains partial. Unfiltered Linux
Netlink destruction events still have no attributed PID. Operators can
restore the previous grants with option 5 in the [upgrade guide](../user-manual/upgrading.md).

## Verification

On Rocky Linux 9, a temporary network-isolated unit using the packaged
capability and filter directives loaded the processes plugin. The daemon's
effective, permitted and bounding masks were `0000004000080004`, with empty
inheritable and ambient sets, NoNewPrivs 1 and Seccomp 2. A control without
PERFMON restored `0000000000080004`. A separate 1.5 second loopback capture
with the three grants reported 22 attempts and 22 established observations
with unique Netlink tuple matches. These checks do not measure completeness
or sustained load and did not install the package.
