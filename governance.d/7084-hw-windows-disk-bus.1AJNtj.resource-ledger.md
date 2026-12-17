# Resource Ledger: 7084-hw-windows-disk-bus (agent-core drive read, remediation of #8939)

Every owning boundary the range adds or changes in C++ (agents/core/src/win_physical_drives.cpp, agents/core/include/yuzu/agent/win_physical_drives.hpp, agents/plugins/hardware/src/hardware_disks_win.hpp, agents/plugins/hardware/src/hardware_plugin.cpp and their unit tests).

| ID | Resource / construct | Owner type | Acquired | Released | Transfer | Failure cleanup |
|---|---|---|---|---|---|---|
| R1 | HANDLE `\\.\PhysicalDrive<n>` (zero access) | `yuzu::win::ScopedFileHandle`, move-only RAII, a local of `read_drive_raw` | `CreateFileW` on the bounded worker | destructor at the end of `read_drive_raw` | none | the destructor closes it on every return and on an exception; an invalid handle is never closed |
| R2 | thread error mode | `yuzu::win::ThreadErrorModeGuard`, RAII, declared before the open | constructor | destructor | none | RAII |
| R3 | detached worker thread | `bounded_call_ex` inside `bounded_single_flight` (agent-core text) | per call | when the call returns or throws; an abandoned worker holds the slot until it does | the slot generation is checked | the slot is never destroyed, so a late release is safe |
| R4 | closure state (`indices` copy, `std::function`) | the worker's lambda, by value, non-const copies | per call | when the worker is destroyed | moved into the worker | none needed |
| R5 | single-flight slot `g_drives_slot` | `new SingleFlightSlot` through `detail::new_slot`, never destroyed | static initialisation | never | none | none needed |
| R6 | plugin-side state | none: the in-flight token, the plugin module pin and the plugin `bounded_call_ex` are removed | | | | |

No manual cleanup, `FILE*`, SQLite handle, subprocess or callback context is added. The tests add only `std::promise`, `std::future` and `shared_ptr` state; every state an abandonable reader touches is captured by value, and the guard in each test opens its gate and waits for the slot before the case ends.
