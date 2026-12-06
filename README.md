# QuattroAntiCheat

[Русская версия](README.ru.md)

A Windows kernel driver and a console client that look for the usual traces of kernel cheats: manually mapped drivers, hooked dispatch routines, tampered interrupt and syscall entries, and handles opened to a game process for reading or writing its memory.

This is a detection framework for research and learning. It is not a drop-in anti-cheat for a shipped game: everything is open, so every check here can be studied and bypassed. Use it to understand how these techniques work, to test your own tooling, or as a base for something bigger.

## What it detects

| Check | How | Event |
|---|---|---|
| System threads started from unbacked memory | Walks threads of the System process via `SystemProcessInformation` and checks each start address against the loaded module list | `unbacked-system-thread` |
| PE images in nonpaged big pool | Reads `SystemBigPoolInformation` and looks for `MZ`/`PE` headers in allocations outside any module. This is where most manual mappers put the driver | `pe-image-in-pool` |
| IDT handlers outside ntoskrnl/hal | Pins itself to every logical CPU, reads the IDT with `sidt` and resolves every present vector | `idt-handler-outside-kernel` |
| Relocated syscall entry | Reads `IA32_LSTAR` on every CPU and checks it points into ntoskrnl | `syscall-entry-relocated` |
| Hijacked driver objects | Enumerates `\Driver`, checks `DriverStart` and every `MajorFunction` entry against loaded modules. Catches IRP hooks and driver objects created by `IoCreateDriver` from mapped code | `dispatch-routine-hijacked` |
| ntoskrnl code patches | Hashes read-only executable sections of ntoskrnl at load time and compares on every scan | `kernel-text-modified` |
| Hidden hypervisor | Compares the cost of `cpuid` with an empty `rdtsc` window at `HIGH_LEVEL`. A large VM-exit cost with the hypervisor bit cleared is reported | `cpuid-timing-anomaly`, `hypervisor-reported` |
| Handle access to a protected process | `ObRegisterCallbacks` on process and thread objects. Strips `VM_READ`, `VM_WRITE`, `VM_OPERATION`, `CREATE_THREAD`, `DUP_HANDLE`, `SUSPEND_RESUME` and thread context rights from handles opened by other processes | `process-handle-stripped`, `thread-handle-stripped` |

Scans run every 30 seconds in a system thread and on demand from the client. A finding is reported once, not on every scan. Events go to a 512-entry ring buffer in the driver and to `DbgPrintEx`.

## Layout

```
driver/   kernel driver (C, WDM)
client/   quattro.exe console client (C++17)
shared/   IOCTL codes and structures shared by both
scripts/  service install and removal
```

## Building

Requirements: Visual Studio 2022 with the "Desktop development with C++" workload, Windows SDK and WDK of the same version.

1. Open `QuattroAntiCheat.sln`.
2. Select `Release | x64` and build the solution.
3. The output lands in `build\Release\`: `QuattroAntiCheat.sys` and `quattro.exe`.

The driver links with `/INTEGRITYCHECK` and has to be signed, otherwise `ObRegisterCallbacks` fails and `quattro status` shows handle protection as unavailable. The test certificate that Visual Studio signs with by default is enough in test mode.

## Running

Only on a test machine or a VM. A bug in a kernel driver means a blue screen.

```
bcdedit /set testsigning on
```

Reboot, then from an elevated prompt:

```
scripts\install.cmd
quattro status
quattro protect game.exe
quattro scan
quattro watch
```

`install.cmd` takes an optional path to the `.sys` file. `scripts\uninstall.cmd` stops and removes the service.

## Client commands

```
quattro status                     driver state and protected processes
quattro protect <pid|image.exe>    strip dangerous handle rights to the process
quattro unprotect <pid|image.exe>  remove the process from the protected set
quattro scan                       run every detection pass now
quattro events [--json]            print and drain buffered events
quattro watch [--json] [ms]        stream events until Ctrl+C
```

Example output:

```
2026-12-06 18:02:11.374  critical  pe-image-in-pool             at 0xffffa50c2e600000  PE image (SizeOfImage 0x7000) in nonpaged pool, tag 'None'
2026-12-06 18:02:14.019  warning   process-handle-stripped      pid 7412 -> 10288  process handle open stripped 0x00000038
```

`--json` prints one JSON object per line for piping into other tools.

## Known limitations and false positives

- Hyper-V with VBS/HVCI enabled sets the hypervisor bit. That is reported once as `info`, not as a detection.
- Timing thresholds are tuned for modern desktop CPUs. Old or heavily throttled CPUs can trip `cpuid-timing-anomaly`.
- Some drivers legitimately keep a PE image in pool (for example, to load a payload into a VM). Check the pool tag before drawing conclusions.
- Hooks that were installed before the driver loaded are invisible to the ntoskrnl text check, since the baseline is taken from memory. The IDT, LSTAR and dispatch checks do not depend on a baseline.
- Undocumented structures (`SYSTEM_PROCESS_INFORMATION`, `SYSTEM_BIGPOOL_INFORMATION`, the IDT entry layout) are checked with `C_ASSERT`, but their semantics may change in future Windows builds.
- Process handles stay open for `TERMINATE` and query rights so that Task Manager and the OS keep working.

## Ideas for contributions

- NMI-based sampling of instruction pointers on all CPUs to find code that runs from unbacked memory.
- Looking for traces of vulnerable-driver loaders in `MmUnloadedDrivers` and `PiDDBCacheTable`.
- ETW provider instead of the polling IOCTL.
- Verification of ntoskrnl sections against the on-disk image instead of a memory baseline.

## License

MIT, see [LICENSE](LICENSE).
