> [!Warning]
> This project was entirely generated using Claude. I performed testing for my own use cases, but
> you may run into issues. If you do, feel free to open an issue on this repository!

![](assets/ttd-yara-demo.gif)

# Overview

Scan the full execution history of a Windows process with YARA rules.

`ttd-yara` reads a [Time Travel Debugging (TTD)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/time-travel-debugging-overview) trace, finds every memory region the program allocated while it was recorded, rebuilds each region's contents over time from the recorded writes, and scans those states with YARA. Content that existed only briefly, such as a payload decrypted into a buffer and later wiped, is still found. A memory dump taken at a single moment would miss it.

The same code ships as two binaries:

- `ttd-yara.exe`, a command line tool.
- `ttdyara.dll`, the same analysis behind a plain C API. See [Library](#library).

## How it works

1. **Find the regions.** A first replay consumes TTD `KernelCall` gap events and reads syscall
   arguments at the transition, so ordinary `ntdll` calls and direct syscalls are seen alike and no
   wrapper is hooked. `ntdll` is only read for the syscall numbers in its stubs. The tracked calls are
   `NtAllocateVirtualMemory(Ex)`, `NtMapViewOfSection(Ex)`, `NtProtectVirtualMemory`,
   `NtFreeVirtualMemory` and `NtUnmapViewOfSection(Ex)`. The same operations on another process, and
   `NtWriteVirtualMemory`, are counted and reported, but what they wrote is not in the trace.
2. **Resolve kernel results.** A call that names its base address needs no resolving, because the kernel
   only rounds what was asked for. For the others, a second replay watches the out-parameter slots. TTD
   `DataMismatch`/`NewData` events identify kernel-written values, while the caller's first readback
   recovers recorded values that produce no mismatch event. Only page-granular values are accepted as the
   kernel's, and whatever is still missing is searched for from the call's return, on the calling thread.
   The same pass captures `NTSTATUS`, so failed calls are discarded.
3. **Collect the writes.** The trace is replayed with a write watchpoint on every region, recording the position, offset and bytes of each write. All regions share this one replay. Memory that was freed and allocated again is a separate region each time, so the contents of unrelated buffers are never mixed.
4. **Rebuild and scan.** Each region's writes are applied in order to a zeroed buffer. A scan runs whenever a write is about to overwrite bytes that no scan has seen yet, and once more on the final state. An in-place decryption loop therefore produces two scans: the encrypted state and the decrypted one.
5. **Throttle.** A stride sets the minimum number of writes between scans: 1 for executable regions and 50 for data regions by default. The stride widens further so that no region is scanned more than 256 times by default.
6. **Report.** Each matching rule is reported once per region, with the trace position where it first matched. A snapshot is written only when `--dump` is explicitly requested.

Discovery uses two whole-trace replays; batched write collection normally adds one more. The engine
replays each of them on several threads, and what they record is put back in trace order by position.
Regions are rebuilt and scanned on worker threads too. The report does not depend on thread timing.

## Building

### Requirements

- Windows x64.
- Visual Studio with the **Desktop development with C++** workload (toolset `v145`, C++20).
- Two NuGet packages, restored automatically:
  - `Microsoft.TimeTravelDebugging.Apis` 0.9.5
  - `Microsoft.O365.Security.Native.Libyara` 4.5.5
- `TTDReplay.dll` and `TTDReplayCPU.dll` from an installed WinDbg. These are not in the NuGet packages.

### Steps

1. Open `ttd-yara.slnx` in Visual Studio and restore NuGet packages.
2. Build **Release x64**, or from a developer prompt:

   ```
   msbuild ttd-yara.slnx /p:Configuration=Release /p:Platform=x64
   ```

3. Copy `TTDReplay.dll` and `TTDReplayCPU.dll` into `build\x64\Release\`.

The build produces `ttdyara.dll`, `ttdyara.lib` and `ttd-yara.exe` in `build\x64\<Configuration>\`. The binaries are x64 only, but the traces they read can be x86 or x64.

The linker warning `LNK4098: defaultlib 'LIBCMT' conflicts` is expected. The YARA package ships a static-CRT `libyara.lib`, and YARA allocates and frees only within its own code.

### Tests

`ttdyara-tests.exe`, built alongside the tool, covers the parts that need neither a trace nor the replay runtime. It runs every test, or only those whose name contains its first argument.

For the rest, `tests/regression.py` compares two builds on your own traces. Its baseline holds region shapes and hashes of the rule results, never what matched:

```powershell
python tests\regression.py record C:\traces C:\rules\malware.yar baseline.json
python tests\regression.py compare C:\traces C:\rules\malware.yar baseline.json
```

## Usage

```
ttd-yara.exe <trace.run> <rules.yar> [options]
```

The trace and the rules file come first, in that order, and must end in `.run` and `.yar`.

### Scan modes

`-m N` (or `--mode N`) picks a preset. The default is `1`.

| Mode | Data stride | Scans per region | Use |
|-|-|-|-|
| `0` | 200 | 64 | Fast triage of a large trace |
| `1` | 50 | 256 | Default |
| `2` | 10 | 1024 | More intermediate states |
| `3` | 1 | unlimited | Every state worth scanning. Slow |

### Options

Options placed after `-m` override the preset.

| Option | Effect |
|-|-|
| `--full-scan` | Same as mode `3`: no stride and no cap. |
| `--non-exec-scan-interval N` | Stride for data regions. Default `50`. |
| `--max-scans-per-region K` | Cap on scans per region. `0` removes the cap. Default `256`. |
| `--dump` | Write the first matching snapshot of each region to disk. Off by default. |
| `--dump-dir <path>` | Directory for dumps, created if missing. Implies `--dump`. Default: the current directory. |
| `--json-out <path>` | Also write the report as JSON. With `-` the JSON goes to stdout and the console output moves to stderr. |
| `--rebuild-index` | Replace an `.idx` file the replay engine cannot load. |
| `-v`, `--verbose` | Also show regions without matches, matched string offsets, scan counts and debug messages. |
| `--timings` | Print time spent per stage and the number of trace replays. |
| `--batch-regions N` | Regions collected per replay. Default `256`. |
| `--no-batch` | One replay per region. Much slower; only useful for comparison. |
| `--batch-budget-mb M` | Memory cap for the write logs of one replay. When a replay goes over, its largest region is collected again on its own. Default `1024`. |
| `--sweep-discovery` | Legacy compatibility option. Gap-event discovery is used either way. |
| `-h`, `--help` | Show help. |

`Ctrl+C` stops a run. Regions already scanned are still printed, but no JSON report is written.

### Examples

```powershell
# Default scan
ttd-yara.exe C:\traces\sample.run C:\rules\malware.yar

# Fast triage
ttd-yara.exe C:\traces\sample.run C:\rules\malware.yar -m 0

# Thorough, with a higher cap, and JSON for another tool
ttd-yara.exe C:\traces\sample.run C:\rules\malware.yar -m 2 --max-scans-per-region 4096 --json-out report.json
```

### Exit codes

| Code | Meaning |
|-|-|
| `0` | Finished. Says nothing about whether anything matched. |
| `2` | Invalid arguments. Help is printed. |
| `3` | Fatal error, such as a trace that cannot be opened or rules that do not compile. |
| `4` | Stopped with `Ctrl+C`. |

## Reading the output

Only regions with a match are printed, one line per rule, followed by a summary:

```
[!] 0xdc0000 (0x53000 bytes, exec)
    Windows_Trojan_CobaltStrike_f0b627fc @ 105a:4d3
    Windows_Trojan_CobaltStrike_3dc22d14 @ 105a:4d3
[+] 2 of 39 region(s) matched in 0.8 s
```

- **Region line:** base address and size. `exec` means the region was executable at some point; `data` means it never was.
- **Rule line:** the rule, prefixed with its namespace unless that is `default`, then the trace position of the first match as `sequence:steps` in hex. Open the trace in WinDbg and run `!tt 105a:4d3` to go to that moment.
- **Other processes:** when the program worked on another process's memory, one line before the summary counts the successful allocations, mappings, protection changes, writes and releases, as in `[!] Touched other processes' memory through 1 handle(s) from c2a:62d: 1 allocation(s), 2 write(s) of 0x11c8 bytes`. This is common in process injection, but starting a child process does it too. A handle the program opened to itself is counted as well.
- **With `-v`:** regions without a match, each region's recorded writes, YARA scans, stride and when it was allocated and freed, a line per handle to another process, how many scans each rule matched, and every matched string with its offset from the region base.
- **Dump:** the snapshot that first matched, saved as `dump_<sequence>_<steps>_<base>.bin`.

The JSON report holds the same data for every region, matched or not. Addresses, offsets and sizes are hex strings so that 64-bit values survive any JSON parser. A base address appears once per allocation made there, told apart by `allocatedAt` and `freedAt`, which is `null` for a region that was never freed. `otherProcesses` lists the operations on other processes by handle. Each string match carries its region offset and absolute address. Each rule carries its first position both as the `!tt` string and as separate `sequence` and `steps` fields.

## Library

Everything the tool does is available from `ttdyara.dll`. The command line tool uses nothing but the public API.

| File | Purpose |
|-|-|
| `ttdyara.dll`, `ttdyara.lib` | The library and its import library. YARA is linked in statically. |
| `include\ttdyara\ttdyara.h` | The C API. |
| `include\ttdyara\ttdyara.hpp` | Optional header-only C++ wrapper with RAII and exceptions. |
| `TTDReplay.dll`, `TTDReplayCPU.dll` | The TTD replay runtime from WinDbg. Not redistributable. |

The replay runtime is loaded from beside `ttdyara.dll` first, then from the normal search path. To load it from elsewhere, call `TtdYaraSetReplayEngineDirectory()` before the first scan.

```c
#include <ttdyara/ttdyara.h>

TtdYaraScanOptions options;
TtdYaraScanOptionsInit(&options);      /* sets structSize and the default mode */
options.tracePath = "C:\\traces\\sample.run";
options.rulesPath = "C:\\rules\\malware.yar";

TtdYaraReport* report = NULL;
if (TtdYaraScan(&options, &report) != TTDYARA_OK) {
    fprintf(stderr, "%s\n", TtdYaraGetLastError());
    return 1;
}

printf("%s", TtdYaraReportToJson(report));
TtdYaraReportFree(report);
```

`examples/minimal.c` is a complete version that also uses the log, per-region and cancel callbacks:

```
cl /nologo /I include examples\minimal.c build\x64\Release\ttdyara.lib
```

Key rules of the API:

- Strings are UTF-8. Everything crossing the boundary is plain C, so P/Invoke and `ctypes` work.
- Always call `TtdYaraScanOptionsInit()`. `structSize` lets a newer DLL accept options from a caller built against an older header.
- Rules can be passed as text through `rulesSource` instead of a file.
- On failure, `TtdYaraGetLastError()` explains the status for the calling thread.
- Pointers returned by the report accessors stay valid until `TtdYaraReportFree()`.
- Only one scan runs at a time per process; concurrent calls wait. Finished reports can be read from any thread.
- A cancel callback that returns non-zero stops the run, which then returns `TTDYARA_ERROR_CANCELLED` and no report.

## Troubleshooting

- **`TTDReplay.dll could not be loaded`:** copy `TTDReplay.dll` and `TTDReplayCPU.dll` from WinDbg next to `ttdyara.dll`.
- **`Index build did not complete (status: Unloadable)`:** the existing `.idx` is corrupt or from another TTD version. Run again with `--rebuild-index`.
- **A region seems to be missing:** run with `-v`. The `Ignored ...` line counts the calls that failed, targeted another process, or whose result was never recorded.
- **No regions or too few:** the recording probably started after the allocations were made. Record from launch.
- **High memory use:** each recorded write costs 32 bytes, plus its payload when wider than 8 bytes. Up to 256 MB of snapshots may also be waiting to be scanned. Lower `--batch-budget-mb` or `--batch-regions`, at the cost of extra replays.
- **Rules never match:** rules that depend on file structure, file size or the `pe` module do not apply to memory regions. Use string and byte pattern rules.

## Limitations

- Only x86 and x64 traces are supported. A WoW64 trace works. An ARM64 trace is rejected.
- Only memory allocated during the recording is scanned. The main image and normally loaded DLLs are out of scope.
- Executable or data classification comes from memory protection. It affects how often a region is scanned, never whether it is scanned.
- The rebuilt buffer starts zeroed, so a byte written as `0x00` cannot be told from an untouched one, and all-zero states are not scanned.
- Freeing part of an allocation, or decommitting it, does not split or clear its region.
- Some memory comes from calls the program never makes, such as thread stacks. When it reuses the
  address of a freed region, its writes are attributed to that region, so that none are lost.
- Regions larger than 1 GiB are skipped with a warning.
- Only the first matching snapshot of each region is dumped.

## License

Apache License 2.0. See [LICENSE](LICENSE).
