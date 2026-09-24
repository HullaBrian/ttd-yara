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

1. **Find the regions.** The trace is replayed once while watching three `ntdll` functions:
   - `NtAllocateVirtualMemory` for new allocations.
   - `NtMapViewOfSection` for mapped section views. Views the loader reports as ordinary module loads are ignored.
   - `NtProtectVirtualMemory` to mark regions that are made executable later.
2. **Collect the writes.** The trace is replayed a second time with a write watchpoint on every region, recording the position, offset and bytes of each write. All regions share this one replay.
3. **Rebuild and scan.** Each region's writes are applied in order to a zeroed buffer. A scan runs whenever a write is about to overwrite bytes that no scan has seen yet, and once more on the final state. An in-place decryption loop therefore produces two scans: the encrypted state and the decrypted one.
4. **Throttle.** A stride sets the minimum number of writes between scans: 1 for executable regions and 50 for data regions by default. The stride widens further so that no region is scanned more than 256 times by default.
5. **Report.** Each matching rule is reported once per region, with the trace position where it first matched. The command line tool also writes the snapshot from that first match to disk.

A third replay runs only when some syscall results could not be recovered during the first. A 72 MB trace with 68 regions takes about a second.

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
| `--no-dump` | Do not write snapshot dumps. |
| `--dump-dir <path>` | Directory for dumps, created if missing. Default: the current directory. |
| `--json-out <path>` | Also write the report as JSON. With `-` the JSON goes to stdout and the console output moves to stderr. |
| `--rebuild-index` | Replace an `.idx` file the replay engine cannot load. |
| `-v`, `--verbose` | Include debug messages. |
| `--timings` | Print time spent per stage and the number of trace replays. |
| `--batch-regions N` | Regions collected per replay. Default `256`. |
| `--no-batch` | One replay per region. Much slower; only useful for comparison. |
| `--batch-budget-mb M` | Memory cap for the write logs of one replay. When a replay goes over, its largest region is collected again on its own. Default `1024`. |
| `--sweep-discovery` | Alternative region discovery that seeks between calls instead of inspecting every call. Slower on the trace measured, but a second implementation to check results against. |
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

Output from a trace of `regsvr32` loading a Cobalt Strike beacon, shortened to one region of each kind and some of its matches:

```
[+] Collecting writes and scanning 39 region(s)...
[!] Region 0x912000 (0x2000 bytes, 13084 write(s), 96 scan(s), stride 52) [data] - no matches.
[!] Region 0xdc0000 (0x53000 bytes, 338663 write(s), 1 scan(s), stride 1323) [exec] - 3 unique rule(s) matched:
    [!] default:Windows_Trojan_CobaltStrike_f0b627fc (first seen 105a:4d3, 1 scan(s) matched)
        +0x0001a6d8 $beacon_loader_x64 (30 bytes)
    [!] default:Windows_Trojan_CobaltStrike_3dc22d14 (first seen 105a:4d3, 1 scan(s) matched)
        +0x000346b3 $a1 (29 bytes)
        +0x00034687 $a2 (15 bytes)
    [+] Dumped first-match snapshot to dump_105a_4d3_dc0000.bin
[+] Scanned 39 region(s), 2 of which matched at least one rule
```

- **Region line:** base address, size, recorded writes, YARA scans run, and the stride used. `[exec]` means the region was executable at some point; `[data]` means it never was.
- **Rule line:** `namespace:rule`, then the trace position of the first match as `sequence:steps` in hex. Open the trace in WinDbg and run `!tt 105a:4d3` to go to that moment.
- **String lines:** matched strings with their offsets from the region base.
- **Dump:** the snapshot that first matched, saved as `dump_<sequence>_<steps>_<base>.bin`.

The JSON report holds the same data for every region, matched or not. Addresses, offsets and sizes are hex strings so that 64-bit values survive any JSON parser. Each string match carries its region offset and absolute address. Each rule carries its first position both as the `!tt` string and as separate `sequence` and `steps` fields.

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
- **`Could not resolve ... for a deferred ... call, skipping it`:** the program never read back a value the kernel returned, so it is not in the trace. A few of these are normal.
- **No regions or too few:** the recording probably started after the allocations were made. Record from launch.
- **High memory use:** each recorded write costs 32 bytes, plus its payload when wider than 8 bytes. Lower `--batch-budget-mb` or `--batch-regions`, at the cost of extra replays.
- **Rules never match:** rules that depend on file structure, file size or the `pe` module do not apply to memory regions. Use string and byte pattern rules.

## Limitations

- Only x86 and x64 traces are supported. A WoW64 trace works. An ARM64 trace is rejected.
- Only memory allocated during the recording is scanned. The main image and normally loaded DLLs are out of scope.
- Executable or data classification comes from memory protection. It affects how often a region is scanned, never whether it is scanned.
- The rebuilt buffer starts zeroed, so a byte written as `0x00` cannot be told from an untouched one, and all-zero states are not scanned.
- The first allocation at an address defines the region. Frees are not tracked, so a larger allocation later made at the same base is scanned only over the original extent.
- Regions larger than 1 GiB are skipped with a warning.
- Only the first matching snapshot of each region is dumped.

## License

Apache License 2.0. See [LICENSE](LICENSE).
