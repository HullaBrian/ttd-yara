/*
 * ttdyara - scan Time Travel Debugging (TTD) traces with YARA rules.
 *
 * This is the public C ABI of ttdyara.dll. It is deliberately plain C: opaque handles, POD
 * structs and __cdecl callbacks, so it can be consumed from C, C++, C# (P/Invoke), Python
 * (ctypes) or anything else that can call a Windows DLL, without matching this DLL's compiler,
 * C++ standard library or CRT.
 *
 * A C++ convenience wrapper over this header, with RAII and std::string/std::vector, ships
 * alongside it as <ttdyara/ttdyara.hpp>.
 *
 * Deployment: ttdyara.dll statically contains YARA, but the TTD replay engine is not
 * redistributable and is loaded at run time from TTDReplay.dll / TTDReplayCPU.dll. The DLL looks
 * for those beside itself first, then falls back to the process search path, so dropping all
 * three files in one directory is enough. See TtdYaraSetReplayEngineDirectory() to point it
 * somewhere else.
 *
 * Threading: one scan at a time per process. Concurrent TtdYaraScan() calls are serialized
 * internally rather than run in parallel, because both the TTD replay engine and the YARA
 * library are initialized process-wide. Report handles are immutable once TtdYaraScan() returns
 * and may be read from any thread.
 *
 * Copyright (c) ttd-yara contributors. Apache License 2.0.
 */

#ifndef TTDYARA_H
#define TTDYARA_H

#include <stdint.h>

#if defined(TTDYARA_STATIC)
#  define TTDYARA_API
#elif defined(TTDYARA_EXPORTS)
#  define TTDYARA_API __declspec(dllexport)
#else
#  define TTDYARA_API __declspec(dllimport)
#endif

#define TTDYARA_CALL __cdecl

#define TTDYARA_VERSION_MAJOR 1
#define TTDYARA_VERSION_MINOR 1
#define TTDYARA_VERSION_PATCH 0

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------------------------- */
/* Status codes                                                                                  */
/* ------------------------------------------------------------------------------------------- */

typedef enum TtdYaraStatus {
    TTDYARA_OK = 0,
    TTDYARA_ERROR_INVALID_ARGUMENT = 1,  /* null pointer, bad structSize, or a missing path */
    TTDYARA_ERROR_RULES = 2,             /* the rules could not be read or compiled */
    TTDYARA_ERROR_TRACE = 3,             /* the trace could not be opened or replayed */
    TTDYARA_ERROR_CANCELLED = 4,         /* the cancel callback asked for the run to stop */
    TTDYARA_ERROR_INTERNAL = 5           /* anything else; see TtdYaraGetLastError() */
} TtdYaraStatus;

/* ------------------------------------------------------------------------------------------- */
/* Logging                                                                                       */
/* ------------------------------------------------------------------------------------------- */

typedef enum TtdYaraLogLevel {
    TTDYARA_LOG_NONE = 0,   /* only valid as a level, never passed to a log callback */
    TTDYARA_LOG_ERROR = 1,
    TTDYARA_LOG_WARN = 2,
    TTDYARA_LOG_INFO = 3,   /* progress messages; the default */
    TTDYARA_LOG_DEBUG = 4
} TtdYaraLogLevel;

/*
 * Receives one log line at a time, without a trailing newline, as UTF-8. Called on the thread
 * that called TtdYaraScan().
 */
typedef void(TTDYARA_CALL* TtdYaraLogCallback)(TtdYaraLogLevel level, char const* message, void* userData);

/* ------------------------------------------------------------------------------------------- */
/* Progress and cancellation                                                                     */
/* ------------------------------------------------------------------------------------------- */

typedef struct TtdYaraReport TtdYaraReport;

/*
 * Called as each region finishes, with the report built so far. Read the region that just
 * completed with TtdYaraReportGetRegion(report, regionIndex, ...) and the usual rule and string
 * accessors. The handle is only valid for the duration of the callback.
 */
typedef void(TTDYARA_CALL* TtdYaraRegionCallback)(TtdYaraReport const* report, uint32_t regionIndex, void* userData);

/*
 * Polled during the run. Return non-zero to stop early; TtdYaraScan() then returns
 * TTDYARA_ERROR_CANCELLED and *outReport is left unset. Called frequently, so keep it cheap.
 */
typedef int(TTDYARA_CALL* TtdYaraCancelCallback)(void* userData);

/* ------------------------------------------------------------------------------------------- */
/* Scan options                                                                                  */
/* ------------------------------------------------------------------------------------------- */

/*
 * How aggressively a region's intermediate states are scanned. These are the presets the CLI
 * exposes as -m; pass one to TtdYaraApplyModePreset().
 */
typedef enum TtdYaraMode {
    TTDYARA_MODE_TRIAGE = 0,    /* stride 200, at most 64 scans per region */
    TTDYARA_MODE_BALANCED = 1,  /* stride 50, at most 256 scans per region. The default */
    TTDYARA_MODE_THOROUGH = 2,  /* stride 10, at most 1024 scans per region */
    TTDYARA_MODE_FULL = 3       /* scan before every overwrite */
} TtdYaraMode;

typedef struct TtdYaraScanOptions {
    /*
     * Must be sizeof(TtdYaraScanOptions) as this caller sees it. Set by TtdYaraScanOptionsInit().
     * Fields are only ever appended, and a newer library accepts a struct from an older caller:
     * whatever the caller's structSize omits reads as zero, which is the documented default of
     * every field below cancelUserData. A structSize larger than the library's own is refused.
     */
    uint32_t structSize;

    /* Path to the .run trace, UTF-8. Required. */
    char const* tracePath;

    /* Path to a .yar rule file, UTF-8. Required unless rulesSource is set. */
    char const* rulesPath;
    /* Rule text to compile instead of reading a file. Takes precedence over rulesPath. */
    char const* rulesSource;

    /* Scan before every overwrite, ignoring the stride and the cap. */
    int32_t fullScan;
    /*
     * Data-region scan stride: at most one overlap-triggered scan per N writes. Lower means more
     * scans. Executable regions always use a stride of 1 before the cap is applied. Must be >= 1.
     */
    uint32_t nonExecScanInterval;
    /* Upper bound on scans per region; the stride widens to spread them evenly. 0 = unlimited. */
    uint32_t maxScansPerRegion;

    /* Write the first matching snapshot of each region to disk as a .bin file. */
    int32_t dumpSnapshots;
    /* Where those dumps go, UTF-8. Created if missing. NULL or empty = current directory. */
    char const* dumpDirectory;

    /* Delete an existing index file that cannot be loaded and build a fresh one. */
    int32_t rebuildIndex;

    /* Highest level to report. TTDYARA_LOG_NONE, or a NULL callback, silences the library. */
    TtdYaraLogCallback logCallback;
    void* logUserData;
    TtdYaraLogLevel logLevel;

    TtdYaraRegionCallback regionCallback;
    void* regionUserData;

    TtdYaraCancelCallback cancelCallback;
    void* cancelUserData;

    /* --- Appended after the first release. A caller whose structSize stops above this point gets
     * the documented default for everything below it. --- */

    /*
     * How many regions share one write-collection replay. Collecting N regions in a single pass is
     * what keeps a trace with many regions from costing N replays. 0 selects the default (256);
     * 1 restores the original one-replay-per-region behaviour.
     */
    uint32_t maxRegionsPerPass;
    /*
     * Ceiling, in bytes, on the write logs one batched pass may hold at once. When a batch goes
     * over, its largest region is dropped from the pass and re-collected on its own rather than the
     * pass failing. 0 selects the default (1 GiB).
     */
    uint64_t writeLogBudgetBytes;

    /*
     * Retained for ABI compatibility. Both defined values use KernelCall gap-event discovery,
     * which covers ordinary ntdll calls and direct syscalls.
     */
    uint32_t discoveryStrategy;
} TtdYaraScanOptions;

#define TTDYARA_DISCOVERY_CALL_RETURN   0
#define TTDYARA_DISCOVERY_EXECUTE_SWEEP 1

/* ------------------------------------------------------------------------------------------- */
/* Report views                                                                                  */
/* ------------------------------------------------------------------------------------------- */

/*
 * Every char const* below points into the report and stays valid until TtdYaraReportFree(), or
 * until the region callback returns for a report still being built.
 */

typedef struct TtdYaraRegionInfo {
    uint64_t base;
    uint64_t size;
    uint64_t writeCount;   /* writes the trace recorded inside this region */
    uint32_t scanCount;    /* reconstructed states handed to YARA */
    uint32_t stride;       /* writes required between scans, after the cap was applied */
    int32_t executable;    /* allocated executable, or later made executable */
    uint32_t ruleCount;
    char const* dumpFile;  /* NULL when nothing matched, dumping was off, or the write failed */
} TtdYaraRegionInfo;

typedef struct TtdYaraRuleInfo {
    char const* ruleNamespace;
    char const* identifier;
    uint32_t scanCount;    /* how many of this region's scans matched this rule */
    uint32_t stringCount;  /* strings as they matched at firstSeen */
    /* Where the rule first matched, as a TTD position. "sequence:steps" in lowercase hex is the
     * form WinDbg's !tt takes; firstSeenText is exactly that. */
    uint64_t firstSeenSequence;
    uint64_t firstSeenSteps;
    char const* firstSeenText;
} TtdYaraRuleInfo;

typedef struct TtdYaraStringInfo {
    char const* identifier;  /* e.g. "$header" */
    uint64_t offset;         /* from the start of the region */
    uint64_t address;        /* guest address, i.e. region base + offset */
    uint32_t length;
} TtdYaraStringInfo;

/*
 * When a region existed, as TTD positions. Regions can share a base address: memory that was freed
 * and allocated again is reported once per allocation. Since 1.1.
 */
typedef struct TtdYaraRegionLifetime {
    uint64_t allocatedSequence;
    uint64_t allocatedSteps;
    uint64_t freedSequence;     /* both 0 when it was never freed */
    uint64_t freedSteps;
    char const* allocatedText;  /* "sequence:steps", the form WinDbg's !tt takes */
    char const* freedText;      /* NULL when it was never freed */
} TtdYaraRegionLifetime;

/*
 * What the program did to another process's memory through one handle value. Only successful calls
 * count. The bytes written there are not in the trace, so they cannot be scanned. A value reused
 * after the handle was closed is counted together. Since 1.1.
 */
typedef struct TtdYaraProcessInfo {
    uint64_t handle;
    uint64_t bytesWritten;  /* as requested by the writes */
    uint32_t allocations;
    uint32_t mappings;
    uint32_t protections;
    uint32_t writes;
    uint32_t releases;      /* frees and unmaps */
    uint32_t executable;    /* allocations, mappings and protections asking for executable memory */
    char const* firstText;  /* position of the first call, as "sequence:steps" */
} TtdYaraProcessInfo;

/*
 * Where a run spent its time, in wall-clock milliseconds. Unlike the three structs above this one
 * carries its own structSize, so it can grow later: set it before calling
 * TtdYaraReportGetTimings(), which fills only as much as both sides understand.
 */
typedef struct TtdYaraTimings {
    /* Must be sizeof(TtdYaraTimings). */
    uint32_t structSize;
    /* Whole-trace replays this run performed. */
    uint32_t replayPasses;

    uint64_t traceOpenMs;      /* engine init, plus an index build when one was needed */
    uint64_t discoveryMs;      /* the replay that finds regions, plus deferred out-params */
    uint64_t collectionMs;     /* replays that collect writes */
    uint64_t reconstructionMs; /* waiting for regions to be rebuilt and scanned */
    uint64_t yaraMs;           /* inside YARA, summed over threads: can exceed reconstructionMs */
    uint64_t totalMs;
} TtdYaraTimings;

/* ------------------------------------------------------------------------------------------- */
/* API                                                                                           */
/* ------------------------------------------------------------------------------------------- */

/* Packed as (major << 16) | (minor << 8) | patch. */
TTDYARA_API uint32_t TTDYARA_CALL TtdYaraGetVersion(void);

/*
 * The last error on the calling thread, as UTF-8, or "" if the last call succeeded. Valid until
 * the next ttdyara call on this thread.
 */
TTDYARA_API char const* TTDYARA_CALL TtdYaraGetLastError(void);

/* Zeroes the struct, sets structSize, and applies the balanced defaults. Always call this. */
TTDYARA_API void TTDYARA_CALL TtdYaraScanOptionsInit(TtdYaraScanOptions* options);

/* Overwrites fullScan, nonExecScanInterval and maxScansPerRegion from a preset. */
TTDYARA_API TtdYaraStatus TTDYARA_CALL TtdYaraApplyModePreset(TtdYaraScanOptions* options, TtdYaraMode mode);

/*
 * Directory to load TTDReplay.dll from, UTF-8. Optional: by default the directory holding
 * ttdyara.dll is tried first, then the normal search path. Must be called before the first scan.
 */
TTDYARA_API TtdYaraStatus TTDYARA_CALL TtdYaraSetReplayEngineDirectory(char const* directory);

/*
 * Runs a full analysis: discover the regions the trace allocated, rebuild their contents over
 * time, and scan those states. Blocks until the run finishes. On success *outReport receives a
 * handle the caller owns and must release with TtdYaraReportFree().
 */
TTDYARA_API TtdYaraStatus TTDYARA_CALL TtdYaraScan(TtdYaraScanOptions const* options, TtdYaraReport** outReport);

TTDYARA_API void TTDYARA_CALL TtdYaraReportFree(TtdYaraReport* report);

TTDYARA_API uint32_t TTDYARA_CALL TtdYaraReportRegionCount(TtdYaraReport const* report);
TTDYARA_API uint32_t TTDYARA_CALL TtdYaraReportMatchedRegionCount(TtdYaraReport const* report);

/* All three return TTDYARA_OK, or TTDYARA_ERROR_INVALID_ARGUMENT when an index is out of range. */
TTDYARA_API TtdYaraStatus TTDYARA_CALL TtdYaraReportGetRegion(
    TtdYaraReport const* report,
    uint32_t regionIndex,
    TtdYaraRegionInfo* outRegion);

TTDYARA_API TtdYaraStatus TTDYARA_CALL TtdYaraReportGetRule(
    TtdYaraReport const* report,
    uint32_t regionIndex,
    uint32_t ruleIndex,
    TtdYaraRuleInfo* outRule);

TTDYARA_API TtdYaraStatus TTDYARA_CALL TtdYaraReportGetString(
    TtdYaraReport const* report,
    uint32_t regionIndex,
    uint32_t ruleIndex,
    uint32_t stringIndex,
    TtdYaraStringInfo* outString);

/* Same contract as the three above. Since 1.1. */
TTDYARA_API TtdYaraStatus TTDYARA_CALL TtdYaraReportGetRegionLifetime(
    TtdYaraReport const* report,
    uint32_t regionIndex,
    TtdYaraRegionLifetime* outLifetime);

/* Handles to other processes, in order of first use. Empty until the scan has returned. Since 1.1. */
TTDYARA_API uint32_t TTDYARA_CALL TtdYaraReportProcessCount(TtdYaraReport const* report);
TTDYARA_API TtdYaraStatus TTDYARA_CALL TtdYaraReportGetProcess(
    TtdYaraReport const* report,
    uint32_t processIndex,
    TtdYaraProcessInfo* outProcess);

/*
 * Where the run spent its time. Set outTimings->structSize first. Returns
 * TTDYARA_ERROR_INVALID_ARGUMENT for a NULL report or a structSize this build cannot honor.
 */
TTDYARA_API TtdYaraStatus TTDYARA_CALL TtdYaraReportGetTimings(
    TtdYaraReport const* report,
    TtdYaraTimings* outTimings);

/*
 * The whole report as a JSON document, UTF-8. Built on first use and owned by the report.
 * Returns NULL only if report is NULL.
 */
TTDYARA_API char const* TTDYARA_CALL TtdYaraReportToJson(TtdYaraReport const* report);

#ifdef __cplusplus
}  /* extern "C" */
#endif

#endif  /* TTDYARA_H */
