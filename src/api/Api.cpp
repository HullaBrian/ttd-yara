#include <ttdyara/ttdyara.h>

#include "../core/Cancel.hpp"
#include "../core/Errors.hpp"
#include "../core/Log.hpp"
#include "../core/ScanOptions.hpp"
#include "../core/ScanRunner.hpp"
#include "../core/Text.hpp"
#include "../report/Reporter.hpp"
#include "ApiReport.hpp"

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <exception>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>

#include <windows.h>

using namespace ttdyara;

namespace {
    // Cleared at the start of every entry point, so "" means the last call on this thread succeeded
    thread_local std::string t_lastError;

    TtdYaraStatus fail(TtdYaraStatus status, std::string message) {
        t_lastError = std::move(message);
        return status;
    }

    // ------------------------------------------------------------------------------------------
    // Replay engine loading
    // ------------------------------------------------------------------------------------------

    // TTDReplay.dll is not redistributable and is delay loaded, so the first scan decides where it
    // comes from. Looking beside this DLL first is what lets a host drop ttdyara.dll and the two
    // TTD runtime DLLs into one directory and have it work regardless of the host's own layout.
    std::mutex g_replayMutex;
    std::wstring g_replayDirectory;
    bool g_replayLoaded = false;

    std::wstring ownDirectory() {
        HMODULE self = nullptr;
        if (!::GetModuleHandleExW(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                reinterpret_cast<LPCWSTR>(&ownDirectory),
                &self)) {
            return {};
        }

        std::wstring path(MAX_PATH, L'\0');
        DWORD length = ::GetModuleFileNameW(self, path.data(), static_cast<DWORD>(path.size()));
        if (length == 0) return {};

        // A long path needs a bigger buffer; MAX_PATH covers everything else
        while (length == path.size()) {
            path.resize(path.size() * 2);
            length = ::GetModuleFileNameW(self, path.data(), static_cast<DWORD>(path.size()));
            if (length == 0) return {};
        }
        path.resize(length);

        size_t const separator = path.find_last_of(L"\\/");

        return (separator == std::wstring::npos) ? std::wstring() : path.substr(0, separator);
    }

    bool ensureReplayEngineLoaded(std::string& error) {
        std::lock_guard<std::mutex> const guard(g_replayMutex);
        if (g_replayLoaded) return true;

        if (::GetModuleHandleW(L"TTDReplay.dll") != nullptr) {
            g_replayLoaded = true;
            return true;
        }

        std::wstring directory = g_replayDirectory.empty() ? ownDirectory() : g_replayDirectory;
        if (!directory.empty()) {
            std::wstring const candidate = directory + L"\\TTDReplay.dll";
            // ALTERED_SEARCH_PATH so that TTDReplayCPU.dll is picked up from the same directory
            if (::LoadLibraryExW(candidate.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH) != nullptr) {
                g_replayLoaded = true;
                return true;
            }
        }

        // Fall back to the ordinary search path, which is where an installed WinDbg would be found
        if (::LoadLibraryW(L"TTDReplay.dll") != nullptr) {
            g_replayLoaded = true;
            return true;
        }

        error = "TTDReplay.dll could not be loaded. Place it and TTDReplayCPU.dll beside ttdyara.dll, "
                "or call TtdYaraSetReplayEngineDirectory() with the directory that holds them";

        return false;
    }

    // ------------------------------------------------------------------------------------------
    // Bridging the C callbacks into the library's own interfaces
    // ------------------------------------------------------------------------------------------

    // Fills the report handle as regions complete and forwards each one to the host
    class ApiReporter : public report::Reporter {
        public:
            ApiReporter(TtdYaraReport& report, TtdYaraRegionCallback callback, void* userData)
                : m_report(report)
                , m_callback(callback)
                , m_userData(userData)
            {}

            void onRegionComplete(report::RegionReport const& regionReport) override {
                this->m_report.add(regionReport);

                if (this->m_callback == nullptr) return;
                this->m_callback(&this->m_report, static_cast<uint32_t>(this->m_report.regions.size() - 1), this->m_userData);
            }
        private:
            TtdYaraReport& m_report;
            TtdYaraRegionCallback m_callback;
            void* m_userData;
    };

    Log makeLog(TtdYaraScanOptions const& options) {
        if (options.logCallback == nullptr || options.logLevel == TTDYARA_LOG_NONE) return Log();

        TtdYaraLogCallback const callback = options.logCallback;
        void* const userData = options.logUserData;

        // The C ABI takes a NUL-terminated string, and a string_view is not one
        auto sink = [callback, userData](LogLevel level, std::string_view message) {
            std::string const line(message);
            callback(static_cast<TtdYaraLogLevel>(level), line.c_str(), userData);
        };

        return Log(std::move(sink), static_cast<LogLevel>(options.logLevel));
    }

    CancelToken makeCancelToken(TtdYaraScanOptions const& options) {
        if (options.cancelCallback == nullptr) return CancelToken();

        TtdYaraCancelCallback const callback = options.cancelCallback;
        void* const userData = options.cancelUserData;

        return CancelToken([callback, userData] { return callback(userData) != 0; });
    }

    // The end of the layout as it shipped first. A caller compiled against that header sets
    // structSize to exactly this, and has to keep working now that fields are appended after it.
    constexpr size_t ScanOptionsSizeV1 = offsetof(TtdYaraScanOptions, maxRegionsPerPass);

    static_assert(ScanOptionsSizeV1 <= sizeof(TtdYaraScanOptions), "fields may only be appended to TtdYaraScanOptions");

    // A short struct is one from an older caller: the tail it never knew about reads as zero, which
    // is what every appended field documents as its default. A long one came from a caller built
    // against a newer header than this DLL, whose extra fields cannot be honored, so it is refused
    // rather than silently ignored.
    TtdYaraStatus validateSize(TtdYaraScanOptions const* options) {
        if (options == nullptr) return fail(TTDYARA_ERROR_INVALID_ARGUMENT, "The options pointer was null");

        if (options->structSize < ScanOptionsSizeV1) {
            return fail(TTDYARA_ERROR_INVALID_ARGUMENT, "structSize is smaller than the first released TtdYaraScanOptions; call TtdYaraScanOptionsInit()");
        }
        if (options->structSize > sizeof(TtdYaraScanOptions)) {
            return fail(TTDYARA_ERROR_INVALID_ARGUMENT, "structSize is larger than this build of ttdyara understands; the caller was built against a newer header");
        }

        return TTDYARA_OK;
    }

    // Widens whatever the caller passed to the current layout, zero-filling the tail it omitted
    TtdYaraScanOptions widen(TtdYaraScanOptions const& options) {
        TtdYaraScanOptions widened{};
        std::memcpy(&widened, &options, (std::min)(static_cast<size_t>(options.structSize), sizeof(TtdYaraScanOptions)));
        widened.structSize = sizeof(TtdYaraScanOptions);

        return widened;
    }

    // Runs against an already-widened copy, so a field an old caller omitted reads as its default
    TtdYaraStatus validate(TtdYaraScanOptions const* options) {
        if (options->tracePath == nullptr || *options->tracePath == '\0') {
            return fail(TTDYARA_ERROR_INVALID_ARGUMENT, "No trace path was given");
        }

        bool const haveRules = (options->rulesPath != nullptr && *options->rulesPath != '\0')
            || (options->rulesSource != nullptr && *options->rulesSource != '\0');
        if (!haveRules) return fail(TTDYARA_ERROR_INVALID_ARGUMENT, "No rules path or rule source was given");

        if (!options->fullScan && options->nonExecScanInterval == 0) {
            return fail(TTDYARA_ERROR_INVALID_ARGUMENT, "nonExecScanInterval must be at least 1");
        }

        return TTDYARA_OK;
    }

    ScanOptions toScanOptions(TtdYaraScanOptions const& options) {
        ScanOptions scanOptions;
        scanOptions.tracePath = utf8ToWide(options.tracePath);
        if (options.rulesPath != nullptr) scanOptions.rulesPath = options.rulesPath;
        if (options.rulesSource != nullptr) scanOptions.rulesSource = options.rulesSource;

        scanOptions.scan.fullScan = (options.fullScan != 0);
        scanOptions.scan.nonExecScanInterval = options.nonExecScanInterval;
        scanOptions.scan.maxScansPerRegion = options.maxScansPerRegion;

        scanOptions.maxRegionsPerPass = options.maxRegionsPerPass;
        scanOptions.writeLogBudgetBytes = options.writeLogBudgetBytes;
        scanOptions.discoveryStrategy = (options.discoveryStrategy == TTDYARA_DISCOVERY_EXECUTE_SWEEP)
            ? discovery::DiscoveryStrategy::ExecuteSweep
            : discovery::DiscoveryStrategy::CallReturn;

        scanOptions.rebuildIndex = (options.rebuildIndex != 0);
        scanOptions.dumpSnapshots = (options.dumpSnapshots != 0);
        if (options.dumpDirectory != nullptr && *options.dumpDirectory != '\0') {
            scanOptions.dumpDirectory = std::filesystem::path(utf8ToWide(options.dumpDirectory));
        }

        return scanOptions;
    }

    // Bounds-checked lookups shared by the three accessors
    TtdYaraReport::Region const* findRegion(TtdYaraReport const* report, uint32_t regionIndex) {
        if (report == nullptr || regionIndex >= report->regions.size()) return nullptr;

        return &report->regions[regionIndex];
    }

    report::RuleHit const* findRule(TtdYaraReport const* report, uint32_t regionIndex, uint32_t ruleIndex) {
        TtdYaraReport::Region const* region = findRegion(report, regionIndex);
        if (region == nullptr || ruleIndex >= region->report.rules.size()) return nullptr;

        return &region->report.rules[ruleIndex];
    }
}

// ----------------------------------------------------------------------------------------------
// Exported surface
// ----------------------------------------------------------------------------------------------

uint32_t TTDYARA_CALL TtdYaraGetVersion(void) {
    return (TTDYARA_VERSION_MAJOR << 16) | (TTDYARA_VERSION_MINOR << 8) | TTDYARA_VERSION_PATCH;
}

char const* TTDYARA_CALL TtdYaraGetLastError(void) {
    return t_lastError.c_str();
}

void TTDYARA_CALL TtdYaraScanOptionsInit(TtdYaraScanOptions* options) {
    if (options == nullptr) return;

    *options = TtdYaraScanOptions{};
    options->structSize = sizeof(TtdYaraScanOptions);
    options->logLevel = TTDYARA_LOG_INFO;

    analysis::ScanConfig const defaults = modePreset(static_cast<int>(DefaultScanMode)).value();
    options->fullScan = defaults.fullScan ? 1 : 0;
    options->nonExecScanInterval = defaults.nonExecScanInterval;
    options->maxScansPerRegion = defaults.maxScansPerRegion;
}

TtdYaraStatus TTDYARA_CALL TtdYaraApplyModePreset(TtdYaraScanOptions* options, TtdYaraMode mode) {
    t_lastError.clear();

    if (options == nullptr) return fail(TTDYARA_ERROR_INVALID_ARGUMENT, "The options pointer was null");

    std::optional<analysis::ScanConfig> const preset = modePreset(static_cast<int>(mode));
    if (!preset.has_value()) return fail(TTDYARA_ERROR_INVALID_ARGUMENT, "Unknown scan mode");

    options->fullScan = preset->fullScan ? 1 : 0;
    options->nonExecScanInterval = preset->nonExecScanInterval;
    options->maxScansPerRegion = preset->maxScansPerRegion;

    return TTDYARA_OK;
}

TtdYaraStatus TTDYARA_CALL TtdYaraSetReplayEngineDirectory(char const* directory) {
    t_lastError.clear();

    std::lock_guard<std::mutex> const guard(g_replayMutex);
    g_replayDirectory = (directory != nullptr) ? utf8ToWide(directory) : std::wstring();

    return TTDYARA_OK;
}

TtdYaraStatus TTDYARA_CALL TtdYaraScan(TtdYaraScanOptions const* options, TtdYaraReport** outReport) {
    t_lastError.clear();

    if (outReport == nullptr) return fail(TTDYARA_ERROR_INVALID_ARGUMENT, "The report pointer was null");
    *outReport = nullptr;

    TtdYaraStatus const badSize = validateSize(options);
    if (badSize != TTDYARA_OK) return badSize;

    // Everything below reads the widened copy, never the caller's struct, so no field added after
    // the caller was compiled is ever read out of their shorter allocation
    TtdYaraScanOptions const scanOptions = widen(*options);

    TtdYaraStatus const invalid = validate(&scanOptions);
    if (invalid != TTDYARA_OK) return invalid;

    std::string loadError;
    if (!ensureReplayEngineLoaded(loadError)) return fail(TTDYARA_ERROR_TRACE, std::move(loadError));

    // Both the TTD replay engine and the YARA library initialize process-wide, so runs are
    // serialized rather than allowed to interleave
    static std::mutex scanMutex;
    std::lock_guard<std::mutex> const guard(scanMutex);

    try {
        auto report = std::make_unique<TtdYaraReport>();

        ApiReporter reporter(*report, scanOptions.regionCallback, scanOptions.regionUserData);
        Log const log = makeLog(scanOptions);
        CancelToken const cancel = makeCancelToken(scanOptions);

        // The stages that finish after the last region, and the ones that ran before the first, are
        // only complete on the returned report, so the timings are taken from there
        report::AnalysisReport const analysisReport = runScan(toScanOptions(scanOptions), reporter, log, cancel);
        report->timings = analysisReport.timings;
        report->setOtherProcesses(analysisReport.otherProcesses);

        *outReport = report.release();

        return TTDYARA_OK;
    } catch (Cancelled const&) {
        return fail(TTDYARA_ERROR_CANCELLED, "The scan was cancelled");
    } catch (RulesError const& e) {
        return fail(TTDYARA_ERROR_RULES, e.what());
    } catch (TraceError const& e) {
        return fail(TTDYARA_ERROR_TRACE, e.what());
    } catch (std::exception const& e) {
        return fail(TTDYARA_ERROR_INTERNAL, e.what());
    } catch (...) {
        return fail(TTDYARA_ERROR_INTERNAL, "An unknown error stopped the scan");
    }
}

void TTDYARA_CALL TtdYaraReportFree(TtdYaraReport* report) {
    delete report;
}

uint32_t TTDYARA_CALL TtdYaraReportRegionCount(TtdYaraReport const* report) {
    return (report != nullptr) ? static_cast<uint32_t>(report->regions.size()) : 0;
}

uint32_t TTDYARA_CALL TtdYaraReportMatchedRegionCount(TtdYaraReport const* report) {
    return (report != nullptr) ? static_cast<uint32_t>(report->matchedRegionCount()) : 0;
}

TtdYaraStatus TTDYARA_CALL TtdYaraReportGetRegion(TtdYaraReport const* report, uint32_t regionIndex, TtdYaraRegionInfo* outRegion) {
    t_lastError.clear();

    if (outRegion == nullptr) return fail(TTDYARA_ERROR_INVALID_ARGUMENT, "The region pointer was null");

    TtdYaraReport::Region const* region = findRegion(report, regionIndex);
    if (region == nullptr) return fail(TTDYARA_ERROR_INVALID_ARGUMENT, "Region index out of range");

    report::RegionReport const& regionReport = region->report;

    *outRegion = TtdYaraRegionInfo{};
    outRegion->base = regionReport.base;
    outRegion->size = regionReport.size;
    outRegion->writeCount = regionReport.writeCount;
    outRegion->scanCount = regionReport.scanCount;
    outRegion->stride = regionReport.stride;
    outRegion->executable = regionReport.isExecutable() ? 1 : 0;
    outRegion->ruleCount = static_cast<uint32_t>(regionReport.rules.size());
    outRegion->dumpFile = regionReport.dumpFilePath.empty() ? nullptr : regionReport.dumpFilePath.c_str();

    return TTDYARA_OK;
}

TtdYaraStatus TTDYARA_CALL TtdYaraReportGetRule(
    TtdYaraReport const* report,
    uint32_t regionIndex,
    uint32_t ruleIndex,
    TtdYaraRuleInfo* outRule
) {
    t_lastError.clear();

    if (outRule == nullptr) return fail(TTDYARA_ERROR_INVALID_ARGUMENT, "The rule pointer was null");

    report::RuleHit const* rule = findRule(report, regionIndex, ruleIndex);
    if (rule == nullptr) return fail(TTDYARA_ERROR_INVALID_ARGUMENT, "Region or rule index out of range");

    *outRule = TtdYaraRuleInfo{};
    outRule->ruleNamespace = rule->ruleNamespace.c_str();
    outRule->identifier = rule->identifier.c_str();
    outRule->scanCount = rule->scanCount;
    outRule->stringCount = static_cast<uint32_t>(rule->firstMatchStrings.size());
    outRule->firstSeenSequence = static_cast<uint64_t>(rule->firstSeen.Sequence);
    outRule->firstSeenSteps = static_cast<uint64_t>(rule->firstSeen.Steps);
    outRule->firstSeenText = report->regions[regionIndex].firstSeenText[ruleIndex].c_str();

    return TTDYARA_OK;
}

TtdYaraStatus TTDYARA_CALL TtdYaraReportGetString(
    TtdYaraReport const* report,
    uint32_t regionIndex,
    uint32_t ruleIndex,
    uint32_t stringIndex,
    TtdYaraStringInfo* outString
) {
    t_lastError.clear();

    if (outString == nullptr) return fail(TTDYARA_ERROR_INVALID_ARGUMENT, "The string pointer was null");

    report::RuleHit const* rule = findRule(report, regionIndex, ruleIndex);
    if (rule == nullptr) return fail(TTDYARA_ERROR_INVALID_ARGUMENT, "Region or rule index out of range");
    if (stringIndex >= rule->firstMatchStrings.size()) return fail(TTDYARA_ERROR_INVALID_ARGUMENT, "String index out of range");

    report::StringHit const& string = rule->firstMatchStrings[stringIndex];

    *outString = TtdYaraStringInfo{};
    outString->identifier = string.identifier.c_str();
    outString->offset = string.offset;
    outString->address = report->regions[regionIndex].report.base + string.offset;
    outString->length = static_cast<uint32_t>(string.length);

    return TTDYARA_OK;
}

TtdYaraStatus TTDYARA_CALL TtdYaraReportGetRegionLifetime(TtdYaraReport const* report, uint32_t regionIndex, TtdYaraRegionLifetime* outLifetime) {
    t_lastError.clear();

    if (outLifetime == nullptr) return fail(TTDYARA_ERROR_INVALID_ARGUMENT, "The lifetime pointer was null");

    TtdYaraReport::Region const* region = findRegion(report, regionIndex);
    if (region == nullptr) return fail(TTDYARA_ERROR_INVALID_ARGUMENT, "Region index out of range");

    *outLifetime = TtdYaraRegionLifetime{};
    outLifetime->allocatedSequence = static_cast<uint64_t>(region->report.allocatedAt.Sequence);
    outLifetime->allocatedSteps = static_cast<uint64_t>(region->report.allocatedAt.Steps);
    outLifetime->allocatedText = region->allocatedText.c_str();
    if (region->report.freed()) {
        outLifetime->freedSequence = static_cast<uint64_t>(region->report.freedAt.Sequence);
        outLifetime->freedSteps = static_cast<uint64_t>(region->report.freedAt.Steps);
        outLifetime->freedText = region->freedText.c_str();
    }

    return TTDYARA_OK;
}

uint32_t TTDYARA_CALL TtdYaraReportProcessCount(TtdYaraReport const* report) {
    return (report != nullptr) ? static_cast<uint32_t>(report->otherProcesses.size()) : 0;
}

TtdYaraStatus TTDYARA_CALL TtdYaraReportGetProcess(TtdYaraReport const* report, uint32_t processIndex, TtdYaraProcessInfo* outProcess) {
    t_lastError.clear();

    if (outProcess == nullptr) return fail(TTDYARA_ERROR_INVALID_ARGUMENT, "The process pointer was null");
    if (report == nullptr || processIndex >= report->otherProcesses.size()) {
        return fail(TTDYARA_ERROR_INVALID_ARGUMENT, "Process index out of range");
    }

    TtdYaraReport::Process const& process = report->otherProcesses[processIndex];

    *outProcess = TtdYaraProcessInfo{};
    outProcess->handle = process.activity.handle;
    outProcess->bytesWritten = process.activity.bytesWritten;
    outProcess->allocations = process.activity.allocations;
    outProcess->mappings = process.activity.mappings;
    outProcess->protections = process.activity.protections;
    outProcess->writes = process.activity.writes;
    outProcess->releases = process.activity.releases;
    outProcess->executable = process.activity.executable;
    outProcess->firstText = process.firstText.c_str();

    return TTDYARA_OK;
}

TtdYaraStatus TTDYARA_CALL TtdYaraReportGetTimings(TtdYaraReport const* report, TtdYaraTimings* outTimings) {
    t_lastError.clear();

    if (report == nullptr) return fail(TTDYARA_ERROR_INVALID_ARGUMENT, "The report pointer was null");
    if (outTimings == nullptr) return fail(TTDYARA_ERROR_INVALID_ARGUMENT, "The timings pointer was null");

    // Same contract as TtdYaraScanOptions: a caller from before a field was appended asks for less
    // than this build holds, and gets exactly the prefix it knows about
    uint32_t const requested = outTimings->structSize;
    if (requested < offsetof(TtdYaraTimings, traceOpenMs) || requested > sizeof(TtdYaraTimings)) {
        return fail(TTDYARA_ERROR_INVALID_ARGUMENT, "structSize is not a TtdYaraTimings size this build understands");
    }

    report::PhaseTimings const& timings = report->timings;

    TtdYaraTimings filled{};
    filled.structSize = requested;
    filled.replayPasses = timings.replayPasses;
    filled.traceOpenMs = timings.traceOpenMs;
    filled.discoveryMs = timings.discoveryMs;
    filled.collectionMs = timings.collectionUs / 1000;
    filled.reconstructionMs = timings.reconstructionUs / 1000;
    filled.yaraMs = timings.yaraUs / 1000;
    filled.totalMs = timings.totalMs;

    std::memcpy(outTimings, &filled, requested);

    return TTDYARA_OK;
}

char const* TTDYARA_CALL TtdYaraReportToJson(TtdYaraReport const* report) {
    if (report == nullptr) return nullptr;

    return report->json().c_str();
}
