/*
 * ttdyara - optional C++ convenience wrapper over the C ABI in <ttdyara/ttdyara.h>.
 *
 * Header-only and dependent on nothing but the C header and the standard library, so it can be
 * dropped into a host project regardless of which toolset built ttdyara.dll: everything crossing
 * the DLL boundary is still plain C. Requires C++17.
 *
 *     ttdyara::ScanOptions options;
 *     options.tracePath = "malware.run";
 *     options.rulesPath = "rules.yar";
 *     options.onLog = [](TtdYaraLogLevel, std::string_view line) { std::cout << line << '\n'; };
 *
 *     ttdyara::Report report = ttdyara::scan(options);   // throws ttdyara::Error on failure
 *     for (ttdyara::Region const& region : report.regions()) { ... }
 *
 * Copyright (c) ttd-yara contributors. Apache License 2.0.
 */

#ifndef TTDYARA_HPP
#define TTDYARA_HPP

#include "ttdyara.h"

#include <cstdint>
#include <functional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ttdyara {
    // Thrown by scan() for anything that stops a run, including cancellation
    class Error : public std::runtime_error {
        public:
            Error(TtdYaraStatus status, std::string const& message)
                : std::runtime_error(message)
                , m_status(status)
            {}

            TtdYaraStatus status() const noexcept { return this->m_status; }
            bool cancelled() const noexcept { return this->m_status == TTDYARA_ERROR_CANCELLED; }
        private:
            TtdYaraStatus m_status;
    };

    struct StringHit {
        std::string identifier;
        uint64_t offset = 0;
        uint64_t address = 0;
        uint32_t length = 0;
    };

    struct RuleHit {
        std::string ruleNamespace;
        std::string identifier;
        uint32_t scanCount = 0;
        uint64_t firstSeenSequence = 0;
        uint64_t firstSeenSteps = 0;
        std::string firstSeenText;  // "sequence:steps", the form WinDbg's !tt takes
        std::vector<StringHit> strings;
    };

    struct Region {
        uint64_t base = 0;
        uint64_t size = 0;
        uint64_t writeCount = 0;
        uint32_t scanCount = 0;
        uint32_t stride = 1;
        bool executable = false;
        std::string dumpFile;  // empty when nothing was written
        std::string allocatedText;  // "sequence:steps"
        std::string freedText;      // empty when it was never freed
        std::vector<RuleHit> rules;

        bool matched() const { return !this->rules.empty(); }
    };

    // Memory operations on another process, through one handle. See TtdYaraProcessInfo.
    struct Process {
        uint64_t handle = 0;
        uint64_t bytesWritten = 0;
        uint32_t allocations = 0;
        uint32_t mappings = 0;
        uint32_t protections = 0;
        uint32_t writes = 0;
        uint32_t releases = 0;
        uint32_t executable = 0;
        std::string firstText;

        uint32_t calls() const { return allocations + mappings + protections + writes + releases; }
    };

    // Non-owning view of a report. Handed to the per-region callback while a scan is still running
    class ReportView {
        public:
            explicit ReportView(TtdYaraReport const* handle) noexcept : m_handle(handle) {}

            TtdYaraReport const* handle() const noexcept { return this->m_handle; }
            bool valid() const noexcept { return this->m_handle != nullptr; }

            size_t regionCount() const { return ::TtdYaraReportRegionCount(this->m_handle); }
            size_t matchedRegionCount() const { return ::TtdYaraReportMatchedRegionCount(this->m_handle); }

            // Copies one region, its rules and their strings out of the report
            Region region(size_t regionIndex) const {
                TtdYaraRegionInfo regionInfo{};
                if (::TtdYaraReportGetRegion(this->m_handle, static_cast<uint32_t>(regionIndex), &regionInfo) != TTDYARA_OK) {
                    throw std::out_of_range("ttdyara: region index out of range");
                }

                Region region;
                region.base = regionInfo.base;
                region.size = regionInfo.size;
                region.writeCount = regionInfo.writeCount;
                region.scanCount = regionInfo.scanCount;
                region.stride = regionInfo.stride;
                region.executable = (regionInfo.executable != 0);
                if (regionInfo.dumpFile != nullptr) region.dumpFile = regionInfo.dumpFile;

                TtdYaraRegionLifetime lifetime{};
                if (::TtdYaraReportGetRegionLifetime(this->m_handle, static_cast<uint32_t>(regionIndex), &lifetime) == TTDYARA_OK) {
                    region.allocatedText = lifetime.allocatedText;
                    if (lifetime.freedText != nullptr) region.freedText = lifetime.freedText;
                }

                region.rules.reserve(regionInfo.ruleCount);
                for (uint32_t ruleIndex = 0; ruleIndex < regionInfo.ruleCount; ++ruleIndex) {
                    region.rules.push_back(this->rule(static_cast<uint32_t>(regionIndex), ruleIndex));
                }

                return region;
            }

            std::vector<Region> regions() const {
                std::vector<Region> regions;
                size_t const count = this->regionCount();
                regions.reserve(count);

                for (size_t regionIndex = 0; regionIndex < count; ++regionIndex) {
                    regions.push_back(this->region(regionIndex));
                }

                return regions;
            }

            // Handles to other processes, in order of first use. Empty until the scan has returned.
            std::vector<Process> otherProcesses() const {
                std::vector<Process> processes;
                uint32_t const count = ::TtdYaraReportProcessCount(this->m_handle);
                processes.reserve(count);

                for (uint32_t index = 0; index < count; ++index) {
                    TtdYaraProcessInfo info{};
                    if (::TtdYaraReportGetProcess(this->m_handle, index, &info) != TTDYARA_OK) continue;

                    processes.push_back({
                        info.handle, info.bytesWritten, info.allocations, info.mappings, info.protections,
                        info.writes, info.releases, info.executable, info.firstText
                    });
                }

                return processes;
            }

            std::string toJson() const {
                char const* json = ::TtdYaraReportToJson(this->m_handle);
                return (json != nullptr) ? std::string(json) : std::string();
            }

            // Where the run spent its time. All zero on a report that has not finished yet.
            TtdYaraTimings timings() const {
                TtdYaraTimings timings{};
                timings.structSize = sizeof(TtdYaraTimings);
                ::TtdYaraReportGetTimings(this->m_handle, &timings);

                return timings;
            }
        private:
            RuleHit rule(uint32_t regionIndex, uint32_t ruleIndex) const {
                TtdYaraRuleInfo ruleInfo{};
                if (::TtdYaraReportGetRule(this->m_handle, regionIndex, ruleIndex, &ruleInfo) != TTDYARA_OK) {
                    throw std::out_of_range("ttdyara: rule index out of range");
                }

                RuleHit rule;
                if (ruleInfo.ruleNamespace != nullptr) rule.ruleNamespace = ruleInfo.ruleNamespace;
                if (ruleInfo.identifier != nullptr) rule.identifier = ruleInfo.identifier;
                if (ruleInfo.firstSeenText != nullptr) rule.firstSeenText = ruleInfo.firstSeenText;
                rule.scanCount = ruleInfo.scanCount;
                rule.firstSeenSequence = ruleInfo.firstSeenSequence;
                rule.firstSeenSteps = ruleInfo.firstSeenSteps;

                rule.strings.reserve(ruleInfo.stringCount);
                for (uint32_t stringIndex = 0; stringIndex < ruleInfo.stringCount; ++stringIndex) {
                    TtdYaraStringInfo stringInfo{};
                    if (::TtdYaraReportGetString(this->m_handle, regionIndex, ruleIndex, stringIndex, &stringInfo) != TTDYARA_OK) {
                        throw std::out_of_range("ttdyara: string index out of range");
                    }

                    StringHit string;
                    if (stringInfo.identifier != nullptr) string.identifier = stringInfo.identifier;
                    string.offset = stringInfo.offset;
                    string.address = stringInfo.address;
                    string.length = stringInfo.length;

                    rule.strings.push_back(std::move(string));
                }

                return rule;
            }

            TtdYaraReport const* m_handle = nullptr;
    };

    // Owns a report handle and frees it. Move-only.
    class Report : public ReportView {
        public:
            Report() noexcept : ReportView(nullptr) {}
            explicit Report(TtdYaraReport* handle) noexcept : ReportView(handle), m_owned(handle) {}

            Report(Report const&) = delete;
            Report& operator=(Report const&) = delete;

            Report(Report&& other) noexcept : ReportView(other.m_owned), m_owned(other.m_owned) {
                other.release();
            }

            Report& operator=(Report&& other) noexcept {
                if (this != &other) {
                    this->reset();
                    this->m_owned = other.m_owned;
                    static_cast<ReportView&>(*this) = ReportView(other.m_owned);
                    other.release();
                }
                return *this;
            }

            ~Report() { this->reset(); }

            void reset() noexcept {
                if (this->m_owned != nullptr) ::TtdYaraReportFree(this->m_owned);
                this->release();
            }
        private:
            void release() noexcept {
                this->m_owned = nullptr;
                static_cast<ReportView&>(*this) = ReportView(nullptr);
            }

            TtdYaraReport* m_owned = nullptr;
    };

    struct ScanOptions {
        std::string tracePath;    // path to the .run file
        std::string rulesPath;    // path to a .yar file
        std::string rulesSource;  // rule text, used instead of rulesPath when set

        bool fullScan = false;
        unsigned nonExecScanInterval = 50;
        unsigned maxScansPerRegion = 256;

        bool dumpSnapshots = false;
        std::string dumpDirectory;

        bool rebuildIndex = false;

        // Regions sharing one write-collection replay. 0 = the library default (256), 1 = one
        // replay per region.
        unsigned maxRegionsPerPass = 0;
        // Ceiling on the write logs one batched pass holds at once. 0 = the library default (1 GiB).
        uint64_t writeLogBudgetBytes = 0;
        // Retained for ABI compatibility. Both values use KernelCall gap-event discovery.
        uint32_t discoveryStrategy = TTDYARA_DISCOVERY_CALL_RETURN;

        TtdYaraLogLevel logLevel = TTDYARA_LOG_INFO;
        std::function<void(TtdYaraLogLevel, std::string_view)> onLog;
        // Fires as each region completes, with the report built so far
        std::function<void(ReportView const&, size_t regionIndex)> onRegion;
        // Polled during the run; return true to stop early, which makes scan() throw
        std::function<bool()> isCancelled;

        // Overwrites fullScan, nonExecScanInterval and maxScansPerRegion from a preset
        ScanOptions& mode(TtdYaraMode mode) {
            TtdYaraScanOptions raw{};
            ::TtdYaraScanOptionsInit(&raw);
            ::TtdYaraApplyModePreset(&raw, mode);

            this->fullScan = (raw.fullScan != 0);
            this->nonExecScanInterval = raw.nonExecScanInterval;
            this->maxScansPerRegion = raw.maxScansPerRegion;

            return *this;
        }
    };

    namespace detail {
        // The std::function bundle the C callbacks carry as their userData
        struct Callbacks {
            ScanOptions const* options = nullptr;
            // A callback that throws cannot unwind through the C ABI, so the exception is
            // swallowed and the run is asked to stop instead
            bool failed = false;
        };

        inline void TTDYARA_CALL logTrampoline(TtdYaraLogLevel level, char const* message, void* userData) {
            auto* callbacks = static_cast<Callbacks*>(userData);
            try {
                callbacks->options->onLog(level, (message != nullptr) ? std::string_view(message) : std::string_view());
            } catch (...) {
                callbacks->failed = true;
            }
        }

        inline void TTDYARA_CALL regionTrampoline(TtdYaraReport const* report, uint32_t regionIndex, void* userData) {
            auto* callbacks = static_cast<Callbacks*>(userData);
            try {
                callbacks->options->onRegion(ReportView(report), regionIndex);
            } catch (...) {
                callbacks->failed = true;
            }
        }

        inline int TTDYARA_CALL cancelTrampoline(void* userData) {
            auto* callbacks = static_cast<Callbacks*>(userData);
            if (callbacks->failed) return 1;
            if (!callbacks->options->isCancelled) return 0;

            try {
                return callbacks->options->isCancelled() ? 1 : 0;
            } catch (...) {
                callbacks->failed = true;
                return 1;
            }
        }
    }

    // Runs a full analysis. Throws Error on failure, including when a callback asked to stop.
    inline Report scan(ScanOptions const& options) {
        detail::Callbacks callbacks;
        callbacks.options = &options;

        TtdYaraScanOptions raw{};
        ::TtdYaraScanOptionsInit(&raw);

        raw.tracePath = options.tracePath.c_str();
        raw.rulesPath = options.rulesPath.empty() ? nullptr : options.rulesPath.c_str();
        raw.rulesSource = options.rulesSource.empty() ? nullptr : options.rulesSource.c_str();
        raw.fullScan = options.fullScan ? 1 : 0;
        raw.nonExecScanInterval = options.nonExecScanInterval;
        raw.maxScansPerRegion = options.maxScansPerRegion;
        raw.dumpSnapshots = options.dumpSnapshots ? 1 : 0;
        raw.dumpDirectory = options.dumpDirectory.empty() ? nullptr : options.dumpDirectory.c_str();
        raw.rebuildIndex = options.rebuildIndex ? 1 : 0;
        raw.maxRegionsPerPass = options.maxRegionsPerPass;
        raw.writeLogBudgetBytes = options.writeLogBudgetBytes;
        raw.discoveryStrategy = options.discoveryStrategy;
        raw.logLevel = options.logLevel;

        if (options.onLog) {
            raw.logCallback = &detail::logTrampoline;
            raw.logUserData = &callbacks;
        }
        if (options.onRegion) {
            raw.regionCallback = &detail::regionTrampoline;
            raw.regionUserData = &callbacks;
        }
        // Always installed: it is also how a throwing log or region callback stops the run
        raw.cancelCallback = &detail::cancelTrampoline;
        raw.cancelUserData = &callbacks;

        TtdYaraReport* handle = nullptr;
        TtdYaraStatus const status = ::TtdYaraScan(&raw, &handle);
        if (status != TTDYARA_OK) {
            char const* message = ::TtdYaraGetLastError();
            throw Error(status, (message != nullptr && *message != '\0') ? message : "ttdyara: scan failed");
        }

        return Report(handle);
    }
}

#endif  /* TTDYARA_HPP */
