#ifndef TTDYARA_REPORT_ANALYSISREPORT_HPP
#define TTDYARA_REPORT_ANALYSISREPORT_HPP

#include "../discovery/ProcessActivity.hpp"
#include "../discovery/Region.hpp"

#include <cstdint>
#include <string>
#include <vector>

#include <TTD/IReplayEngine.h>

namespace ttdyara::report {
    struct StringHit {
        std::string identifier;
        uint64_t offset = 0;
        size_t length = 0;
    };

    // One rule, however many snapshots of a region it matched in
    struct RuleHit {
        std::string ruleNamespace;
        std::string identifier;
        TTD::Replay::Position firstSeen = TTD::Replay::Position::Invalid;
        unsigned scanCount = 0;                    // how many scans of this region matched the rule
        std::vector<StringHit> firstMatchStrings;  // the strings as they matched at firstSeen
    };

    struct RegionReport {
        uint64_t base = 0;
        uint64_t size = 0;
        TTD::Replay::Position allocatedAt = TTD::Replay::Position::Min;
        TTD::Replay::Position freedAt = TTD::Replay::Position::Max;  // Max when it never was
        uint64_t writeCount = 0;
        unsigned scanCount = 0;
        unsigned stride = 1;
        discovery::Classification classification = discovery::Classification::Data;
        std::vector<RuleHit> rules;
        std::string dumpFilePath;  // empty when nothing matched or the dump failed

        bool matched() const { return !this->rules.empty(); }
        bool freed() const { return this->freedAt != TTD::Replay::Position::Max; }
        bool isExecutable() const { return this->classification == discovery::Classification::Executable; }
    };

    // Where a run spent its time, in wall-clock time. Measured at stage boundaries only.
    // replayPasses is the headline number: the count of whole-trace replays the run performed.
    //
    // Stages timed once are in milliseconds. The ones summed over many short intervals (every
    // region, every YARA scan) are in microseconds, because a scan usually takes less than a
    // millisecond and a sum of truncated milliseconds would count almost none of them. The C ABI
    // converts them to milliseconds at the boundary.
    struct PhaseTimings {
        uint64_t traceOpenMs = 0;      // engine init, plus an index build when one was needed
        uint64_t discoveryMs = 0;      // the replay that finds regions, plus deferred out-params
        uint64_t collectionUs = 0;     // replays that collect writes
        uint64_t reconstructionUs = 0; // time spent waiting for regions to be rebuilt and scanned
        uint64_t yaraUs = 0;           // time inside YARA summed over threads, so it can exceed the above
        uint64_t totalMs = 0;
        uint32_t replayPasses = 0;
    };

    struct AnalysisReport {
        std::vector<RegionReport> regions;
        std::vector<discovery::ProcessActivity> otherProcesses;
        PhaseTimings timings;

        size_t matchedRegionCount() const {
            size_t matched = 0;
            for (RegionReport const& region : this->regions) {
                if (region.matched()) ++matched;
            }

            return matched;
        }
    };
}

#endif
