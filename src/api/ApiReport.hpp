#ifndef TTDYARA_API_APIREPORT_HPP
#define TTDYARA_API_APIREPORT_HPP

#include "../report/AnalysisReport.hpp"

#include <deque>
#include <mutex>
#include <string>
#include <vector>

// The opaque handle the C ABI hands out. Regions live in a deque because callers are told that the
// pointers the accessors return stay valid until the report is freed, and a deque never moves the
// elements it already holds when another region is appended mid-scan.
struct TtdYaraReport {
    struct Region {
        ttdyara::report::RegionReport report;
        // Rendered once per rule, because the C struct exposes the position as text and there is
        // nowhere else to keep the storage alive
        std::vector<std::string> firstSeenText;
        std::string allocatedText;
        std::string freedText;
    };
    struct Process {
        ttdyara::discovery::ProcessActivity activity;
        std::string firstText;
    };

    void add(ttdyara::report::RegionReport const& regionReport);

    size_t matchedRegionCount() const;
    // Rebuilt only when asked for, and cached because a host may ask more than once. Locked because
    // a finished report is documented as readable from any thread, and this is its one lazy member.
    std::string const& json() const;

    void setOtherProcesses(std::vector<ttdyara::discovery::ProcessActivity> const& activities);

    std::deque<Region> regions;
    // Filled in once the scan returns, like the timings
    std::vector<Process> otherProcesses;
    // Filled in once the scan returns, so it covers stages that finished after the last region
    ttdyara::report::PhaseTimings timings;
    private:
        mutable std::string m_json;
        mutable bool m_jsonBuilt = false;
        mutable std::mutex m_jsonMutex;
};

#endif
