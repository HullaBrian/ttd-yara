#ifndef TTDYARA_REPORT_MATCHAGGREGATOR_HPP
#define TTDYARA_REPORT_MATCHAGGREGATOR_HPP

#include "../scan/Scanner.hpp"
#include "AnalysisReport.hpp"

#include <cstddef>
#include <cstdint>
#include <vector>

#include <TTD/IReplayEngine.h>

namespace ttdyara::report {
    // Collapses every scan of one region into a single hit per unique rule, keeping where each was
    // first seen and how many scans matched it. Scans may be added in any order: scanIndex says where
    // each one belongs in the region's history, and the result is the same either way.
    class MatchAggregator {
        public:
            void add(std::vector<scan::RuleMatch> const& matches, uint64_t scanIndex, TTD::Replay::Position const& position);

            // Hands over the aggregated hits, in first-seen order, and resets the aggregator
            std::vector<RuleHit> take();
        private:
            struct Entry {
                RuleHit hit;
                uint64_t firstScan = 0;
                size_t firstRank = 0;  // place among the matches of that scan
            };

            std::vector<Entry> m_entries;
    };
}

#endif
