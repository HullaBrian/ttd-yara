#ifndef TTDYARA_REPORT_MATCHAGGREGATOR_HPP
#define TTDYARA_REPORT_MATCHAGGREGATOR_HPP

#include "../scan/Scanner.hpp"
#include "AnalysisReport.hpp"

#include <vector>

#include <TTD/IReplayEngine.h>

namespace ttdyara::report {
    // Collapses every scan of one region into a single hit per unique rule, keeping where each was
    // first seen and how many scans matched it.
    class MatchAggregator {
        public:
            void add(std::vector<scan::RuleMatch> const& matches, TTD::Replay::Position const& position);

            bool hasMatches() const { return !this->m_hits.empty(); }
            // Hands over the aggregated hits, in first-seen order, and resets the aggregator
            std::vector<RuleHit> take();
        private:
            std::vector<RuleHit> m_hits;
    };
}

#endif
