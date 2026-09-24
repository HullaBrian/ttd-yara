#include "MatchAggregator.hpp"

#include <algorithm>
#include <utility>

namespace ttdyara::report {
    void MatchAggregator::add(std::vector<scan::RuleMatch> const& matches, TTD::Replay::Position const& position) {
        for (scan::RuleMatch const& match : matches) {
            auto existing = std::find_if(this->m_hits.begin(), this->m_hits.end(), [&match](RuleHit const& hit) {
                return hit.identifier == match.identifier && hit.ruleNamespace == match.ruleNamespace;
            });

            if (existing != this->m_hits.end()) {
                ++existing->scanCount;  // same rule, later snapshot: only the count changes
                continue;
            }

            RuleHit hit;
            hit.ruleNamespace = match.ruleNamespace;
            hit.identifier = match.identifier;
            hit.firstSeen = position;
            hit.scanCount = 1;

            for (scan::StringMatch const& string : match.strings) {
                hit.firstMatchStrings.push_back(StringHit{ string.identifier, string.offset, string.length });
            }

            this->m_hits.push_back(std::move(hit));
        }
    }

    std::vector<RuleHit> MatchAggregator::take() {
        std::vector<RuleHit> hits = std::move(this->m_hits);
        this->m_hits.clear();

        return hits;
    }
}
