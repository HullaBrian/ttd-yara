#include "MatchAggregator.hpp"

#include <algorithm>
#include <tuple>
#include <utility>

namespace ttdyara::report {
    void MatchAggregator::add(std::vector<scan::RuleMatch> const& matches, uint64_t scanIndex, TTD::Replay::Position const& position) {
        for (size_t rank = 0; rank < matches.size(); ++rank) {
            scan::RuleMatch const& match = matches[rank];
            auto existing = std::find_if(this->m_entries.begin(), this->m_entries.end(), [&match](Entry const& entry) {
                return entry.hit.identifier == match.identifier && entry.hit.ruleNamespace == match.ruleNamespace;
            });

            if (existing == this->m_entries.end()) {
                Entry entry;
                entry.hit.ruleNamespace = match.ruleNamespace;
                entry.hit.identifier = match.identifier;
                existing = this->m_entries.insert(this->m_entries.end(), std::move(entry));
            } else if (scanIndex > existing->firstScan) {
                ++existing->hit.scanCount;  // same rule, later snapshot: only the count changes
                continue;
            }

            existing->firstScan = scanIndex;
            existing->firstRank = rank;
            existing->hit.firstSeen = position;
            ++existing->hit.scanCount;

            existing->hit.firstMatchStrings.clear();
            for (scan::StringMatch const& string : match.strings) {
                existing->hit.firstMatchStrings.push_back(StringHit{ string.identifier, string.offset, string.length });
            }
        }
    }

    std::vector<RuleHit> MatchAggregator::take() {
        std::sort(this->m_entries.begin(), this->m_entries.end(), [](Entry const& left, Entry const& right) {
            return std::tie(left.firstScan, left.firstRank) < std::tie(right.firstScan, right.firstRank);
        });

        std::vector<RuleHit> hits;
        hits.reserve(this->m_entries.size());
        for (Entry& entry : this->m_entries) hits.push_back(std::move(entry.hit));
        this->m_entries.clear();

        return hits;
    }
}
