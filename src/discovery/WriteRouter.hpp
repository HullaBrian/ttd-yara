#ifndef TTDYARA_DISCOVERY_WRITEROUTER_HPP
#define TTDYARA_DISCOVERY_WRITEROUTER_HPP

#include "Region.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include <TTD/IReplayEngine.h>

namespace ttdyara::discovery {
    // Says which region a write belongs to when several held the same addresses in turn: the one
    // that most recently took them over, or before any had, the first that will.
    //
    // Being freed does not end a region's claim, only the next allocation there does. Memory can
    // come from calls nobody sees, such as the stack the kernel allocates for a new thread, and
    // this way every write to a known address still lands in exactly one region.
    class WriteRouter {
        public:
            // Regions must be sorted by base and outlive the router
            explicit WriteRouter(std::span<Region const> regions);

            std::span<Region const> regions() const { return this->m_regions; }

            // Calls emit(regionIndex, low, high) for each piece of [low, high) that a region owned at
            // 'position', in address order. 'hint' is the caller's, one per thread: it remembers the
            // last region hit, which nearly always owns the next write too.
            template <typename Emit>
            void route(uint64_t low, uint64_t high, TTD::Replay::Position const& position, size_t& hint, Emit&& emit) const {
                if (low >= high || this->m_regions.empty()) return;

                Claim const& last = this->m_claims[hint];
                if (low >= last.base && high <= last.end && !(position < last.from) && position < last.until) {
                    emit(hint, low, high);
                    return;
                }

                auto span = std::upper_bound(this->m_spans.begin(), this->m_spans.end(), low, [](uint64_t address, Span const& candidate) {
                    return address < candidate.end;
                });
                for (; span != this->m_spans.end() && span->base < high; ++span) {
                    uint64_t const end = (std::min)(high, span->end);
                    uint64_t start = (std::max)(low, span->base);
                    uint64_t next = 0;
                    hint = this->owner(*span, start, position, next);

                    // Pieces with one owner go out as one write
                    for (uint64_t at = next; at < end; at = next) {
                        size_t const owner = this->owner(*span, at, position, next);
                        if (owner == hint) continue;

                        emit(hint, start, at);
                        hint = owner;
                        start = at;
                    }
                    emit(hint, start, end);
                }
            }
        private:
            // Regions whose addresses overlap, directly or through each other
            struct Span {
                uint64_t base = 0;
                uint64_t end = 0;
                size_t first = 0;
                size_t last = 0;  // one past
            };
            // When a region owns every one of its bytes, whatever else the span holds
            struct Claim {
                uint64_t base = 0;
                uint64_t end = 0;
                TTD::Replay::Position from = TTD::Replay::Position::Min;
                TTD::Replay::Position until = TTD::Replay::Position::Max;
            };

            // The region owning 'address', which must lie in the span. The answer holds up to 'next'.
            size_t owner(Span const& span, uint64_t address, TTD::Replay::Position const& position, uint64_t& next) const;

            std::span<Region const> m_regions;
            std::vector<Span> m_spans;
            std::vector<Claim> m_claims;  // one per region
    };
}

#endif
