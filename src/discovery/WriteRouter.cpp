#include "WriteRouter.hpp"

namespace ttdyara::discovery {
    WriteRouter::WriteRouter(std::span<Region const> regions)
        : m_regions(regions)
    {
        this->m_claims.reserve(regions.size());

        for (size_t i = 0; i < regions.size(); ++i) {
            Region const& region = regions[i];
            this->m_claims.push_back({ region.base, region.end() });

            if (this->m_spans.empty() || this->m_spans.back().end <= region.base) {
                this->m_spans.push_back({ region.base, region.end(), i, i + 1 });
                continue;
            }

            Span& span = this->m_spans.back();
            span.end = (std::max)(span.end, region.end());
            span.last = i + 1;

            for (size_t other = span.first; other < i; ++other) {
                if (!region.overlaps(regions[other].base, regions[other].end())) continue;

                bool const laterIsThis = !(region.allocatedAt < regions[other].allocatedAt);
                Claim& earlier = this->m_claims[laterIsThis ? other : i];
                Claim& later = this->m_claims[laterIsThis ? i : other];
                TTD::Replay::Position const handover = regions[laterIsThis ? i : other].allocatedAt;

                earlier.until = (std::min)(earlier.until, handover);
                later.from = handover;
            }
        }
    }

    size_t WriteRouter::owner(Span const& span, uint64_t address, TTD::Replay::Position const& position, uint64_t& next) const {
        size_t newest = SIZE_MAX;  // of those already allocated
        size_t oldest = SIZE_MAX;  // of them all
        next = span.end;

        for (size_t i = span.first; i < span.last; ++i) {
            Region const& region = this->m_regions[i];
            if (region.base > address) {
                next = (std::min)(next, region.base);  // sorted, so the rest start later still
                break;
            }
            if (region.end() <= address) continue;
            next = (std::min)(next, region.end());

            if (oldest == SIZE_MAX || region.allocatedAt < this->m_regions[oldest].allocatedAt) oldest = i;
            if (position < region.allocatedAt) continue;
            if (newest == SIZE_MAX || !(region.allocatedAt < this->m_regions[newest].allocatedAt)) newest = i;
        }

        return (newest != SIZE_MAX) ? newest : oldest;
    }
}
