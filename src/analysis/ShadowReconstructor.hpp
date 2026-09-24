#ifndef TTDYARA_ANALYSIS_SHADOWRECONSTRUCTOR_HPP
#define TTDYARA_ANALYSIS_SHADOWRECONSTRUCTOR_HPP

#include "WriteLog.hpp"

#include <cstdint>
#include <vector>

namespace ttdyara::analysis {
    // Replays a region's writes into a host-side buffer. In trace order this gives "last write
    // wins", reproducing the region's contents as of any point in the log.
    //
    // Unwritten bytes stay zero, so a byte explicitly written as 0x00 is indistinguishable from an
    // untouched one. ScanScheduler's rules lean on that.
    class ShadowReconstructor {
        public:
            // A write intersected with the region: where it lands, how many bytes survive, and
            // where those bytes start within the write itself.
            struct Clip {
                uint64_t offset = 0;
                uint64_t length = 0;
                uint64_t sourceOffset = 0;
            };

            ShadowReconstructor(uint64_t regionBase, uint64_t regionSize);

            // Clips a write to the region. Returns false when it lands entirely outside.
            bool clip(WriteEvent const& writeEvent, Clip& clipped) const;
            // Copies a write's bytes in, using the clip the caller already computed. Takes the
            // payload pointer rather than the event, because where the bytes live is the log's
            // business: inline for a short write, in its arena for a wide one.
            void apply(uint8_t const* source, Clip const& clipped);

            // True when any byte in [offset, offset + length) is currently non-zero
            bool anyNonZero(uint64_t offset, uint64_t length) const;
            // True when any byte of the whole region is currently non-zero
            bool hasNonZero() const { return this->m_nonZeroBytes > 0; }

            uint8_t const* data() const { return this->m_shadow.data(); }
            size_t size() const { return this->m_shadow.size(); }
        private:
            uint64_t m_base = 0;
            std::vector<uint8_t> m_shadow;
            // Tracked incrementally so "is this snapshot worth scanning?" stays O(1)
            uint64_t m_nonZeroBytes = 0;
    };
}

#endif
