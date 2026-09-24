#include "ShadowReconstructor.hpp"

#include <algorithm>
#include <cstring>

namespace ttdyara::analysis {
    ShadowReconstructor::ShadowReconstructor(uint64_t regionBase, uint64_t regionSize)
        : m_base(regionBase)
        , m_shadow(static_cast<size_t>(regionSize), 0)
    {}

    bool ShadowReconstructor::clip(WriteEvent const& writeEvent, Clip& clipped) const {
        // The collector already clipped to the region and made the offset region-relative, so this
        // is a bounds check rather than a second intersection. It still has to hold for a
        // hand-built log, which is how this class is exercised without a trace.
        if (writeEvent.offset >= this->m_shadow.size()) return false;

        uint64_t const available = this->m_shadow.size() - writeEvent.offset;
        uint64_t const length = (std::min)(static_cast<uint64_t>(writeEvent.length), available);
        if (length == 0) return false;

        clipped.offset = writeEvent.offset;
        clipped.length = length;
        clipped.sourceOffset = 0;

        return true;
    }

    void ShadowReconstructor::apply(uint8_t const* source, Clip const& clipped) {
        uint8_t* destination = this->m_shadow.data() + clipped.offset;
        size_t const length = static_cast<size_t>(clipped.length);

        // Count in bulk rather than per byte: both counts vectorize, and the copy below becomes a
        // plain memcpy instead of a branch per byte on what is the hottest loop in the pipeline.
        int64_t const zerosBefore = std::count(destination, destination + length, uint8_t{ 0 });
        int64_t const zerosAfter = std::count(source, source + length, uint8_t{ 0 });
        int64_t const delta = zerosBefore - zerosAfter;  // bytes that just became non-zero, less those that became zero

        if (delta >= 0) this->m_nonZeroBytes += static_cast<uint64_t>(delta);
        else this->m_nonZeroBytes -= static_cast<uint64_t>(-delta);

        std::memcpy(destination, source, length);
    }

    bool ShadowReconstructor::anyNonZero(uint64_t offset, uint64_t length) const {
        if (this->m_nonZeroBytes == 0) return false;  // nothing in the region is set at all
        if (offset >= this->m_shadow.size()) return false;

        length = (std::min)(length, this->m_shadow.size() - offset);
        uint8_t const* start = this->m_shadow.data() + static_cast<size_t>(offset);

        return std::any_of(start, start + length, [](uint8_t byte) { return byte != 0; });
    }
}
