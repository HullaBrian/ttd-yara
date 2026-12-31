#ifndef TTDYARA_DISCOVERY_REGION_HPP
#define TTDYARA_DISCOVERY_REGION_HPP

#include <cstdint>

#include <TTD/IReplayEngine.h>

namespace ttdyara::discovery {
    enum class Classification { Data, Executable };

    // Every PAGE_EXECUTE* protection constant lives in this nibble
    inline constexpr uint32_t ExecutableProtectionMask = 0xF0;

    // Largest region the pipeline will take on. Reconstruction allocates a shadow buffer of the
    // region's full size, and a size out of a trace is not necessarily trustworthy, so a garbage
    // value costs that one region rather than the whole scan.
    inline constexpr uint64_t MaxRegionSize = 1ull << 30;  // 1 GiB

    // One allocation, from the call that made it to the one that released it. Regions may share
    // addresses, because Windows hands freed ones out again, but not at the same time.
    struct Region {
        uint64_t base = 0;
        uint64_t size = 0;
        uint32_t protection = 0;
        TTD::Replay::Position allocatedAt = TTD::Replay::Position::Min;
        TTD::Replay::Position freedAt = TTD::Replay::Position::Max;  // Max when it never was

        Classification classification() const {
            return (this->protection & ExecutableProtectionMask) ? Classification::Executable : Classification::Data;
        }
        bool isExecutable() const { return this->classification() == Classification::Executable; }
        bool freed() const { return this->freedAt != TTD::Replay::Position::Max; }
        uint64_t end() const { return this->base + this->size; }
        bool overlaps(uint64_t low, uint64_t high) const { return this->base < high && low < this->end(); }
    };
}

#endif
