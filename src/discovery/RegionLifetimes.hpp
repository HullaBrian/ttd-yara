#ifndef TTDYARA_DISCOVERY_REGIONLIFETIMES_HPP
#define TTDYARA_DISCOVERY_REGIONLIFETIMES_HPP

#include "Region.hpp"

#include <cstdint>
#include <vector>

#include <TTD/IReplayEngine.h>

namespace ttdyara::discovery {
    // One successful call that changed the address space
    struct AddressEvent {
        enum class Kind { Allocate, Protect, Release };

        Kind kind = Kind::Allocate;
        // When it took effect: the return of an allocation, whose memory nobody can use sooner, but
        // the call of a release, whose memory another thread may be given before it returns
        TTD::Replay::Position at;
        uint64_t base = 0;
        // 0 for a release of everything the allocation at 'base' covers
        uint64_t size = 0;
        uint32_t protection = 0;  // unused by a release
    };

    // Turns the calls into regions, sorted by base and then by age. An allocation overlapping one
    // that is still live is part of it (a commit inside a reservation) and merges with it; one
    // reusing released addresses is a region of its own. Events may come in any order.
    //
    // Releasing part of a region leaves it whole, since the rest of it lives on.
    std::vector<Region> buildRegions(std::vector<AddressEvent> events);
}

#endif
