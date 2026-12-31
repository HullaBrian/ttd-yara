#include "RegionLifetimes.hpp"

#include <algorithm>
#include <iterator>
#include <map>
#include <tuple>
#include <utility>

namespace ttdyara::discovery {
    namespace {
        using LiveRegions = std::map<uint64_t, Region>;  // by base; these never overlap

        // The first live region reaching past 'low', so walking on from it visits the overlapping ones
        LiveRegions::iterator firstReaching(LiveRegions& live, uint64_t low) {
            auto it = live.upper_bound(low);
            if (it != live.begin() && std::prev(it)->second.end() > low) --it;
            return it;
        }

        void allocate(LiveRegions& live, AddressEvent const& event) {
            Region region{ event.base, event.size, event.protection, event.at };

            for (auto it = firstReaching(live, event.base); it != live.end() && it->second.base < event.base + event.size;) {
                Region const& part = it->second;
                uint64_t const end = (std::max)(region.end(), part.end());
                region.base = (std::min)(region.base, part.base);
                region.size = end - region.base;
                region.protection |= part.protection;
                region.allocatedAt = (std::min)(region.allocatedAt, part.allocatedAt);
                it = live.erase(it);
            }

            live.emplace(region.base, region);
        }

        void release(LiveRegions& live, std::vector<Region>& released, AddressEvent const& event) {
            uint64_t const end = event.base + (std::max<uint64_t>)(event.size, 1);

            for (auto it = firstReaching(live, event.base); it != live.end() && it->second.base < end;) {
                Region& region = it->second;
                bool const whole = event.size == 0 || (event.base <= region.base && region.end() <= end);
                if (!whole) {
                    ++it;
                    continue;
                }

                region.freedAt = event.at;
                released.push_back(region);
                it = live.erase(it);
            }
        }
    }

    std::vector<Region> buildRegions(std::vector<AddressEvent> events) {
        std::stable_sort(events.begin(), events.end(), [](AddressEvent const& left, AddressEvent const& right) {
            return left.at < right.at;
        });

        LiveRegions live;
        std::vector<Region> regions;

        for (AddressEvent const& event : events) {
            switch (event.kind) {
                case AddressEvent::Kind::Allocate:
                    if (event.size != 0) allocate(live, event);
                    break;
                case AddressEvent::Kind::Release:
                    release(live, regions, event);
                    break;
                case AddressEvent::Kind::Protect:
                    if ((event.protection & ExecutableProtectionMask) == 0) break;  // never takes it away
                    for (auto it = firstReaching(live, event.base); it != live.end() && it->second.base < event.base + event.size; ++it) {
                        it->second.protection |= event.protection;
                    }
                    break;
            }
        }

        for (auto const& [base, region] : live) regions.push_back(region);
        std::sort(regions.begin(), regions.end(), [](Region const& left, Region const& right) {
            return std::tie(left.base, left.allocatedAt) < std::tie(right.base, right.allocatedAt);
        });

        return regions;
    }
}
