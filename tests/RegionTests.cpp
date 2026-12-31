#include "Test.hpp"

#include "../src/discovery/RegionLifetimes.hpp"
#include "../src/discovery/WriteRouter.hpp"

#include <map>
#include <random>
#include <vector>

using namespace ttdyara::discovery;
using TTD::Replay::Position;
using test::at;

namespace {
    constexpr uint32_t ReadWrite = 0x04;
    constexpr uint32_t ExecuteRead = 0x20;

    AddressEvent allocate(uint64_t when, uint64_t base, uint64_t size, uint32_t protection = ReadWrite) {
        return { AddressEvent::Kind::Allocate, at(when), base, size, protection };
    }
    AddressEvent protect(uint64_t when, uint64_t base, uint64_t size, uint32_t protection) {
        return { AddressEvent::Kind::Protect, at(when), base, size, protection };
    }
    AddressEvent release(uint64_t when, uint64_t base, uint64_t size = 0) {
        return { AddressEvent::Kind::Release, at(when), base, size };
    }

    struct Piece {
        size_t region;
        uint64_t low;
        uint64_t high;
        bool operator==(Piece const&) const = default;
    };

    std::vector<Piece> route(WriteRouter const& router, uint64_t low, uint64_t high, Position const& position, size_t& hint) {
        std::vector<Piece> pieces;
        router.route(low, high, position, hint, [&](size_t region, uint64_t from, uint64_t to) { pieces.push_back({ region, from, to }); });
        return pieces;
    }
}

TEST(Regions_ACommitJoinsItsReservation) {
    auto const regions = buildRegions({ allocate(1, 0x10000, 0x10000), allocate(2, 0x12000, 0x1000, ExecuteRead) });
    CHECK_EQ(regions.size(), size_t{ 1 });
    CHECK_EQ(regions[0].base, uint64_t{ 0x10000 });
    CHECK_EQ(regions[0].size, uint64_t{ 0x10000 });
    CHECK(regions[0].isExecutable());
    CHECK(regions[0].allocatedAt == at(1));
    CHECK(!regions[0].freed());
}

TEST(Regions_ReusedAddressesAreSeparateRegions) {
    auto const regions = buildRegions({
        allocate(1, 0x10000, 0x4000), release(2, 0x10000),
        allocate(3, 0x10000, 0x8000), release(4, 0x10000, 0x8000),
        allocate(5, 0x10000, 0x1000),
    });
    CHECK_EQ(regions.size(), size_t{ 3 });
    CHECK_EQ(regions[0].size, uint64_t{ 0x4000 });
    CHECK(regions[0].freedAt == at(2));
    CHECK_EQ(regions[1].size, uint64_t{ 0x8000 });
    CHECK(regions[1].allocatedAt == at(3));
    CHECK(regions[1].freedAt == at(4));
    CHECK(!regions[2].freed());
}

TEST(Regions_NeighboursStayApart) {
    CHECK_EQ(buildRegions({ allocate(1, 0x10000, 0x1000), allocate(2, 0x11000, 0x1000) }).size(), size_t{ 2 });
}

TEST(Regions_OneAllocationCanJoinSeveral) {
    // Two commits whose reservation was made before the recording, then one spanning both
    auto const regions = buildRegions({ allocate(1, 0x10000, 0x1000), allocate(2, 0x13000, 0x1000), allocate(3, 0x10000, 0x4000) });
    CHECK_EQ(regions.size(), size_t{ 1 });
    CHECK_EQ(regions[0].size, uint64_t{ 0x4000 });
    CHECK(regions[0].allocatedAt == at(1));
}

TEST(Regions_APartialReleaseEndsNothing) {
    auto const regions = buildRegions({ allocate(1, 0x10000, 0x4000), release(2, 0x11000, 0x1000), allocate(3, 0x11000, 0x1000) });
    CHECK_EQ(regions.size(), size_t{ 1 });
    CHECK(!regions[0].freed());
}

TEST(Regions_AnUnmapMayPointInsideTheView) {
    auto const regions = buildRegions({ allocate(1, 0x10000, 0x4000), release(2, 0x12345) });
    CHECK_EQ(regions.size(), size_t{ 1 });
    CHECK(regions[0].freedAt == at(2));
}

TEST(Regions_AReleaseOfUnknownMemoryIsIgnored) {
    CHECK(buildRegions({ release(1, 0x10000), release(2, 0x20000, 0x1000) }).empty());
}

TEST(Regions_ProtectionOnlyReachesTheLiveRegion) {
    auto const regions = buildRegions({
        allocate(1, 0x10000, 0x1000), release(2, 0x10000),
        allocate(3, 0x10000, 0x1000), protect(4, 0x10000, 0x1000, ExecuteRead), protect(5, 0x10000, 0x1000, ReadWrite), release(6, 0x10000),
        allocate(7, 0x10000, 0x1000),
    });
    CHECK_EQ(regions.size(), size_t{ 3 });
    CHECK(!regions[0].isExecutable());
    CHECK(regions[1].isExecutable());  // and taking it away again does not undo that
    CHECK(!regions[2].isExecutable());
}

TEST(Regions_EventsMayArriveOutOfOrder) {
    auto const regions = buildRegions({ allocate(3, 0x10000, 0x2000), release(2, 0x10000), allocate(1, 0x10000, 0x1000) });
    CHECK_EQ(regions.size(), size_t{ 2 });
    CHECK(regions[0].freedAt == at(2));
}

TEST(Router_FollowsReuse) {
    auto const regions = buildRegions({ allocate(10, 0x10000, 0x1000), release(20, 0x10000), allocate(30, 0x10000, 0x1000) });
    WriteRouter const router(regions);
    size_t hint = 0;

    CHECK(route(router, 0x10000, 0x10008, at(5), hint) == (std::vector<Piece>{ { 0, 0x10000, 0x10008 } }));   // before either
    CHECK(route(router, 0x10000, 0x10008, at(15), hint) == (std::vector<Piece>{ { 0, 0x10000, 0x10008 } }));
    CHECK(route(router, 0x10000, 0x10008, at(25), hint) == (std::vector<Piece>{ { 0, 0x10000, 0x10008 } }));  // freed, not reused
    CHECK(route(router, 0x10000, 0x10008, at(30), hint) == (std::vector<Piece>{ { 1, 0x10000, 0x10008 } }));
    CHECK(route(router, 0x10000, 0x10008, at(15), hint) == (std::vector<Piece>{ { 0, 0x10000, 0x10008 } }));  // back in time
    CHECK(route(router, 0x20000, 0x20008, at(15), hint).empty());
}

TEST(Router_SplitsAWriteAcrossNeighbours) {
    auto const regions = buildRegions({ allocate(1, 0x10000, 0x1000), allocate(2, 0x11000, 0x1000) });
    WriteRouter const router(regions);
    size_t hint = 0;
    CHECK(route(router, 0x10ff8, 0x11008, at(5), hint) == (std::vector<Piece>{ { 0, 0x10ff8, 0x11000 }, { 1, 0x11000, 0x11008 } }));
    CHECK(route(router, 0xfff8, 0x10008, at(5), hint) == (std::vector<Piece>{ { 0, 0x10000, 0x10008 } }));
}

TEST(Router_MatchesABytePerByteModel) {
    std::mt19937 random(99);

    for (int round = 0; round < 200; ++round) {
        std::vector<AddressEvent> events;
        for (uint64_t when = 1; when < 40; ++when) {
            uint64_t const base = 16 * (random() % 12);
            if (random() % 2) events.push_back(allocate(when * 10, base, 16 * (1 + random() % 4)));
            else events.push_back(release(when * 10, base));
        }
        std::vector<Region> const regions = buildRegions(events);
        WriteRouter const router(regions);
        size_t hint = 0;

        for (int i = 0; i < 200; ++i) {
            uint64_t const low = random() % 280;
            uint64_t const high = low + 1 + random() % 40;
            Position const position = at(random() % 420);

            std::map<uint64_t, size_t> expected;
            for (uint64_t address = low; address < high; ++address) {
                size_t newest = SIZE_MAX, oldest = SIZE_MAX;
                for (size_t r = 0; r < regions.size(); ++r) {
                    if (!regions[r].overlaps(address, address + 1)) continue;
                    if (oldest == SIZE_MAX || regions[r].allocatedAt < regions[oldest].allocatedAt) oldest = r;
                    if (regions[r].allocatedAt <= position && (newest == SIZE_MAX || regions[newest].allocatedAt < regions[r].allocatedAt)) newest = r;
                }
                if (oldest != SIZE_MAX) expected[address] = (newest != SIZE_MAX) ? newest : oldest;
            }

            std::map<uint64_t, size_t> actual;
            size_t bytes = 0;
            for (Piece const& piece : route(router, low, high, position, hint)) {
                for (uint64_t address = piece.low; address < piece.high; ++address, ++bytes) actual[address] = piece.region;
            }
            CHECK(actual == expected);
            CHECK_EQ(bytes, expected.size());  // no byte twice
        }
    }
}
