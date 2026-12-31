#include "Test.hpp"

#include "../src/analysis/ScanScheduler.hpp"

#include <algorithm>
#include <random>
#include <vector>

using namespace ttdyara;
using namespace ttdyara::analysis;
using TTD::Replay::Position;
using test::at;

namespace {
    constexpr uint64_t Base = 0x10000;

    struct Scan {
        std::vector<uint8_t> data;
        Position position;
    };

    struct Outcome {
        ScanStats stats;
        std::vector<Scan> scans;
    };

    ScanConfig const EveryState{ .fullScan = true };

    void write(WriteLog& log, uint64_t sequence, uint32_t offset, std::vector<uint8_t> const& bytes) {
        log.append(at(sequence), offset, bytes.data(), static_cast<uint32_t>(bytes.size()));
    }

    Outcome run(WriteLog const& log, uint64_t size, bool executable, ScanConfig const& config, CancelToken cancel = {}) {
        Outcome outcome;
        ScanScheduler scheduler(config, std::move(cancel));
        outcome.stats = scheduler.run(log, Base, size, executable, [&](uint8_t const* data, size_t length, Position const& position) {
            outcome.scans.push_back({ std::vector<uint8_t>(data, data + length), position });
        });
        return outcome;
    }
}

TEST(DirtyBytes_MatchesABytePerByteModel) {
    constexpr uint64_t Size = 1000;  // not a multiple of the word size
    std::mt19937 random(7);
    DirtyBytes dirty(Size);
    std::vector<bool> model(Size, false);

    for (int i = 0; i < 20'000; ++i) {
        uint64_t const low = random() % Size;
        uint64_t const high = low + random() % ((std::min<uint64_t>)(Size - low, 200) + 1);
        switch (random() % 8) {
            case 0:
                dirty.clear();
                std::fill(model.begin(), model.end(), false);
                break;
            case 1: case 2:
                dirty.add(low, high);
                std::fill(model.begin() + low, model.begin() + high, true);
                break;
            default:
                CHECK_EQ(dirty.overlaps(low, high), std::find(model.begin() + low, model.begin() + high, true) != model.begin() + high);
        }
    }
}

TEST(Stride_FollowsClassificationAndCap) {
    ScanConfig const config{ .fullScan = false, .nonExecScanInterval = 50, .maxScansPerRegion = 256 };
    CHECK_EQ(ScanScheduler::computeStride(100, true, config), 1u);
    CHECK_EQ(ScanScheduler::computeStride(100, false, config), 50u);
    CHECK_EQ(ScanScheduler::computeStride(256, true, config), 1u);
    CHECK_EQ(ScanScheduler::computeStride(257, true, config), 2u);  // rounded up, or the cap is missed
    CHECK_EQ(ScanScheduler::computeStride(256'000, false, config), 1000u);
    CHECK_EQ(ScanScheduler::computeStride(0, false, config), 50u);

    ScanConfig const uncapped{ .fullScan = false, .nonExecScanInterval = 0, .maxScansPerRegion = 0 };
    CHECK_EQ(ScanScheduler::computeStride(1'000'000, false, uncapped), 1u);
    CHECK_EQ(ScanScheduler::computeStride(1'000'000, false, EveryState), 1u);
}

TEST(Schedule_NothingWrittenMeansNothingScanned) {
    CHECK_EQ(run(WriteLog(), 16, true, EveryState).scans.size(), size_t{ 0 });

    WriteLog zeros;
    write(zeros, 1, 0, { 0, 0, 0, 0 });
    CHECK_EQ(run(zeros, 16, true, EveryState).scans.size(), size_t{ 0 });
}

TEST(Schedule_FillingARegionScansTheFinalStateOnce) {
    WriteLog log;
    for (uint8_t i = 0; i < 8; ++i) write(log, 10 + i, i, { static_cast<uint8_t>(i + 1) });

    Outcome const outcome = run(log, 8, true, EveryState);
    CHECK_EQ(outcome.stats.scanCount, 1u);
    CHECK_EQ(outcome.scans.size(), size_t{ 1 });
    CHECK(outcome.scans[0].data == (std::vector<uint8_t>{ 1, 2, 3, 4, 5, 6, 7, 8 }));
    CHECK(outcome.scans[0].position == at(17));
}

TEST(Schedule_InPlaceDecryptionScansBothStates) {
    WriteLog log;
    write(log, 1, 0, { 0xAA, 0xBB, 0xCC, 0xDD });
    for (uint32_t i = 0; i < 4; ++i) write(log, 2 + i, i, { static_cast<uint8_t>('a' + i) });

    Outcome const outcome = run(log, 4, true, EveryState);
    CHECK_EQ(outcome.scans.size(), size_t{ 2 });
    CHECK(outcome.scans[0].data == (std::vector<uint8_t>{ 0xAA, 0xBB, 0xCC, 0xDD }));
    CHECK(outcome.scans[0].position == at(2));  // the write about to destroy it
    CHECK(outcome.scans[1].data == (std::vector<uint8_t>{ 'a', 'b', 'c', 'd' }));
    CHECK(outcome.scans[1].position == at(5));
}

TEST(Schedule_AWipedPayloadIsStillScanned) {
    WriteLog log;
    write(log, 1, 0, { 1, 2, 3, 4 });
    write(log, 2, 0, { 0, 0, 0, 0 });

    Outcome const outcome = run(log, 4, true, EveryState);
    CHECK_EQ(outcome.scans.size(), size_t{ 1 });  // and the all-zero end state is not
    CHECK(outcome.scans[0].data == (std::vector<uint8_t>{ 1, 2, 3, 4 }));
}

TEST(Schedule_OverwritingZeroesDoesNotScan) {
    WriteLog log;
    write(log, 1, 0, { 0, 0 });
    write(log, 2, 0, { 5, 6 });
    CHECK_EQ(run(log, 4, true, EveryState).scans.size(), size_t{ 1 });
}

TEST(Schedule_StrideHoldsBackScansOfDataRegions) {
    WriteLog log;
    for (uint32_t i = 0; i < 100; ++i) write(log, i + 1, 0, { static_cast<uint8_t>(i + 1) });
    ScanConfig const config{ .fullScan = false, .nonExecScanInterval = 10, .maxScansPerRegion = 0 };

    CHECK_EQ(run(log, 4, true, config).stats.scanCount, 100u);
    // Every tenth write, except that the last state is always scanned
    Outcome const data = run(log, 4, false, config);
    CHECK_EQ(data.stats.stride, 10u);
    CHECK_EQ(data.stats.scanCount, 10u);
    CHECK_EQ(data.scans.back().data[0], uint8_t{ 100 });
}

TEST(Schedule_CapBoundsTheNumberOfScans) {
    WriteLog log;
    for (uint32_t i = 0; i < 1000; ++i) write(log, i + 1, 0, { static_cast<uint8_t>(i % 200 + 1) });
    ScanConfig const config{ .fullScan = false, .nonExecScanInterval = 1, .maxScansPerRegion = 8 };
    CHECK(run(log, 4, true, config).stats.scanCount <= 8u);
}

TEST(Schedule_ClipsWritesToTheRegion) {
    WriteLog log;
    write(log, 1, 2, { 1, 2, 3, 4 });  // the last two bytes fall outside
    write(log, 2, 9, { 9 });           // all of it does

    Outcome const outcome = run(log, 4, true, EveryState);
    CHECK_EQ(outcome.scans.size(), size_t{ 1 });
    CHECK(outcome.scans[0].data == (std::vector<uint8_t>{ 0, 0, 1, 2 }));
}

TEST(Schedule_StopsWhenCancelled) {
    WriteLog log;
    for (uint32_t i = 0; i < 200'000; ++i) write(log, i + 1, 0, { 1 });
    ScanConfig const config{ .fullScan = false, .nonExecScanInterval = 1'000'000, .maxScansPerRegion = 0 };

    Outcome const outcome = run(log, 4, false, config, CancelToken([] { return true; }));
    CHECK(outcome.stats.cancelled);
    CHECK_EQ(outcome.scans.size(), size_t{ 0 });
}
