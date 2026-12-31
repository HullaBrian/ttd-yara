#include "Test.hpp"

#include "../src/analysis/WriteLog.hpp"

#include <algorithm>
#include <cstring>
#include <random>
#include <utility>
#include <vector>

using namespace ttdyara::analysis;
using TTD::Replay::Position;
using test::at;

namespace {
    // A write flattened out of a log, so logs can be compared by value
    struct Flat {
        Position position;
        uint32_t offset;
        std::vector<uint8_t> bytes;

        bool operator==(Flat const&) const = default;
    };

    std::vector<Flat> flatten(WriteLog const& log) {
        std::vector<Flat> all;
        for (size_t i = 0; i < log.chunkCount(); ++i) {
            for (WriteEvent const& event : log.chunk(i)) {
                uint8_t const* bytes = log.bytes(event);
                all.push_back({ event.position, event.offset, std::vector<uint8_t>(bytes, bytes + event.length) });
            }
        }
        return all;
    }

    void append(WriteLog& log, Flat const& write) {
        log.append(write.position, write.offset, write.bytes.data(), static_cast<uint32_t>(write.bytes.size()));
    }

    WriteLog logOf(std::vector<Flat> const& writes) {
        WriteLog log;
        for (Flat const& write : writes) append(log, write);
        return log;
    }

    WriteLog mergeOf(std::vector<std::vector<Flat>> const& parts) {
        std::vector<WriteLog> logs;
        for (auto const& part : parts) logs.push_back(logOf(part));
        return WriteLog::merge(std::move(logs));
    }

    std::vector<uint8_t> pattern(size_t length, uint8_t seed) {
        std::vector<uint8_t> bytes(length);
        for (size_t i = 0; i < length; ++i) bytes[i] = static_cast<uint8_t>(seed + i * 7);
        return bytes;
    }
}

TEST(WriteLog_StartsEmpty) {
    WriteLog const log;
    CHECK(log.empty());
    CHECK_EQ(log.size(), size_t{ 0 });
    CHECK_EQ(log.chunkCount(), size_t{ 0 });
}

TEST(WriteLog_KeepsPayloadsOnBothSidesOfTheInlineLimit) {
    std::vector<Flat> writes;
    for (size_t const length : { 1, 7, 8, 9, 16, 64, 4096, 5000 }) {
        writes.push_back({ at(writes.size() + 1), static_cast<uint32_t>(length * 3), pattern(length, 11) });
    }
    CHECK(flatten(logOf(writes)) == writes);
}

TEST(WriteLog_KeepsAPayloadWiderThanAnArenaChunk) {
    std::vector<Flat> const writes = {
        { at(1), 0, pattern(100, 1) },
        { at(2), 0, pattern(3 * 1024 * 1024, 2) },
        { at(3), 0, pattern(100, 3) },
    };
    CHECK(flatten(logOf(writes)) == writes);
}

TEST(WriteLog_GrowsAcrossChunksInOrder) {
    WriteLog log;
    uint64_t committed = 0;
    size_t growths = 0;
    uint32_t constexpr Count = 100'000;
    for (uint32_t i = 0; i < Count; ++i) {
        uint64_t const grown = log.append(at(i), i, reinterpret_cast<uint8_t const*>(&i), sizeof(i));
        committed += grown;
        growths += (grown != 0);
    }

    CHECK_EQ(log.size(), size_t{ Count });
    CHECK(log.lastPosition() == at(Count - 1));
    // Reported growth covers every event, and is reported once per chunk rather than per append
    CHECK(committed >= Count * sizeof(WriteEvent));
    CHECK_EQ(growths, log.chunkCount());

    uint32_t expected = 0;
    bool inOrder = true;
    for (size_t i = 0; i < log.chunkCount(); ++i) {
        for (WriteEvent const& event : log.chunk(i)) {
            uint32_t value = 0;
            std::memcpy(&value, log.bytes(event), sizeof(value));
            inOrder = inOrder && event.offset == expected && value == expected;
            ++expected;
        }
    }
    CHECK(inOrder);
    CHECK_EQ(expected, Count);
}

TEST(WriteLog_MergeOfNothingIsEmpty) {
    CHECK(WriteLog::merge({}).empty());

    std::vector<WriteLog> blanks(3);
    WriteLog const merged = WriteLog::merge(std::move(blanks));
    CHECK(merged.empty());
    CHECK_EQ(merged.chunkCount(), size_t{ 0 });
}

TEST(WriteLog_MergePutsWholeSegmentsInOrder) {
    // One engine thread replays segments 1 and 5, the other 3 and then the earlier 2
    Flat const a{ at(1), 0, { 1 } }, b{ at(2), 0, { 2 } }, c{ at(3), 0, { 3 } }, d{ at(5), 0, { 4 } };
    WriteLog const merged = mergeOf({ { a, d }, { c, b } });

    CHECK(flatten(merged) == (std::vector<Flat>{ a, b, c, d }));
    CHECK(merged.lastPosition() == at(5));
}

TEST(WriteLog_MergeKeepsTheOrderOfWritesAtOnePosition) {
    // One instruction can write twice, and the later of the two has to stay later
    Flat const first{ at(4, 1), 0, { 1 } }, second{ at(4, 1), 0, { 2 } };
    Flat const before{ at(4, 0), 0, { 3 } }, after{ at(4, 2), 0, { 4 } };
    WriteLog const merged = mergeOf({ { before, after }, { first, second } });

    CHECK(flatten(merged) == (std::vector<Flat>{ before, first, second, after }));
}

TEST(WriteLog_MergeRebasesWidePayloads) {
    // Every part numbers its arena chunks from zero, so these collide unless merge() rebases them
    Flat const a{ at(1), 0, pattern(40, 1) }, b{ at(2), 0, pattern(5000, 2) };
    Flat const c{ at(3), 0, pattern(50, 3) }, d{ at(4), 0, pattern(6000, 4) };
    CHECK(flatten(mergeOf({ { b, d }, { a, c } })) == (std::vector<Flat>{ a, b, c, d }));
}

TEST(WriteLog_MergeMatchesAStableSort) {
    std::mt19937 random(20240611);

    for (int round = 0; round < 200; ++round) {
        std::vector<std::vector<Flat>> parts(1 + random() % 5);
        std::vector<Flat> expected;

        // Positions are never shared between parts: one position belongs to one guest thread, and
        // one segment to one engine thread
        for (size_t part = 0; part < parts.size(); ++part) {
            size_t const segments = random() % 6;
            for (size_t segment = 0; segment < segments; ++segment) {
                uint64_t step = random() % 50;
                uint64_t const sequence = random() % 20;
                for (size_t i = random() % 40; i > 0; --i) {
                    step += random() % 3;
                    parts[part].push_back({
                        at(sequence, step * 8 + part), static_cast<uint32_t>(random()),
                        pattern(1 + random() % 20, static_cast<uint8_t>(random()))
                    });
                }
            }
            expected.insert(expected.end(), parts[part].begin(), parts[part].end());
        }

        std::stable_sort(expected.begin(), expected.end(), [](Flat const& left, Flat const& right) {
            return left.position < right.position;
        });

        WriteLog const merged = mergeOf(parts);
        CHECK_EQ(merged.size(), expected.size());
        CHECK(flatten(merged) == expected);
    }
}
