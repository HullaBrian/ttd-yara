#include "WriteLog.hpp"

#include <algorithm>
#include <cstring>
#include <iterator>
#include <utility>

namespace ttdyara::analysis {
    namespace {
        constexpr size_t FirstChunkEvents = 64;          // 2 KiB
        constexpr size_t MaxChunkEvents = 32 * 1024;     // 1 MiB
        constexpr uint32_t FirstArenaBytes = 4 * 1024;
        constexpr uint32_t MaxArenaBytes = 1024 * 1024;

        bool earlier(WriteEvent const& left, WriteEvent const& right) { return left.position < right.position; }
    }

    uint64_t WriteLog::append(TTD::Replay::Position const& position, uint32_t offset, uint8_t const* bytes, uint32_t length) {
        uint64_t committed = 0;

        if (this->m_chunks.empty() || this->m_chunks.back().events.size() == this->m_chunks.back().events.capacity()) {
            size_t const events = this->m_chunks.empty()
                ? FirstChunkEvents
                : (std::min)(this->m_chunks.back().events.capacity() * 4, MaxChunkEvents);
            EventChunk chunk;
            chunk.events.reserve(events);
            this->m_chunks.push_back(std::move(chunk));
            committed += events * sizeof(WriteEvent);
        }

        WriteEvent writeEvent;
        writeEvent.position = position;
        writeEvent.offset = offset;
        writeEvent.length = length;

        if (length <= InlineCapacity) {
            std::memcpy(writeEvent.payload.inlineBytes, bytes, length);
        } else {
            // Never split a payload across chunks. A short tail is simply left unused.
            if (this->m_arena.empty() || this->m_arena.back().capacity - this->m_arena.back().used < length) {
                uint32_t const grown = this->m_arena.empty()
                    ? FirstArenaBytes
                    : (std::min)(this->m_arena.back().capacity * 4, MaxArenaBytes);
                uint32_t const capacity = (std::max)(grown, length);
                this->m_arena.push_back(ArenaChunk{ std::make_unique_for_overwrite<uint8_t[]>(capacity), capacity, 0 });
                committed += capacity;
            }

            ArenaChunk& arena = this->m_arena.back();
            std::memcpy(arena.bytes.get() + arena.used, bytes, length);
            writeEvent.payload.arenaOffset = (static_cast<uint64_t>(this->m_arena.size() - 1) << 32) | arena.used;
            arena.used += length;
        }

        this->m_chunks.back().events.push_back(writeEvent);
        ++this->m_count;

        return committed;
    }

    WriteLog WriteLog::merge(std::vector<WriteLog>&& parts) {
        // Consecutive events of one part in ascending order, as pieces of the chunks holding them
        struct Run {
            size_t appended = 0;  // place in append order
            std::vector<std::span<WriteEvent const>> pieces;
            TTD::Replay::Position const& first() const { return this->pieces.front().front().position; }
            TTD::Replay::Position const& last() const { return this->pieces.back().back().position; }
        };

        WriteLog merged;
        merged.m_merged = true;

        // An engine thread replays whole segments, so what it logged is a few long runs. Finding
        // them and putting them in order leaves tens of millions of events where they are.
        std::vector<Run> runs;
        for (WriteLog& part : parts) {
            uint64_t const arenaBase = static_cast<uint64_t>(merged.m_arena.size()) << 32;
            WriteEvent const* previous = nullptr;

            for (EventChunk& chunk : part.m_chunks) {
                std::vector<WriteEvent>& events = chunk.events;
                size_t pieceStart = 0;

                for (size_t i = 0; i < events.size(); ++i) {
                    if (events[i].length > InlineCapacity) events[i].payload.arenaOffset += arenaBase;

                    if (previous == nullptr || earlier(events[i], *previous)) {
                        if (i > pieceStart) runs.back().pieces.emplace_back(events.data() + pieceStart, i - pieceStart);
                        pieceStart = i;
                        runs.push_back(Run{ runs.size(), {} });
                    }
                    previous = &events[i];
                }

                if (events.size() > pieceStart) runs.back().pieces.emplace_back(events.data() + pieceStart, events.size() - pieceStart);
            }

            // Moving a chunk keeps its storage, so the pieces stay valid
            std::move(part.m_chunks.begin(), part.m_chunks.end(), std::back_inserter(merged.m_chunks));
            std::move(part.m_arena.begin(), part.m_arena.end(), std::back_inserter(merged.m_arena));
            merged.m_count += part.m_count;
            part = WriteLog();
        }

        std::stable_sort(runs.begin(), runs.end(), [](Run const& left, Run const& right) { return left.first() < right.first(); });

        for (size_t begin = 0; begin < runs.size();) {
            // Segments of different guest threads can overlap in position. Only the runs that do
            // are copied out and sorted event by event.
            TTD::Replay::Position last = runs[begin].last();
            size_t end = begin + 1;
            for (; end < runs.size() && runs[end].first() <= last; ++end) last = (std::max)(last, runs[end].last());

            if (end - begin == 1) {
                merged.m_order.insert(merged.m_order.end(), runs[begin].pieces.begin(), runs[begin].pieces.end());
            } else {
                // Back in append order, which is what the stable sort keeps for equal positions
                std::sort(runs.begin() + begin, runs.begin() + end, [](Run const& left, Run const& right) { return left.appended < right.appended; });

                std::vector<WriteEvent> events;
                for (size_t run = begin; run < end; ++run) {
                    for (std::span<WriteEvent const> const piece : runs[run].pieces) events.insert(events.end(), piece.begin(), piece.end());
                }
                std::stable_sort(events.begin(), events.end(), earlier);

                merged.m_chunks.push_back(EventChunk{ std::move(events) });
                merged.m_order.emplace_back(merged.m_chunks.back().events);
            }

            begin = end;
        }

        return merged;
    }
}
