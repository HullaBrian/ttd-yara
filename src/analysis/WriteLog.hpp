#ifndef TTDYARA_ANALYSIS_WRITELOG_HPP
#define TTDYARA_ANALYSIS_WRITELOG_HPP

#include <cstdint>
#include <memory>
#include <span>
#include <type_traits>
#include <vector>

#include <TTD/IReplayEngine.h>

namespace ttdyara::analysis {
    // Payloads up to this many bytes live inside the event itself. Nearly every recorded write is a
    // single instruction's store, so the overwhelming majority never touch the arena.
    inline constexpr uint32_t InlineCapacity = 8;

    // One write the trace recorded inside a region, already clipped to it. Kept at 32 bytes and
    // trivially copyable: a region can hold tens of millions of these, and they are memcpy'd
    // wholesale when a log is sorted or moved.
    struct WriteEvent {
        TTD::Replay::Position position;  // 16
        uint32_t offset = 0;             //  4  from the region base, not a guest address
        uint32_t length = 0;             //  4
        union {
            uint8_t inlineBytes[InlineCapacity];  // length <= InlineCapacity
            uint64_t arenaOffset;                 // otherwise
        } payload{};                     //  8
    };

    static_assert(sizeof(WriteEvent) == 32, "WriteEvent is the dominant allocation in a large scan");
    static_assert(std::is_trivially_copyable_v<WriteEvent>);

    // Writes to one region, in the order they were appended. A parallel replay leaves one log per
    // engine thread; merge() turns those into the region's writes in trace order, so that "last
    // write wins" holds when the result is replayed into a shadow buffer.
    //
    // Chunked rather than a flat vector: a region with tens of millions of writes would otherwise
    // realloc and move hundreds of megabytes at every power of two. Chunks start small because a
    // batch holds one log per region per engine thread, and most of those stay nearly empty.
    class WriteLog {
        public:
            // Copies length bytes of payload. offset is relative to the region base. Returns how
            // many bytes this append newly committed, which is 0 for all but the occasional one
            // that had to grow a chunk, so a caller can track a batch total without re-summing.
            uint64_t append(TTD::Replay::Position const& position, uint32_t offset, uint8_t const* bytes, uint32_t length);

            // Every event of 'parts' sorted by position, writes at one position keeping the order
            // they were appended in. Consumes the parts.
            static WriteLog merge(std::vector<WriteLog>&& parts);

            size_t size() const { return this->m_count; }
            bool empty() const { return this->m_count == 0; }

            uint8_t const* bytes(WriteEvent const& writeEvent) const {
                if (writeEvent.length <= InlineCapacity) return writeEvent.payload.inlineBytes;

                uint64_t const arenaOffset = writeEvent.payload.arenaOffset;

                return this->m_arena[static_cast<size_t>(arenaOffset >> 32)].bytes.get() + static_cast<uint32_t>(arenaOffset);
            }

            // Iterated chunk at a time so the caller's per-write loop stays a flat array walk
            size_t chunkCount() const { return this->m_merged ? this->m_order.size() : this->m_chunks.size(); }
            std::span<WriteEvent const> chunk(size_t index) const {
                return this->m_merged ? this->m_order[index] : std::span<WriteEvent const>(this->m_chunks[index].events);
            }

            // Where the last event happened. Only valid when the log is not empty.
            TTD::Replay::Position const& lastPosition() const { return this->chunk(this->chunkCount() - 1).back().position; }
        private:
            struct EventChunk {
                std::vector<WriteEvent> events;  // never grown past its reserve
            };
            struct ArenaChunk {
                std::unique_ptr<uint8_t[]> bytes;
                uint32_t capacity = 0;
                uint32_t used = 0;
            };

            std::vector<EventChunk> m_chunks;
            size_t m_count = 0;

            // A merged log reads its chunks through these, which put them in trace order without
            // moving the events
            std::vector<std::span<WriteEvent const>> m_order;
            bool m_merged = false;

            // Bump-allocated storage for payloads too wide to sit inside an event, addressed as
            // (chunk index << 32 | offset). A payload is never split across chunks.
            std::vector<ArenaChunk> m_arena;
    };
}

#endif
