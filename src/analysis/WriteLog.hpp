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

    // Every write to one region, in chronological order, so that "last write wins" holds when the
    // log is replayed into a shadow buffer.
    //
    // Chunked rather than a flat vector: a region with tens of millions of writes would otherwise
    // realloc and move hundreds of megabytes at every power of two. Not a std::deque either — the
    // MSVC block size is 16 bytes, which degenerates to one element per block for a 32-byte element.
    class WriteLog {
        public:
            // Copies length bytes of payload. offset is relative to the region base. Returns how
            // many bytes this append newly committed, which is 0 for all but the occasional one
            // that had to grow a chunk, so a caller can track a batch total without re-summing.
            uint64_t append(TTD::Replay::Position const& position, uint32_t offset, uint8_t const* bytes, uint32_t length);

            size_t size() const { return this->m_count; }
            bool empty() const { return this->m_count == 0; }

            // What this log currently costs, events plus payload arena, for budgeting
            uint64_t memoryBytes() const {
                return static_cast<uint64_t>(this->m_chunks.size()) * EventsPerChunk * sizeof(WriteEvent)
                    + static_cast<uint64_t>(this->m_arena.size()) * ArenaChunkBytes;
            }

            uint8_t const* bytes(WriteEvent const& writeEvent) const {
                if (writeEvent.length <= InlineCapacity) return writeEvent.payload.inlineBytes;

                uint64_t const arenaOffset = writeEvent.payload.arenaOffset;

                return this->m_arena[static_cast<size_t>(arenaOffset / ArenaChunkBytes)].get()
                    + static_cast<size_t>(arenaOffset % ArenaChunkBytes);
            }

            // Iterated chunk at a time so the caller's per-write loop stays a flat array walk
            size_t chunkCount() const { return this->m_chunks.size(); }
            std::span<WriteEvent const> chunk(size_t index) const {
                size_t const count = (index + 1 == this->m_chunks.size()) ? this->m_inLastChunk : EventsPerChunk;

                return std::span<WriteEvent const>(this->m_chunks[index].get(), count);
            }

            // Where the last recorded write happened. Only valid when the log is not empty.
            TTD::Replay::Position const& lastPosition() const { return this->m_lastPosition; }
        private:
            // 32K events is 1 MiB per chunk, which keeps the chunk vector short even for a region
            // with tens of millions of writes
            static constexpr size_t EventsPerChunk = 32 * 1024;
            static constexpr size_t ArenaChunkBytes = 1 << 20;

            std::vector<std::unique_ptr<WriteEvent[]>> m_chunks;
            size_t m_inLastChunk = EventsPerChunk;  // forces the first append to allocate
            size_t m_count = 0;

            // Bump-allocated storage for payloads too wide to sit inside an event. A payload is
            // never split across chunks, so the tail of a chunk may go unused.
            std::vector<std::unique_ptr<uint8_t[]>> m_arena;
            size_t m_arenaUsed = ArenaChunkBytes;

            TTD::Replay::Position m_lastPosition = TTD::Replay::Position::Invalid;
    };
}

#endif
