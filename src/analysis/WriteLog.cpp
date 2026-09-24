#include "WriteLog.hpp"

#include <cstring>

namespace ttdyara::analysis {
    uint64_t WriteLog::append(TTD::Replay::Position const& position, uint32_t offset, uint8_t const* bytes, uint32_t length) {
        uint64_t committed = 0;

        if (this->m_inLastChunk == EventsPerChunk) {
            this->m_chunks.push_back(std::make_unique<WriteEvent[]>(EventsPerChunk));
            this->m_inLastChunk = 0;
            committed += EventsPerChunk * sizeof(WriteEvent);
        }

        WriteEvent& writeEvent = this->m_chunks.back()[this->m_inLastChunk];
        writeEvent.position = position;
        writeEvent.offset = offset;
        writeEvent.length = length;

        if (length <= InlineCapacity) {
            std::memcpy(writeEvent.payload.inlineBytes, bytes, length);
        } else {
            // Never split a payload across chunks: bytes() resolves an arena offset by dividing, so
            // a run has to sit entirely inside one chunk. A short tail is simply left unused.
            if (this->m_arena.empty() || (ArenaChunkBytes - this->m_arenaUsed) < length) {
                this->m_arena.push_back(std::make_unique<uint8_t[]>(ArenaChunkBytes));
                this->m_arenaUsed = 0;
                committed += ArenaChunkBytes;
            }

            uint8_t* destination = this->m_arena.back().get() + this->m_arenaUsed;
            std::memcpy(destination, bytes, length);

            writeEvent.payload.arenaOffset = static_cast<uint64_t>(this->m_arena.size() - 1) * ArenaChunkBytes + this->m_arenaUsed;
            this->m_arenaUsed += length;
        }

        ++this->m_inLastChunk;
        ++this->m_count;
        this->m_lastPosition = position;

        return committed;
    }
}
