#include "Memory.hpp"

#include <format>

namespace ttdyara::ttd {
    bool readMemory(
        TTD::Replay::ICursorView const* cursor,
        TTD::GuestAddress address,
        uint64_t size,
        void* destination,
        TTD::Replay::QueryMemoryPolicy policy
    ) {
        TTD::Replay::MemoryBuffer buffer = cursor->QueryMemoryBuffer(address, TTD::BufferView{ destination, size }, policy);

        return buffer.Memory.Size == size;
    }

    bool readMemory(TTD::Replay::IThreadView const* thread, TTD::GuestAddress address, uint64_t size, void* destination) {
        TTD::Replay::MemoryBuffer buffer = thread->QueryMemoryBuffer(address, TTD::BufferView{ destination, size });

        return buffer.Memory.Size == size;
    }

    bool readPointer(TTD::Replay::IThreadView const* thread, TTD::GuestAddress address, uint32_t pointerSize, uint64_t& value) {
        // Zeroed first, so a 4-byte read leaves the upper half clear and the value comes out
        // zero-extended on this little-endian host
        value = 0;

        return readMemory(thread, address, pointerSize, &value);
    }

    bool readPointer(
        TTD::Replay::ICursorView const* cursor,
        TTD::GuestAddress address,
        uint32_t pointerSize,
        uint64_t& value,
        TTD::Replay::QueryMemoryPolicy policy
    ) {
        value = 0;

        return readMemory(cursor, address, pointerSize, &value, policy);
    }

    bool recoverByReadback(
        TraceSession& session,
        TTD::Replay::Position const& from,
        TTD::Replay::UniqueThreadId threadId,
        TTD::GuestAddress address,
        uint64_t size,
        void* destination,
        uint64_t stepBudget,
        TTD::Replay::Position* foundAt
    ) {
        bool recovered = false;

        auto onRead = [&](TTD::Replay::ICursorView::MemoryWatchpointResult const&, TTD::Replay::IThreadView const* thread) -> bool {
            // The program is consuming these bytes right now, so its ThreadLocal view holds them
            recovered = readMemory(thread, address, size, destination);
            if (recovered && foundAt != nullptr) *foundAt = thread->GetPosition();

            return recovered;  // stop the replay as soon as the value is in hand
        };

        TTD::Replay::UniqueCursor cursor = session.newCursor(from);
        cursor->AddMemoryWatchpoint(TTD::Replay::MemoryWatchpointData{
            .Address = address,
            .Size = size,
            .AccessMask = TTD::Replay::DataAccessMask::Read,
            .ThreadId = threadId,  // only the thread that made the call can read its own out-param
        });
        cursor->SetMemoryWatchpointCallback(onRead);
        cursor->SetEventMask(TTD::Replay::EventMask::MemoryWatchpoint);
        // Confining the replay to the calling thread keeps the step budget from being spent elsewhere
        cursor->SetReplayFlags(TTD::Replay::ReplayFlags::ReplayOnlyCurrentThread | TTD::Replay::ReplayFlags::ReplaySegmentsSequentially);
        cursor->SetPositionOnThread(threadId, from);
        cursor->ReplayForward(TTD::Replay::Position::Max, static_cast<TTD::Replay::StepCount>(stepBudget));

        return recovered;
    }

    std::string positionToString(TTD::Replay::Position const& position) {
        return std::format(
            "{:x}:{:x}",
            static_cast<uint64_t>(position.Sequence),
            static_cast<uint64_t>(position.Steps)
        );
    }
}
