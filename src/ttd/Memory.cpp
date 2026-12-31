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

    std::string positionToString(TTD::Replay::Position const& position) {
        return std::format(
            "{:x}:{:x}",
            static_cast<uint64_t>(position.Sequence),
            static_cast<uint64_t>(position.Steps)
        );
    }
}
