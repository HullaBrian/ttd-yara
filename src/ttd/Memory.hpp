#ifndef TTDYARA_TTD_MEMORY_HPP
#define TTDYARA_TTD_MEMORY_HPP

#include "TraceSession.hpp"

#include <cstdint>
#include <string>

#include <TTD/IReplayEngine.h>
#include <TTD/IReplayEngineStl.h>

namespace ttdyara::ttd {
    // Reads guest memory as of the cursor's current position. Returns false unless every requested
    // byte was recovered. A query is answered out of one contiguous recorded range and reports a
    // short answer only through Memory.Size, which is what this checks. It cannot catch the other
    // failure: GloballyAggressive has been measured answering the full size, all zeros, for memory
    // that did not exist yet at the queried position, so under that policy a 0 can mean "unknown".
    bool readMemory(
        TTD::Replay::ICursorView const* cursor,
        TTD::GuestAddress address,
        uint64_t size,
        void* destination,
        TTD::Replay::QueryMemoryPolicy policy = TTD::Replay::QueryMemoryPolicy::Default
    );

    // Same read against the thread view handed to a callback, whose queries are always ThreadLocal
    bool readMemory(TTD::Replay::IThreadView const* thread, TTD::GuestAddress address, uint64_t size, void* destination);

    // Reads one guest-width pointer (or SIZE_T, or any other pointer-sized scalar) and zero-extends
    // it into a uint64_t. pointerSize comes from the GuestAbi of the call being examined: reading a
    // 32-bit guest's out-param eight bytes wide would splice whatever follows it into the value.
    bool readPointer(TTD::Replay::IThreadView const* thread, TTD::GuestAddress address, uint32_t pointerSize, uint64_t& value);

    bool readPointer(
        TTD::Replay::ICursorView const* cursor,
        TTD::GuestAddress address,
        uint32_t pointerSize,
        uint64_t& value,
        TTD::Replay::QueryMemoryPolicy policy = TTD::Replay::QueryMemoryPolicy::Default
    );

    // Recovers bytes no memory query at 'from' can see, by replaying the given thread forward until
    // the program reads them back. Queries only reach what the engine attributes to the queried
    // position's fragment, whereas the read that consumes a value is recorded wherever it happens.
    // Bounded by a step budget, since a stack slot read far enough ahead belongs to a later variable.
    // foundAt, when given, receives the position of the read that produced the value
    bool recoverByReadback(
        TraceSession& session,
        TTD::Replay::Position const& from,
        TTD::Replay::UniqueThreadId threadId,
        TTD::GuestAddress address,
        uint64_t size,
        void* destination,
        uint64_t stepBudget,
        TTD::Replay::Position* foundAt = nullptr
    );

    // Renders "<sequence>:<steps>" in lowercase hex, matching what WinDbg's !tt takes. The SDK's
    // PositionToString is unused here: it is wide, uppercase, and spells out Invalid/Min/Max.
    std::string positionToString(TTD::Replay::Position const& position);
}

#endif
