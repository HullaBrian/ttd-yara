#ifndef TTDYARA_TTD_OUTPARAMRESOLVER_HPP
#define TTDYARA_TTD_OUTPARAMRESOLVER_HPP

#include "../core/Cancel.hpp"
#include "TraceSession.hpp"

#include <cstdint>
#include <span>
#include <vector>

#include <TTD/IReplayEngine.h>

namespace ttdyara::ttd {
    // One kernel-written out-param to recover: the pointerSize bytes at `address`, as the thread
    // that made the call sees them once it reads them back after `from`.
    struct OutParamRequest {
        uint64_t address = 0;
        TTD::Replay::Position from = TTD::Replay::Position::Invalid;
        TTD::Replay::UniqueThreadId threadId{};
        // Width of the value, from the ABI of the call that produced it. A 32-bit guest's out-param
        // read eight bytes wide would carry whatever follows it in the value.
        uint32_t pointerSize = sizeof(uint64_t);
    };

    // Recovers a whole set of out-params in a single replay.
    //
    // This is recoverByReadback's trick applied to every deferred call at once. Doing them one at a
    // time costs a seek plus a bounded forward replay each, which is the same one-replay-per-item
    // shape that batching the write collection removed.
    //
    // Watching for *reads* is what makes this work. Watching for writes does not: TTD never records
    // the kernel's write to an out-param, which is the whole reason these calls were deferred, so a
    // write pass sees only the guest's own stale stores to a stack slot it later reused.
    //
    // maxSequenceGap plays the part of recoverByReadback's step budget: a read far enough past the
    // call belongs to whatever reused that slot, not to this call. Measured gaps on a real trace
    // ran to 10, so the bound is set well above that but nowhere near "anywhere later".
    //
    // Measured gaps ran to 10, so this is well clear of the honest cases while still rejecting a
    // read from whatever reused the slot much later.
    inline constexpr uint64_t DefaultReadbackSequenceGap = 64;

    // Returns one value per request, in order, with 0 meaning "not recovered" — which is what the
    // callers already treat as a failed out-param.
    std::vector<uint64_t> resolveOutParamsByReadback(
        TraceSession& session,
        std::span<OutParamRequest const> requests,
        uint64_t maxSequenceGap,
        CancelToken const& cancel
    );
}

#endif
