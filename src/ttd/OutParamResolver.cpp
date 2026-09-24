#include "OutParamResolver.hpp"

#include "Memory.hpp"

#include <algorithm>
#include <unordered_map>

namespace ttdyara::ttd {
    namespace {
        constexpr uint32_t CancelPollInterval = 0x4000;

        // Requests share a watchpoint when they want the same address on the same thread
        struct WatchKey {
            uint64_t address = 0;
            uint64_t threadId = 0;

            bool operator==(WatchKey const& other) const {
                return this->address == other.address && this->threadId == other.threadId;
            }
        };

        struct WatchKeyHash {
            size_t operator()(WatchKey const& key) const {
                // Addresses are the varied half; the thread id only separates a handful of callers
                return std::hash<uint64_t>{}(key.address) ^ (std::hash<uint64_t>{}(key.threadId) << 1);
            }
        };

        struct WatchState {
            std::vector<size_t> requests;  // indices into the caller's span, sorted by `from`
            size_t next = 0;               // first request still waiting for a read
            // Widest value any request here expects, which is what the watchpoint has to span.
            // Requests on one address come from one module and so agree in practice; taking the
            // maximum means a mixed group still catches every read rather than missing the wide one.
            uint32_t pointerSize = 0;
        };
    }

    std::vector<uint64_t> resolveOutParamsByReadback(
        TraceSession& session,
        std::span<OutParamRequest const> requests,
        uint64_t maxSequenceGap,
        CancelToken const& cancel
    ) {
        std::vector<uint64_t> values(requests.size(), 0);
        if (requests.empty()) return values;

        std::unordered_map<WatchKey, WatchState, WatchKeyHash> byWatch;
        TTD::Replay::Position earliest = TTD::Replay::Position::Max;

        for (size_t i = 0; i < requests.size(); ++i) {
            OutParamRequest const& request = requests[i];
            if (!request.from.IsValid() || request.address == 0) continue;

            WatchState& state = byWatch[WatchKey{ request.address, static_cast<uint64_t>(request.threadId) }];
            state.requests.push_back(i);
            if (request.pointerSize > state.pointerSize) state.pointerSize = request.pointerSize;

            if (request.from < earliest) earliest = request.from;
        }

        if (byWatch.empty()) return values;

        for (auto& [key, state] : byWatch) {
            std::sort(state.requests.begin(), state.requests.end(), [&](size_t a, size_t b) {
                return requests[a].from < requests[b].from;
            });
        }

        uint32_t readsUntilCancelCheck = CancelPollInterval;

        auto onRead = [&](TTD::Replay::ICursorView::MemoryWatchpointResult const& watchpoint, TTD::Replay::IThreadView const* thread) -> bool {
            if (--readsUntilCancelCheck == 0) {
                readsUntilCancelCheck = CancelPollInterval;
                if (cancel.cancelled()) return true;
            }

            WatchKey const key{
                static_cast<uint64_t>(watchpoint.Address),
                static_cast<uint64_t>(thread->GetThreadInfo().UniqueId)
            };

            auto entry = byWatch.find(key);
            if (entry == byWatch.end()) return false;

            WatchState& state = entry->second;
            if (state.next == state.requests.size()) return false;  // everything here is answered

            // Only a slot wanted by exactly one call can be answered from here. When a wrapper
            // reuses one stack local across many calls they all share this watchpoint, and there is
            // no reliable way from a whole-process replay to tell which read-back belongs to which
            // call: taking the wrong one hands a call its neighbour's base address, which then
            // overlaps a region already tracked and silently drops it. Those go to the per-call
            // path, which replays only the calling thread from only that call and cannot confuse
            // them.
            if (state.requests.size() != 1) return false;

            TTD::Replay::Position const position = thread->GetPosition();

            // Requests are in `from` order, so the earliest one still waiting is the one this read
            // could belong to.
            while (state.next < state.requests.size()) {
                size_t const index = state.requests[state.next];
                OutParamRequest const& request = requests[index];
                if (position < request.from) break;  // this read is still before that call returned

                // The same stack slot is reused by every call through a wrapper, so several calls
                // share one watchpoint. A read that lands at or after the *next* call on this slot
                // returned is that call's read-back, not this one's - taking it would hand this
                // call the next one's base address. Leaving the request at 0 sends it down the
                // per-call path, which replays only the calling thread and cannot make that
                // mistake.
                bool const beforeNextCall = (state.next + 1 == state.requests.size())
                    || (position < requests[state.requests[state.next + 1]].from);

                uint64_t const gap = static_cast<uint64_t>(position.Sequence) - static_cast<uint64_t>(request.from.Sequence);

                if (beforeNextCall && gap <= maxSequenceGap) {
                    uint64_t value = 0;
                    // The program is consuming these bytes right now, so its ThreadLocal view holds them
                    if (readPointer(thread, TTD::GuestAddress{ request.address }, request.pointerSize, value)) {
                        values[index] = value;
                    }
                }

                ++state.next;
            }

            return false;
        };

        TTD::Replay::UniqueCursor cursor = session.newCursor(earliest);

        for (auto const& [key, state] : byWatch) {
            cursor->AddMemoryWatchpoint(TTD::Replay::MemoryWatchpointData{
                .Address = TTD::GuestAddress{ key.address },
                .Size = state.pointerSize,
                .AccessMask = TTD::Replay::DataAccessMask::Read,
                .ThreadId = TTD::Replay::UniqueThreadId{ static_cast<uint32_t>(key.threadId) },
            });
        }

        cursor->SetMemoryWatchpointCallback(onRead);
        cursor->SetEventMask(TTD::Replay::EventMask::MemoryWatchpoint);
        cursor->SetReplayFlags(TTD::Replay::ReplayFlags::ReplaySegmentsSequentially);
        cursor->SetPosition(earliest);
        cursor->ReplayForward();

        cursor->SetMemoryWatchpointCallback(nullptr, 0);

        return values;
    }
}
