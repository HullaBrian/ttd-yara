#ifndef TTDYARA_TTD_OUTPARAMRETRY_HPP
#define TTDYARA_TTD_OUTPARAMRETRY_HPP

#include <cstdint>
#include <unordered_map>
#include <vector>

#include <TTD/IReplayEngine.h>
#include <TTD/IReplayEngineStl.h>

namespace ttdyara::ttd {
    // Recovers kernel-written out-params without leaving the capture replay.
    //
    // At the moment a syscall returns, the kernel's write to an out-param is not in the trace at
    // all, so a ThreadLocal read there sees whatever the caller left behind. The value only enters
    // the record when the caller reads it back, a little later on the same thread. Everything else
    // in this code base pays a separate replay to go and find that read.
    //
    // The capture replay is already running, and its callbacks already fire on that thread many
    // times a second of trace. So a request registered here is simply retried on each subsequent
    // callback for the same thread until the value shows up, which costs no replay at all. Requests
    // that never resolve fall out after a bounded number of attempts and go back to the slower
    // paths.
    class OutParamRetry {
        public:
            static constexpr uint32_t DefaultAttempts = 512;
            static constexpr size_t NoToken = static_cast<size_t>(-1);

            // Registers a slot to watch. pointerSize is the width of the value that will land
            // there, from the ABI of the call that left it outstanding. Returns a token to read the
            // result with later.
            size_t add(
                uint64_t address,
                TTD::Replay::UniqueThreadId threadId,
                uint32_t pointerSize,
                uint32_t attempts = DefaultAttempts
            );

            // The recovered value, or 0 if it never turned up
            uint64_t value(size_t token) const {
                return (token < this->m_requests.size()) ? this->m_requests[token].value : 0;
            }

            // Checked inline on the replay's hot path, so retries cost nothing when nothing is
            // outstanding
            size_t pending() const { return this->m_pending; }

            // Retries every outstanding request belonging to this thread
            void onThreadEvent(TTD::Replay::IThreadView const* thread);

            void reset();
        private:
            struct Request {
                uint64_t address = 0;
                uint64_t value = 0;
                uint32_t pointerSize = 0;
                uint32_t attemptsLeft = 0;
                bool outstanding = false;
            };

            void retire(uint32_t threadKey, size_t slot);

            std::vector<Request> m_requests;
            // Outstanding request tokens per thread, so a callback only looks at its own
            std::unordered_map<uint32_t, std::vector<size_t>> m_byThread;
            size_t m_pending = 0;
    };
}

#endif
