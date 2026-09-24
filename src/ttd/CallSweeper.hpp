#ifndef TTDYARA_TTD_CALLSWEEPER_HPP
#define TTDYARA_TTD_CALLSWEEPER_HPP

#include "../core/Cancel.hpp"
#include "../core/Log.hpp"
#include "CallWatcher.hpp"

#include <cstdint>
#include <exception>
#include <string>
#include <unordered_map>
#include <vector>

#include <windows.h>

#include <TTD/IReplayEngine.h>
#include <TTD/IReplayEngineStl.h>
#include <TTD/IReplayEngineRegisters.h>

namespace ttdyara::ttd {
    // Finds the same calls CallCapturer does, but by watching the watched addresses execute rather
    // than by inspecting every call and return in the trace.
    //
    // An execute watchpoint is a real EventMask::MemoryWatchpoint event, so the engine can use the
    // index to seek from one execution of a watched address to the next instead of walking every
    // instruction. Two sweeps are needed because a call's out-params are only meaningful at its
    // return:
    //
    //   1. Entry sweep  - watch the function entry points. At each hit the arguments are still
    //                     where the caller left them, and the top of the stack holds where the call
    //                     will return.
    //   2. Return sweep - watch the return addresses the entry sweep collected. At each hit the
    //                     callee has finished, so the callback gets a live IThreadView positioned
    //                     at the return, which is what makes a ThreadLocal out-param read work.
    //
    // The second sweep is what keeps this equivalent to CallCapturer. Pairing the calls up in a
    // post-pass instead would leave no IThreadView at the return, and every out-param would have to
    // go down the expensive deferred-recovery path.
    class CallSweeper : public CallWatcher {
        public:
            void addBySymbol(
                TTD::Replay::IReplayEngine* engine,
                std::wstring const& moduleName,
                std::string const& functionName,
                Callback onReturn,
                size_t argCount,
                Log const& log
            ) override;

            void add(TTD::GuestAddress address, Callback onReturn, size_t argCount, GuestAbi abi) override;

            // Diagnostics only; addBySymbol keeps the first log it is handed
            void setLog(Log const& log) { this->m_log = log; }

            bool run(TraceSession& traceSession, CancelToken const& cancel) override;

            // Diagnostics for deciding whether the return sweep is landing on hot addresses
            size_t entryHitCount() const { return this->m_entryHits; }
            size_t returnHitCount() const { return this->m_returnHits; }
        private:
            struct Watched {
                Callback onReturn;
                size_t argCount = 0;
                GuestAbi abi;  // of the module this address was resolved in
            };

            // A call seen by the entry sweep, waiting for the return sweep to complete it
            struct PendingCall {
                uint64_t returnToAddress = 0;
                uint64_t stackPointer = 0;  // callee-entry stack pointer, to tell recursive frames apart
                FunctionCall call;
            };

            bool sweepEntries(TraceSession& traceSession, CancelToken const& cancel);
            bool sweepReturns(TraceSession& traceSession, CancelToken const& cancel);

            std::unordered_map<uint64_t, Watched> m_watched;
            // Every call the entry sweep saw, in trace order, grouped by the thread that made it.
            // The return sweep pops from the back of the matching thread's list.
            std::unordered_map<uint32_t, std::vector<PendingCall>> m_calls;
            // Position in each thread's list that the return sweep has reached
            std::unordered_map<uint32_t, size_t> m_matched;

            std::vector<uint64_t> m_returnAddresses;  // distinct, from the entry sweep

            Log m_log;

            size_t m_entryHits = 0;
            size_t m_returnHits = 0;

            // Held only for the duration of a sweep, so a cancelled run can unwind the replay
            TTD::Replay::ICursorView* m_cursor = nullptr;
            bool m_cancelled = false;
            std::exception_ptr m_callbackException;
    };
}

#endif
