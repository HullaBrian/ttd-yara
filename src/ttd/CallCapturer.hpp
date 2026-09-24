#ifndef TTDYARA_TTD_CALLCAPTURER_HPP
#define TTDYARA_TTD_CALLCAPTURER_HPP

#include "../core/Cancel.hpp"
#include "../core/Log.hpp"
#include "CallWatcher.hpp"

#include <cstdint>
#include <exception>
#include <functional>
#include <string>
#include <tuple>
#include <unordered_map>
#include <vector>

#include <windows.h>

#include <TTD/IReplayEngine.h>
#include <TTD/IReplayEngineStl.h>
#include <TTD/IReplayEngineRegisters.h>

namespace ttdyara::ttd {
    // Watches a set of function addresses across one replay and reports each call once it returns.
    //
    // Calls are matched to returns per thread by return address, so recursion and nested calls pair
    // correctly.
    //
    // This sees every call and return in the trace, which is a whole-trace instruction walk: there
    // is no EventMask member for call/return, so the engine cannot filter or seek and has to replay
    // everything. CallSweeper exists because of that. This remains the reference implementation and
    // the fallback when the two agree on nothing else.
    class CallCapturer : public CallWatcher {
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

            bool run(TraceSession& traceSession, CancelToken const& cancel) override;

            void setOutParamRetry(OutParamRetry* retry) override { this->m_outParamRetry = retry; }

            // Indirect jumps into a watched function (tail-call thunks)
            void operator()(TTD::GuestAddress callTargetAddress, TTD::Replay::IThreadView const* thread);
            // Direct calls into, and returns out of, a watched function
            void operator()(TTD::GuestAddress callTargetAddress, TTD::GuestAddress fallThrough, TTD::Replay::IThreadView const* thread);
        private:
            struct Breakpoint {
                Callback onReturn;
                size_t argCount = 0;
                GuestAbi abi;  // of the module this address was resolved in
            };

            struct PendingCall {
                uint64_t returnToAddress = 0;  // where the call will come back to, i.e. its identity
                FunctionCall call;
            };

            // Records a call at entry, whether it arrived by call or by indirect jump
            void beginCall(
                TTD::GuestAddress functionAddress,
                Breakpoint const& breakpoint,
                uint64_t returnToAddress,
                TTD::Replay::IThreadView const* thread
            );
            // Pairs a return with the innermost pending call that expects it, and fires its callback
            void completeCall(uint64_t returnedTo, TTD::Replay::IThreadView const* thread);

            // Cheap rejection for an address that cannot be watched, ahead of the hash lookup
            bool couldBeWatched(uint64_t address) const {
                return address >= this->m_lowestBreakpoint && address <= this->m_highestBreakpoint;
            }

            // Stashes the in-flight exception and unwinds the replay, so nothing propagates out of
            // a callback into the replay engine's own frame
            void faultReplay();

            std::unordered_map<uint64_t, Breakpoint> m_breakpoints;
            // Bounds of every watched address. The call callbacks fire on every call in the trace,
            // so rejecting the vast majority with two compares beats hashing each one. All the
            // watched exports sit in the same module, which keeps the range tight.
            uint64_t m_lowestBreakpoint = UINT64_MAX;
            uint64_t m_highestBreakpoint = 0;

            // Pending calls per thread, innermost last
            std::unordered_map<uint32_t, std::vector<PendingCall>> m_pending;
            // Calls awaiting a return, across every thread. Counted rather than derived from
            // m_pending, whose per-thread entries are emptied but never erased: once any watched
            // call has been seen, the map itself is never empty again and testing it would be dead
            // code on the hottest path in the program.
            size_t m_pendingCount = 0;

            // Out-params still waiting to become visible. Polled from the call/return callback,
            // behind a plain count check so a run with nothing outstanding pays one compare.
            OutParamRetry* m_outParamRetry = nullptr;

            // Held only for the duration of run(), so a cancelled run can unwind the replay
            TTD::Replay::ICursorView* m_cursor = nullptr;
            CancelToken const* m_cancel = nullptr;
            bool m_cancelled = false;
            // Set by a callback that threw, rethrown by run() after the replay has stopped
            std::exception_ptr m_callbackException;
            uint32_t m_stepsUntilCancelCheck = 0;
    };
}

#endif
