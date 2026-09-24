#ifndef TTDYARA_TTD_CALLWATCHER_HPP
#define TTDYARA_TTD_CALLWATCHER_HPP

#include "../core/Cancel.hpp"
#include "../core/Log.hpp"
#include "GuestAbi.hpp"
#include "OutParamRetry.hpp"
#include "TraceSession.hpp"

#include <cstdint>
#include <functional>
#include <string>

#include <TTD/IReplayEngine.h>
#include <TTD/IReplayEngineStl.h>

namespace ttdyara::ttd {
    // One observed call to a watched function, paired at its return
    struct FunctionCall {
        TTD::GuestAddress functionAddress = TTD::GuestAddress::Null;
        TTD::Replay::UniqueThreadId threadId{};
        TTD::Replay::Position entryPosition = TTD::Replay::Position::Invalid;   // the call or jmp
        TTD::Replay::Position returnPosition = TTD::Replay::Position::Invalid;  // the matching ret
        // Arguments captured at entry, in order, and normally as many as the argument count
        // passed to add(). Short of it when the stack holding the later ones was never recorded:
        // see GuestAbi::captureArgs. Check size() before indexing.
        std::vector<uint64_t> args;
        uint64_t returnValue = 0;
        // The convention the arguments above were read with, and the width of anything they point
        // at. Carried on the call because a WoW64 trace mixes both within one run.
        GuestAbi abi;
    };

    // Watches a set of function addresses across a trace and reports each call once it returns,
    // with its arguments captured at entry and its return value captured at the ret.
    //
    // Waiting for the return is what makes out-params usable: at entry a PVOID* still holds the
    // caller's stale value. The callback is handed a live IThreadView positioned at the return, so
    // a ThreadLocal query sees what the callee just wrote.
    //
    // Two implementations exist because they cost very differently: CallCapturer watches every call
    // and return in the trace, while CallSweeper seeks between executions of the watched addresses.
    class CallWatcher {
        public:
            using Callback = std::function<void(FunctionCall const&, TTD::Replay::IThreadView const*)>;

            virtual ~CallWatcher() = default;

            // Resolves an export in every load of a module the trace saw and watches each one.
            // A module loaded more than once (or at more than one base) yields more than one
            // watched address, which is why this is not just an address lookup.
            //
            // Each load is watched with the calling convention of the image it was resolved in. A
            // WoW64 process maps a 32-bit ntdll and the 64-bit one that services its syscalls under
            // the same base name, so one call to this can register both, and the two decode their
            // arguments differently.
            virtual void addBySymbol(
                TTD::Replay::IReplayEngine* engine,
                std::wstring const& moduleName,
                std::string const& functionName,
                Callback onReturn,
                size_t argCount,
                Log const& log
            ) = 0;

            // Watches one address directly, capturing argCount arguments at entry per abi
            virtual void add(TTD::GuestAddress address, Callback onReturn, size_t argCount, GuestAbi abi) = 0;

            // Runs whatever replays it needs, firing the callbacks as calls return. Returns false
            // when cancellation cut it short, and rethrows whatever a callback threw once the
            // replay engine has handed control back.
            virtual bool run(TraceSession& traceSession, CancelToken const& cancel) = 0;

            // Out-params the providers could not read at a call's return get retried on this
            // watcher's later callbacks for the same thread, which recovers them without the extra
            // replay the alternative costs. An implementation whose callbacks are too sparse for
            // that to pay off simply does not poll it.
            virtual void setOutParamRetry(OutParamRetry*) {}
    };
}

#endif
