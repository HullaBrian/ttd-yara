#include "CallCapturer.hpp"

#include "SymbolResolver.hpp"

#include <utility>

namespace ttdyara::ttd {
    namespace {
        // Call and return callbacks fire millions of times on a real trace, so cancellation is
        // polled on a countdown rather than on every one of them
        constexpr uint32_t CancelPollInterval = 0x10000;

        uint32_t threadKey(TTD::Replay::IThreadView const* thread) {
            return static_cast<uint32_t>(thread->GetThreadInfo().UniqueId);
        }
    }

    void CallCapturer::addBySymbol(
        TTD::Replay::IReplayEngine* engine,
        std::wstring const& moduleName,
        std::string const& functionName,
        Callback onReturn,
        size_t argCount,
        Log const& log
    ) {
        size_t const count = engine->GetModuleLoadedEventCount();
        TTD::Replay::ModuleLoadedEvent const* moduleLoadEvents = engine->GetModuleLoadedEventList();

        TTD::Replay::UniqueCursor cursor = TTD::Replay::UniqueCursor(engine->NewCursor());
        if (!cursor) return;

        for (size_t i = 0; i < count; ++i) {
            TTD::Replay::ModuleLoadedEvent const& moduleLoadEvent = moduleLoadEvents[i];
            TTD::Replay::Module const* loadedModule = moduleLoadEvent.pModule;

            // Traces record the full path a module was loaded from, with whatever casing the
            // loader used, so match on the base name case-insensitively instead
            wchar_t const* baseName = TTD::Replay::GetModuleBaseName(loadedModule->pName, loadedModule->NameLength);
            if (_wcsicmp(baseName, moduleName.c_str()) != 0) continue;

            // The exports have to be read at a position where the module is mapped
            cursor->SetPosition(moduleLoadEvent.Position);

            GuestArch arch = GuestArch::Unknown;
            TTD::GuestAddress const functionAddress = resolveExport(cursor.get(), loadedModule->Address, functionName.c_str(), &arch, log);
            if (functionAddress == TTD::GuestAddress::Null) {
                log.warn("Could not resolve the export {}", functionName);
                continue;
            }

            // Without knowing the module's calling convention there is no honest way to read the
            // call's arguments, and guessing one would report regions built out of the wrong values
            if (arch == GuestArch::Unknown) {
                log.warn("Not watching {} in a module of an unsupported architecture", functionName);
                continue;
            }

            this->add(functionAddress, onReturn, argCount, GuestAbi(arch));
            log.info("Watching {} @ {:#x} ({})", functionName, static_cast<uint64_t>(functionAddress), archName(arch));
        }
    }

    void CallCapturer::add(TTD::GuestAddress address, Callback onReturn, size_t argCount, GuestAbi abi) {
        uint64_t const raw = static_cast<uint64_t>(address);
        this->m_breakpoints[raw] = Breakpoint{ std::move(onReturn), argCount, abi };

        if (raw < this->m_lowestBreakpoint) this->m_lowestBreakpoint = raw;
        if (raw > this->m_highestBreakpoint) this->m_highestBreakpoint = raw;
    }

    bool CallCapturer::run(TraceSession& traceSession, CancelToken const& cancel) {
        TTD::Replay::UniqueCursor ownedCursor = traceSession.newCursor();
        TTD::Replay::ICursorView* cursor = ownedCursor.get();

        this->m_pending.clear();
        this->m_pendingCount = 0;
        this->m_cursor = cursor;
        this->m_cancel = &cancel;
        this->m_cancelled = false;
        this->m_callbackException = nullptr;
        this->m_stepsUntilCancelCheck = CancelPollInterval;

        cursor->SetCallReturnCallback(*this);
        cursor->SetIndirectJumpCallback(*this);

        // TODO: Figure out how to allow multithreaded replay. Right now everything replays
        // sequentially on one thread, which is also what keeps the pending-call bookkeeping and
        // the provider callbacks free of locking.
        //
        // ReplayAllSegmentsWithoutFiltering is measurably a no-op here, kept only because it says
        // plainly what this cursor does. Segment filtering skips the parts of a trace that cannot
        // hit an event, but EventMask has no call/return member, so a cursor whose only interest is
        // SetCallReturnCallback has nothing to filter on and replays every instruction regardless.
        // Dropping the flag was measured at 3537 ms against 3473 ms with it, finding the same 68
        // regions. Making discovery cheaper needs watchpoints the engine can seek between, not a
        // different flag.
        cursor->SetReplayFlags(TTD::Replay::ReplayFlags::ReplayAllSegmentsWithoutFiltering | TTD::Replay::ReplayFlags::ReplaySegmentsSequentially);

        cursor->SetPosition(TTD::Replay::Position::Min);
        cursor->ReplayForward();

        // The callbacks outlive this object's involvement otherwise: the cursor keeps pointing at
        // *this until something else replaces them
        cursor->SetCallReturnCallback(nullptr, 0);
        cursor->SetIndirectJumpCallback(nullptr, 0);

        this->m_cursor = nullptr;
        this->m_cancel = nullptr;

        // A callback that threw stashed its exception instead of unwinding through the engine.
        // The engine has handed control back now, so it can propagate the rest of the way.
        if (this->m_callbackException != nullptr) {
            std::rethrow_exception(std::exchange(this->m_callbackException, nullptr));
        }

        return !this->m_cancelled;
    }

    void CallCapturer::faultReplay() {
        // Keep the first failure: callbacks keep firing until the engine acts on the interrupt,
        // and the original exception is the one worth reporting
        if (this->m_callbackException == nullptr) this->m_callbackException = std::current_exception();

        this->m_cancelled = true;
        if (this->m_cursor != nullptr) this->m_cursor->InterruptReplay();
    }

    void CallCapturer::beginCall(
        TTD::GuestAddress functionAddress,
        Breakpoint const& breakpoint,
        uint64_t returnToAddress,
        TTD::Replay::IThreadView const* thread
    ) {
        PendingCall pending;
        pending.returnToAddress = returnToAddress;
        pending.call.functionAddress = functionAddress;
        pending.call.threadId = thread->GetThreadInfo().UniqueId;
        pending.call.entryPosition = thread->GetPosition();
        pending.call.abi = breakpoint.abi;
        breakpoint.abi.captureArgs(pending.call.args, breakpoint.argCount, thread);

        this->m_pending[threadKey(thread)].push_back(std::move(pending));
        ++this->m_pendingCount;
    }

    void CallCapturer::completeCall(uint64_t returnedTo, TTD::Replay::IThreadView const* thread) {
        // Every ret and iretq in the trace lands here. With nothing in flight there is nothing to
        // pair, and this check is what keeps the common case off a cross-DLL virtual call for the
        // thread id plus a hash lookup.
        if (this->m_pendingCount == 0) return;

        auto pendingForThread = this->m_pending.find(threadKey(thread));
        if (pendingForThread == this->m_pending.end() || pendingForThread->second.empty()) return;

        // Innermost first: with recursion the same return address appears more than once, and the
        // most recent call is the one returning now
        std::vector<PendingCall>& pending = pendingForThread->second;
        for (size_t i = pending.size(); i-- > 0; ) {
            if (pending[i].returnToAddress != returnedTo) continue;

            FunctionCall& call = pending[i].call;
            call.returnPosition = thread->GetPosition();
            call.returnValue = thread->GetBasicReturnValue();

            auto breakpoint = this->m_breakpoints.find(static_cast<uint64_t>(call.functionAddress));
            if (breakpoint != this->m_breakpoints.end() && breakpoint->second.onReturn) {
                breakpoint->second.onReturn(call, thread);
            }

            pending.erase(pending.begin() + static_cast<ptrdiff_t>(i));
            --this->m_pendingCount;
            break;
        }
    }

    // Both callbacks are entered from a frame owned by TTDReplay.dll, so everything they do is
    // wrapped: an allocation failure in the pending-call bookkeeping or in a provider's callback
    // has to be turned into a stopped replay here rather than unwound through the engine.
    void CallCapturer::operator()(TTD::GuestAddress callTargetAddress, TTD::Replay::IThreadView const* thread) try {
        if (!this->couldBeWatched(static_cast<uint64_t>(callTargetAddress))) return;

        auto breakpoint = this->m_breakpoints.find(static_cast<uint64_t>(callTargetAddress));
        if (breakpoint == this->m_breakpoints.end()) return;

        // A jmp pushes nothing, so the stack is still as the original caller left it and the word
        // on top of it holds the address this function will return to
        uint64_t returnAddress = 0;
        if (!breakpoint->second.abi.readReturnAddress(thread, returnAddress)) return;
        if (returnAddress == 0) return;

        this->beginCall(callTargetAddress, breakpoint->second, returnAddress, thread);
    } catch (...) {
        this->faultReplay();
    }

    void CallCapturer::operator()(TTD::GuestAddress callTargetAddress, TTD::GuestAddress fallThrough, TTD::Replay::IThreadView const* thread) try {
        // The engine reports both halves through this callback and distinguishes them by the
        // fall-through address: a call has one, a ret does not
        bool const isReturn = (static_cast<uint64_t>(fallThrough) == 0);

        if (isReturn) {
            this->completeCall(static_cast<uint64_t>(callTargetAddress), thread);
        } else if (this->couldBeWatched(static_cast<uint64_t>(callTargetAddress))) {
            auto breakpoint = this->m_breakpoints.find(static_cast<uint64_t>(callTargetAddress));

            // The instruction after the call is exactly where the callee will return to
            if (breakpoint != this->m_breakpoints.end()) {
                this->beginCall(callTargetAddress, breakpoint->second, static_cast<uint64_t>(fallThrough), thread);
            }
        }

        // A syscall's out-params are not in the trace at its return, only once the caller reads
        // them back a little later on this same thread. Retrying here catches that read as it
        // happens, which is why most of them never need a replay of their own.
        if (this->m_outParamRetry != nullptr && this->m_outParamRetry->pending() != 0) {
            this->m_outParamRetry->onThreadEvent(thread);
        }

        if (--this->m_stepsUntilCancelCheck != 0) return;

        this->m_stepsUntilCancelCheck = CancelPollInterval;
        if (this->m_cancelled || this->m_cancel == nullptr || !this->m_cancel->cancelled()) return;

        this->m_cancelled = true;
        this->m_cursor->InterruptReplay();
    } catch (...) {
        this->faultReplay();
    }
}
