#include "CallSweeper.hpp"

#include "SymbolResolver.hpp"

#include "../core/Stopwatch.hpp"

#include <algorithm>
#include <utility>

namespace ttdyara::ttd {
    namespace {
        // Watchpoint hits on a hot return address can still be frequent, so cancellation is polled
        // on a countdown rather than on every one
        constexpr uint32_t CancelPollInterval = 0x1000;

        uint32_t threadKey(TTD::Replay::IThreadView const* thread) {
            return static_cast<uint32_t>(thread->GetThreadInfo().UniqueId);
        }
    }

    void CallSweeper::addBySymbol(
        TTD::Replay::IReplayEngine* engine,
        std::wstring const& moduleName,
        std::string const& functionName,
        Callback onReturn,
        size_t argCount,
        Log const& log
    ) {
        this->m_log = log;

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

    void CallSweeper::add(TTD::GuestAddress address, Callback onReturn, size_t argCount, GuestAbi abi) {
        this->m_watched[static_cast<uint64_t>(address)] = Watched{ std::move(onReturn), argCount, abi };
    }

    bool CallSweeper::sweepEntries(TraceSession& traceSession, CancelToken const& cancel) {
        uint32_t hitsUntilCancelCheck = CancelPollInterval;

        auto onEntry = [&](TTD::Replay::ICursorView::MemoryWatchpointResult const& watchpoint, TTD::Replay::IThreadView const* thread) -> bool {
            try {
                if (--hitsUntilCancelCheck == 0) {
                    hitsUntilCancelCheck = CancelPollInterval;
                    if (cancel.cancelled()) {
                        this->m_cancelled = true;
                        return true;  // stop the replay
                    }
                }

                uint64_t const address = static_cast<uint64_t>(watchpoint.Address);
                auto watched = this->m_watched.find(address);
                if (watched == this->m_watched.end()) return false;

                ++this->m_entryHits;

                GuestAbi const abi = watched->second.abi;

                // An execute watchpoint fires just before the instruction runs, so at a function's
                // first instruction the stack pointer is still the callee-entry one
                uint64_t returnAddress = 0;
                if (!abi.readReturnAddress(thread, returnAddress)) return false;
                if (returnAddress == 0) return false;

                PendingCall pending;
                pending.returnToAddress = returnAddress;
                pending.stackPointer = static_cast<uint64_t>(thread->GetStackPointer());
                pending.call.functionAddress = TTD::GuestAddress{ address };
                pending.call.threadId = thread->GetThreadInfo().UniqueId;
                pending.call.entryPosition = thread->GetPosition();
                pending.call.abi = abi;
                abi.captureArgs(pending.call.args, watched->second.argCount, thread);

                this->m_calls[threadKey(thread)].push_back(std::move(pending));
            } catch (...) {
                if (this->m_callbackException == nullptr) this->m_callbackException = std::current_exception();
                this->m_cancelled = true;
                return true;
            }

            return false;
        };

        TTD::Replay::UniqueCursor cursor = traceSession.newCursor();
        this->m_cursor = cursor.get();

        for (auto const& [address, watched] : this->m_watched) {
            cursor->AddMemoryWatchpoint(TTD::Replay::MemoryWatchpointData{
                .Address = TTD::GuestAddress{ address },
                .Size = 1,
                .AccessMask = TTD::Replay::DataAccessMask::Execute,
            });
        }

        cursor->SetMemoryWatchpointCallback(onEntry);
        cursor->SetEventMask(TTD::Replay::EventMask::MemoryWatchpoint);
        cursor->SetReplayFlags(TTD::Replay::ReplayFlags::ReplaySegmentsSequentially);
        cursor->SetPosition(TTD::Replay::Position::Min);
        cursor->ReplayForward();

        cursor->SetMemoryWatchpointCallback(nullptr, 0);
        this->m_cursor = nullptr;

        // Distinct return addresses are what the second sweep watches. There are only as many as
        // there are call sites into the watched functions, which is a handful.
        this->m_returnAddresses.clear();
        for (auto const& [thread, calls] : this->m_calls) {
            for (PendingCall const& pending : calls) this->m_returnAddresses.push_back(pending.returnToAddress);
        }

        std::sort(this->m_returnAddresses.begin(), this->m_returnAddresses.end());
        this->m_returnAddresses.erase(
            std::unique(this->m_returnAddresses.begin(), this->m_returnAddresses.end()),
            this->m_returnAddresses.end()
        );

        return !this->m_cancelled;
    }

    bool CallSweeper::sweepReturns(TraceSession& traceSession, CancelToken const& cancel) {
        if (this->m_returnAddresses.empty()) return true;

        uint32_t hitsUntilCancelCheck = CancelPollInterval;

        auto onReturn = [&](TTD::Replay::ICursorView::MemoryWatchpointResult const& watchpoint, TTD::Replay::IThreadView const* thread) -> bool {
            try {
                if (--hitsUntilCancelCheck == 0) {
                    hitsUntilCancelCheck = CancelPollInterval;
                    if (cancel.cancelled()) {
                        this->m_cancelled = true;
                        return true;
                    }
                }

                ++this->m_returnHits;

                uint32_t const key = threadKey(thread);
                auto callsForThread = this->m_calls.find(key);
                if (callsForThread == this->m_calls.end()) return false;

                std::vector<PendingCall>& calls = callsForThread->second;
                size_t& matched = this->m_matched[key];

                uint64_t const address = static_cast<uint64_t>(watchpoint.Address);
                TTD::Replay::Position const position = thread->GetPosition();

                // Only calls this thread has already entered can be returning. Walking back from
                // the newest such call pairs the innermost frame first, which is what makes
                // recursion and nesting come out right.
                for (size_t i = calls.size(); i-- > matched; ) {
                    PendingCall& pending = calls[i];
                    if (pending.returnToAddress != address) continue;
                    if (!(pending.call.entryPosition < position)) continue;
                    if (pending.call.returnPosition.IsValid()) continue;  // already paired

                    // A recursive frame reuses the return address, so the stack tells them apart:
                    // by the time control is back at the caller, the stack pointer has popped past
                    // the return address this frame pushed.
                    if (thread->GetStackPointer() <= TTD::GuestAddress{ pending.stackPointer }) continue;

                    pending.call.returnPosition = position;
                    pending.call.returnValue = thread->GetBasicReturnValue();

                    auto watched = this->m_watched.find(static_cast<uint64_t>(pending.call.functionAddress));
                    if (watched != this->m_watched.end() && watched->second.onReturn) {
                        watched->second.onReturn(pending.call, thread);
                    }

                    // Everything below this frame has now been paired or abandoned, so the search
                    // never has to look at it again
                    while (matched < calls.size() && calls[matched].call.returnPosition.IsValid()) ++matched;

                    break;
                }
            } catch (...) {
                if (this->m_callbackException == nullptr) this->m_callbackException = std::current_exception();
                this->m_cancelled = true;
                return true;
            }

            return false;
        };

        TTD::Replay::UniqueCursor cursor = traceSession.newCursor();
        this->m_cursor = cursor.get();

        for (uint64_t const address : this->m_returnAddresses) {
            cursor->AddMemoryWatchpoint(TTD::Replay::MemoryWatchpointData{
                .Address = TTD::GuestAddress{ address },
                .Size = 1,
                .AccessMask = TTD::Replay::DataAccessMask::Execute,
            });
        }

        cursor->SetMemoryWatchpointCallback(onReturn);
        cursor->SetEventMask(TTD::Replay::EventMask::MemoryWatchpoint);
        cursor->SetReplayFlags(TTD::Replay::ReplayFlags::ReplaySegmentsSequentially);
        cursor->SetPosition(TTD::Replay::Position::Min);
        cursor->ReplayForward();

        cursor->SetMemoryWatchpointCallback(nullptr, 0);
        this->m_cursor = nullptr;

        return !this->m_cancelled;
    }

    bool CallSweeper::run(TraceSession& traceSession, CancelToken const& cancel) {
        this->m_calls.clear();
        this->m_matched.clear();
        this->m_returnAddresses.clear();
        this->m_entryHits = 0;
        this->m_returnHits = 0;
        this->m_cancelled = false;
        this->m_callbackException = nullptr;

        if (this->m_watched.empty()) return true;

        Stopwatch entryWatch;
        bool completed = this->sweepEntries(traceSession, cancel);
        uint64_t const entryMs = entryWatch.elapsedMs();

        Stopwatch returnWatch;
        if (completed) completed = this->sweepReturns(traceSession, cancel);
        this->m_log.debug("Entry sweep {} ms, return sweep {} ms", entryMs, returnWatch.elapsedMs());

        // A callback that threw stashed its exception instead of unwinding through the engine.
        // The engine has handed control back now, so it can propagate the rest of the way.
        if (this->m_callbackException != nullptr) {
            std::rethrow_exception(std::exchange(this->m_callbackException, nullptr));
        }

        return completed;
    }
}
