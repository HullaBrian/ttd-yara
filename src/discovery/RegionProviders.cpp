#include "RegionProviders.hpp"

#include "../core/Stopwatch.hpp"
#include "../ttd/Memory.hpp"
#include "../ttd/OutParamResolver.hpp"

#include <cstdint>
#include <vector>

#include <TTD/IReplayEngine.h>

namespace ttdyara::discovery {
    namespace {
        // How far past the call to look for the caller reading its out-param back. Kept short
        // because the target is usually a stack slot, and a read much later belongs to whatever
        // reused that slot.
        constexpr uint64_t ReadbackStepBudget = 0x2000;

        // The batched read-back's equivalent of that budget, in sequences rather than steps, since
        // a pass covering every thread cannot count one thread's steps. Measured gaps between a
        // call returning and its out-param being read back ran to 10 on a real trace, so this is
        // well clear of the honest cases while still rejecting a read from whatever reused the slot
        // much later.
        constexpr uint64_t ReadbackSequenceGap = 64;

        // Both out-params are page-granular by contract: NtAllocateVirtualMemory and
        // NtMapViewOfSection round the caller's request up before writing it back, so neither ever
        // returns an unaligned base or size.
        //
        // That makes alignment a soundness check, not a heuristic. An aggressive query at the
        // return position cannot tell the kernel's write from the caller's own store *before* the
        // call, because only the latter is recorded, and it will happily hand back the request the
        // caller made. Verified against beacon_x6401.run with WinDbg: at ACF:1FD3 the guest writes
        // 0x15cb48 into the size slot, the call returns at AD1:1, and at AD3:10 the guest reads
        // 0x15d000 back out of it. 0x15d000 is never written by the guest, because the kernel wrote
        // it. Taking the unaligned value reported that region a page short.
        constexpr uint64_t PageSize = 0x1000;

        constexpr bool isPageGranular(uint64_t value) {
            return value != 0 && (value % PageSize) == 0;
        }

        // An unaligned value is the caller's request, and the kernel's answer is that request
        // snapped to pages: the base down to the page holding it, the size up to cover the last
        // byte asked for. That is exactly the relationship WinDbg confirmed above, 0x15cb48 ->
        // 0x15d000, so a call whose exact out-param cannot be recovered still yields a usable
        // region rather than being dropped. It is a floor, not a guess: if the kernel also had to
        // round the base down, the real region is this or one page larger, never smaller.
        constexpr uint64_t pageFloor(uint64_t value) { return value - (value % PageSize); }
        constexpr uint64_t pageCeiling(uint64_t value) {
            uint64_t const remainder = value % PageSize;

            return (remainder == 0) ? value : (value + (PageSize - remainder));
        }

        // What an out-param recovery produced
        enum class OutParam {
            None,           // nothing at all was readable
            Exact,          // page granular, so it is the value the kernel wrote
            CallerRequest,  // non-zero but unaligned, so it is what the caller asked for
        };

        OutParam classify(uint64_t value) {
            if (value == 0) return OutParam::None;

            return isPageGranular(value) ? OutParam::Exact : OutParam::CallerRequest;
        }

        // Where resolveDeferred's time actually goes, and how far past the call a read-back turns
        // out to be. Both only matter to a debug log; they cost two integer adds per out-param.
        struct ResolveStats {
            uint64_t policyUs = 0;
            uint64_t readbackUs = 0;
            size_t viaPolicy = 0;
            size_t viaReadback = 0;
            size_t unresolved = 0;
            uint64_t widestSequenceGap = 0;
        };

        // Recovers one kernel-written out-param, widening the search until something turns up.
        // Never throws away a non-zero answer: an unaligned one is reported as CallerRequest so the
        // caller can snap it to pages rather than lose the region.
        OutParam resolveOutParam(
            ttd::TraceSession& session,
            TTD::Replay::ICursorView const* cursor,
            TTD::Replay::Position const& returnPosition,
            TTD::Replay::UniqueThreadId threadId,
            uint64_t pointer,
            uint32_t pointerSize,
            uint64_t& value,
            ResolveStats& stats
        ) {
            // InFragmentAggressive searches the whole fragment including future steps, catching the
            // usual case where the caller reads the value back shortly after. GloballyAggressive
            // widens that across fragments at lower confidence. A miss comes back either short, which
            // readPointer rejects, or (GloballyAggressive has been seen doing this) as a full-size
            // answer of zeros, so a 0 means not found either way.
            static constexpr TTD::Replay::QueryMemoryPolicy policies[] = {
                TTD::Replay::QueryMemoryPolicy::InFragmentAggressive,
                TTD::Replay::QueryMemoryPolicy::GloballyAggressive,
            };

            // The best answer any policy gave, kept in case nothing exact turns up
            uint64_t requested = 0;

            {
                ScopedTimer const timing(stats.policyUs);
                for (TTD::Replay::QueryMemoryPolicy policy : policies) {
                    uint64_t candidate = 0;
                    if (!ttd::readPointer(cursor, TTD::GuestAddress{ pointer }, pointerSize, candidate, policy)) continue;

                    // An unaligned answer is the caller's pre-call value, not the kernel's, so the
                    // read-back below is tried first. It is remembered rather than discarded,
                    // because snapping it to pages still beats losing the region.
                    if (isPageGranular(candidate)) {
                        value = candidate;
                        ++stats.viaPolicy;
                        return OutParam::Exact;
                    }
                    if (candidate != 0 && requested == 0) requested = candidate;
                }
            }

            // Both policies search from the call's own position, but a syscall return lands on a
            // sequence boundary, so the read-back often sits in the next fragment where no query
            // here can reach it. Replaying forward finds it wherever it is.
            TTD::Replay::Position foundAt = TTD::Replay::Position::Invalid;
            uint64_t readBack = 0;
            bool recovered = false;
            {
                ScopedTimer const timing(stats.readbackUs);
                recovered = ttd::recoverByReadback(session, returnPosition, threadId, TTD::GuestAddress{ pointer }, pointerSize, &readBack, ReadbackStepBudget, &foundAt)
                    && isPageGranular(readBack);
            }

            if (!recovered) {
                ++stats.unresolved;
                value = requested;

                return classify(requested);
            }

            value = readBack;
            ++stats.viaReadback;
            if (foundAt.IsValid()) {
                uint64_t const gap = static_cast<uint64_t>(foundAt.Sequence) - static_cast<uint64_t>(returnPosition.Sequence);
                if (gap > stats.widestSequenceGap) stats.widestSequenceGap = gap;
            }

            return OutParam::Exact;
        }
    }

    RegionProvider::RegionProvider(
        wchar_t const* module,
        char const* function,
        size_t argCount,
        OutParamLayout layout,
        char const* trackedNoun
    )
        : m_moduleName(module)
        , m_functionName(function)
        , m_argCount(argCount)
        , m_layout(layout)
        , m_trackedNoun(trackedNoun)
    {}

    void RegionProvider::registerBreakpoints(TTD::Replay::IReplayEngine* engine, ttd::CallWatcher& capturer, Log const& log) {
        this->m_log = log;

        ttd::CallWatcher::Callback callback = [this](ttd::FunctionCall const& functionCall, TTD::Replay::IThreadView const* thread) {
            this->onCallReturned(functionCall, thread);
        };

        capturer.addBySymbol(engine, this->m_moduleName, this->m_functionName, std::move(callback), this->m_argCount, log);
    }

    void RegionProvider::onCallReturned(ttd::FunctionCall const& functionCall, TTD::Replay::IThreadView const* thread) {
        // NTSTATUS: anything negative failed, and failed calls have no out-params worth reading
        if (static_cast<int32_t>(functionCall.returnValue) < 0) return;
        // Fewer arguments than the signature has means the stack slots holding the rest were
        // never recorded, and the out-param pointers are among them. Worth a line: it is not the
        // same thing as a call this provider chose not to accept.
        if (functionCall.args.size() < this->m_argCount) {
            this->m_log.debug(
                "[{}] Only {} of the {} {} argument(s) were recorded, skipping the call",
                ttd::positionToString(functionCall.returnPosition),
                functionCall.args.size(),
                this->m_argCount,
                this->m_functionName
            );
            return;
        }
        if (!this->acceptCall(functionCall)) return;

        uint32_t const protect = static_cast<uint32_t>(functionCall.args[this->m_layout.protectArgIdx]);

        std::optional<Region> region = this->tryReadOutParams(functionCall, thread, protect);
        if (region.has_value()) this->m_regions.push_back(*region);
    }

    std::optional<Region> RegionProvider::tryReadOutParams(
        ttd::FunctionCall const& functionCall,
        TTD::Replay::IThreadView const* thread,
        uint32_t protect
    ) {
        uint64_t const pBaseAddress = functionCall.args[this->m_layout.baseArgIdx];
        uint64_t const pRegionSize = functionCall.args[this->m_layout.sizeArgIdx];

        // Calls whose out-param pointers are null have nothing to dereference
        if (pBaseAddress == 0 || pRegionSize == 0) return std::nullopt;

        // A 32-bit guest's PVOID*/PSIZE_T hold four bytes, and reading eight would splice whatever
        // sits after them into the value
        uint32_t const pointerSize = functionCall.abi.pointerSize();

        uint64_t baseAddress = 0;
        uint64_t regionSize = 0;

        bool const readBase = ttd::readPointer(thread, TTD::GuestAddress{ pBaseAddress }, pointerSize, baseAddress);
        bool const readSize = ttd::readPointer(thread, TTD::GuestAddress{ pRegionSize }, pointerSize, regionSize);

        if (!readBase || !readSize) {
            this->m_log.debug(
                "[{}] Could not read the {} out-params",
                ttd::positionToString(functionCall.returnPosition),
                this->m_functionName
            );
            return std::nullopt;
        }

        // A 0 here means the kernel's write to that out-param is not visible in this thread's
        // ThreadLocal record yet, so the pointer still yields the caller's stale value. Which half
        // it hits varies by syscall: NtAllocateVirtualMemory's wrapper pre-writes the size, so only
        // the base is missing, while NtMapViewOfSection callers zero both and get back zeros for
        // both.
        //
        // An unaligned value means the same thing for a subtler reason: the caller's request is
        // still there because the kernel's rounding has not become visible either. Both defer.
        if (!isPageGranular(baseAddress) || !isPageGranular(regionSize)) {
            Deferred deferred{
                functionCall.returnPosition,
                functionCall.threadId,
                pBaseAddress,
                pRegionSize,
                protect,
                pointerSize
            };

            // The value will show up as soon as the caller reads it back, which is a few callbacks
            // away on this same thread. Asking the replay to keep looking costs nothing extra;
            // every other route to it costs a seek or a replay.
            if (this->m_outParamRetry != nullptr) {
                deferred.baseToken = this->m_outParamRetry->add(pBaseAddress, functionCall.threadId, pointerSize);
                deferred.sizeToken = this->m_outParamRetry->add(pRegionSize, functionCall.threadId, pointerSize);
            }

            this->m_deferred.push_back(deferred);

            return std::nullopt;
        }

        return Region{ baseAddress, regionSize, protect };
    }

    void RegionProvider::resolveDeferred(DiscoveryContext& context) {
        if (this->m_deferred.empty()) return;

        context.log.info("Resolving {} deferred {} call(s)...", this->m_deferred.size(), this->m_functionName);

        // The shared batched pass has already caught the caller reading most of these back. It runs
        // once for every provider (DiscoveryPass::run), because it costs a replay. Anything it
        // missed still goes down the per-call path below, so it is a fast path and not a change of
        // policy.
        bool const haveBatched = (this->m_batchedOutParams.size() == this->m_deferred.size() * 2);

        TTD::Replay::UniqueCursor cursor;
        ResolveStats stats;
        uint64_t seekUs = 0;
        size_t viaBatch = 0;

        for (size_t i = 0; i < this->m_deferred.size(); ++i) {
            Deferred const& deferred = this->m_deferred[i];

            // The in-replay retry is the cheapest source, so it is consulted first; the batched
            // read-back pass covers what it missed, and the per-call path what that missed.
            uint64_t base = (this->m_outParamRetry != nullptr) ? this->m_outParamRetry->value(deferred.baseToken) : 0;
            uint64_t size = (this->m_outParamRetry != nullptr) ? this->m_outParamRetry->value(deferred.sizeToken) : 0;

            if (base == 0 && haveBatched) base = this->m_batchedOutParams[i * 2];
            if (size == 0 && haveBatched) size = this->m_batchedOutParams[i * 2 + 1];

            OutParam baseSource = classify(base);
            OutParam sizeSource = classify(size);
            viaBatch += (baseSource == OutParam::Exact ? 1 : 0) + (sizeSource == OutParam::Exact ? 1 : 0);

            if (baseSource != OutParam::Exact || sizeSource != OutParam::Exact) {
                // Only worth a cursor once something actually falls through
                if (!cursor) cursor = context.session.newCursor();
                {
                    ScopedTimer const timing(seekUs);
                    cursor->SetPosition(deferred.returnPosition);
                }

                if (baseSource != OutParam::Exact) baseSource = resolveOutParam(context.session, cursor.get(), deferred.returnPosition, deferred.threadId, deferred.pBase, deferred.pointerSize, base, stats);
                if (sizeSource != OutParam::Exact) sizeSource = resolveOutParam(context.session, cursor.get(), deferred.returnPosition, deferred.threadId, deferred.pSize, deferred.pointerSize, size, stats);
            }

            // Nothing readable at all is the only case that has to be given up on: without a base
            // there is no region, and without a size there is nothing to bound it with.
            if (baseSource == OutParam::None || sizeSource == OutParam::None) {
                char const* missing = (baseSource == OutParam::None && sizeSource == OutParam::None) ? "both out-params"
                    : ((baseSource == OutParam::None) ? "the base address" : "the region size");

                context.log.warn(
                    "[{}] Could not resolve {} for a deferred {} call, skipping it. Base address: {:#x}({:#x}), size: {:#x}({:#x})",
                    ttd::positionToString(deferred.returnPosition),
                    missing,
                    this->m_functionName,
                    deferred.pBase,
                    base,
                    deferred.pSize,
                    size
                );
                continue;
            }

            // Only the caller's request survived for one half or the other. The kernel's answer is
            // that request snapped to pages, so the region is recovered rather than dropped.
            if (baseSource == OutParam::CallerRequest || sizeSource == OutParam::CallerRequest) {
                uint64_t const snappedBase = pageFloor(base);
                uint64_t const snappedSize = pageCeiling(size + (base - snappedBase));

                context.log.debug(
                    "[{}] Recovered a deferred {} call from the caller's own request: base {:#x} size {:#x} snapped to base {:#x} size {:#x}",
                    ttd::positionToString(deferred.returnPosition),
                    this->m_functionName,
                    base,
                    size,
                    snappedBase,
                    snappedSize
                );

                base = snappedBase;
                size = snappedSize;
            }

            this->m_regions.push_back(Region{ base, size, deferred.protect });
        }

        context.log.debug(
            "{}: {} of {} out-params came from the retry or the shared pass; fallback seek {} ms, policy {} ms ({}), replay {} ms ({}), unresolved {}, widest sequence gap {}",
            this->m_functionName,
            viaBatch,
            this->m_deferred.size() * 2,
            seekUs / 1000,
            stats.policyUs / 1000,
            stats.viaPolicy,
            stats.readbackUs / 1000,
            stats.viaReadback,
            stats.unresolved,
            stats.widestSequenceGap
        );

        this->m_deferred.clear();
        this->m_batchedOutParams.clear();
    }

    void RegionProvider::appendDeferredRequests(std::vector<ttd::OutParamRequest>& requests) const {
        requests.reserve(requests.size() + this->m_deferred.size() * 2);

        // Anything the in-replay retry already caught needs no pass of its own. Those slots are
        // still given a place in the list, with a null address the resolver ignores, so the run of
        // requests stays one-to-one with the deferrals and takeResolvedOutParams can index it.
        for (Deferred const& deferred : this->m_deferred) {
            bool const haveBase = this->m_outParamRetry != nullptr && this->m_outParamRetry->value(deferred.baseToken) != 0;
            bool const haveSize = this->m_outParamRetry != nullptr && this->m_outParamRetry->value(deferred.sizeToken) != 0;

            requests.push_back(ttd::OutParamRequest{ haveBase ? 0 : deferred.pBase, deferred.returnPosition, deferred.threadId, deferred.pointerSize });
            requests.push_back(ttd::OutParamRequest{ haveSize ? 0 : deferred.pSize, deferred.returnPosition, deferred.threadId, deferred.pointerSize });
        }
    }

    size_t RegionProvider::takeResolvedOutParams(std::span<uint64_t const> values, size_t offset) {
        size_t const wanted = this->m_deferred.size() * 2;
        if (offset + wanted > values.size()) return 0;  // resolveDeferred falls back to per-call

        this->m_batchedOutParams.assign(values.begin() + offset, values.begin() + offset + wanted);

        return wanted;
    }

    size_t RegionProvider::mergeInto(DiscoveryContext& context) {
        size_t added = 0;

        for (Region const& region : this->m_regions) {
            if (!this->acceptRegion(context, region)) continue;

            // Worth saying out loud, unlike the overlap case: a size this large is a sign the
            // out-param was misread rather than a region the trace really created
            if (region.size > MaxRegionSize) {
                context.log.warn(
                    "Skipping a {} region at {:#x}: its size of {:#x} bytes is past the {:#x} byte limit",
                    this->m_functionName,
                    region.base,
                    region.size,
                    MaxRegionSize
                );
                continue;
            }

            // addRegion rejects anything overlapping a region that is already tracked
            if (context.regions.addRegion(region)) ++added;
        }

        return added;
    }

    void RegionProvider::finalize(DiscoveryContext& context) {
        this->resolveDeferred(context);
        size_t const tracked = this->mergeInto(context);

        context.log.info("Tracking {} {}(s)", tracked, this->m_trackedNoun);
    }

    bool NtMapViewOfSectionProvider::acceptRegion(DiscoveryContext& context, Region const& region) {
        if (this->m_moduleRanges.empty()) {
            TTD::Replay::IReplayEngine* engine = context.session.engine();
            size_t const count = engine->GetModuleLoadedEventCount();
            TTD::Replay::ModuleLoadedEvent const* moduleLoadEvents = engine->GetModuleLoadedEventList();

            this->m_moduleRanges.reserve(count);
            for (size_t i = 0; i < count; ++i) {
                TTD::Replay::Module const* loadedModule = moduleLoadEvents[i].pModule;
                uint64_t const moduleBase = static_cast<uint64_t>(loadedModule->Address);
                this->m_moduleRanges.emplace_back(moduleBase, moduleBase + loadedModule->Size);
            }
        }

        for (auto const& [moduleBase, moduleEnd] : this->m_moduleRanges) {
            if (region.base < moduleEnd && moduleBase < region.end()) return false;
        }

        return true;
    }

    bool NtProtectVirtualMemoryProvider::acceptCall(ttd::FunctionCall const& functionCall) {
        uint32_t const newProtect = static_cast<uint32_t>(functionCall.args[this->m_layout.protectArgIdx]);

        return (newProtect & ExecutableProtectionMask) != 0;  // only executable flips matter here
    }

    void NtProtectVirtualMemoryProvider::finalize(DiscoveryContext& context) {
        this->resolveDeferred(context);

        size_t reclassified = 0;
        for (Region const& protectEvent : this->m_regions) {
            reclassified += context.regions.reclassifyExecutable(protectEvent.base, protectEvent.size);
        }

        context.log.info("Reclassified {} region(s) as executable via NtProtectVirtualMemory", reclassified);
    }
}
