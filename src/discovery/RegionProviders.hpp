#ifndef TTDYARA_DISCOVERY_REGIONPROVIDERS_HPP
#define TTDYARA_DISCOVERY_REGIONPROVIDERS_HPP

#include "../core/Log.hpp"
#include "../ttd/CallWatcher.hpp"
#include "../ttd/OutParamResolver.hpp"
#include "../ttd/OutParamRetry.hpp"
#include "../ttd/TraceSession.hpp"
#include "Region.hpp"

#include <optional>
#include <utility>
#include <vector>

#include <TTD/IReplayEngine.h>

namespace ttdyara::discovery {
    struct DiscoveryContext {
        ttd::TraceSession& session;  // newCursor() for deferred re-query; engine for the module list
        MemoryRegions& regions;
        Log const& log;
        // Resolving deferrals replays the trace, so it has to be interruptible like every other pass
        CancelToken const& cancel;
    };

    // One watched syscall, described entirely by data: which export to hook, its argument count,
    // and which arguments carry the out-params. Anything beyond that goes in one of the two hooks.
    class RegionProvider {
        public:
            // Which arguments hold PVOID* BaseAddress, PSIZE_T RegionSize, and the protection value
            struct OutParamLayout {
                size_t baseArgIdx = 0;
                size_t sizeArgIdx = 0;
                size_t protectArgIdx = 0;
            };

            RegionProvider(
                wchar_t const* module,
                char const* function,
                size_t argCount,
                OutParamLayout layout,
                char const* trackedNoun = "region"
            );
            virtual ~RegionProvider() = default;

            virtual void registerBreakpoints(TTD::Replay::IReplayEngine* engine, ttd::CallWatcher& capturer, Log const& log);

            // Shared with the watcher, so a deferral registered here is retried on the same replay
            void setOutParamRetry(ttd::OutParamRetry* retry) { this->m_outParamRetry = retry; }

            // Fired at each matched return during the discovery pass. Reads the out-params named by
            // the layout, deferring any the kernel wrote that ThreadLocal cannot see yet.
            virtual void onCallReturned(ttd::FunctionCall const& functionCall, TTD::Replay::IThreadView const* thread);

            // Post-run: resolve deferrals and merge into ctx.regions. Runs in registration order.
            virtual void finalize(DiscoveryContext& context);

            // Recovering deferred out-params costs one replay, so every provider's deferrals ride
            // the same one: the pass collects them all, resolves them together, and hands each
            // provider back its own slice before finalize() runs.
            void appendDeferredRequests(std::vector<ttd::OutParamRequest>& requests) const;
            // Takes this provider's slice starting at offset, and returns how many it consumed
            size_t takeResolvedOutParams(std::span<uint64_t const> values, size_t offset);
        protected:
            // Hook: reject a captured call before its out-params are read. NTSTATUS and arity are
            // already checked by then.
            virtual bool acceptCall(ttd::FunctionCall const&) { return true; }
            // Hook: reject a resolved region before it is merged into the shared set
            virtual bool acceptRegion(DiscoveryContext&, Region const&) { return true; }

            // Reads *pBase / *pSize via ThreadLocal. Returns a Region when both are non-zero, or
            // defers and returns nullopt when either still reads back the caller's stale 0.
            std::optional<Region> tryReadOutParams(
                ttd::FunctionCall const& functionCall,
                TTD::Replay::IThreadView const* thread,
                uint32_t protect
            );

            // Re-queries every deferred out-param and appends whatever it recovers to m_regions
            void resolveDeferred(DiscoveryContext& context);
            // Merges the accepted regions into the shared set. Returns how many were added.
            size_t mergeInto(DiscoveryContext& context);

            struct Deferred {
                TTD::Replay::Position returnPosition;
                TTD::Replay::UniqueThreadId threadId;  // the caller, for the read-back replay
                uint64_t pBase = 0;
                uint64_t pSize = 0;
                uint32_t protect = 0;
                // Width of what *pBase and *pSize hold, from the ABI of the call that deferred them.
                // Every later route to those values reads them this wide.
                uint32_t pointerSize = sizeof(uint64_t);
                // Tickets for the in-replay retry, which usually beats every other route to these
                size_t baseToken = ttd::OutParamRetry::NoToken;
                size_t sizeToken = ttd::OutParamRetry::NoToken;
            };

            // Regions this provider resolved, before they were merged into the shared set
            std::vector<Region> m_regions;
            std::vector<Deferred> m_deferred;
            // Two values per deferral, base then size, from the shared batched pass. Empty when
            // that pass did not run, in which case resolveDeferred does all the work per call.
            std::vector<uint64_t> m_batchedOutParams;
            ttd::OutParamRetry* m_outParamRetry = nullptr;

            // Copied in registerBreakpoints(), because the capture callbacks fire long before
            // finalize() hands over a DiscoveryContext. Silent until then.
            Log m_log;

            wchar_t const* m_moduleName;
            char const* m_functionName;
            size_t m_argCount = 0;
            OutParamLayout m_layout;
            char const* m_trackedNoun;  // what finalize() calls the things it merged, for the log
    };

    // The three signatures below are given as argument *counts* and indices rather than types
    // because every one of their parameters is a handle, a pointer or a ULONG. That is what lets one
    // uniform stack layout serve the x86 side of GuestAbi::captureArgs; a parameter wider than a
    // pointer would shift every argument after it and need a per-parameter offset table instead.

    // NtAllocateVirtualMemory(HANDLE, PVOID* BaseAddress, ULONG_PTR, PSIZE_T RegionSize, ULONG, ULONG Protect)
    class NtAllocateVirtualMemoryProvider : public RegionProvider {
        public:
            NtAllocateVirtualMemoryProvider()
                : RegionProvider(L"ntdll.dll", "NtAllocateVirtualMemory", 6, { 1, 3, 5 })
            {}
    };

    // NtMapViewOfSection(HANDLE, HANDLE, PVOID* BaseAddress, ULONG_PTR, SIZE_T, PLARGE_INTEGER,
    //                    PSIZE_T ViewSize, SECTION_INHERIT, ULONG, ULONG Win32Protect)
    class NtMapViewOfSectionProvider : public RegionProvider {
        public:
            NtMapViewOfSectionProvider()
                : RegionProvider(L"ntdll.dll", "NtMapViewOfSection", 10, { 2, 6, 9 }, "manually-mapped section view")
            {}
        protected:
            // Views the loader reported as a module load are ordinary DLL loads, not manual maps
            bool acceptRegion(DiscoveryContext& context, Region const& region) override;
        private:
            // [base, end) of every module the trace saw loaded, built once on first use
            std::vector<std::pair<uint64_t, uint64_t>> m_moduleRanges;
    };

    // NtProtectVirtualMemory(HANDLE, PVOID* BaseAddress, PSIZE_T NumberOfBytes, ULONG NewProtect, PULONG)
    class NtProtectVirtualMemoryProvider : public RegionProvider {
        public:
            NtProtectVirtualMemoryProvider()
                : RegionProvider(L"ntdll.dll", "NtProtectVirtualMemory", 5, { 1, 2, 3 })
            {}

            // Produces no regions of its own; reclassifies the ones other providers found
            void finalize(DiscoveryContext& context) override;
        protected:
            bool acceptCall(ttd::FunctionCall const& functionCall) override;
    };
}

#endif
