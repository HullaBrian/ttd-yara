#include "DiscoveryPass.hpp"

#include "../core/Stopwatch.hpp"

#include <algorithm>

namespace ttdyara::discovery {
    MemoryRegions DiscoveryPass::run(ttd::TraceSession& traceSession) {
        MemoryRegions regions;
        this->m_replayPasses = 0;

        this->m_log.info("Tracing...");

        Stopwatch captureWatch;
        // CallCapturer replays once; CallSweeper sweeps entries then return addresses
        this->m_replayPasses += (this->m_strategy == DiscoveryStrategy::ExecuteSweep) ? 2u : 1u;
        if (!this->m_watcher->run(traceSession, this->m_cancel)) return regions;
        uint64_t const captureMs = captureWatch.elapsedMs();

        // A return address that is hot for reasons of its own would make the return sweep degenerate
        // back towards a whole-trace walk, so the ratio is worth being able to see
        if (auto const* sweeper = dynamic_cast<ttd::CallSweeper const*>(this->m_watcher.get())) {
            this->m_log.debug(
                "Sweep hits: {} at watched entries, {} at return addresses",
                sweeper->entryHitCount(),
                sweeper->returnHitCount()
            );
        }

        this->m_log.info("Resolving memory regions...");

        Stopwatch finalizeWatch;

        // Every provider's deferred out-params ride one replay. Doing them per provider cost a
        // whole pass each, and doing them per call cost a seek plus aggressive queries plus, when
        // those missed, a forward replay - each.
        std::vector<ttd::OutParamRequest> requests;
        for (auto const& provider : this->m_providers) provider->appendDeferredRequests(requests);

        // A request with no address is one the in-replay retry already answered. When that is all
        // of them, which is the common case, this whole replay is skipped.
        size_t const outstanding = std::count_if(requests.begin(), requests.end(), [](ttd::OutParamRequest const& request) {
            return request.address != 0;
        });

        uint64_t readbackUs = 0;
        if (outstanding != 0) {
            ScopedTimer const timing(readbackUs);
            ++this->m_replayPasses;

            std::vector<uint64_t> const values = ttd::resolveOutParamsByReadback(
                traceSession,
                requests,
                ttd::DefaultReadbackSequenceGap,
                this->m_cancel
            );

            size_t offset = 0;
            for (auto const& provider : this->m_providers) offset += provider->takeResolvedOutParams(values, offset);
        }

        DiscoveryContext context{ traceSession, regions, this->m_log, this->m_cancel };
        for (auto const& provider : this->m_providers) {
            if (this->m_cancel.cancelled()) return MemoryRegions{};

            provider->finalize(context);
        }

        this->m_log.debug(
            "Capturing calls took {} ms, resolving them {} ms. {} of {} out-param(s) came back during the capture replay; the other {} needed a pass of their own, costing {} ms",
            captureMs,
            finalizeWatch.elapsedMs(),
            requests.size() - outstanding,
            requests.size(),
            outstanding,
            readbackUs / 1000
        );
        this->m_log.info("Tracking {} memory region(s)", regions.size());

        return regions;
    }
}
