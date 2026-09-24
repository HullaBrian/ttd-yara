#ifndef TTDYARA_TTD_WRITECOLLECTOR_HPP
#define TTDYARA_TTD_WRITECOLLECTOR_HPP

#include "../analysis/WriteLog.hpp"
#include "../core/Cancel.hpp"
#include "../core/Log.hpp"
#include "../discovery/Region.hpp"
#include "TraceSession.hpp"

#include <span>
#include <vector>

namespace ttdyara::ttd {
    // What one batched collection produced. Parallel to the batch: entry i belongs to region i.
    struct BatchWrites {
        std::vector<analysis::WriteLog> logs;
        // A region whose log hit the budget. Its log is incomplete and must be discarded; the
        // caller re-collects it on its own, where it is the only claim on memory.
        std::vector<bool> demoted;
    };

    class WriteCollector {
        public:
            explicit WriteCollector(CancelToken cancel = {}, Log const& log = {})
                : m_cancel(std::move(cancel))
                , m_log(log)
            {}

            // Watches every region in the batch across ONE sequential ReplayForward, and returns
            // each one's writes in chronological order. The engine seeks from write to write using
            // the index, so watching N disjoint ranges in one pass costs roughly the union of what
            // N separate passes would each have sought through, rather than N times the trace.
            //
            // Regions must be non-overlapping and sorted by base, which is how MemoryRegions
            // iterates. A cancelled run returns what it had, which the caller discards.
            //
            // budgetBytes caps what all the logs together may hold; 0 means no cap. Going over
            // demotes the largest region rather than failing the pass, so the rest of the batch
            // still completes in this replay.
            BatchWrites collectBatchWrites(
                TraceSession& traceSession,
                std::span<discovery::Region const> regions,
                uint64_t budgetBytes
            );

            // One region on its own. Equivalent to a batch of one, and used both for the
            // no-batching fallback and to re-collect a region the batch had to demote.
            analysis::WriteLog collectRegionWrites(TraceSession& traceSession, discovery::Region const& region);
        private:
            CancelToken m_cancel;
            Log m_log;
    };
}

#endif
