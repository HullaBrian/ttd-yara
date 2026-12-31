#ifndef TTDYARA_TTD_WRITECOLLECTOR_HPP
#define TTDYARA_TTD_WRITECOLLECTOR_HPP

#include "../analysis/WriteLog.hpp"
#include "../core/Cancel.hpp"
#include "../discovery/WriteRouter.hpp"
#include "TraceSession.hpp"

#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

namespace ttdyara::ttd {
    // What one batched collection produced. Entry i belongs to the batch's i-th region.
    struct BatchWrites {
        // Each region's writes as the engine's threads logged them, one part per thread. Merging
        // is left to whoever analyzes the region, so that it too runs in parallel.
        std::vector<std::vector<analysis::WriteLog>> parts;
        // A region dropped to keep the batch inside its budget. Its log is incomplete and already
        // gone; the caller re-collects it on its own, where it is the only claim on memory.
        std::vector<bool> demoted;
    };

    class WriteCollector {
        public:
            // The router covers every region of the trace, not just one batch's: which region a
            // write belongs to can depend on one that some other batch collects.
            explicit WriteCollector(discovery::WriteRouter const& router, CancelToken cancel = {})
                : m_router(router)
                , m_cancel(std::move(cancel))
            {}

            // Watches regions [first, first + count) across one parallel replay of the trace. A
            // cancelled run returns what it had, which the caller discards.
            //
            // budgetBytes caps what all the logs together may hold; 0 means no cap. Going over
            // demotes the largest region rather than failing the pass, so the rest of the batch
            // still completes in this replay.
            BatchWrites collectBatchWrites(
                TraceSession& traceSession,
                size_t first,
                size_t count,
                uint64_t budgetBytes
            );

            // One region on its own. Equivalent to a batch of one, and used both for the
            // no-batching fallback and to re-collect a region the batch had to demote.
            std::vector<analysis::WriteLog> collectRegionWrites(TraceSession& traceSession, size_t index);
        private:
            discovery::WriteRouter const& m_router;
            CancelToken m_cancel;
    };
}

#endif
