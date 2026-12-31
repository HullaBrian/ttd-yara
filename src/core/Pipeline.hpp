#ifndef TTDYARA_CORE_PIPELINE_HPP
#define TTDYARA_CORE_PIPELINE_HPP

#include "../discovery/DiscoveryPass.hpp"
#include "../discovery/Region.hpp"
#include "../report/AnalysisReport.hpp"
#include "../report/Reporter.hpp"
#include "../scan/Scanner.hpp"
#include "../ttd/TraceSession.hpp"
#include "../ttd/WriteCollector.hpp"
#include "Cancel.hpp"
#include "Log.hpp"
#include "RegionAnalyzer.hpp"
#include "ScanOptions.hpp"

#include <cstddef>
#include <span>

namespace ttdyara {
    // Wires the stages together: discover regions, then per region collect writes, schedule scan
    // points, scan them, and report matches. The trace, provider set, scanner and reporter are all
    // injected, so this names no concrete provider or backend.
    class Pipeline {
        public:
            Pipeline(
                ScanOptions const& options,
                ttd::TraceSession& traceSession,
                discovery::DiscoveryPass& discoveryPass,
                scan::Scanner& scanner,
                report::Reporter& reporter,
                Log const& log,
                CancelToken const& cancel
            );

            // Returns what was analyzed. A cancelled run returns the regions finished so far.
            report::AnalysisReport run();
        private:
            // Collects one batch of regions in a single replay, then has them analyzed in parallel
            // and reports each one, in address order. Returns false when cancellation cut the
            // batch short.
            bool analyzeBatch(
                RegionAnalyzer& analyzer,
                ttd::WriteCollector& writeCollector,
                std::span<discovery::Region const> batch,
                size_t first,  // the batch's place among all the regions
                uint64_t budget,
                report::AnalysisReport& analysisReport
            );

            // Points at the running report's timings for the duration of run(), so the per-region
            // helpers can add to them without threading an extra parameter through
            report::PhaseTimings* m_timings = nullptr;

            ScanOptions const& m_options;
            ttd::TraceSession& m_traceSession;
            discovery::DiscoveryPass& m_discoveryPass;
            scan::Scanner& m_scanner;
            report::Reporter& m_reporter;
            Log const& m_log;
            CancelToken const& m_cancel;
    };
}

#endif
