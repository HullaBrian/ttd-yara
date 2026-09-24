#include "ScanRunner.hpp"

#include "../discovery/DiscoveryPass.hpp"
#include "../discovery/RegionProviders.hpp"
#include "../scan/YaraEngine.hpp"
#include "../ttd/TraceSession.hpp"
#include "Errors.hpp"
#include "Pipeline.hpp"
#include "Stopwatch.hpp"

#include <memory>

namespace ttdyara {
    report::AnalysisReport runScan(
        ScanOptions const& options,
        report::Reporter& reporter,
        Log const& log,
        CancelToken const& cancel
    ) {
        Stopwatch const totalWatch;

        if (options.tracePath.empty()) throw TraceError("No trace file was given");
        if (options.rulesPath.empty() && options.rulesSource.empty()) throw RulesError("No YARA rules were given");

        // Compile the rules first: a bad rule file should fail now, not after an index build
        std::unique_ptr<scan::YaraEngine> yaraEngine = options.rulesSource.empty()
            ? scan::YaraEngine::fromFile(options.rulesPath, log)
            : scan::YaraEngine::fromSource(options.rulesSource, log);

        if (cancel.cancelled()) throw Cancelled();

        Stopwatch const traceOpenWatch;
        ttd::TraceSession traceSession(options.tracePath, options.rebuildIndex, log);
        uint64_t const traceOpenMs = traceOpenWatch.elapsedMs();

        if (cancel.cancelled()) throw Cancelled();

        // Providers finalize in registration order, and the protection classifier only reclassifies
        // what the other two found, so it goes last
        log.info("Building filters...");
        discovery::DiscoveryPass discoveryPass(log, cancel, options.discoveryStrategy);
        discoveryPass.addProvider<discovery::NtAllocateVirtualMemoryProvider>(traceSession);
        discoveryPass.addProvider<discovery::NtMapViewOfSectionProvider>(traceSession);
        discoveryPass.addProvider<discovery::NtProtectVirtualMemoryProvider>(traceSession);

        Pipeline pipeline(options, traceSession, discoveryPass, *yaraEngine, reporter, log, cancel);
        report::AnalysisReport analysisReport = pipeline.run();

        analysisReport.timings.traceOpenMs = traceOpenMs;
        analysisReport.timings.totalMs = totalWatch.elapsedMs();

        // Every stage returns what it had rather than unwinding, so the check happens here
        if (cancel.cancelled()) throw Cancelled();

        return analysisReport;
    }
}
