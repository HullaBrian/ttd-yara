#include "Pipeline.hpp"

#include "../ttd/WriteCollector.hpp"
#include "Stopwatch.hpp"

#include <algorithm>
#include <memory>
#include <utility>
#include <vector>

namespace ttdyara {
    Pipeline::Pipeline(
        ScanOptions const& options,
        ttd::TraceSession& traceSession,
        discovery::DiscoveryPass& discoveryPass,
        scan::Scanner& scanner,
        report::Reporter& reporter,
        Log const& log,
        CancelToken const& cancel
    )
        : m_options(options)
        , m_traceSession(traceSession)
        , m_discoveryPass(discoveryPass)
        , m_scanner(scanner)
        , m_reporter(reporter)
        , m_log(log)
        , m_cancel(cancel)
    {}

    report::AnalysisReport Pipeline::run() {
        report::AnalysisReport analysisReport;
        this->m_timings = &analysisReport.timings;

        Stopwatch discoveryWatch;
        discovery::MemoryRegions memoryRegions = this->m_discoveryPass.run(this->m_traceSession);
        analysisReport.timings.discoveryMs = discoveryWatch.elapsedMs();
        analysisReport.timings.replayPasses += this->m_discoveryPass.replayPasses();

        if (this->m_cancel.cancelled()) return analysisReport;

        if (memoryRegions.empty()) {
            this->m_log.warn("No dynamically-created memory regions were found in this trace");
        }

        this->m_log.debug("Collecting writes and scanning {} region(s)...", memoryRegions.size());
        this->m_reporter.onAnalysisStart(memoryRegions.size());

        // Flattened so batches are contiguous spans. MemoryRegions iterates in base order, and the
        // collector's demultiplexing binary-searches on that ordering.
        std::vector<discovery::Region> regions;
        regions.reserve(memoryRegions.size());
        for (auto const& [base, region] : memoryRegions) regions.push_back(region);

        unsigned const batchSize = (this->m_options.maxRegionsPerPass != 0)
            ? this->m_options.maxRegionsPerPass
            : DefaultMaxRegionsPerPass;
        uint64_t const budget = (this->m_options.writeLogBudgetBytes != 0)
            ? this->m_options.writeLogBudgetBytes
            : DefaultWriteLogBudgetBytes;

        RegionAnalyzer analyzer(this->m_options, this->m_scanner, this->m_log, this->m_cancel);

        for (size_t start = 0; start < regions.size(); start += batchSize) {
            if (this->m_cancel.cancelled()) return analysisReport;

            size_t const count = (std::min<size_t>)(batchSize, regions.size() - start);
            std::span<discovery::Region const> const batch(regions.data() + start, count);

            if (!this->analyzeBatch(analyzer, batch, budget, analysisReport)) return analysisReport;
        }

        analysisReport.timings.yaraUs = analyzer.yaraUs();
        this->m_reporter.onAnalysisComplete(analysisReport);

        return analysisReport;
    }

    bool Pipeline::analyzeBatch(
        RegionAnalyzer& analyzer,
        std::span<discovery::Region const> batch,
        uint64_t budget,
        report::AnalysisReport& analysisReport
    ) {
        ttd::WriteCollector writeCollector(this->m_cancel);

        ttd::BatchWrites collected;
        {
            ScopedTimer const collecting(this->m_timings->collectionUs);
            collected = writeCollector.collectBatchWrites(this->m_traceSession, batch, budget);
        }
        ++this->m_timings->replayPasses;

        if (this->m_cancel.cancelled()) return false;

        std::vector<std::shared_ptr<RegionAnalyzer::Job>> jobs(batch.size());
        for (size_t i = 0; i < batch.size(); ++i) {
            if (!collected.demoted[i]) jobs[i] = analyzer.submit(batch[i], std::move(collected.parts[i]));
        }

        for (size_t i = 0; i < batch.size(); ++i) {
            // A region that outgrew its share of the batch budget gets a replay to itself, where the
            // budget does not apply. Left until its turn so that only one such log is live at once.
            if (collected.demoted[i]) {
                this->m_log.debug(
                    "Region {:#x} pushed the batch past the write-log budget; re-collecting it on its own. Raise --batch-budget-mb or lower --batch-regions to avoid the extra pass",
                    batch[i].base
                );

                ScopedTimer const collecting(this->m_timings->collectionUs);
                std::vector<analysis::WriteLog> writes = writeCollector.collectRegionWrites(this->m_traceSession, batch[i]);
                ++this->m_timings->replayPasses;

                if (this->m_cancel.cancelled()) return false;
                jobs[i] = analyzer.submit(batch[i], std::move(writes));
            }

            report::RegionReport regionReport;
            {
                ScopedTimer const analyzing(this->m_timings->reconstructionUs);
                regionReport = analyzer.wait(*jobs[i]);
            }
            if (this->m_cancel.cancelled()) return false;
            jobs[i].reset();

            this->m_reporter.onRegionComplete(regionReport);
            analysisReport.regions.push_back(std::move(regionReport));
        }

        return true;
    }
}
