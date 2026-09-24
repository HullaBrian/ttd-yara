#include "Pipeline.hpp"

#include "../analysis/ScanScheduler.hpp"
#include "../analysis/WriteLog.hpp"
#include "../report/MatchAggregator.hpp"
#include "../report/SnapshotDumper.hpp"
#include "../ttd/WriteCollector.hpp"
#include "Stopwatch.hpp"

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

        this->m_log.info("Collecting writes and scanning {} region(s)...", memoryRegions.size());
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

        for (size_t start = 0; start < regions.size(); start += batchSize) {
            if (this->m_cancel.cancelled()) return analysisReport;

            size_t const count = (std::min<size_t>)(batchSize, regions.size() - start);
            std::span<discovery::Region const> const batch(regions.data() + start, count);

            if (!this->analyzeBatch(batch, budget, analysisReport)) return analysisReport;
        }

        this->m_reporter.onAnalysisComplete(analysisReport);

        return analysisReport;
    }

    bool Pipeline::analyzeBatch(
        std::span<discovery::Region const> batch,
        uint64_t budget,
        report::AnalysisReport& analysisReport
    ) {
        ttd::WriteCollector writeCollector(this->m_cancel, this->m_log);

        // One replay for the whole batch. The per-region share of the budget is what stops a single
        // pathological region from starving the rest.
        ttd::BatchWrites collected;
        {
            ScopedTimer const collecting(this->m_timings->collectionUs);
            collected = writeCollector.collectBatchWrites(this->m_traceSession, batch, budget);
        }
        ++this->m_timings->replayPasses;

        if (this->m_cancel.cancelled()) return false;

        for (size_t i = 0; i < batch.size(); ++i) {
            if (this->m_cancel.cancelled()) return false;

            // A region that outgrew its share of the batch budget gets the run to itself, where the
            // budget does not apply and its log is the only one live
            if (collected.demoted[i]) {
                this->m_log.warn(
                    "Region {:#x} pushed the batch past the write-log budget; re-collecting it on its own. Raise --batch-budget-mb or lower --batch-regions to avoid the extra pass",
                    batch[i].base
                );

                ScopedTimer const collecting(this->m_timings->collectionUs);
                collected.logs[i] = writeCollector.collectRegionWrites(this->m_traceSession, batch[i]);
                ++this->m_timings->replayPasses;

                if (this->m_cancel.cancelled()) return false;
            }

            report::RegionReport regionReport = this->analyzeRegion(batch[i], collected.logs[i]);
            if (this->m_cancel.cancelled()) return false;

            // Freed as soon as it has been reconstructed, so the batch's peak is not held for the
            // whole scan
            collected.logs[i] = analysis::WriteLog();

            this->m_reporter.onRegionComplete(regionReport);
            analysisReport.regions.push_back(std::move(regionReport));
        }

        return true;
    }

    report::RegionReport Pipeline::analyzeRegion(discovery::Region const& region, analysis::WriteLog const& writeLog) {
        report::RegionReport regionReport;
        regionReport.base = region.base;
        regionReport.size = region.size;
        regionReport.classification = region.classification();
        regionReport.writeCount = writeLog.size();

        report::MatchAggregator matchAggregator;
        report::SnapshotDumper snapshotDumper(this->m_options.dumpDirectory, this->m_log);

        auto onScan = [&](uint8_t const* data, size_t size, TTD::Replay::Position const& position) {
            std::vector<scan::RuleMatch> matches;
            {
                ScopedTimer const scanning(this->m_timings->yaraUs);
                matches = this->m_scanner.scan(data, size);
            }
            if (matches.empty()) return;

            bool const isFirstMatch = !matchAggregator.hasMatches();
            matchAggregator.add(matches, position);

            // Only the snapshot from the first scan that matched is written out
            if (isFirstMatch && this->m_options.dumpSnapshots) {
                regionReport.dumpFilePath = snapshotDumper.dump(data, size, position, region.base);
            }
        };

        analysis::ScanScheduler scanScheduler(this->m_options.scan, this->m_cancel);

        analysis::ScanStats scanStats;
        {
            ScopedTimer const reconstructing(this->m_timings->reconstructionUs);
            scanStats = scanScheduler.run(
                writeLog,
                region.base,
                region.size,
                region.isExecutable(),
                onScan
            );
        }

        regionReport.scanCount = scanStats.scanCount;
        regionReport.stride = scanStats.stride;
        regionReport.rules = matchAggregator.take();

        return regionReport;
    }
}
