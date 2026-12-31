#include "RegionAnalyzer.hpp"

#include "../analysis/ScanScheduler.hpp"
#include "../report/SnapshotDumper.hpp"
#include "Stopwatch.hpp"

#include <algorithm>
#include <chrono>
#include <utility>

namespace ttdyara {
    namespace {
        constexpr std::chrono::milliseconds CancelPollInterval{ 50 };
        constexpr unsigned MaxScanThreads = 16;
        // Building is mostly memcpy, and each builder holds a whole region, so a few are enough
        constexpr unsigned MaxBuildThreads = 4;
        // Snapshots waiting to be scanned may hold this much between them. One larger than a
        // quarter of it is scanned where it was built instead, without a copy.
        constexpr uint64_t MaxBytesInFlight = 256ull << 20;
        constexpr uint64_t MaxQueuedSnapshotBytes = MaxBytesInFlight / 4;
        constexpr size_t MaxQueuedSnapshots = 1024;
    }

    class RegionAnalyzer::Job {
        public:
            discovery::Region region;
            std::vector<analysis::WriteLog> writes;
            report::RegionReport report;

            // Results, filled in by whichever thread ran each scan
            std::mutex mutex;
            report::MatchAggregator matches;
            unsigned scanErrors = 0;
            int lastScanError = 0;
            // The earliest state that matched, kept only when it is going to be written out
            std::vector<uint8_t> firstMatch;
            uint64_t firstMatchIndex = UINT64_MAX;
            TTD::Replay::Position firstMatchPosition = TTD::Replay::Position::Invalid;

            // Guarded by the analyzer's mutex. One claim is the builder's, the rest are snapshots.
            size_t claims = 1;
            std::exception_ptr failure;
    };

    RegionAnalyzer::RegionAnalyzer(ScanOptions const& options, scan::Scanner& scanner, Log const& log, CancelToken const& cancel)
        : m_options(options)
        , m_scanner(scanner)
        , m_log(log)
        , m_cancel(cancel)
    {
        unsigned const scanThreads = std::clamp(std::thread::hardware_concurrency(), 1u, MaxScanThreads);
        unsigned const buildThreads = std::clamp(scanThreads / 2, 1u, MaxBuildThreads);

        for (unsigned i = 0; i < buildThreads; ++i) this->m_threads.emplace_back([this] { this->buildLoop(); });
        for (unsigned i = 0; i < scanThreads; ++i) this->m_threads.emplace_back([this] { this->scanLoop(); });
    }

    RegionAnalyzer::~RegionAnalyzer() {
        {
            std::lock_guard<std::mutex> const guard(this->m_mutex);
            this->m_stop = true;
        }
        this->m_buildReady.notify_all();
        this->m_scanReady.notify_all();
        this->m_spaceFreed.notify_all();

        for (std::thread& thread : this->m_threads) thread.join();
    }

    std::shared_ptr<RegionAnalyzer::Job> RegionAnalyzer::submit(discovery::Region const& region, std::vector<analysis::WriteLog> writes) {
        auto job = std::make_shared<Job>();
        job->region = region;
        job->writes = std::move(writes);

        {
            std::lock_guard<std::mutex> const guard(this->m_mutex);
            this->m_builds.push_back(job);
        }
        this->m_buildReady.notify_one();

        return job;
    }

    report::RegionReport RegionAnalyzer::wait(Job& job) {
        {
            std::unique_lock<std::mutex> lock(this->m_mutex);
            while (!this->m_jobDone.wait_for(lock, CancelPollInterval, [&] { return job.claims == 0; })) {
                lock.unlock();
                bool const cancelled = this->m_cancel.cancelled();
                lock.lock();
                if (!cancelled) continue;

                this->m_stop = true;
                this->m_spaceFreed.notify_all();
                return {};  // workers may still be writing to the job
            }
            if (job.failure) std::rethrow_exception(job.failure);
        }

        // Nothing else touches the job any more
        if (job.scanErrors != 0) {
            this->m_log.error("{} YARA scan(s) of region {:#x} failed, the last with error {}", job.scanErrors, job.region.base, job.lastScanError);
        }

        if (!job.firstMatch.empty()) {
            report::SnapshotDumper dumper(this->m_options.dumpDirectory, this->m_log);
            job.report.dumpFilePath = dumper.dump(job.firstMatch.data(), job.firstMatch.size(), job.firstMatchPosition, job.region.base);
        }

        job.report.rules = job.matches.take();

        return std::move(job.report);
    }

    void RegionAnalyzer::buildLoop() {
        std::unique_ptr<scan::ScanSession> session;

        while (true) {
            std::shared_ptr<Job> job;
            {
                std::unique_lock<std::mutex> lock(this->m_mutex);
                this->m_buildReady.wait(lock, [&] { return this->m_stop || !this->m_builds.empty(); });
                if (this->m_stop) return;

                job = std::move(this->m_builds.front());
                this->m_builds.pop_front();
            }

            try {
                if (session == nullptr) session = this->m_scanner.newSession();
                this->build(job, *session);
            } catch (...) {
                std::lock_guard<std::mutex> const guard(this->m_mutex);
                job->failure = std::current_exception();
            }
            this->release(*job);
        }
    }

    void RegionAnalyzer::build(std::shared_ptr<Job> const& job, scan::ScanSession& session) {
        analysis::WriteLog const writeLog = analysis::WriteLog::merge(std::move(job->writes));

        report::RegionReport& regionReport = job->report;
        regionReport.base = job->region.base;
        regionReport.size = job->region.size;
        regionReport.classification = job->region.classification();
        regionReport.allocatedAt = job->region.allocatedAt;
        regionReport.freedAt = job->region.freedAt;
        regionReport.writeCount = writeLog.size();

        uint64_t nextIndex = 0;
        auto onScan = [&](uint8_t const* data, size_t size, TTD::Replay::Position const& position) {
            uint64_t const index = nextIndex++;
            if (size > MaxQueuedSnapshotBytes) {
                this->scanSnapshot(session, *job, data, size, index, position);
                return;
            }

            {
                std::unique_lock<std::mutex> lock(this->m_mutex);
                this->m_spaceFreed.wait(lock, [&] {
                    return this->m_stop
                        || (this->m_bytesInFlight + size <= MaxBytesInFlight && this->m_snapshots.size() < MaxQueuedSnapshots);
                });
                if (this->m_stop) return;
                this->m_bytesInFlight += size;
            }

            Snapshot snapshot{ job, std::vector<uint8_t>(data, data + size), index, position };
            {
                std::lock_guard<std::mutex> const guard(this->m_mutex);
                this->m_snapshots.push_back(std::move(snapshot));
                ++job->claims;
            }
            this->m_scanReady.notify_one();
        };

        // Polls the flag wait() sets, never the host's own predicate
        analysis::ScanScheduler scanScheduler(this->m_options.scan, CancelToken([this] { return this->m_stop.load(); }));
        analysis::ScanStats const scanStats = scanScheduler.run(
            writeLog,
            job->region.base,
            job->region.size,
            job->region.isExecutable(),
            onScan
        );

        regionReport.scanCount = scanStats.scanCount;
        regionReport.stride = scanStats.stride;
    }

    void RegionAnalyzer::scanLoop() {
        std::unique_ptr<scan::ScanSession> session;

        while (true) {
            Snapshot snapshot;
            {
                std::unique_lock<std::mutex> lock(this->m_mutex);
                this->m_scanReady.wait(lock, [&] { return this->m_stop || !this->m_snapshots.empty(); });
                if (this->m_stop) return;

                snapshot = std::move(this->m_snapshots.front());
                this->m_snapshots.pop_front();
            }

            size_t const size = snapshot.data.size();
            try {
                if (session == nullptr) session = this->m_scanner.newSession();
                this->scanSnapshot(*session, *snapshot.job, snapshot.data.data(), size, snapshot.index, snapshot.position);
            } catch (...) {
                std::lock_guard<std::mutex> const guard(this->m_mutex);
                snapshot.job->failure = std::current_exception();
            }

            std::vector<uint8_t>().swap(snapshot.data);
            {
                std::lock_guard<std::mutex> const guard(this->m_mutex);
                this->m_bytesInFlight -= size;
            }
            this->m_spaceFreed.notify_all();
            this->release(*snapshot.job);
        }
    }

    void RegionAnalyzer::scanSnapshot(
        scan::ScanSession& session,
        Job& job,
        uint8_t const* data,
        size_t size,
        uint64_t index,
        TTD::Replay::Position const& position
    ) {
        Stopwatch const watch;
        scan::ScanResult const result = session.scan(data, size);
        this->m_yaraUs += watch.elapsedUs();

        if (result.error == 0 && result.matches.empty()) return;

        std::lock_guard<std::mutex> const guard(job.mutex);
        if (result.error != 0) {
            ++job.scanErrors;
            job.lastScanError = result.error;
            return;
        }

        job.matches.add(result.matches, index, position);

        if (this->m_options.dumpSnapshots && index < job.firstMatchIndex) {
            job.firstMatch.assign(data, data + size);
            job.firstMatchIndex = index;
            job.firstMatchPosition = position;
        }
    }

    void RegionAnalyzer::release(Job& job) {
        // Notified under the lock: the waiter may drop the last reference as soon as it wakes
        std::lock_guard<std::mutex> const guard(this->m_mutex);
        if (--job.claims == 0) this->m_jobDone.notify_all();
    }
}
