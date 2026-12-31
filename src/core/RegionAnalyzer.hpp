#ifndef TTDYARA_CORE_REGIONANALYZER_HPP
#define TTDYARA_CORE_REGIONANALYZER_HPP

#include "../analysis/WriteLog.hpp"
#include "../discovery/Region.hpp"
#include "../report/AnalysisReport.hpp"
#include "../report/MatchAggregator.hpp"
#include "../scan/Scanner.hpp"
#include "Cancel.hpp"
#include "Log.hpp"
#include "ScanOptions.hpp"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <exception>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace ttdyara {
    // Rebuilds regions and scans their snapshots on worker threads. A few builders each replay one
    // region's writes and hand copies of the states worth scanning to a pool of scanners, so one
    // big region keeps every core busy just as many small ones do. What a region reports does not
    // depend on the order its scans finish in.
    //
    // Workers never call the host: logging, dumping and cancellation polling all happen in wait(),
    // on the thread that calls it.
    class RegionAnalyzer {
        public:
            class Job;

            RegionAnalyzer(ScanOptions const& options, scan::Scanner& scanner, Log const& log, CancelToken const& cancel);
            ~RegionAnalyzer();

            RegionAnalyzer(RegionAnalyzer const&) = delete;
            RegionAnalyzer& operator=(RegionAnalyzer const&) = delete;

            // Queues a region. writes holds its log as the collector left it, one part per thread.
            std::shared_ptr<Job> submit(discovery::Region const& region, std::vector<analysis::WriteLog> writes);

            // Blocks until the region is done and returns its report. Rethrows what stopped it.
            // Returns early, with an incomplete report, when the run was cancelled.
            report::RegionReport wait(Job& job);

            // Time spent inside YARA so far, summed over the scanning threads
            uint64_t yaraUs() const { return this->m_yaraUs.load(); }
        private:
            struct Snapshot {
                std::shared_ptr<Job> job;
                std::vector<uint8_t> data;
                uint64_t index = 0;
                TTD::Replay::Position position;
            };

            void buildLoop();
            void scanLoop();
            void build(std::shared_ptr<Job> const& job, scan::ScanSession& session);
            void scanSnapshot(
                scan::ScanSession& session,
                Job& job,
                uint8_t const* data,
                size_t size,
                uint64_t index,
                TTD::Replay::Position const& position
            );
            // Gives up one claim on the job and reports it finished when that was the last
            void release(Job& job);

            ScanOptions const& m_options;
            scan::Scanner& m_scanner;
            Log const& m_log;
            CancelToken const& m_cancel;

            // Guards the queues, the bytes in flight and every job's completion state
            std::mutex m_mutex;
            std::condition_variable m_buildReady;
            std::condition_variable m_scanReady;
            std::condition_variable m_spaceFreed;
            std::condition_variable m_jobDone;
            std::deque<std::shared_ptr<Job>> m_builds;
            std::deque<Snapshot> m_snapshots;
            uint64_t m_bytesInFlight = 0;

            // Set to unwind: by a cancelled run, and by the destructor
            std::atomic<bool> m_stop{ false };
            std::atomic<uint64_t> m_yaraUs{ 0 };
            std::vector<std::thread> m_threads;
    };
}

#endif
