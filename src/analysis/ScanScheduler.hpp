#ifndef TTDYARA_ANALYSIS_SCANSCHEDULER_HPP
#define TTDYARA_ANALYSIS_SCANSCHEDULER_HPP

#include "../core/Cancel.hpp"
#include "ShadowReconstructor.hpp"
#include "WriteLog.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <utility>

namespace ttdyara::analysis {
    struct ScanConfig {
        bool fullScan = false;
        unsigned nonExecScanInterval = 50;
        unsigned maxScansPerRegion = 256;
    };

    struct ScanStats {
        unsigned stride = 1;
        unsigned scanCount = 0;
        bool cancelled = false;
    };

    // Coalesced set of byte ranges written since the last scan. A write landing on one of these is
    // about to destroy bytes no scan has seen yet, which is the scan trigger.
    class DirtyIntervals {
        public:
            void add(uint64_t low, uint64_t high);
            bool overlaps(uint64_t low, uint64_t high) const;
            void clear() { this->m_intervals.clear(); }
        private:
            // Maps interval start to interval end. Never contains overlapping or touching entries.
            std::map<uint64_t, uint64_t> m_intervals;
    };

    // Decides which of a region's intermediate states are worth scanning and hands each to the
    // caller's sink. Calls neither TTD nor YARA, so it can be exercised on synthetic write logs.
    class ScanScheduler {
        public:
            // Receives the shadow buffer as of the position that triggered the scan. The buffer is
            // reused between calls, so the sink must not retain the pointer.
            using ScanCallback = std::function<void(uint8_t const* data, size_t size, TTD::Replay::Position const& position)>;

            explicit ScanScheduler(ScanConfig config, CancelToken cancel = {})
                : m_config(config)
                , m_cancel(std::move(cancel))
            {}

            // Writes needed before an overlap-triggered scan is honored: 1 for executable regions,
            // nonExecScanInterval for data, widened further to respect maxScansPerRegion.
            static unsigned computeStride(size_t writeCount, bool executable, ScanConfig const& config);

            ScanStats run(
                WriteLog const& writeLog,
                uint64_t regionBase,
                uint64_t regionSize,
                bool executable,
                ScanCallback const& onScan
            );
        private:
            ScanConfig m_config;
            CancelToken m_cancel;
    };
}

#endif
