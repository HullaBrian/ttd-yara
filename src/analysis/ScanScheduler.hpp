#ifndef TTDYARA_ANALYSIS_SCANSCHEDULER_HPP
#define TTDYARA_ANALYSIS_SCANSCHEDULER_HPP

#include "../core/Cancel.hpp"
#include "ShadowReconstructor.hpp"
#include "WriteLog.hpp"

#include <cstdint>
#include <functional>
#include <utility>
#include <vector>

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

    // The bytes written since the last scan, one bit each. A write landing on one of these is about
    // to destroy bytes no scan has seen yet, which is the scan trigger. A bitmap rather than a set
    // of ranges because both calls run once per write, and a store covers one or two words of it.
    class DirtyBytes {
        public:
            explicit DirtyBytes(uint64_t size) : m_words(static_cast<size_t>((size + 63) / 64), 0) {}

            // Ranges are half open and must lie inside the size given above
            void add(uint64_t low, uint64_t high);
            bool overlaps(uint64_t low, uint64_t high) const;
            void clear();
        private:
            std::vector<uint64_t> m_words;
            // The words touched since the last clear, so clearing a large region stays cheap
            size_t m_firstWord = SIZE_MAX;
            size_t m_lastWord = 0;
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
