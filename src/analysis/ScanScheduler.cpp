#include "ScanScheduler.hpp"

#include <algorithm>

namespace ttdyara::analysis {
    namespace {
        // Writes between cancellation polls. A scan is expensive enough to be worth checking every
        // time; the write loop is not.
        constexpr uint64_t CancelPollInterval = 0x10000;
    }

    void DirtyIntervals::add(uint64_t low, uint64_t high) {
        if (low >= high) return;

        auto it = this->m_intervals.lower_bound(low);

        // The interval starting before 'low' may reach into (or up to) it
        if (it != this->m_intervals.begin()) {
            auto previous = std::prev(it);
            if (previous->second >= low) it = previous;
        }

        // Nothing touches [low, high): it stands alone
        if (it == this->m_intervals.end() || it->first > high) {
            this->m_intervals.emplace(low, high);
            return;
        }

        // Grow the lowest interval that touches this one and absorb the rest into it. Extending in
        // place avoids a node free plus alloc on every sequential write, which is the common case.
        auto merged = it;
        high = (std::max)(high, merged->second);

        for (++it; it != this->m_intervals.end() && it->first <= high; ) {
            high = (std::max)(high, it->second);
            it = this->m_intervals.erase(it);
        }

        merged->second = high;

        // Starting below the interval we merged into means rekeying. Moving the node avoids an
        // alloc, and ordering holds because anything below 'merged' ends before 'low'.
        if (low < merged->first) {
            auto node = this->m_intervals.extract(merged);
            node.key() = low;
            this->m_intervals.insert(std::move(node));
        }
    }

    bool DirtyIntervals::overlaps(uint64_t low, uint64_t high) const {
        if (low >= high) return false;

        auto it = this->m_intervals.lower_bound(low);

        // First interval starting at or after 'low'
        if (it != this->m_intervals.end() && it->first < high) return true;

        // Otherwise only the one starting before 'low' can reach into the range
        if (it != this->m_intervals.begin()) {
            auto previous = std::prev(it);
            if (previous->second > low) return true;
        }

        return false;
    }

    unsigned ScanScheduler::computeStride(size_t writeCount, bool executable, ScanConfig const& config) {
        if (config.fullScan) return 1;

        unsigned stride = executable ? 1u : (std::max)(1u, config.nonExecScanInterval);

        if (config.maxScansPerRegion > 0 && writeCount > 0) {
            uint64_t const capped = (writeCount + config.maxScansPerRegion - 1) / config.maxScansPerRegion;
            stride = (std::max)(stride, static_cast<unsigned>((std::min<uint64_t>)(capped, 0xFFFFFFFFull)));
        }

        return stride;
    }

    ScanStats ScanScheduler::run(
        WriteLog const& writeLog,
        uint64_t regionBase,
        uint64_t regionSize,
        bool executable,
        ScanCallback const& onScan
    ) {
        ScanStats stats;
        stats.stride = computeStride(writeLog.size(), executable, this->m_config);
        if (writeLog.empty() || regionSize == 0) return stats;

        ShadowReconstructor shadow(regionBase, regionSize);
        DirtyIntervals dirty;
        uint64_t writesSinceScan = 0;
        uint64_t writesUntilCancelCheck = CancelPollInterval;

        // Walked a chunk at a time so the inner loop stays a flat array scan
        for (size_t chunkIndex = 0; chunkIndex < writeLog.chunkCount(); ++chunkIndex) {
            for (WriteEvent const& writeEvent : writeLog.chunk(chunkIndex)) {
                if (--writesUntilCancelCheck == 0) {
                    writesUntilCancelCheck = CancelPollInterval;
                    if (this->m_cancel.cancelled()) {
                        stats.cancelled = true;
                        return stats;
                    }
                }

                ShadowReconstructor::Clip clipped;
                if (!shadow.clip(writeEvent, clipped)) continue;

                uint64_t const low = clipped.offset;
                uint64_t const high = clipped.offset + clipped.length;

                // Scan when this write is about to destroy non-zero bytes written since the last
                // scan. The cheap stride compare leads: the other two predicates walk a tree and a
                // byte range.
                if (writesSinceScan >= stats.stride && dirty.overlaps(low, high) && shadow.anyNonZero(low, clipped.length)) {
                    onScan(shadow.data(), shadow.size(), writeEvent.position);
                    ++stats.scanCount;
                    dirty.clear();
                    writesSinceScan = 0;
                }

                shadow.apply(writeLog.bytes(writeEvent), clipped);
                dirty.add(low, high);
                ++writesSinceScan;
            }
        }

        // The final state always gets scanned: it is where a fully-unpacked region ends up
        if (shadow.hasNonZero()) {
            onScan(shadow.data(), shadow.size(), writeLog.lastPosition());
            ++stats.scanCount;
        }

        return stats;
    }
}
