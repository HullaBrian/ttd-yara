#include "ScanScheduler.hpp"

#include <algorithm>

namespace ttdyara::analysis {
    namespace {
        // Writes between cancellation polls. A scan is expensive enough to be worth checking every
        // time; the write loop is not.
        constexpr uint64_t CancelPollInterval = 0x10000;

        // The bits of one 64-byte word that [low, high) covers, 'first' and 'last' being the words
        // its ends fall in
        uint64_t wordMask(size_t word, size_t first, size_t last, uint64_t low, uint64_t high) {
            uint64_t mask = ~0ull;
            if (word == first) mask &= ~0ull << (low % 64);
            if (word == last) mask &= ~0ull >> (63 - (high - 1) % 64);

            return mask;
        }
    }

    void DirtyBytes::add(uint64_t low, uint64_t high) {
        if (low >= high) return;

        size_t const first = static_cast<size_t>(low / 64);
        size_t const last = static_cast<size_t>((high - 1) / 64);
        this->m_firstWord = (std::min)(this->m_firstWord, first);
        this->m_lastWord = (std::max)(this->m_lastWord, last);

        for (size_t word = first; word <= last; ++word) this->m_words[word] |= wordMask(word, first, last, low, high);
    }

    bool DirtyBytes::overlaps(uint64_t low, uint64_t high) const {
        if (low >= high) return false;

        size_t const first = static_cast<size_t>(low / 64);
        size_t const last = static_cast<size_t>((high - 1) / 64);
        for (size_t word = first; word <= last; ++word) {
            if ((this->m_words[word] & wordMask(word, first, last, low, high)) != 0) return true;
        }

        return false;
    }

    void DirtyBytes::clear() {
        if (this->m_firstWord == SIZE_MAX) return;

        std::fill(this->m_words.begin() + this->m_firstWord, this->m_words.begin() + this->m_lastWord + 1, uint64_t{ 0 });
        this->m_firstWord = SIZE_MAX;
        this->m_lastWord = 0;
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
        DirtyBytes dirty(regionSize);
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
                // scan. The cheap stride compare leads: the other two predicates touch
                // memory.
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
