#include "WriteCollector.hpp"

#include <algorithm>

namespace ttdyara::ttd {
    namespace {
        // Watchpoint hits are frequent enough that polling cancellation on every one of them shows
        // up in a profile, so it is done on a countdown instead
        constexpr uint32_t CancelPollInterval = 0x4000;

        // A watchpoint hit reports one instruction's store, so the widest real hit is a vector
        // register. The scratch buffer starts here and only ever grows, which keeps the callback
        // allocation-free in the steady state without capping how wide a write may be.
        constexpr size_t InitialScratchBytes = 512;
    }

    BatchWrites WriteCollector::collectBatchWrites(
        TraceSession& traceSession,
        std::span<discovery::Region const> regions,
        uint64_t budgetBytes_
    ) {
        BatchWrites collected;
        collected.logs.resize(regions.size());
        collected.demoted.assign(regions.size(), false);

        if (regions.empty()) return collected;

        // Flat parallel arrays rather than the Region structs: the callback fires once per write in
        // the whole batch, and a binary search over packed uint64_t is the cheapest way to find
        // which region a hit belongs to.
        std::vector<uint64_t> bases;
        std::vector<uint64_t> ends;
        bases.reserve(regions.size());
        ends.reserve(regions.size());
        for (discovery::Region const& region : regions) {
            bases.push_back(region.base);
            ends.push_back(region.end());
        }

        uint32_t writesUntilCancelCheck = CancelPollInterval;
        // Tracked incrementally: append reports only what it newly committed, so this stays a
        // running add rather than a re-sum over every log on the hot path
        uint64_t batchBytes = 0;
        uint64_t const budgetBytes = (budgetBytes_ != 0) ? budgetBytes_ : UINT64_MAX;
        // Writes cluster inside one region, so the previous hit's region is nearly always the right
        // answer and the search is skipped entirely
        size_t lastIndex = 0;
        std::vector<uint8_t> scratch(InitialScratchBytes);

        // The callback only gets an IThreadView, whose queries are always ThreadLocal, which is
        // exactly right: the writing thread has the bytes it just wrote, where a later query on a
        // cursor would see zeros.
        auto onWrite = [&](TTD::Replay::ICursorView::MemoryWatchpointResult const& watchpoint, TTD::Replay::IThreadView const* thread) -> bool {
            if (--writesUntilCancelCheck == 0) {
                writesUntilCancelCheck = CancelPollInterval;
                if (this->m_cancel.cancelled()) return true;  // stop the replay
            }

            uint64_t const writeLow = static_cast<uint64_t>(watchpoint.Address);
            uint64_t const writeHigh = writeLow + watchpoint.Size;

            size_t index = lastIndex;
            if (writeLow < bases[index] || writeLow >= ends[index]) {
                // First region whose base is above this write, stepped back one to the region that
                // could contain it
                index = static_cast<size_t>(std::upper_bound(bases.begin(), bases.end(), writeLow) - bases.begin());
                if (index == 0) {
                    // Below every region, but a wide store can still reach up into the first one
                    if (writeHigh <= bases[0]) return false;
                } else {
                    --index;
                }
                lastIndex = index;
            }

            // Regions do not overlap but they can abut, so one store can straddle two of them
            for (; index < bases.size() && bases[index] < writeHigh; ++index) {
                uint64_t const low = (std::max)(writeLow, bases[index]);
                uint64_t const high = (std::min)(writeHigh, ends[index]);
                if (low >= high) continue;

                if (collected.demoted[index]) continue;  // already dropped; nothing more is kept

                analysis::WriteLog& writeLog = collected.logs[index];

                size_t const want = static_cast<size_t>(high - low);
                if (want > scratch.size()) scratch.resize(want);

                TTD::Replay::MemoryBuffer buffer = thread->QueryMemoryBuffer(
                    TTD::GuestAddress{ low },
                    TTD::BufferView{ scratch.data(), want }
                );
                if (buffer.Memory.Size == 0) continue;  // nothing recorded here; nothing to reconstruct with

                batchBytes += writeLog.append(
                    thread->GetPosition(),
                    static_cast<uint32_t>(low - bases[index]),
                    scratch.data(),
                    static_cast<uint32_t>(buffer.Memory.Size)
                );

                // The budget covers the batch as a whole, so one big region does not get squeezed
                // just because it shares a pass with 60 small ones. When the batch as a whole is
                // over, the biggest contributor is the one to drop: it is both the most memory
                // reclaimed and the region that would most benefit from a pass to itself.
                if (batchBytes > budgetBytes) {
                    size_t victim = 0;
                    uint64_t worst = 0;
                    for (size_t candidate = 0; candidate < collected.logs.size(); ++candidate) {
                        if (collected.demoted[candidate]) continue;

                        uint64_t const bytes = collected.logs[candidate].memoryBytes();
                        if (bytes < worst) continue;

                        worst = bytes;
                        victim = candidate;
                    }

                    collected.demoted[victim] = true;
                    collected.logs[victim] = analysis::WriteLog();
                    batchBytes -= (std::min)(batchBytes, worst);
                }
            }

            return false;  // observe only: never stop the replay
        };

        TTD::Replay::UniqueCursor cursor = traceSession.newCursor();

        // One watchpoint per region, all sharing the one callback above. This is what turns a
        // replay per region into a replay per batch.
        for (discovery::Region const& region : regions) {
            cursor->AddMemoryWatchpoint(TTD::Replay::MemoryWatchpointData{
                .Address = TTD::GuestAddress{ region.base },
                .Size = region.size,
                .AccessMask = TTD::Replay::DataAccessMask::Write,  // Write yields the new (post-write) value
            });
        }

        cursor->SetMemoryWatchpointCallback(onWrite);
        cursor->SetEventMask(TTD::Replay::EventMask::MemoryWatchpoint);
        // Sequential replay keeps the callbacks single threaded and in chronological order
        cursor->SetReplayFlags(TTD::Replay::ReplayFlags::ReplaySegmentsSequentially);
        cursor->SetPosition(TTD::Replay::Position::Min);
        cursor->ReplayForward();

        return collected;
    }

    analysis::WriteLog WriteCollector::collectRegionWrites(TraceSession& traceSession, discovery::Region const& region) {
        if (region.size == 0) return analysis::WriteLog();

        // No budget: a solo pass is what a demoted region falls back to, and it has the run to itself
        BatchWrites collected = this->collectBatchWrites(traceSession, std::span(&region, 1), 0);

        return std::move(collected.logs.front());
    }
}
