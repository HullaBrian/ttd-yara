#include "WriteCollector.hpp"

#include "../core/Errors.hpp"
#include "ParallelReplay.hpp"

#include <algorithm>
#include <atomic>
#include <memory>
#include <mutex>

namespace ttdyara::ttd {
    namespace {
        // A watchpoint hit reports one instruction's store, so the widest real hit is a vector
        // register. The scratch buffer starts here and only ever grows, which keeps the callback
        // allocation-free in the steady state without capping how wide a write may be.
        constexpr size_t InitialScratchBytes = 512;

        // What one engine thread keeps
        struct Shard {
            std::vector<analysis::WriteLog> logs;  // one per region
            std::vector<uint8_t> scratch;
            // Writes cluster inside one region, so the previous hit's region is nearly always the
            // right answer and the search is skipped entirely
            size_t lastIndex = 0;
            uint32_t demotionsSeen = 0;
        };
    }

    BatchWrites WriteCollector::collectBatchWrites(
        TraceSession& traceSession,
        std::span<discovery::Region const> regions,
        uint64_t budgetBytes_
    ) {
        BatchWrites collected;
        collected.parts.resize(regions.size());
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

        uint64_t const budgetBytes = (budgetBytes_ != 0) ? budgetBytes_ : UINT64_MAX;
        std::atomic<uint64_t> batchBytes{ 0 };
        auto const regionBytes = std::make_unique<std::atomic<uint64_t>[]>(regions.size());
        auto const demoted = std::make_unique<std::atomic<bool>[]>(regions.size());
        std::atomic<uint32_t> demotions{ 0 };
        std::mutex demotionMutex;
        std::atomic<bool> failed{ false };
        PerThread<Shard> shards;

        // The biggest contributor is the one to drop: it is both the most memory reclaimed and the
        // region that would most benefit from a pass to itself
        auto demoteLargest = [&] {
            std::lock_guard<std::mutex> const guard(demotionMutex);
            if (batchBytes.load() <= budgetBytes) return;  // another thread got here first

            size_t victim = 0;
            uint64_t worst = 0;
            for (size_t candidate = 0; candidate < regions.size(); ++candidate) {
                if (demoted[candidate]) continue;

                uint64_t const bytes = regionBytes[candidate].load();
                if (bytes < worst) continue;

                worst = bytes;
                victim = candidate;
            }

            demoted[victim] = true;
            batchBytes -= regionBytes[victim].exchange(0);
            ++demotions;
        };

        // The callback only gets an IThreadView, whose queries are always ThreadLocal, which is
        // exactly right: the writing thread has the bytes it just wrote, where a later query on a
        // cursor would see zeros.
        auto onWrite = [&](TTD::Replay::ICursorView::MemoryWatchpointResult const& watchpoint, TTD::Replay::IThreadView const* thread) noexcept -> bool {
            try {
                Shard& shard = shards.local();
                if (shard.logs.empty()) {
                    shard.logs.resize(regions.size());
                    shard.scratch.resize(InitialScratchBytes);
                }

                // Only the owning thread may touch its logs, so each frees its own share of a
                // region that was dropped
                uint32_t const demotionsNow = demotions.load(std::memory_order_acquire);
                if (shard.demotionsSeen != demotionsNow) {
                    shard.demotionsSeen = demotionsNow;
                    for (size_t i = 0; i < regions.size(); ++i) {
                        if (demoted[i]) shard.logs[i] = analysis::WriteLog();
                    }
                }

                uint64_t const writeLow = static_cast<uint64_t>(watchpoint.Address);
                uint64_t const writeHigh = writeLow + watchpoint.Size;

                size_t index = shard.lastIndex;
                if (writeLow < bases[index] || writeLow >= ends[index]) {
                    // First region whose base is above this write, stepped back one to the region
                    // that could contain it
                    index = static_cast<size_t>(std::upper_bound(bases.begin(), bases.end(), writeLow) - bases.begin());
                    if (index == 0) {
                        // Below every region, but a wide store can still reach up into the first
                        if (writeHigh <= bases[0]) return false;
                    } else {
                        --index;
                    }
                    shard.lastIndex = index;
                }

                // Regions do not overlap but they can abut, so one store can straddle two of them
                for (; index < bases.size() && bases[index] < writeHigh; ++index) {
                    uint64_t const low = (std::max)(writeLow, bases[index]);
                    uint64_t const high = (std::min)(writeHigh, ends[index]);
                    if (low >= high) continue;

                    if (demoted[index].load(std::memory_order_relaxed)) continue;

                    size_t const want = static_cast<size_t>(high - low);
                    if (want > shard.scratch.size()) shard.scratch.resize(want);

                    TTD::Replay::MemoryBuffer const buffer = thread->QueryMemoryBuffer(
                        TTD::GuestAddress{ low },
                        TTD::BufferView{ shard.scratch.data(), want }
                    );
                    if (buffer.Memory.Size == 0) continue;  // nothing recorded here to reconstruct with

                    uint64_t const committed = shard.logs[index].append(
                        thread->GetPosition(),
                        static_cast<uint32_t>(low - bases[index]),
                        shard.scratch.data(),
                        static_cast<uint32_t>(buffer.Memory.Size)
                    );
                    if (committed == 0) continue;

                    // The batch total first, so a demotion can never subtract bytes it lacks
                    uint64_t const total = batchBytes.fetch_add(committed) + committed;
                    regionBytes[index] += committed;
                    if (total > budgetBytes) demoteLargest();
                }
            } catch (...) {
                failed = true;  // out of memory; reported once the replay has unwound
                return true;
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

        bool const completed = replayWholeTrace(cursor.get(), this->m_cancel);
        if (failed) throw TraceError("Ran out of memory while collecting writes; lower the batch budget or the regions per batch");
        if (!completed) return collected;

        for (size_t i = 0; i < regions.size(); ++i) collected.demoted[i] = demoted[i];
        shards.each([&](Shard& shard) {
            for (size_t i = 0; i < shard.logs.size(); ++i) {
                if (!collected.demoted[i] && !shard.logs[i].empty()) collected.parts[i].push_back(std::move(shard.logs[i]));
            }
        });

        return collected;
    }

    std::vector<analysis::WriteLog> WriteCollector::collectRegionWrites(TraceSession& traceSession, discovery::Region const& region) {
        if (region.size == 0) return {};

        // No budget: a solo pass is what a demoted region falls back to, and it has the run to itself
        BatchWrites collected = this->collectBatchWrites(traceSession, std::span(&region, 1), 0);

        return std::move(collected.parts.front());
    }
}
