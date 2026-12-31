#include "WriteCollector.hpp"

#include "../core/Errors.hpp"
#include "ParallelReplay.hpp"

#include <algorithm>
#include <atomic>
#include <memory>
#include <mutex>
#include <span>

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
            size_t routeHint = 0;
            uint32_t demotionsSeen = 0;
        };
    }

    BatchWrites WriteCollector::collectBatchWrites(
        TraceSession& traceSession,
        size_t first,
        size_t count,
        uint64_t budgetBytes_
    ) {
        std::span<discovery::Region const> const regions = this->m_router.regions().subspan(first, count);

        BatchWrites collected;
        collected.parts.resize(regions.size());
        collected.demoted.assign(regions.size(), false);

        if (regions.empty()) return collected;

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
                TTD::Replay::Position const position = thread->GetPosition();

                // Usually one piece. A store can straddle two regions, and one that held these
                // addresses at another time may belong to a different batch.
                this->m_router.route(writeLow, writeLow + watchpoint.Size, position, shard.routeHint, [&](size_t owner, uint64_t low, uint64_t high) {
                    if (owner < first || owner >= first + regions.size()) return;

                    size_t const index = owner - first;
                    if (demoted[index].load(std::memory_order_relaxed)) return;

                    size_t const want = static_cast<size_t>(high - low);
                    if (want > shard.scratch.size()) shard.scratch.resize(want);

                    TTD::Replay::MemoryBuffer const buffer = thread->QueryMemoryBuffer(
                        TTD::GuestAddress{ low },
                        TTD::BufferView{ shard.scratch.data(), want }
                    );
                    if (buffer.Memory.Size == 0) return;  // nothing recorded here to reconstruct with

                    uint64_t const committed = shard.logs[index].append(
                        position,
                        static_cast<uint32_t>(low - regions[index].base),
                        shard.scratch.data(),
                        static_cast<uint32_t>(buffer.Memory.Size)
                    );
                    if (committed == 0) return;

                    // The batch total first, so a demotion can never subtract bytes it lacks
                    uint64_t const total = batchBytes.fetch_add(committed) + committed;
                    regionBytes[index] += committed;
                    if (total > budgetBytes) demoteLargest();
                });
            } catch (...) {
                failed = true;  // out of memory; reported once the replay has unwound
                return true;
            }

            return false;  // observe only: never stop the replay
        };

        TTD::Replay::UniqueCursor cursor = traceSession.newCursor();

        // One watchpoint per stretch of addresses, all sharing the one callback above. This is what
        // turns a replay per region into a replay per batch. Regions that shared addresses share a
        // watchpoint, or each write there would be reported once for every one of them.
        for (size_t i = 0; i < regions.size();) {
            uint64_t const low = regions[i].base;
            uint64_t high = regions[i].end();
            for (++i; i < regions.size() && regions[i].base < high; ++i) high = (std::max)(high, regions[i].end());

            cursor->AddMemoryWatchpoint(TTD::Replay::MemoryWatchpointData{
                .Address = TTD::GuestAddress{ low },
                .Size = high - low,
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

    std::vector<analysis::WriteLog> WriteCollector::collectRegionWrites(TraceSession& traceSession, size_t index) {
        // No budget: a solo pass is what a demoted region falls back to, and it has the run to itself
        BatchWrites collected = this->collectBatchWrites(traceSession, index, 1, 0);

        return std::move(collected.parts.front());
    }
}
