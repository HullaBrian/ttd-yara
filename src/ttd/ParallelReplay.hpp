#ifndef TTDYARA_TTD_PARALLELREPLAY_HPP
#define TTDYARA_TTD_PARALLELREPLAY_HPP

#include "../core/Cancel.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

#include <TTD/IReplayEngine.h>

namespace ttdyara::ttd {
    // Replays the whole trace on 'cursor', whose watchpoints, callbacks and event mask the caller
    // has already set. The engine replays segments on as many threads as it likes, so callbacks run
    // concurrently and out of trace order: they keep their state in a PerThread and the caller
    // merges it by position afterwards. Several times faster than ReplaySegmentsSequentially, whose
    // order was only ever approximate across guest threads anyway.
    //
    // extraFlags adds to the parallel default. The host's cancel predicate is polled on the calling
    // thread only. Returns false when the run was cancelled.
    bool replayWholeTrace(
        TTD::Replay::ICursorView* cursor,
        CancelToken const& cancel,
        TTD::Replay::ReplayFlags extraFlags = TTD::Replay::ReplayFlags::None
    );

    // Shares 'items' independent pieces of work, each needing the engine at a position of its own,
    // between worker threads. A seek costs around 17 ms however near it is, and separate cursors
    // seek concurrently. makeWorker runs once on each worker, so that is where a cursor is made; the
    // function it returns is called with each item index. Returns false when cancelled. An exception
    // from a worker is rethrown here once all of them have stopped.
    bool forEachParallel(
        size_t items,
        CancelToken const& cancel,
        std::function<std::function<void(size_t)>()> const& makeWorker
    );

    // One T per thread that calls local(), so a parallel replay's callbacks never share state and
    // take no lock per event. each() visits them all once the replay is over.
    template <typename T>
    class PerThread {
        public:
            PerThread() : m_id(nextId()) {}
            PerThread(PerThread const&) = delete;
            PerThread& operator=(PerThread const&) = delete;

            T& local() {
                Slot& slot = threadSlot();
                if (slot.owner == this->m_id) return *slot.value;

                std::thread::id const self = std::this_thread::get_id();
                std::lock_guard<std::mutex> const guard(this->m_mutex);

                T* mine = nullptr;
                for (auto& [thread, value] : this->m_all) {
                    if (thread == self) mine = value.get();
                }
                if (mine == nullptr) {
                    this->m_all.emplace_back(self, std::make_unique<T>());
                    mine = this->m_all.back().second.get();
                }

                slot = Slot{ this->m_id, mine };

                return *mine;
            }

            template <typename F>
            void each(F&& visit) {
                for (auto& [thread, value] : this->m_all) visit(*value);
            }
        private:
            // Ids are never reused, so a slot left behind by a destroyed object matches nothing
            struct Slot {
                uint64_t owner = 0;
                T* value = nullptr;
            };

            static Slot& threadSlot() {
                thread_local Slot slot;
                return slot;
            }

            static uint64_t nextId() {
                static std::atomic<uint64_t> counter{ 0 };
                return ++counter;
            }

            uint64_t const m_id;
            std::mutex m_mutex;
            std::vector<std::pair<std::thread::id, std::unique_ptr<T>>> m_all;
    };
}

#endif
