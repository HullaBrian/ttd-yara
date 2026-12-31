#include "ParallelReplay.hpp"

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <exception>

namespace ttdyara::ttd {
    namespace {
        constexpr std::chrono::milliseconds CancelPollInterval{ 50 };
        // Measured in ida-ttd: more cursors than this gain little, and each holds its own cache
        constexpr size_t MaxWorkers = 16;
    }

    bool replayWholeTrace(TTD::Replay::ICursorView* cursor, CancelToken const& cancel, TTD::Replay::ReplayFlags extraFlags) {
        cursor->SetReplayFlags(extraFlags);
        cursor->SetPosition(TTD::Replay::Position::Min);

        std::mutex mutex;
        std::condition_variable finished;
        bool done = false;

        // The replay gets a thread of its own so this one can poll the host, which is promised
        // callbacks on the thread that started the scan, even across a stretch with no hits
        std::thread replay([&] {
            cursor->ReplayForward();

            std::lock_guard<std::mutex> const guard(mutex);
            done = true;
            finished.notify_one();
        });

        bool stopped = false;
        std::unique_lock<std::mutex> lock(mutex);
        while (!finished.wait_for(lock, CancelPollInterval, [&] { return done; })) {
            lock.unlock();
            // Repeated on every poll: an interrupt that lands before the replay starts is lost
            if (cancel.cancelled()) {
                stopped = true;
                cursor->InterruptReplay();
            }
            lock.lock();
        }
        lock.unlock();
        replay.join();

        return !stopped;
    }

    bool forEachParallel(
        size_t items,
        CancelToken const& cancel,
        std::function<std::function<void(size_t)>()> const& makeWorker
    ) {
        if (items == 0) return true;

        size_t const hardware = (std::max<size_t>)(1, std::thread::hardware_concurrency());
        size_t const workers = (std::min)({ items, hardware, MaxWorkers });

        std::atomic<size_t> next{ 0 };
        std::atomic<bool> stop{ false };
        std::mutex mutex;
        std::condition_variable finished;
        size_t running = workers;
        std::exception_ptr failure;

        std::vector<std::jthread> pool;
        pool.reserve(workers);
        for (size_t worker = 0; worker < workers; ++worker) {
            pool.emplace_back([&] {
                std::exception_ptr error;
                try {
                    std::function<void(size_t)> const work = makeWorker();
                    for (size_t item = next++; item < items && !stop; item = next++) work(item);
                } catch (...) {
                    error = std::current_exception();
                    stop = true;
                }

                std::lock_guard<std::mutex> const guard(mutex);
                if (error && !failure) failure = error;
                --running;
                finished.notify_one();
            });
        }

        bool cancelled = false;
        std::unique_lock<std::mutex> lock(mutex);
        while (!finished.wait_for(lock, CancelPollInterval, [&] { return running == 0; })) {
            lock.unlock();
            if (cancel.cancelled()) {
                cancelled = true;
                stop = true;
            }
            lock.lock();
        }
        lock.unlock();
        pool.clear();  // joins

        if (failure) std::rethrow_exception(failure);

        return !cancelled;
    }
}
