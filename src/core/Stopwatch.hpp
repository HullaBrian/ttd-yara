#ifndef TTDYARA_CORE_STOPWATCH_HPP
#define TTDYARA_CORE_STOPWATCH_HPP

#include <chrono>
#include <cstdint>

namespace ttdyara {
    // Wall-clock elapsed time for one stage of a run. Only ever read at stage boundaries, never per
    // write or per replay callback, where a clock read would show up in a profile.
    class Stopwatch {
        public:
            Stopwatch() : m_start(std::chrono::steady_clock::now()) {}

            void restart() { this->m_start = std::chrono::steady_clock::now(); }

            uint64_t elapsedMs() const {
                auto const elapsed = std::chrono::steady_clock::now() - this->m_start;

                return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count());
            }

            uint64_t elapsedUs() const {
                auto const elapsed = std::chrono::steady_clock::now() - this->m_start;

                return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(elapsed).count());
            }
        private:
            std::chrono::steady_clock::time_point m_start;
    };

    // Adds one interval to a running total, so a stage entered many times reports its sum. The total
    // is in microseconds: a stage entered once per YARA scan or per seek usually takes well under a
    // millisecond, and summing whole milliseconds would count each of those intervals as zero.
    class ScopedTimer {
        public:
            explicit ScopedTimer(uint64_t& totalUs) : m_total(totalUs) {}
            ~ScopedTimer() { this->m_total += this->m_watch.elapsedUs(); }

            ScopedTimer(ScopedTimer const&) = delete;
            ScopedTimer& operator=(ScopedTimer const&) = delete;
        private:
            uint64_t& m_total;
            Stopwatch m_watch;
    };
}

#endif
