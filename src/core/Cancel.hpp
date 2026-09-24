#ifndef TTDYARA_CORE_CANCEL_HPP
#define TTDYARA_CORE_CANCEL_HPP

#include <atomic>
#include <functional>
#include <memory>
#include <utility>

namespace ttdyara {
    // Cooperative cancellation. A run polls this between regions, between scans, and from inside
    // the replay callbacks, so a host driving a multi-minute scan can stop it. A default
    // constructed token never cancels.
    //
    // The predicate is called often and from replay callbacks, so it must be cheap and must not
    // throw. TTD's own InterruptReplay() is what actually unwinds an in-flight replay, and the
    // engine documents it as safe to call from any thread.
    class CancelToken {
        public:
            using Predicate = std::function<bool()>;

            CancelToken() = default;
            explicit CancelToken(Predicate predicate)
                : m_predicate(std::move(predicate))
                , m_latched(std::make_shared<std::atomic<bool>>(false))
            {}

            // Latches: once a run has been asked to stop it stays stopped, so the unwinding path
            // does not depend on the host's predicate answering consistently every time
            bool cancelled() const {
                if (this->m_predicate == nullptr) return false;  // a default constructed token never cancels
                if (this->m_latched->load(std::memory_order_relaxed)) return true;
                if (!this->m_predicate()) return false;

                this->m_latched->store(true, std::memory_order_relaxed);

                return true;
            }
        private:
            Predicate m_predicate;
            // Shared between copies rather than held per object: the token is copied by value into
            // the discovery pass, the write collector and the scan scheduler, and a latch set in
            // one of them has to be visible to the rest. Otherwise a predicate that only answers
            // true once (an auto-reset event, say) cancels whichever copy asked first and leaves
            // every other stage believing the run finished normally.
            std::shared_ptr<std::atomic<bool>> m_latched;
    };
}

#endif
