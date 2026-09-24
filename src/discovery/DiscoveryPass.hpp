#ifndef TTDYARA_DISCOVERY_DISCOVERYPASS_HPP
#define TTDYARA_DISCOVERY_DISCOVERYPASS_HPP

#include "../core/Cancel.hpp"
#include "../core/Log.hpp"
#include "../ttd/CallCapturer.hpp"
#include "../ttd/CallSweeper.hpp"
#include "../ttd/CallWatcher.hpp"
#include "../ttd/TraceSession.hpp"
#include "DiscoveryStrategy.hpp"
#include "Region.hpp"
#include "RegionProviders.hpp"

#include <memory>
#include <utility>
#include <vector>

namespace ttdyara::discovery {
    // Turns a trace into the set of memory regions worth scanning: every provider's watched
    // functions are captured together, then each provider is asked to turn what it captured into
    // regions.
    class DiscoveryPass {
        public:
            DiscoveryPass(Log const& log, CancelToken cancel = {}, DiscoveryStrategy strategy = DiscoveryStrategy::CallReturn)
                : m_log(log)
                , m_cancel(std::move(cancel))
                , m_strategy(strategy)
                , m_watcher(makeWatcher(strategy))
            {
                this->m_watcher->setOutParamRetry(&this->m_outParamRetry);
            }

            // Providers finalize in registration order, so one that only reclassifies regions
            // (NtProtectVirtualMemory) has to be registered after the ones that add them.
            template <typename TProvider>
            void addProvider(ttd::TraceSession& traceSession) {
                auto provider = std::make_unique<TProvider>();
                provider->setOutParamRetry(&this->m_outParamRetry);
                provider->registerBreakpoints(traceSession.engine(), *this->m_watcher, this->m_log);
                this->m_providers.push_back(std::move(provider));
            }

            // Captures every watched call, then finalizes each provider. Returns an empty set when
            // cancellation cut the replay short.
            MemoryRegions run(ttd::TraceSession& traceSession);

            // Replays the last run() performed: capturing the calls, plus the shared read-back pass
            // when there were deferred out-params to recover. Reported so the replay count the tool
            // prints stays honest about what discovery costs.
            uint32_t replayPasses() const { return this->m_replayPasses; }
        private:
            static std::unique_ptr<ttd::CallWatcher> makeWatcher(DiscoveryStrategy strategy) {
                if (strategy == DiscoveryStrategy::ExecuteSweep) return std::make_unique<ttd::CallSweeper>();

                return std::make_unique<ttd::CallCapturer>();
            }

            Log m_log;
            CancelToken m_cancel;
            DiscoveryStrategy m_strategy;
            std::unique_ptr<ttd::CallWatcher> m_watcher;
            // Shared by the watcher and every provider: providers register the out-params they
            // could not read, the watcher retries them as the replay goes past
            ttd::OutParamRetry m_outParamRetry;
            uint32_t m_replayPasses = 0;
            std::vector<std::unique_ptr<RegionProvider>> m_providers;
    };
}

#endif
