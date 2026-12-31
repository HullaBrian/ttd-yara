#ifndef TTDYARA_DISCOVERY_DISCOVERYPASS_HPP
#define TTDYARA_DISCOVERY_DISCOVERYPASS_HPP

#include "../core/Cancel.hpp"
#include "../core/Log.hpp"
#include "../ttd/TraceSession.hpp"
#include "DiscoveryStrategy.hpp"
#include "Region.hpp"

#include <cstdint>
#include <utility>

namespace ttdyara::discovery {
    // Discovers address-space changes from KernelCall gap events. Gap events are emitted below
    // guest control, so this sees both ordinary ntdll calls and hand-written direct syscalls.
    // A second replay resolves kernel-written out-parameters and NTSTATUS values.
    class DiscoveryPass {
        public:
            DiscoveryPass(Log const& log, CancelToken cancel = {}, DiscoveryStrategy = DiscoveryStrategy::CallReturn)
                : m_log(log)
                , m_cancel(std::move(cancel))
            {}

            MemoryRegions run(ttd::TraceSession& traceSession);

            uint32_t replayPasses() const { return this->m_replayPasses; }
        private:
            Log m_log;
            CancelToken m_cancel;
            uint32_t m_replayPasses = 0;
    };
}

#endif
