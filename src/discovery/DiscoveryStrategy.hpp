#ifndef TTDYARA_DISCOVERY_DISCOVERYSTRATEGY_HPP
#define TTDYARA_DISCOVERY_DISCOVERYSTRATEGY_HPP

namespace ttdyara::discovery {
    // Legacy discovery selector retained in the public options layout. Both values now use the
    // gap-event syscall census; keeping the enum avoids breaking existing API callers.
    enum class DiscoveryStrategy {
        CallReturn = 0,
        ExecuteSweep = 1,
    };
}

#endif
