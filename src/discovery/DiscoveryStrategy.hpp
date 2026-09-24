#ifndef TTDYARA_DISCOVERY_DISCOVERYSTRATEGY_HPP
#define TTDYARA_DISCOVERY_DISCOVERYSTRATEGY_HPP

namespace ttdyara::discovery {
    // How the watched syscalls are found. Kept in its own header so ScanOptions can name it without
    // pulling in the replay engine.
    //
    // CallReturn is the default because it measured faster, which was not the expectation: watching
    // every call and return in a 72 MB trace took 450 ms, against 883 ms for the two filtered
    // execute sweeps (remeasured on the same trace at about 440 ms against 3000 ms). One replay that the engine streams through beats two it has to seek through,
    // at least at this trace size. ExecuteSweep's cost should grow with the trace rather than with
    // the instruction count, so it is kept for the traces where that trade flips, and as an
    // independent implementation to check a suspect region set against.
    enum class DiscoveryStrategy {
        // Inspect every call and return in the trace, in one unfiltered replay.
        CallReturn = 0,
        // Seek between executions of the watched addresses, then between the return addresses those
        // calls will come back to. Two filtered replays.
        ExecuteSweep = 1,
    };
}

#endif
