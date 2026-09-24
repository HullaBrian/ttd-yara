#ifndef TTDYARA_CORE_ERRORS_HPP
#define TTDYARA_CORE_ERRORS_HPP

#include <stdexcept>
#include <string>

namespace ttdyara {
    // The library reports fatal problems as exceptions, and the C ABI turns these types back into
    // status codes. Anything else that escapes a run is reported as an internal error.

    // The trace could not be opened or replayed
    class TraceError : public std::runtime_error {
        public:
            explicit TraceError(std::string const& message) : std::runtime_error(message) {}
    };

    // The rules could not be read or compiled
    class RulesError : public std::runtime_error {
        public:
            explicit RulesError(std::string const& message) : std::runtime_error(message) {}
    };

    // A caller-supplied cancellation predicate asked for the run to stop
    class Cancelled : public std::runtime_error {
        public:
            Cancelled() : std::runtime_error("The scan was cancelled") {}
    };
}

#endif
