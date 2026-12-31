#ifndef TTDYARA_DISCOVERY_PROCESSACTIVITY_HPP
#define TTDYARA_DISCOVERY_PROCESSACTIVITY_HPP

#include <cstdint>

#include <TTD/IReplayEngine.h>

namespace ttdyara::discovery {
    // What the program did to another process's memory through one handle value. The contents
    // written there are not in the trace, so this is all that can be said about it.
    struct ProcessActivity {
        uint64_t handle = 0;
        TTD::Replay::Position firstAt = TTD::Replay::Position::Max;
        uint32_t allocations = 0;
        uint32_t mappings = 0;
        uint32_t protections = 0;
        uint32_t writes = 0;
        uint32_t releases = 0;
        uint32_t executable = 0;    // of the allocations, mappings and protections
        uint64_t bytesWritten = 0;  // as requested; a write can stop short

        uint32_t calls() const {
            return this->allocations + this->mappings + this->protections + this->writes + this->releases;
        }
    };
}

#endif
