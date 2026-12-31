#ifndef TTDYARA_TTD_GUESTARCH_HPP
#define TTDYARA_TTD_GUESTARCH_HPP

#include <cstdint>

namespace ttdyara::ttd {
    // What a traced module was compiled for. A trace is not necessarily one of these throughout:
    // under WoW64 a 32-bit program runs alongside the 64-bit ntdll that services its syscalls, and
    // both halves appear in the same trace.
    enum class GuestArch : uint8_t {
        Unknown,  // neither of the two conventions below, e.g. an ARM64 module
        X86,
        X64,
    };

    char const* archName(GuestArch arch);
}

#endif
