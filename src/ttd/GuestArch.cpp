#include "GuestArch.hpp"

namespace ttdyara::ttd {
    char const* archName(GuestArch arch) {
        switch (arch) {
            case GuestArch::X86: return "x86";
            case GuestArch::X64: return "x64";
            default: break;
        }

        return "unknown";
    }
}
