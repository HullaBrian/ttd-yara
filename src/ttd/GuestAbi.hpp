#ifndef TTDYARA_TTD_GUESTABI_HPP
#define TTDYARA_TTD_GUESTABI_HPP

#include <cstdint>
#include <vector>

#include <TTD/IReplayEngine.h>
#include <TTD/IReplayEngineStl.h>
#include <TTD/IReplayEngineRegisters.h>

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

    // Everything that differs between a 32-bit and a 64-bit guest, in one value small enough to
    // copy into every watched call.
    //
    // The architecture is per watched *function*, taken from the PE headers of the module it was
    // resolved in, and never from the recording machine: TTD's GetSystemInfo reports the host, so a
    // 32-bit program recorded on an x64 box calls itself AMD64 there.
    class GuestAbi {
        public:
            constexpr GuestAbi() = default;
            constexpr explicit GuestAbi(GuestArch arch) : m_arch(arch) {}

            constexpr GuestArch arch() const { return this->m_arch; }
            constexpr bool is64Bit() const { return this->m_arch == GuestArch::X64; }
            // Width of a guest pointer, and with it of every PVOID*/PSIZE_T out-param
            constexpr uint32_t pointerSize() const { return this->is64Bit() ? 8u : 4u; }

            // Captures up to argCount arguments from a thread stopped at the callee's first
            // instruction, zero-extending each into a uint64_t.
            //
            // capturedArgs comes back *short* of argCount when the stack holding the later
            // arguments is not in the trace, because TTD answers a memory query out of one
            // contiguous recorded range and reports the shortfall only in the returned size. An
            // argument that was never recorded has no honest value, so it is absent rather than 0:
            // callers must check size() before indexing, and the leading arguments that are
            // present are still exact. On x64 the first four always are, since they come out of
            // the recorded register context; on x86 every argument is on the stack, so a short
            // read there can leave nothing at all.
            //
            // The x86 half assumes every argument occupies one 4-byte stack slot. That is exact for
            // __stdcall and __cdecl alike (they differ only in who pops, which is invisible from the
            // callee's entry) as long as no parameter is a 64-bit scalar, a double, or a by-value
            // aggregate. Every Nt* function watched here is pointers, handles and ULONGs only, so
            // the uniform layout is not an approximation for them. Anything with a wider parameter
            // would need its own per-parameter offset table.
            void captureArgs(std::vector<uint64_t>& capturedArgs, size_t argCount, TTD::Replay::IThreadView const* thread) const;

            // The address the callee will return to, read from the top of the stack at its entry
            // instruction. False when those bytes are not in the trace.
            bool readReturnAddress(TTD::Replay::IThreadView const* thread, uint64_t& returnAddress) const;
        private:
            GuestArch m_arch = GuestArch::X64;
    };
}

#endif
