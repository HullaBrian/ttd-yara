#include "GuestAbi.hpp"

#include "Memory.hpp"

namespace ttdyara::ttd {
    namespace {
        // Bytes one argument occupies on the x86 argument stack. See GuestAbi::captureArgs for why
        // one width serves every function watched here.
        constexpr uint64_t X86StackSlot = 4;

        // Arguments five and up on x64 sit above the return address and the 32-byte shadow space
        constexpr uint64_t X64FirstStackArgOffset = 0x28;
    }

    char const* archName(GuestArch arch) {
        switch (arch) {
            case GuestArch::X86: return "x86";
            case GuestArch::X64: return "x64";
            default: break;
        }

        return "unknown";
    }

    void GuestAbi::captureArgs(std::vector<uint64_t>& capturedArgs, size_t argCount, TTD::Replay::IThreadView const* thread) const {
        // Filled as it goes rather than pre-sized: an argument the trace does not hold is left off
        // the end instead of being handed over as a 0 that nothing downstream could tell from a 0
        // the guest really passed
        capturedArgs.clear();
        if (argCount == 0) return;

        // Whichever architecture this is, the callback fires at the callee's entry instruction,
        // where the stack pointer points at the return address the caller just pushed. Asking the
        // engine for it rather than reading RSP or ESP out of the register context is what keeps
        // this correct on both, and in a WoW64 trace where the two alternate call by call.
        uint64_t const stackPointer = static_cast<uint64_t>(thread->GetStackPointer());

        if (!this->is64Bit()) {
            // Nothing arrives in a register: every argument was pushed, so they run contiguously
            // from just above the return address
            std::vector<uint32_t> stackArgs(argCount, 0);

            TTD::Replay::MemoryBuffer const buffer = thread->QueryMemoryBuffer(
                TTD::GuestAddress{ stackPointer + X86StackSlot },
                TTD::BufferView{ stackArgs.data(), argCount * sizeof(uint32_t) }
            );

            // QueryMemoryBuffer answers out of a single contiguous *recorded* range and fills as
            // much of the buffer as that range allows, so a short answer is an ordinary outcome
            // and Memory.Size is the only thing that reports it. Argument slots past what came
            // back were never recorded; they are dropped rather than published as zeros.
            //
            // A partly filled trailing slot is dropped with them: integer division keeps only the
            // slots that arrived whole.
            size_t const recovered = static_cast<size_t>(buffer.Memory.Size) / sizeof(uint32_t);
            for (size_t i = 0; i < argCount && i < recovered; ++i) capturedArgs.push_back(stackArgs[i]);

            return;
        }

        TTD::Replay::RegisterContext registers = thread->GetCrossPlatformContext();
        auto const* context = reinterpret_cast<AMD64_CONTEXT const*>(&registers);

        // The register half is always available: it came out of the recorded context, not memory
        uint64_t const registerArgs[4] = { context->Rcx, context->Rdx, context->R8, context->R9 };
        size_t const fromRegisters = (argCount < 4) ? argCount : 4;
        capturedArgs.assign(registerArgs, registerArgs + fromRegisters);

        if (argCount <= 4) return;

        // The fifth argument is at RSP+0x28 rather than the RSP+0x20 that holds once a frame has
        // been set up, because the return address is still on top of the shadow space here
        size_t const fromStack = argCount - 4;
        std::vector<uint64_t> stackArgs(fromStack, 0);

        TTD::Replay::MemoryBuffer const buffer = thread->QueryMemoryBuffer(
            TTD::GuestAddress{ stackPointer + X64FirstStackArgOffset },
            TTD::BufferView{ stackArgs.data(), fromStack * sizeof(uint64_t) }
        );

        // Same short-read rule as the x86 path above, over the stack half only
        size_t const recovered = static_cast<size_t>(buffer.Memory.Size) / sizeof(uint64_t);
        for (size_t i = 0; i < fromStack && i < recovered; ++i) capturedArgs.push_back(stackArgs[i]);
    }

    bool GuestAbi::readReturnAddress(TTD::Replay::IThreadView const* thread, uint64_t& returnAddress) const {
        returnAddress = 0;

        // Whether control arrived by call or by a tail-call jmp, the word on top of the stack at
        // the entry instruction is where this function will ultimately return to
        return readPointer(thread, thread->GetStackPointer(), this->pointerSize(), returnAddress);
    }
}
