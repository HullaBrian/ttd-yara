#include "SymbolResolver.hpp"

#include "Memory.hpp"

#include <cstddef>
#include <cstring>
#include <algorithm>
#include <string_view>
#include <format>
#include <string>
#include <vector>

#include <windows.h>

#include <TTD/IReplayEngineStl.h>

namespace ttdyara::ttd {
    namespace {
        constexpr TTD::GuestAddress NotFound = TTD::GuestAddress::Null;
        // Longest export name considered. Nothing in ntdll comes close.
        constexpr size_t MaxExportNameLength = 255;

        // The signature and IMAGE_FILE_HEADER ahead of the optional header are laid out identically
        // in PE32 and PE32+, so only what follows them has to be read per format
        constexpr uint32_t OptionalHeaderOffset = offsetof(IMAGE_NT_HEADERS64, OptionalHeader);
        static_assert(
            OptionalHeaderOffset == offsetof(IMAGE_NT_HEADERS32, OptionalHeader),
            "PE32 and PE32+ must agree on where the optional header starts"
        );

        // The parts of an image's headers this file needs, read in a way that works for both PE
        // formats
        struct PeHeaders {
            GuestArch arch = GuestArch::Unknown;
            IMAGE_DATA_DIRECTORY exportDirectory{};
        };

        GuestArch archOf(uint16_t machine) {
            switch (machine) {
                case IMAGE_FILE_MACHINE_I386: return GuestArch::X86;
                case IMAGE_FILE_MACHINE_AMD64: return GuestArch::X64;
                default: break;
            }

            // Deliberately not falling back on the optional header's magic. An ARM64 image is PE32+
            // like an x64 one, and reading its calls as x64 would produce confidently wrong
            // arguments rather than nothing at all.
            return GuestArch::Unknown;
        }

        bool readPeHeaders(TTD::Replay::ICursorView const* cursor, TTD::GuestAddress moduleBase, PeHeaders& pe) {
            IMAGE_DOS_HEADER dosHeader{};
            if (!readMemory(cursor, moduleBase, sizeof(dosHeader), &dosHeader)) return false;
            if (dosHeader.e_magic != IMAGE_DOS_SIGNATURE) return false;

            struct {
                DWORD Signature;
                IMAGE_FILE_HEADER FileHeader;
            } ntHead{};
            if (!readMemory(cursor, moduleBase + dosHeader.e_lfanew, sizeof(ntHead), &ntHead)) return false;
            if (ntHead.Signature != IMAGE_NT_SIGNATURE) return false;

            pe.arch = archOf(ntHead.FileHeader.Machine);

            // The magic decides which optional header follows, and the two put their data
            // directories at different offsets
            TTD::GuestAddress const optionalHeader = moduleBase + dosHeader.e_lfanew + OptionalHeaderOffset;
            uint16_t magic = 0;
            if (!readMemory(cursor, optionalHeader, sizeof(magic), &magic)) return false;

            if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
                IMAGE_OPTIONAL_HEADER64 optional{};
                if (!readMemory(cursor, optionalHeader, sizeof(optional), &optional)) return false;

                pe.exportDirectory = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];

                return true;
            }

            if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
                IMAGE_OPTIONAL_HEADER32 optional{};
                if (!readMemory(cursor, optionalHeader, sizeof(optional), &optional)) return false;

                pe.exportDirectory = optional.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];

                return true;
            }

            return false;
        }

        // Reads a NUL-terminated name without requiring the whole fixed-size buffer to be readable:
        // an export name sitting near the end of a mapped range would fail a full-size read even
        // though every byte of the name itself is present.
        //
        // One query cannot do that, because QueryMemoryBuffer answers out of a single contiguous
        // *recorded* range and fills as much of the buffer as that range allows. A short answer
        // therefore means either "this range ended here, carry on from the next one" or "this is
        // all that was ever recorded", and the returned size cannot tell the two apart. Asking
        // again from where the last answer stopped is what separates them; the loop only gives up
        // when a query returns nothing at all, which is also what guarantees it terminates.
        //
        // complete says a terminator was actually seen. Without it the result is a prefix of the
        // real name, and a prefix must not be compared against a wanted name: it fails to match the
        // export it belongs to, and if it happens to stop exactly at the wanted name's length it
        // matches a longer export onto the wrong address.
        std::string readBoundedString(
            TTD::Replay::ICursorView const* cursor,
            TTD::GuestAddress address,
            size_t maxLength,
            bool& complete
        ) {
            complete = false;

            std::string name;
            char chunk[128];
            uint64_t next = static_cast<uint64_t>(address);

            while (name.size() < maxLength) {
                size_t const remaining = maxLength - name.size();
                size_t const want = (remaining < sizeof(chunk)) ? remaining : sizeof(chunk);

                TTD::Replay::MemoryBuffer const result = cursor->QueryMemoryBuffer(
                    TTD::GuestAddress{ next },
                    TTD::BufferView{ chunk, want }
                );

                size_t const recovered = static_cast<size_t>(result.Memory.Size);
                if (recovered == 0) break;  // nothing further was recorded

                for (size_t i = 0; i < want && i < recovered; ++i) {
                    if (chunk[i] == '\0') {
                        complete = true;

                        return name;
                    }

                    name.push_back(chunk[i]);
                }

                next += recovered;
            }

            // Ran out of recorded bytes, or off the end of maxLength, without a terminator
            return name;
        }
    }

    TTD::GuestAddress resolveExport(
        TTD::Replay::ICursorView const* cursor,
        TTD::GuestAddress moduleBase,
        char const* exportName,
        GuestArch* arch,
        Log const& log
    ) {
        return resolveExports(cursor, moduleBase, std::span(&exportName, 1), arch, log).front();
    }

    std::vector<TTD::GuestAddress> resolveExports(
        TTD::Replay::ICursorView const* cursor,
        TTD::GuestAddress moduleBase,
        std::span<char const* const> exportNames,
        GuestArch* arch,
        Log const& log
    ) {
        std::vector<TTD::GuestAddress> found(exportNames.size(), NotFound);
        if (arch != nullptr) *arch = GuestArch::Unknown;

        PeHeaders pe;
        if (!readPeHeaders(cursor, moduleBase, pe)) return found;

        if (arch != nullptr) *arch = pe.arch;
        if (pe.exportDirectory.Size == 0) return found;

        IMAGE_EXPORT_DIRECTORY exports{};
        if (!readMemory(cursor, moduleBase + pe.exportDirectory.VirtualAddress, sizeof(exports), &exports)) return found;

        std::vector<DWORD> functionRvas(exports.NumberOfFunctions);
        std::vector<DWORD> nameRvas(exports.NumberOfNames);
        std::vector<WORD> ordinals(exports.NumberOfNames);
        if (functionRvas.empty() || nameRvas.empty()) return found;

        if (!readMemory(cursor, moduleBase + exports.AddressOfFunctions, functionRvas.size() * sizeof(DWORD), functionRvas.data())) return found;
        if (!readMemory(cursor, moduleBase + exports.AddressOfNames, nameRvas.size() * sizeof(DWORD), nameRvas.data())) return found;
        if (!readMemory(cursor, moduleBase + exports.AddressOfNameOrdinals, ordinals.size() * sizeof(WORD), ordinals.data())) return found;

        // How many wanted names were reached at all. Not the same as having an address for them: a
        // forwarder resolves to nothing, and that is a real answer rather than an unread entry.
        size_t namesMatched = 0;
        // Entries whose name bytes are not all in the trace. Counted rather than reported one by
        // one, because a module whose name table is partly unrecorded produces a run of them.
        size_t truncatedNames = 0;

        for (DWORD i = 0; i < exports.NumberOfNames && namesMatched < exportNames.size(); ++i) {
            bool complete = false;
            std::string const name = readBoundedString(cursor, moduleBase + nameRvas[i], MaxExportNameLength, complete);

            // A prefix cannot be compared honestly against a wanted name in either direction, so
            // this entry is passed over rather than answered wrongly
            if (!complete) {
                ++truncatedNames;
                continue;
            }

            auto const wanted = std::find(exportNames.begin(), exportNames.end(), std::string_view(name));
            if (wanted == exportNames.end()) continue;

            ++namesMatched;

            WORD const ordinal = ordinals[i];
            if (ordinal >= exports.NumberOfFunctions) continue;

            DWORD const functionRva = functionRvas[ordinal];
            // An address inside the export directory is a forwarder string, not code
            if (functionRva >= pe.exportDirectory.VirtualAddress && functionRva < pe.exportDirectory.VirtualAddress + pe.exportDirectory.Size) {
                continue;
            }

            found[static_cast<size_t>(wanted - exportNames.begin())] = moduleBase + functionRva;
        }

        if (truncatedNames != 0) {
            // Not having reached a name is no evidence the export is absent: the entry naming it
            // may be one of the ones that could not be read. Having reached them all anyway leaves
            // the same fact worth no more than a debug line.
            bool const allMatched = namesMatched == exportNames.size();
            log.write(
                allMatched ? LogLevel::Debug : LogLevel::Warn,
                std::format(
                    "{} of the {} export name(s) of the module at {:#x} are not fully recorded{}",
                    truncatedNames,
                    static_cast<uint32_t>(exports.NumberOfNames),
                    static_cast<uint64_t>(moduleBase),
                    allMatched ? "" : ", so some lookups in it may be false misses"
                )
            );
        }

        return found;
    }

    TraceArchitecture traceArchitecture(TTD::Replay::IReplayEngine* engine) {
        size_t const count = engine->GetModuleLoadedEventCount();
        if (count == 0) return TraceArchitecture{};

        TTD::Replay::ModuleLoadedEvent const* moduleLoadEvents = engine->GetModuleLoadedEventList();

        TTD::Replay::UniqueCursor cursor = TTD::Replay::UniqueCursor(engine->NewCursor());
        if (!cursor) return TraceArchitecture{};

        // The load events are in trace order, so the first is the program's own image. Its headers
        // have to be read at a position where it is mapped.
        cursor->SetPosition(moduleLoadEvents[0].Position);

        PeHeaders pe;
        if (!readPeHeaders(cursor.get(), moduleLoadEvents[0].pModule->Address, pe)) return TraceArchitecture{};

        // Read but not recognised is still identified: the machine field said something, it was
        // just not one of the two this build decodes calls for
        return TraceArchitecture{ pe.arch, true };
    }
}
