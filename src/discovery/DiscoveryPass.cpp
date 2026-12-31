#include "DiscoveryPass.hpp"

#include "../core/Errors.hpp"
#include "../core/Stopwatch.hpp"
#include "../ttd/Memory.hpp"
#include "../ttd/ParallelReplay.hpp"
#include "../ttd/SymbolResolver.hpp"
#include "RegionLifetimes.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <functional>
#include <iterator>
#include <map>
#include <memory>
#include <unordered_map>
#include <utility>
#include <vector>

#include <windows.h>

#include <TTD/IReplayEngine.h>
#include <TTD/IReplayEngineRegisters.h>
#include <TTD/IReplayEngineStl.h>

namespace ttdyara::discovery {
    namespace {
        using namespace TTD;
        using namespace TTD::Replay;

        constexpr uint64_t PageSize = 0x1000;
        constexpr uint64_t AllocationGranularity = 0x10000;
        constexpr uint64_t ForeignSequenceWindow = 4;
        constexpr uint64_t CurrentProcess = ~0ull;
        // How far past its return a call's out-parameters are still searched for, in steps
        constexpr uint64_t ReadbackSteps = 0x2000;
        constexpr uint32_t MemCommit = 0x1000;
        constexpr uint32_t MemReserve = 0x2000;
        constexpr uint32_t MemRelease = 0x8000;
        constexpr uint32_t MemLargePages = 0x20000000;

        enum class Operation { Allocate, Map, Protect, Free, Unmap, Write };

        // Those whose base and size arguments point at values the kernel rewrites
        bool hasOutParameters(Operation operation) {
            return operation == Operation::Allocate || operation == Operation::Map || operation == Operation::Protect;
        }

        struct SyscallSpec {
            char const* name;
            Operation operation;
            int baseSlot;       // 1-based syscall argument index
            int sizeSlot;
            int protect;        // the free type of a free
            int allocationType;
            int process;
        };

        constexpr SyscallSpec Specs[] = {
            { "NtAllocateVirtualMemory",   Operation::Allocate, 2, 4, 6, 5, 1 },
            { "NtAllocateVirtualMemoryEx", Operation::Allocate, 2, 3, 5, 4, 1 },
            { "NtMapViewOfSection",        Operation::Map,      3, 7, 10, 9, 2 },
            { "NtMapViewOfSectionEx",      Operation::Map,      3, 5, 7, 6, 2 },
            { "NtProtectVirtualMemory",    Operation::Protect,  2, 3, 4, 0, 1 },
            { "NtFreeVirtualMemory",       Operation::Free,     2, 3, 4, 0, 1 },
            { "NtUnmapViewOfSection",      Operation::Unmap,    2, 0, 0, 0, 1 },
            { "NtUnmapViewOfSectionEx",    Operation::Unmap,    2, 0, 0, 0, 1 },
            { "NtWriteVirtualMemory",      Operation::Write,    2, 4, 0, 0, 1 },
        };

        enum class ValueSource : uint8_t { None, PreCall, Derived, Searched, Recorded, Kernel };

        bool fromTrace(ValueSource source) {
            return source == ValueSource::Recorded || source == ValueSource::Kernel;
        }

        struct Event {
            Position position = Position::Invalid;
            Position windowEnd = Position::Max;
            uint32_t threadId = 0;
            SyscallSpec const* spec = nullptr;
            uint64_t processHandle = CurrentProcess;
            bool processHandleKnown = false;
            uint64_t baseSlot = 0;
            uint64_t sizeSlot = 0;
            uint64_t preBase = 0;
            uint64_t preSize = 0;
            bool preBaseKnown = false;
            bool preSizeKnown = false;
            uint64_t base = 0;
            uint64_t size = 0;
            uint32_t protection = 0;
            uint32_t allocationType = 0;
            ValueSource baseSource = ValueSource::None;
            ValueSource sizeSource = ValueSource::None;
            uint64_t returnPc = 0;
            Position returnedAt = Position::Invalid;
            int32_t status = 0;
            bool statusKnown = false;
            // The request alone says what the kernel answered, so base and size are already final
            bool settled = false;

            bool succeeded() const { return !this->statusKnown || this->status >= 0; }
            bool targetsSelf() const { return this->processHandleKnown && this->processHandle == CurrentProcess; }
        };

        struct SlotRef {
            size_t eventIndex = 0;
            bool isSize = false;
            uint64_t address = 0;
        };

        // What one engine thread saw of one out-parameter slot: the earliest access that decides it
        struct SlotAnswer {
            Position at = Position::Invalid;
            uint64_t value = 0;
            ValueSource source = ValueSource::None;
        };

        // The earliest return seen from one syscall
        struct ReturnSeen {
            Position at = Position::Invalid;
            int32_t status = 0;
            bool seen = false;
        };

        // The kernel rounds every base and size it hands back to pages, so a value that is not
        // page granular is the caller's own request, still sitting in the slot
        bool pageGranular(uint64_t value) { return value != 0 && value % PageSize == 0; }

        uint64_t sequence(Position const& position) {
            return static_cast<uint64_t>(position.Sequence);
        }

        uint32_t threadKey(IThreadView const* thread) {
            return static_cast<uint32_t>(thread->GetThreadInfo().UniqueId);
        }

        uint64_t normalizeHandle(uint64_t value, ttd::GuestArch arch) {
            if (arch != ttd::GuestArch::X86) return value;
            return static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(value)));
        }

        bool readSyscallArgument(
            IThreadView const* thread,
            RegisterContext const& registers,
            ttd::GuestArch arch,
            int oneBasedIndex,
            uint64_t& value
        ) {
            value = 0;
            if (oneBasedIndex <= 0) return false;

            uint64_t const stack = static_cast<uint64_t>(thread->GetStackPointer());
            if (arch == ttd::GuestArch::X86) {
                return ttd::readMemory(
                    thread,
                    GuestAddress{ stack + 4 + 4ull * static_cast<uint64_t>(oneBasedIndex) },
                    4,
                    &value
                );
            }

            auto const* context = reinterpret_cast<AMD64_CONTEXT const*>(&registers);
            switch (oneBasedIndex) {
                case 1: value = context->R10; return true;
                case 2: value = context->Rdx; return true;
                case 3: value = context->R8;  return true;
                case 4: value = context->R9;  return true;
                default:
                    return ttd::readMemory(
                        thread,
                        GuestAddress{ context->Rsp + 0x28 + 8ull * static_cast<uint64_t>(oneBasedIndex - 5) },
                        8,
                        &value
                    );
            }
        }

        uint32_t syscallNumber(RegisterContext const& registers, ttd::GuestArch arch) {
            if (arch == ttd::GuestArch::X86) {
                auto const* context = reinterpret_cast<X86_NT5_CONTEXT const*>(&registers);
                return context->Eax & 0xffff;
            }

            auto const* context = reinterpret_cast<AMD64_CONTEXT const*>(&registers);
            return static_cast<uint32_t>(context->Rax);
        }

        uint64_t returnPc(IThreadView const* thread, ttd::GuestArch arch) {
            if (arch == ttd::GuestArch::X64) {
                // syscall, sysenter and int 2e are all two bytes; the kernel comes back after them
                GuestAddress const pc = thread->GetProgramCounter();
                std::array<uint8_t, 2> bytes{};
                if (!ttd::readMemory(thread, pc, bytes.size(), bytes.data())) return 0;

                bool const entersKernel = (bytes[0] == 0x0f && (bytes[1] == 0x05 || bytes[1] == 0x34)) ||
                                          (bytes[0] == 0xcd && bytes[1] == 0x2e);
                return entersKernel ? static_cast<uint64_t>(pc) + 2 : 0;
            }

            uint64_t pc = 0;
            ttd::readPointer(thread, thread->GetStackPointer(), 4, pc);
            return pc;
        }

        bool decodeSsn(
            ICursorView const* cursor,
            GuestAddress address,
            ttd::GuestArch arch,
            uint32_t& ssn,
            bool allowJump = true
        ) {
            std::array<uint8_t, 16> stub{};
            if (!ttd::readMemory(cursor, address, stub.size(), stub.data(), QueryMemoryPolicy::GloballyAggressive)) return false;

            if (arch == ttd::GuestArch::X64 &&
                stub[0] == 0x4c && stub[1] == 0x8b && stub[2] == 0xd1 && stub[3] == 0xb8) {
                std::memcpy(&ssn, stub.data() + 4, sizeof(ssn));
                ssn &= 0xffff;
                return true;
            }

            if (arch == ttd::GuestArch::X86 && stub[0] == 0xb8) {
                std::memcpy(&ssn, stub.data() + 1, sizeof(ssn));
                ssn &= 0xffff;
                return true;
            }

            // Some traces contain an export-table hook that sends the export through one indirect
            // jump. Follow that hop before giving up on the syscall table entry.
            if (!allowJump || stub[0] != 0xff || stub[1] != 0x25) return false;

            int32_t displacement = 0;
            std::memcpy(&displacement, stub.data() + 2, sizeof(displacement));
            uint64_t pointerAddress = arch == ttd::GuestArch::X64
                ? static_cast<uint64_t>(address) + 6 + static_cast<int64_t>(displacement)
                : static_cast<uint32_t>(displacement);

            uint64_t target = 0;
            uint32_t const pointerSize = arch == ttd::GuestArch::X64 ? 8u : 4u;
            if (!ttd::readPointer(cursor, GuestAddress{ pointerAddress }, pointerSize, target, QueryMemoryPolicy::GloballyAggressive)) return false;
            if (target == 0 || target == static_cast<uint64_t>(address)) return false;

            return decodeSsn(cursor, GuestAddress{ target }, arch, ssn, false);
        }

        // Syscall number -> what it does, from the stubs of every ntdll the recording loaded. The
        // numbers are all that is taken from ntdll: the calls themselves come from kernel
        // transitions, wherever in the program they were made. A WoW64 recording has a 32-bit and a
        // 64-bit ntdll that share one numbering, so either can supply what the other is missing.
        std::unordered_map<uint32_t, SyscallSpec const*> buildSyscallTable(
            ttd::TraceSession& session,
            Log const& log
        ) {
            std::unordered_map<uint32_t, SyscallSpec const*> table;
            std::array<bool, std::size(Specs)> resolved{};
            std::array<char const*, std::size(Specs)> names{};
            for (size_t i = 0; i < names.size(); ++i) names[i] = Specs[i].name;

            IReplayEngine* engine = session.engine();
            size_t const count = engine->GetModuleLoadedEventCount();
            ModuleLoadedEvent const* loads = engine->GetModuleLoadedEventList();

            UniqueCursor cursor = session.newCursor();
            cursor->SetDefaultMemoryPolicy(QueryMemoryPolicy::GloballyAggressive);

            auto complete = [&] { return std::all_of(resolved.begin(), resolved.end(), [](bool known) { return known; }); };
            auto readModule = [&](Module const* module, Position const& position) {
                cursor->SetPosition(position);

                ttd::GuestArch arch = ttd::GuestArch::Unknown;
                // Silent, because a name missed here may still be found in the next attempt
                std::vector<GuestAddress> const stubs = ttd::resolveExports(cursor.get(), module->Address, names, &arch);
                for (size_t i = 0; i < stubs.size(); ++i) {
                    uint32_t ssn = 0;
                    if (resolved[i] || stubs[i] == GuestAddress::Null) continue;
                    if (!decodeSsn(cursor.get(), stubs[i], arch, ssn)) continue;

                    resolved[i] = true;
                    table.emplace(ssn, &Specs[i]);
                    log.debug("{} is syscall {:#x}", names[i], ssn);
                }
            };

            // Where the module was loaded comes first, before the program had a chance to hook it.
            // The end of the trace is the fallback, for headers only touched later on.
            for (bool const atLoad : { true, false }) {
                for (size_t i = 0; i < count && !complete(); ++i) {
                    Module const* module = loads[i].pModule;
                    if (_wcsicmp(GetModuleBaseName(module->pName, module->NameLength), L"ntdll.dll") != 0) continue;

                    readModule(module, atLoad ? loads[i].Position : engine->GetLastPosition());
                }
            }

            for (size_t i = 0; i < names.size(); ++i) {
                // The Ex variants do not exist on older systems, so missing them is ordinary
                if (!resolved[i]) log.debug("No syscall number found for {}", names[i]);
            }

            return table;
        }

        // The last resort for an out-parameter: look where the program could still see the kernel's
        // value after the call returned. Memory queries that search the surrounding fragment and
        // then the whole trace come first, then a replay of the calling thread up to its first read
        // of a value the kernel could have written. Only page granular values are believed.
        bool searchOutParameter(
            ICursorView* cursor,
            Event const& event,
            uint64_t slot,
            uint32_t pointerSize,
            uint64_t& value
        ) {
            Position const from = event.returnedAt.IsValid() ? event.returnedAt : event.position;
            auto const threadId = static_cast<UniqueThreadId>(event.threadId);

            cursor->SetPositionOnThread(threadId, from);
            for (QueryMemoryPolicy const policy : { QueryMemoryPolicy::InFragmentAggressive, QueryMemoryPolicy::GloballyAggressive }) {
                if (ttd::readPointer(cursor, GuestAddress{ slot }, pointerSize, value, policy) && pageGranular(value)) return true;
            }

            bool found = false;
            auto onRead = [&](ICursorView::MemoryWatchpointResult const&, IThreadView const* thread) noexcept -> bool {
                found = ttd::readPointer(thread, GuestAddress{ slot }, pointerSize, value) && pageGranular(value);
                return found;
            };

            MemoryWatchpointData const watch{
                .Address = GuestAddress{ slot },
                .Size = pointerSize,
                .AccessMask = DataAccessMask::Read,
                .ThreadId = threadId,
            };
            cursor->AddMemoryWatchpoint(watch);
            cursor->SetMemoryWatchpointCallback(onRead);
            cursor->SetEventMask(EventMask::MemoryWatchpoint);
            // Confined to the calling thread, so the step budget is not spent elsewhere
            cursor->SetReplayFlags(ReplayFlags::ReplayOnlyCurrentThread | ReplayFlags::ReplaySegmentsSequentially);
            cursor->ReplayForward(Position::Max, static_cast<StepCount>(ReadbackSteps));
            cursor->SetMemoryWatchpointCallback(nullptr, 0);
            cursor->RemoveMemoryWatchpoint(watch);

            return found;
        }

        bool deriveRange(Event const& event, uint64_t& base, uint64_t& size) {
            if (!event.preBaseKnown || !event.preSizeKnown || event.preBase == 0 || event.preSize == 0) return false;
            if (event.spec->operation == Operation::Map) return false;

            uint64_t alignment = PageSize;
            if (event.spec->operation == Operation::Allocate) {
                if ((event.allocationType & (MemCommit | MemReserve)) == 0) return false;
                if ((event.allocationType & MemReserve) != 0) alignment = AllocationGranularity;
            }

            uint64_t const requestedEnd = event.preBase + event.preSize;
            if (requestedEnd < event.preBase || requestedEnd > UINT64_MAX - (PageSize - 1)) return false;

            base = event.preBase & ~(alignment - 1);
            size = ((requestedEnd + PageSize - 1) & ~(PageSize - 1)) - base;
            return size != 0;
        }

        bool overlapsModule(IReplayEngine* engine, uint64_t base, uint64_t size) {
            if (size == 0 || base + size < base) return true;
            uint64_t const end = base + size;
            size_t const count = engine->GetModuleLoadedEventCount();
            ModuleLoadedEvent const* loads = engine->GetModuleLoadedEventList();

            for (size_t i = 0; i < count; ++i) {
                Module const* module = loads[i].pModule;
                uint64_t const moduleBase = static_cast<uint64_t>(module->Address);
                uint64_t const moduleEnd = moduleBase + module->Size;
                if (base < moduleEnd && moduleBase < end) return true;
            }
            return false;
        }

        // The pages [base, base + size) touches. False when that is not a range at all.
        bool wholePages(uint64_t& base, uint64_t& size) {
            if (base == 0 || size == 0 || base + size < base || base + size > UINT64_MAX - (PageSize - 1)) return false;

            uint64_t const end = (base + size + PageSize - 1) & ~(PageSize - 1);
            base &= ~(PageSize - 1);
            size = end - base;
            return true;
        }

        // Per handle, in the order they were first used
        std::vector<ProcessActivity> summarizeOtherProcesses(std::vector<Event> const& events) {
            std::map<uint64_t, ProcessActivity> byHandle;

            for (Event const& event : events) {
                if (!event.processHandleKnown || event.targetsSelf() || !event.succeeded()) continue;

                ProcessActivity& activity = byHandle[event.processHandle];
                activity.handle = event.processHandle;
                activity.firstAt = (std::min)(activity.firstAt, event.position);

                bool const executable = (event.protection & ExecutableProtectionMask) != 0;
                switch (event.spec->operation) {
                    case Operation::Allocate: ++activity.allocations; activity.executable += executable; break;
                    case Operation::Map:      ++activity.mappings;    activity.executable += executable; break;
                    case Operation::Protect:  ++activity.protections; activity.executable += executable; break;
                    case Operation::Write:    ++activity.writes;      activity.bytesWritten += event.size; break;
                    case Operation::Free:
                    case Operation::Unmap:    ++activity.releases; break;
                }
            }

            std::vector<ProcessActivity> activities;
            for (auto const& [handle, activity] : byHandle) activities.push_back(activity);
            std::sort(activities.begin(), activities.end(), [](ProcessActivity const& left, ProcessActivity const& right) {
                return left.firstAt < right.firstAt;
            });

            return activities;
        }
    }

    Discovery DiscoveryPass::run(ttd::TraceSession& session) {
        this->m_replayPasses = 0;

        std::unordered_map<uint32_t, SyscallSpec const*> const syscallTable = buildSyscallTable(session, this->m_log);
        if (syscallTable.empty()) {
            this->m_log.warn("No supported memory syscall numbers could be recovered from ntdll");
            return {};
        }

        Stopwatch censusWatch;

        ttd::GuestArch const arch = session.architecture();
        uint32_t const pointerSize = arch == ttd::GuestArch::X64 ? 8u : 4u;

        // The census: every transition into the kernel, wherever the program made it
        struct CensusShard {
            std::vector<Event> events;
            std::unordered_map<uint32_t, std::vector<Position>> syscallsByThread;
        };
        ttd::PerThread<CensusShard> censusShards;
        std::atomic<bool> failed{ false };

        UniqueCursor census = session.newCursor();
        auto onGap = [&](GapKind, GapEventType type, IThreadView const* thread) noexcept -> bool {
            if (type != GapEventType::KernelCall) return false;

            try {
                CensusShard& shard = censusShards.local();
                uint32_t const tid = threadKey(thread);
                Position const position = thread->GetPosition();
                shard.syscallsByThread[tid].push_back(position);

                RegisterContext const registers = thread->GetCrossPlatformContext();
                auto const found = syscallTable.find(syscallNumber(registers, arch));
                if (found == syscallTable.end()) return false;

                SyscallSpec const* spec = found->second;
                Event event;
                event.position = position;
                event.threadId = tid;
                event.spec = spec;
                event.returnPc = returnPc(thread, arch);

                uint64_t value = 0;
                if (readSyscallArgument(thread, registers, arch, spec->process, value)) {
                    event.processHandle = normalizeHandle(value, arch);
                    event.processHandleKnown = true;
                }
                if (readSyscallArgument(thread, registers, arch, spec->protect, value)) {
                    event.protection = static_cast<uint32_t>(value);
                }
                if (event.targetsSelf()) {
                    // The program's own writes are watched where they land, and decommitting
                    // leaves the allocation in place
                    if (spec->operation == Operation::Write) return false;
                    if (spec->operation == Operation::Free && (event.protection & MemRelease) == 0) return false;
                }
                if (spec->operation == Operation::Unmap || spec->operation == Operation::Write) {
                    // Passed by value
                    if (readSyscallArgument(thread, registers, arch, spec->baseSlot, value)) event.base = value;
                    if (readSyscallArgument(thread, registers, arch, spec->sizeSlot, value)) event.size = value;
                    shard.events.push_back(event);
                    return false;
                }
                if (readSyscallArgument(thread, registers, arch, spec->baseSlot, value)) event.baseSlot = value;
                if (readSyscallArgument(thread, registers, arch, spec->sizeSlot, value)) event.sizeSlot = value;
                if (spec->allocationType != 0 &&
                    readSyscallArgument(thread, registers, arch, spec->allocationType, value)) {
                    event.allocationType = static_cast<uint32_t>(value);
                }

                if (event.baseSlot != 0) {
                    event.preBaseKnown = ttd::readPointer(
                        thread, GuestAddress{ event.baseSlot }, pointerSize, event.preBase
                    );
                }
                if (event.sizeSlot != 0) {
                    event.preSizeKnown = ttd::readPointer(
                        thread, GuestAddress{ event.sizeSlot }, pointerSize, event.preSize
                    );
                }
                shard.events.push_back(event);
            } catch (...) {
                failed = true;
                return true;
            }

            return false;
        };

        census->SetGapEventCallback(onGap);
        census->SetGapKindMask(GapKindMask::All);
        census->SetGapEventMask(GapEventMask::KernelCall);
        census->SetEventMask(EventMask::Gap);
        ++this->m_replayPasses;
        bool completed = ttd::replayWholeTrace(census.get(), this->m_cancel, ReplayFlags::ReplayAllSegmentsWithoutFiltering);

        if (failed) throw TraceError("Ran out of memory while reading the trace's syscalls");
        if (!completed) return {};

        std::vector<Event> events;
        std::unordered_map<uint32_t, std::vector<Position>> syscallsByThread;
        uint64_t kernelCallCount = 0;
        censusShards.each([&](CensusShard& shard) {
            events.insert(events.end(), shard.events.begin(), shard.events.end());
            for (auto const& [threadId, positions] : shard.syscallsByThread) {
                std::vector<Position>& all = syscallsByThread[threadId];
                all.insert(all.end(), positions.begin(), positions.end());
                kernelCallCount += positions.size();
            }
        });
        // From here on an event's index is also its place in the trace
        std::sort(events.begin(), events.end(), [](Event const& left, Event const& right) {
            return left.position < right.position;
        });

        this->m_log.debug(
            "Kernel-call census found {} tracked event(s) among {} gap(s) in {} ms",
            events.size(), kernelCallCount, censusWatch.elapsedMs()
        );
        if (events.empty()) return {};

        for (auto& [threadId, positions] : syscallsByThread) std::sort(positions.begin(), positions.end());
        for (Event& event : events) {
            std::vector<Position> const& positions = syscallsByThread[event.threadId];
            auto const next = std::upper_bound(positions.begin(), positions.end(), event.position);
            if (next != positions.end()) event.windowEnd = *next;
        }

        // Given a base, the kernel only rounds: comparing that with the values it returned over whole
        // traces found no difference. Settling those calls here leaves the replay below a fraction
        // of the slots to watch, and these are busy stack addresses.
        size_t settledCalls = 0;
        for (Event& event : events) {
            Operation const operation = event.spec->operation;
            if (operation == Operation::Free) {
                // With no size it frees the whole allocation, which is all there is to know
                event.settled = true;
                event.base = event.preBase;
                event.size = event.preSize;
            } else {
                event.settled = !hasOutParameters(operation) || !event.targetsSelf() ||
                    ((event.allocationType & MemLargePages) == 0 && deriveRange(event, event.base, event.size));
            }
            settledCalls += event.settled;
        }

        // Every call's slots are listed, so that a slot reused by a later call is seen to change
        // hands, but only those with something left to learn are watched
        std::vector<SlotRef> slotRefs;
        for (size_t i = 0; i < events.size(); ++i) {
            if (!hasOutParameters(events[i].spec->operation) || !events[i].targetsSelf()) continue;
            if (events[i].baseSlot != 0) slotRefs.push_back({ i, false, events[i].baseSlot });
            if (events[i].sizeSlot != 0) slotRefs.push_back({ i, true, events[i].sizeSlot });
        }

        std::vector<uint64_t> slots;
        for (SlotRef const& ref : slotRefs) {
            if (!events[ref.eventIndex].settled) slots.push_back(ref.address);
        }
        std::sort(slots.begin(), slots.end());
        slots.erase(std::unique(slots.begin(), slots.end()), slots.end());

        // In event order, and so in position order
        std::vector<std::vector<size_t>> refsBySlot(slots.size());
        for (size_t i = 0; i < slotRefs.size(); ++i) {
            size_t const slot = static_cast<size_t>(
                std::lower_bound(slots.begin(), slots.end(), slotRefs[i].address) - slots.begin()
            );
            if (slot < slots.size() && slots[slot] == slotRefs[i].address) refsBySlot[slot].push_back(i);
        }

        std::vector<uint64_t> returnPcs;
        for (Event const& event : events) if (event.returnPc != 0) returnPcs.push_back(event.returnPc);
        std::sort(returnPcs.begin(), returnPcs.end());
        returnPcs.erase(std::unique(returnPcs.begin(), returnPcs.end()), returnPcs.end());

        std::unordered_map<uint32_t, std::vector<size_t>> eventsByThread;
        for (size_t i = 0; i < events.size(); ++i) eventsByThread[events[i].threadId].push_back(i);

        // Resolution: what the kernel answered. Each slot is decided by its earliest qualifying
        // access and each status by the earliest return, so every engine thread keeps the earliest
        // it saw and the earliest of those wins.
        Stopwatch resolutionWatch;
        struct ResolutionShard {
            std::vector<SlotAnswer> answers;
            std::vector<ReturnSeen> returns;
        };
        ttd::PerThread<ResolutionShard> resolutionShards;

        UniqueCursor resolver = session.newCursor();
        auto onAccess = [&](ICursorView::MemoryWatchpointResult const& watchpoint, IThreadView const* thread) noexcept -> bool {
            try {
                ResolutionShard& shard = resolutionShards.local();
                if (shard.answers.empty()) {
                    shard.answers.resize(slotRefs.size());
                    shard.returns.resize(events.size());
                }

                Position const position = thread->GetPosition();
                uint32_t const tid = threadKey(thread);

                if (watchpoint.AccessType == DataAccessType::Execute) {
                    auto const byThread = eventsByThread.find(tid);
                    if (byThread == eventsByThread.end()) return false;

                    std::vector<size_t> const& indices = byThread->second;
                    auto const after = std::upper_bound(indices.begin(), indices.end(), position, [&](Position const& pos, size_t index) {
                        return pos < events[index].position;
                    });
                    if (after == indices.begin()) return false;

                    size_t const index = *std::prev(after);
                    if (events[index].returnPc != static_cast<uint64_t>(watchpoint.Address)) return false;

                    ReturnSeen& returned = shard.returns[index];
                    if (returned.seen && !(position < returned.at)) return false;

                    RegisterContext const registers = thread->GetCrossPlatformContext();
                    uint32_t const raw = arch == ttd::GuestArch::X86
                        ? reinterpret_cast<X86_NT5_CONTEXT const*>(&registers)->Eax
                        : static_cast<uint32_t>(reinterpret_cast<AMD64_CONTEXT const*>(&registers)->Rax);
                    returned = ReturnSeen{ position, static_cast<int32_t>(raw), true };

                    return false;
                }

                bool const kernel = watchpoint.AccessType == DataAccessType::DataMismatch ||
                                    watchpoint.AccessType == DataAccessType::NewData;
                bool const read = watchpoint.AccessType == DataAccessType::Read;
                bool const write = watchpoint.AccessType == DataAccessType::Write ||
                                   watchpoint.AccessType == DataAccessType::Overwrite;
                if (!kernel && !read && !write) return false;

                uint64_t const address = static_cast<uint64_t>(watchpoint.Address);
                uint64_t const accessSize = watchpoint.Size != 0 ? watchpoint.Size : 1;
                auto const above = std::upper_bound(slots.begin(), slots.end(), address);
                std::array<size_t, 2> touched{};
                size_t touchedCount = 0;
                if (above != slots.begin()) {
                    size_t const candidate = static_cast<size_t>(above - slots.begin() - 1);
                    if (slots[candidate] + pointerSize > address) touched[touchedCount++] = candidate;
                }
                if (above != slots.end() && address + accessSize > *above) {
                    touched[touchedCount++] = static_cast<size_t>(above - slots.begin());
                }

                for (size_t i = 0; i < touchedCount; ++i) {
                    std::vector<size_t> const& refs = refsBySlot[touched[i]];
                    auto const after = std::upper_bound(refs.begin(), refs.end(), position, [&](Position const& pos, size_t refIndex) {
                        return pos < events[slotRefs[refIndex].eventIndex].position;
                    });
                    if (after == refs.begin()) continue;

                    size_t const refIndex = *std::prev(after);
                    SlotRef const& ref = slotRefs[refIndex];
                    Event const& owner = events[ref.eventIndex];
                    if (owner.threadId != tid) continue;

                    bool const nearCall = sequence(position) - sequence(owner.position) <= ForeignSequenceWindow;
                    if (!nearCall && !(position < owner.windowEnd)) continue;
                    if (kernel && !nearCall) continue;

                    // Only something earlier replaces an answer, except that the kernel's own
                    // value also replaces a program access at the same position
                    SlotAnswer& answer = shard.answers[refIndex];
                    if (answer.source != ValueSource::None) {
                        bool const upgrades = kernel && answer.source != ValueSource::Kernel && position == answer.at;
                        if (!(position < answer.at) && !upgrades) continue;
                    }

                    uint64_t value = 0;
                    bool const got = ttd::readPointer(thread, GuestAddress{ ref.address }, pointerSize, value);
                    if (kernel) {
                        if (got) answer = SlotAnswer{ position, value, ValueSource::Kernel };
                        continue;
                    }

                    uint64_t const before = ref.isSize ? owner.preSize : owner.preBase;
                    bool const beforeKnown = ref.isSize ? owner.preSizeKnown : owner.preBaseKnown;
                    bool const recorded = got && (read || (value != 0 && (!beforeKnown || value != before)));
                    answer = SlotAnswer{ position, value, recorded ? ValueSource::Recorded : ValueSource::PreCall };
                }
            } catch (...) {
                failed = true;
                return true;
            }

            return false;
        };

        resolver->SetMemoryWatchpointCallback(onAccess);
        size_t watchpointCount = 0;
        for (uint64_t slot : slots) {
            if (resolver->AddMemoryWatchpoint(MemoryWatchpointData{
                .Address = GuestAddress{ slot },
                .Size = pointerSize,
                .AccessMask = DataAccessMask::DataMismatch | DataAccessMask::NewData |
                              DataAccessMask::Read | DataAccessMask::Write | DataAccessMask::Overwrite,
            })) ++watchpointCount;
        }
        for (uint64_t pc : returnPcs) {
            if (resolver->AddMemoryWatchpoint(MemoryWatchpointData{
                .Address = GuestAddress{ pc },
                .Size = 1,
                .AccessMask = DataAccessMask::Execute,
            })) ++watchpointCount;
        }
        resolver->SetEventMask(EventMask::MemoryWatchpoint);
        ++this->m_replayPasses;
        completed = ttd::replayWholeTrace(resolver.get(), this->m_cancel);

        if (failed) throw TraceError("Ran out of memory while resolving the trace's memory syscalls");
        if (!completed) return {};

        this->m_log.debug(
            "Result resolution used {} watchpoint(s) in {} ms; {} of {} call(s) were settled by their own request",
            watchpointCount, resolutionWatch.elapsedMs(), settledCalls, events.size()
        );

        std::vector<SlotAnswer> answers(slotRefs.size());
        resolutionShards.each([&](ResolutionShard const& shard) {
            for (size_t i = 0; i < shard.answers.size(); ++i) {
                SlotAnswer const& candidate = shard.answers[i];
                if (candidate.source == ValueSource::None) continue;
                if (answers[i].source == ValueSource::None || candidate.at < answers[i].at) answers[i] = candidate;
            }
            for (size_t i = 0; i < shard.returns.size(); ++i) {
                ReturnSeen const& candidate = shard.returns[i];
                if (!candidate.seen || (events[i].statusKnown && !(candidate.at < events[i].returnedAt))) continue;
                events[i].status = candidate.status;
                events[i].statusKnown = true;
                events[i].returnedAt = candidate.at;
            }
        });

        for (size_t i = 0; i < slotRefs.size(); ++i) {
            Event& event = events[slotRefs[i].eventIndex];
            if (event.settled) continue;
            uint64_t& value = slotRefs[i].isSize ? event.size : event.base;
            ValueSource& source = slotRefs[i].isSize ? event.sizeSource : event.baseSource;
            if (fromTrace(answers[i].source) && pageGranular(answers[i].value)) {
                value = answers[i].value;
                source = answers[i].source;
            } else {
                bool const known = slotRefs[i].isSize ? event.preSizeKnown : event.preBaseKnown;
                if (known) value = slotRefs[i].isSize ? event.preSize : event.preBase;
                else if (fromTrace(answers[i].source)) value = answers[i].value;
                source = ValueSource::PreCall;
            }
        }

        size_t derivedFields = 0;
        for (Event& event : events) {
            uint64_t base = 0;
            uint64_t size = 0;
            if (event.settled || !event.succeeded() || !deriveRange(event, base, size)) continue;
            if (event.baseSource == ValueSource::PreCall) {
                event.base = base;
                event.baseSource = ValueSource::Derived;
                ++derivedFields;
            }
            if (event.sizeSource == ValueSource::PreCall) {
                event.size = size;
                event.sizeSource = ValueSource::Derived;
                ++derivedFields;
            }
        }

        this->m_log.debug("Derived {} missing field(s) from the calls' own requests", derivedFields);

        // Whatever neither the replay nor the request itself settled is worth a seek of its own
        std::vector<size_t> unsettled;
        for (size_t i = 0; i < events.size(); ++i) {
            Event const& event = events[i];
            if (event.settled || !event.succeeded()) continue;
            if (event.baseSource == ValueSource::PreCall || event.sizeSource == ValueSource::PreCall) unsettled.push_back(i);
        }

        Stopwatch searchWatch;
        std::atomic<size_t> searchedFields{ 0 };
        completed = ttd::forEachParallel(unsettled.size(), this->m_cancel, [&]() -> std::function<void(size_t)> {
            auto cursor = std::make_shared<UniqueCursor>(session.newCursor());
            return [&, cursor](size_t item) {
                Event& event = events[unsettled[item]];
                uint64_t value = 0;
                if (event.baseSource == ValueSource::PreCall &&
                    searchOutParameter(cursor->get(), event, event.baseSlot, pointerSize, value)) {
                    event.base = value;
                    event.baseSource = ValueSource::Searched;
                    ++searchedFields;
                }
                if (event.sizeSource == ValueSource::PreCall &&
                    searchOutParameter(cursor->get(), event, event.sizeSlot, pointerSize, value)) {
                    event.size = value;
                    event.sizeSource = ValueSource::Searched;
                    ++searchedFields;
                }
            };
        });
        if (!completed) return {};
        if (!unsettled.empty()) {
            this->m_log.debug(
                "Searched for the results of {} call(s) and found {} missing field(s) in {} ms",
                unsettled.size(), searchedFields.load(), searchWatch.elapsedMs()
            );
        }

        std::vector<AddressEvent> addressEvents;
        size_t failedCalls = 0;
        size_t foreign = 0;
        size_t unresolved = 0;
        size_t moduleViews = 0;
        size_t oversized = 0;
        for (Event const& event : events) {
            if (!event.targetsSelf()) { ++foreign; continue; }
            if (!event.succeeded()) { ++failedCalls; continue; }

            Operation const operation = event.spec->operation;
            if (operation == Operation::Free || operation == Operation::Unmap) {
                // Ending a region takes proof that the call went through
                if (!event.statusKnown || event.base == 0) { ++unresolved; continue; }

                uint64_t base = event.base;
                uint64_t size = event.size;
                if (size != 0 && !wholePages(base, size)) { ++unresolved; continue; }
                addressEvents.push_back({ AddressEvent::Kind::Release, event.position, base, size });
                continue;
            }

            uint64_t base = event.base;
            uint64_t size = event.size;
            if (!wholePages(base, size)) { ++unresolved; continue; }
            if (size > MaxRegionSize) {
                ++oversized;
                this->m_log.warn(
                    "Skipping region at {:#x}: its size of {:#x} bytes is past the {:#x} byte limit",
                    base, size, MaxRegionSize
                );
                continue;
            }
            if (operation == Operation::Protect) {
                addressEvents.push_back({ AddressEvent::Kind::Protect, event.position, base, size, event.protection });
                continue;
            }
            if (operation == Operation::Map && overlapsModule(session.engine(), base, size)) {
                ++moduleViews;
                continue;
            }

            Position const at = event.returnedAt.IsValid() ? event.returnedAt : event.position;
            addressEvents.push_back({ AddressEvent::Kind::Allocate, at, base, size, event.protection });
        }

        Discovery discovery;
        discovery.regions = buildRegions(std::move(addressEvents));
        discovery.otherProcesses = summarizeOtherProcesses(events);

        std::erase_if(discovery.regions, [&](Region const& region) {
            if (region.size <= MaxRegionSize) return false;

            ++oversized;
            this->m_log.warn(
                "Skipping merged region at {:#x}: its size of {:#x} bytes is past the {:#x} byte limit",
                region.base, region.size, MaxRegionSize
            );
            return true;
        });

        this->m_log.debug(
            "Ignored {} failed call(s), {} non-self call(s), {} unresolved call(s), {} loader view(s), and {} oversized region(s)",
            failedCalls, foreign, unresolved, moduleViews, oversized
        );
        this->m_log.debug(
            "Tracking {} memory region(s); {} were freed during the trace",
            discovery.regions.size(),
            std::count_if(discovery.regions.begin(), discovery.regions.end(), [](Region const& region) { return region.freed(); })
        );

        return discovery;
    }
}
