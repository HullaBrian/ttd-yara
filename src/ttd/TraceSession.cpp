#include "TraceSession.hpp"

#include "../core/Errors.hpp"
#include "../core/Text.hpp"
#include "SymbolResolver.hpp"

#include <algorithm>
#include <format>

namespace ttdyara::ttd {
    namespace {
        // Passed through the engine's index build callback as its caller context
        struct IndexProgress {
            Log const* log = nullptr;
            uint32_t lastReportedPercent = 0;
        };

        void __stdcall onIndexBuildProgress(void const* callerContext, TTD::Replay::IndexBuildProgressType const* progress) {
            auto* state = static_cast<IndexProgress*>(const_cast<void*>(callerContext));
            if (state == nullptr || progress == nullptr || progress->KeyframeCount == 0) return;

            // Clamped because the engine has been seen reporting one keyframe more than it counted
            // (11/10), which would otherwise print as 110%
            uint64_t const processed = (std::min<uint64_t>)(progress->KeyframesProcessed, progress->KeyframeCount);
            uint32_t const percent = static_cast<uint32_t>((100ull * processed) / progress->KeyframeCount);
            // Index builds run for minutes on a large trace, so a host gets something to show, but
            // only every tenth of the way through rather than once per keyframe
            if (percent < state->lastReportedPercent + 10) return;

            state->lastReportedPercent = percent;
            state->log->debug("Index build {}% ({}/{} keyframes)", percent, processed, progress->KeyframeCount);
        }

        void ensureIndex(TTD::Replay::IReplayEngine* engine, bool rebuildUnloadableIndex, Log const& log) {
            if (engine->GetIndexStatus() == TTD::Replay::IndexStatus::IndexFileLoaded) {
                log.debug("Trace index already built");
                return;
            }

            log.info("Building trace index...");

            // The engine will not delete an unloadable index unless asked explicitly, so that stays
            // behind a caller-supplied flag
            TTD::Replay::IndexBuildFlags const flags = rebuildUnloadableIndex
                ? TTD::Replay::IndexBuildFlags::DeleteExistingUnloadableIndexFile
                : TTD::Replay::IndexBuildFlags::None;

            IndexProgress progress{ &log, 0 };
            TTD::Replay::IndexStatus const status = engine->BuildIndex(onIndexBuildProgress, &progress, flags);

            if (status == TTD::Replay::IndexStatus::IndexFileLoaded) {
                log.debug("Trace index built");
                return;
            }

            log.warn(
                "Index build did not complete (status: {}). Memory accesses will be significantly slower, and out-params the kernel wrote may not be recoverable",
                wideToUtf8(TTD::Replay::GetIndexStatusName(status))
            );

            // An index exists but is unusable (stale or corrupt), which is repairable
            if (status == TTD::Replay::IndexStatus::IndexFileUnloadable && !rebuildUnloadableIndex) {
                log.warn("Re-run with the rebuild-index option to delete the unusable .idx file and build a fresh one");
            }
        }
    }

    TraceSession::TraceSession(std::wstring const& traceFilePath, bool rebuildUnloadableIndex, Log const& log) {
        log.debug("Initializing TTD trace...");

        auto [engine, hr] = TTD::Replay::MakeReplayEngine();
        if (hr != S_OK || !engine) {
            throw TraceError(std::format("Failed to create the TTD replay engine: {:#010x}", static_cast<uint32_t>(hr)));
        }

        this->m_engine = std::move(engine);
        if (!this->m_engine->Initialize(traceFilePath.c_str())) {
            throw TraceError(std::format("Failed to open the trace file at {}", wideToUtf8(traceFilePath)));
        }

        ensureIndex(this->m_engine.get(), rebuildUnloadableIndex, log);

        // Read from the program's own PE headers rather than from the trace's SystemInfo, which
        // describes the machine that did the recording: a 32-bit program recorded on an x64 box
        // calls itself AMD64 there.
        TraceArchitecture const architecture = traceArchitecture(this->m_engine.get());
        this->m_architecture = architecture.arch;

        // Every later stage decodes calls per the module they land in and simply declines a module
        // it does not recognise, so an ARM64 trace would not be misread - it would find nothing and
        // say so unhelpfully. Failing here says why instead.
        if (architecture.identified && architecture.arch == GuestArch::Unknown) {
            throw TraceError("This trace was not recorded from an x86 or x64 process, which are the only architectures this build can decode calls for");
        }

        // Headers that would not read are not grounds to refuse the trace: the architecture that
        // actually matters is resolved again per module when the watched exports are looked up
        if (!architecture.identified) {
            log.warn("Could not read the recorded program's PE headers to determine its architecture");
            return;
        }

        log.debug("Trace architecture: {}", archName(this->m_architecture));
    }

    TTD::Replay::UniqueCursor TraceSession::newCursor() {
        return this->newCursor(this->m_engine->GetFirstPosition());
    }

    TTD::Replay::UniqueCursor TraceSession::newCursor(TTD::Replay::Position position) {
        TTD::Replay::UniqueCursor cursor = TTD::Replay::UniqueCursor(this->m_engine->NewCursor());
        if (!cursor) {
            throw TraceError("Failed to create a trace cursor");
        }

        cursor->SetPosition(position);

        return cursor;
    }
}
