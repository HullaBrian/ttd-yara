#ifndef TTDYARA_TTD_TRACESESSION_HPP
#define TTDYARA_TTD_TRACESESSION_HPP

#include "../core/Log.hpp"
#include "GuestArch.hpp"

#include <string>

#include <windows.h>

#include <TTD/IReplayEngine.h>
#include <TTD/IReplayEngineStl.h>

namespace ttdyara::ttd {
    // Owns the replay engine for one trace file. Every cursor handed out by this class replays
    // that trace, and none of them may outlive the session.
    class TraceSession {
        public:
            // Opens the trace and makes sure an index exists, building one if it does not.
            // rebuildUnloadableIndex deletes a pre-existing index file that cannot be loaded and
            // builds a fresh one, instead of replaying without an index.
            // Throws TraceError when the engine or the trace cannot be opened, or when the recorded
            // program is for an architecture whose calls this build cannot decode.
            TraceSession(std::wstring const& traceFilePath, bool rebuildUnloadableIndex, Log const& log);

            TraceSession(TraceSession const&) = delete;
            TraceSession& operator=(TraceSession const&) = delete;

            // A new cursor sitting at the first position of the trace
            TTD::Replay::UniqueCursor newCursor();
            // A new cursor at a specific position
            TTD::Replay::UniqueCursor newCursor(TTD::Replay::Position position);

            TTD::Replay::IReplayEngine* engine() { return this->m_engine.get(); }

            // What the recorded program itself was built for. Under WoW64 the trace also contains
            // 64-bit ntdll code, so this is for reporting rather than for decoding any given call.
            GuestArch architecture() const { return this->m_architecture; }
        private:
            TTD::Replay::UniqueReplayEngine m_engine;
            GuestArch m_architecture = GuestArch::Unknown;
    };
}

#endif
