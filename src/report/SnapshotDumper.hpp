#ifndef TTDYARA_REPORT_SNAPSHOTDUMPER_HPP
#define TTDYARA_REPORT_SNAPSHOTDUMPER_HPP

#include "../core/Log.hpp"

#include <cstdint>
#include <filesystem>
#include <string>

#include <TTD/IReplayEngine.h>

namespace ttdyara::report {
    // Writes reconstructed snapshots to disk. Driven from the scan sink rather than a Reporter,
    // because only the sink still holds the bytes when the first match happens.
    class SnapshotDumper {
        public:
            // An empty directory means the current one. It is created if it does not exist.
            SnapshotDumper(std::filesystem::path directory, Log const& log)
                : m_directory(std::move(directory))
                , m_log(log)
            {}

            // Returns the path written, or an empty string when the write failed
            std::string dump(uint8_t const* data, size_t size, TTD::Replay::Position const& position, uint64_t regionBase);
        private:
            std::filesystem::path m_directory;
            Log m_log;
    };
}

#endif
