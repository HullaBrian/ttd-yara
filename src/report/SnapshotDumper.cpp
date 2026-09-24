#include "SnapshotDumper.hpp"

#include "../core/Text.hpp"

#include <format>
#include <fstream>
#include <system_error>

namespace ttdyara::report {
    std::string SnapshotDumper::dump(uint8_t const* data, size_t size, TTD::Replay::Position const& position, uint64_t regionBase) {
        if (data == nullptr || size == 0) return {};

        // The position identifies the scan point at which the rule first matched, so the name is
        // enough to find the moment again in WinDbg
        std::string const fileName = std::format(
            "dump_{:x}_{:x}_{:x}.bin",
            static_cast<uint64_t>(position.Sequence),
            static_cast<uint64_t>(position.Steps),
            regionBase
        );

        std::filesystem::path path = fileName;
        if (!this->m_directory.empty()) {
            std::error_code error;
            std::filesystem::create_directories(this->m_directory, error);
            if (error) {
                this->m_log.error("Could not create the dump directory {}: {}", wideToUtf8(this->m_directory.wstring()), error.message());
                return {};
            }

            path = this->m_directory / fileName;
        }

        std::string const pathText = wideToUtf8(path.wstring());

        std::ofstream file(path, std::ios::binary | std::ios::trunc);
        if (!file) {
            this->m_log.error("Could not open {} for writing", pathText);
            return {};
        }

        file.write(reinterpret_cast<char const*>(data), static_cast<std::streamsize>(size));
        if (!file) {
            this->m_log.error("Failed while writing {}", pathText);
            return {};
        }

        return pathText;
    }
}
