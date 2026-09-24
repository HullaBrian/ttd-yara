#ifndef TTDYARA_CORE_SCANOPTIONS_HPP
#define TTDYARA_CORE_SCANOPTIONS_HPP

#include "../analysis/ScanScheduler.hpp"
#include "../discovery/DiscoveryStrategy.hpp"

#include <filesystem>
#include <optional>
#include <string>

namespace ttdyara {
    // Everything one run needs. The C ABI and the command line both end up here.
    struct ScanOptions {
        std::wstring tracePath;   // the .run file
        std::string rulesPath;    // a .yar file, unless rulesSource is set
        std::string rulesSource;  // rule text compiled instead of reading a file

        analysis::ScanConfig scan;

        // How many regions ride one write-collection replay. 0 picks the default; 1 restores the
        // one-replay-per-region behaviour this tool started with.
        unsigned maxRegionsPerPass = 0;
        // Ceiling on the write log a batched pass may hold, across the whole batch. A region whose
        // share runs out is dropped from the batch and re-collected on its own. 0 picks the default.
        uint64_t writeLogBudgetBytes = 0;

        // How the watched syscalls are found. The default inspects every call and return in the
        // trace, which measured faster than seeking between the watched addresses.
        discovery::DiscoveryStrategy discoveryStrategy = discovery::DiscoveryStrategy::CallReturn;

        // Delete an existing index file that cannot be loaded and build a fresh one
        bool rebuildIndex = false;

        // Write the first matching snapshot of each region to disk
        bool dumpSnapshots = false;
        std::filesystem::path dumpDirectory;  // empty means the current directory
    };

    // How aggressively region states are scanned. Presets, not a scale: everything they set can
    // also be set directly on ScanOptions::scan.
    enum class ScanMode {
        Triage = 0,    // fewest scans, fast first look
        Balanced = 1,  // the default
        Thorough = 2,  // more intermediate states
        Full = 3       // scan before every overwrite
    };

    inline constexpr ScanMode DefaultScanMode = ScanMode::Balanced;

    // Batching defaults. Collection time tracks the number of passes almost exactly: measured on a
    // 68-region trace, 8 regions per pass cost 4049 ms and 128 cost 579 ms, with no penalty for
    // watching more ranges on one cursor. So the region count is set high enough that an ordinary
    // trace needs a single pass, and the byte budget rather than the region count is what actually
    // bounds memory. It is not raised further only because watchpoint scaling past a few hundred
    // ranges has not been measured.
    inline constexpr unsigned DefaultMaxRegionsPerPass = 256;
    inline constexpr uint64_t DefaultWriteLogBudgetBytes = 1ull << 30;  // 1 GiB

    // Returns nullopt for a value that names no preset
    inline std::optional<analysis::ScanConfig> modePreset(int mode) {
        switch (static_cast<ScanMode>(mode)) {
            case ScanMode::Triage:   return analysis::ScanConfig{ false, 200, 64 };
            case ScanMode::Balanced: return analysis::ScanConfig{ false, 50, 256 };
            case ScanMode::Thorough: return analysis::ScanConfig{ false, 10, 1024 };
            case ScanMode::Full:     return analysis::ScanConfig{ true, 0, 0 };
            default:                 return std::nullopt;
        }
    }
}

#endif
