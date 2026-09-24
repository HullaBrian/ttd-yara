#include "Cli.hpp"

#include <charconv>
#include <cstring>
#include <iostream>
#include <string>
#include <system_error>

namespace cli {
    namespace {
        // The whole argument has to be a non-negative decimal number. atoi would turn "abc" into 0,
        // which for --max-scans-per-region silently means "unlimited".
        bool parseUnsigned(char const* text, unsigned& value) {
            char const* const end = text + std::strlen(text);
            auto const [stop, error] = std::from_chars(text, end, value);

            return error == std::errc() && stop == end && stop != text;
        }
    }

    void printHelp() {
        std::cout << "ttd-yara - scan Time Travel Debugging (TTD) traces with YARA rules\n";

        std::cout << "\nUSAGE\n";
        std::cout << "\tttd-yara <trace.run> <rules.yar> [options]\n";

        std::cout << "\nARGUMENTS\n";
        std::cout << "\t<trace.run> Path to TTD trace\n";
        std::cout << "\t<rules.yar> Path to YARA rule file to scan with\n";

        std::cout << "\nSCAN MODE\n";
        std::cout << "\t-m, --mode <N>      How aggressively region states are scanned. Default: 1\n";
        std::cout << "\n\t\tmode   data stride   scan cap   description\n";
        std::cout << "\t\t----   -----------   --------   ----------------------------------\n";
        std::cout << "\t\t0              200         64   Fewest scans, fast triage\n";
        std::cout << "\t\t1               50        256   Balanced default coverage\n";
        std::cout << "\t\t2               10       1024   Scan more intermediate states\n";
        std::cout << "\t\t3        - every overwrite -    Scan before EVERY overwrite\n";

        std::cout << "\nOVERRIDES (overrides values from preset scan configurations)\n";
        std::cout << "\t--full-scan                  Scan before every overwrite, ignoring stride and cap\n";
        std::cout << "\t--non-exec-scan-interval N   Data-region scan stride: at most one overlap-triggered scan per N writes. Lower = more scans (executable regions always use stride 1)\n";
        std::cout << "\t--max-scans-per-region K     Upper bound on scans per region; the stride is widened to spread them evenly. 0 = unlimited\n";
        std::cout << "\t--dump                       Write each region's first-match snapshot to disk\n";
        std::cout << "\t--dump-dir <path>            Directory for snapshot dumps, created if missing. Implies --dump. Default: the current directory\n";

        std::cout << "\nOUTPUT\n";
        std::cout << "\t--json-out <path>   Also write a machine-readable JSON report (rule names, addresses, TTD positions) to <path>. Use '-' for stdout, which moves the console output to stderr\n";
        std::cout << "\t-v, --verbose       Include debug messages, such as index build progress\n";
        std::cout << "\t--timings           Print where the run spent its time, and how many whole-trace replays it performed\n";

        std::cout << "\nPERFORMANCE\n";
        std::cout << "\t--batch-regions N     Regions collected per trace replay. Higher means fewer replays, which is the dominant cost on a large trace, at the price of holding more write logs at once. Default: 256\n";
        std::cout << "\t--no-batch            One replay per region. Slow, and only useful for comparing against the batched result\n";
        std::cout << "\t--batch-budget-mb M   Ceiling on the write logs one batched pass holds. When a batch goes over, its largest region is re-collected on its own. Default: 1024\n";
        std::cout << "\t--sweep-discovery     Find allocations by seeking between executions of the watched functions rather than by inspecting every call and return. Measured slower on a 72 MB trace, but its cost tracks trace size rather than instruction count, and it is a second implementation to check a region set against\n";

        std::cout << "\nOTHER\n";
        std::cout << "\t--rebuild-index   Delete an existing .idx file that cannot be loaded and build a fresh one. Without an index, memory queries are slow and kernel-written out-params may be unrecoverable\n";
        std::cout << "\t-h, --help        Shows help menu\n";

        std::cout << "\nEXAMPLES\n";
        std::cout << "\t# Default (balanced) scan\n";
        std::cout << "\tttd-yara.exe malware.run rules.yar\n\n";
        std::cout << "\t# Quick first look\n";
        std::cout << "\tttd-yara.exe malware.run rules.yar -m 0\n\n";
        std::cout << "\t# Thorough, but raise the per-region cap\n";
        std::cout << "\tttd-yara.exe malware.run rules.yar -m 2 --max-scans-per-region 4096\n\n";
        std::cout << "\t# Scan every intermediate state\n";
        std::cout << "\tttd-yara.exe malware.run rules.yar -m 3\n\n";
        std::cout << "\tPress Ctrl+C during a run to stop it early.\n\n";
    }

    ParseResult parseCommandLine(int argc, char* argv[], Options& options) {
        for (int i = 1; i < argc; i++) {
            std::string const arg(argv[i]);
            if (arg == "-h" || arg == "--help") return ParseResult::Help;
        }

        if (argc < 3) return ParseResult::Error;

        std::string const tracePath(argv[1]);
        if (!tracePath.ends_with(".run")) return ParseResult::Error;
        options.scan.tracePath = tracePath;

        options.scan.rulesPath = argv[2];
        if (!options.scan.rulesPath.ends_with(".yar")) return ParseResult::Error;

        options.scan.mode(TTDYARA_MODE_BALANCED);

        for (int i = 3; i < argc; i++) {
            std::string const arg(argv[i]);
            unsigned number = 0;

            if ((arg == "-m" || arg == "--mode") && i + 1 < argc) {
                if (!parseUnsigned(argv[++i], number) || number > TTDYARA_MODE_FULL) return ParseResult::Error;
                options.scan.mode(static_cast<TtdYaraMode>(number));
            } else if (arg == "--full-scan") {
                options.scan.fullScan = true;
            } else if (arg == "--non-exec-scan-interval" && i + 1 < argc) {
                if (!parseUnsigned(argv[++i], number) || number == 0) return ParseResult::Error;
                options.scan.nonExecScanInterval = number;
            } else if (arg == "--max-scans-per-region" && i + 1 < argc) {
                if (!parseUnsigned(argv[++i], number)) return ParseResult::Error;  // 0 disables the cap
                options.scan.maxScansPerRegion = number;
            } else if (arg == "--dump") {
                options.scan.dumpSnapshots = true;
            } else if (arg == "--dump-dir" && i + 1 < argc) {
                options.scan.dumpDirectory = argv[++i];
                if (options.scan.dumpDirectory.empty()) return ParseResult::Error;
                options.scan.dumpSnapshots = true;
            } else if (arg == "--json-out" && i + 1 < argc) {
                options.jsonOutPath = argv[++i];
                if (options.jsonOutPath.empty()) return ParseResult::Error;
            } else if (arg == "-v" || arg == "--verbose") {
                options.scan.logLevel = TTDYARA_LOG_DEBUG;
            } else if (arg == "--batch-regions" && i + 1 < argc) {
                if (!parseUnsigned(argv[++i], number) || number == 0) return ParseResult::Error;
                options.scan.maxRegionsPerPass = number;
            } else if (arg == "--no-batch") {
                options.scan.maxRegionsPerPass = 1;
            } else if (arg == "--batch-budget-mb" && i + 1 < argc) {
                if (!parseUnsigned(argv[++i], number) || number == 0) return ParseResult::Error;
                options.scan.writeLogBudgetBytes = static_cast<uint64_t>(number) << 20;
            } else if (arg == "--sweep-discovery") {
                options.scan.discoveryStrategy = TTDYARA_DISCOVERY_EXECUTE_SWEEP;
            } else if (arg == "--timings") {
                options.showTimings = true;
            } else if (arg == "--rebuild-index") {
                options.scan.rebuildIndex = true;
            } else {
                return ParseResult::Error;
            }
        }

        return ParseResult::Ok;
    }
}
