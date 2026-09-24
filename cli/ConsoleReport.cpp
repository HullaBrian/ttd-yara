#include "ConsoleReport.hpp"

#include <format>
#include <iostream>

namespace cli {
    namespace {
        std::ostream* g_console = &std::cout;

        char const* levelPrefix(TtdYaraLogLevel level) {
            switch (level) {
                case TTDYARA_LOG_ERROR: return "[-]";
                case TTDYARA_LOG_WARN:  return "[!]";
                case TTDYARA_LOG_DEBUG: return "[.]";
                default:                return "[+]";
            }
        }
    }

    std::ostream& consoleStream() { return *g_console; }

    void useStderrForConsole() { g_console = &std::cerr; }

    void printLogLine(TtdYaraLogLevel level, std::string_view message) {
        std::ostream& stream = (level == TTDYARA_LOG_ERROR) ? std::cerr : consoleStream();
        stream << levelPrefix(level) << ' ' << message << '\n';
    }

    void printRegion(ttdyara::Region const& region) {
        consoleStream() << std::format(
            "[!] Region {:#x} ({:#x} bytes, {} write(s), {} scan(s), stride {}) [{}] - ",
            region.base,
            region.size,
            region.writeCount,
            region.scanCount,
            region.stride,
            region.executable ? "exec" : "data"
        );

        if (!region.matched()) {
            consoleStream() << "no matches.\n";
            return;
        }

        consoleStream() << std::format("{} unique rule(s) matched:\n", region.rules.size());

        for (ttdyara::RuleHit const& rule : region.rules) {
            consoleStream() << std::format(
                "    [!] {}:{} (first seen {}, {} scan(s) matched)\n",
                rule.ruleNamespace,
                rule.identifier,
                rule.firstSeenText,
                rule.scanCount
            );

            for (ttdyara::StringHit const& string : rule.strings) {
                consoleStream() << std::format("        +{:#010x} {} ({} bytes)\n", string.offset, string.identifier, string.length);
            }
        }

        if (!region.dumpFile.empty()) {
            consoleStream() << std::format("    [+] Dumped first-match snapshot to {}\n", region.dumpFile);
        }
    }

    void printSummary(size_t regionCount, size_t matchedRegionCount) {
        consoleStream() << std::format(
            "[+] Scanned {} region(s), {} of which matched at least one rule\n",
            regionCount,
            matchedRegionCount
        );
    }

    void printTimings(TtdYaraTimings const& timings) {
        // Everything except the phases above is setup: rule compilation, reporting, teardown
        uint64_t const accounted = timings.traceOpenMs
            + timings.discoveryMs
            + timings.collectionMs
            + timings.reconstructionMs;
        uint64_t const other = (timings.totalMs > accounted) ? (timings.totalMs - accounted) : 0;

        consoleStream() << std::format("[+] Timings ({} whole-trace replay pass(es)):\n", timings.replayPasses);
        consoleStream() << std::format("        trace open + index   {:>8} ms\n", timings.traceOpenMs);
        consoleStream() << std::format("        discovery            {:>8} ms\n", timings.discoveryMs);
        consoleStream() << std::format("        write collection     {:>8} ms\n", timings.collectionMs);
        consoleStream() << std::format("        reconstruct + scan   {:>8} ms (YARA {} ms)\n", timings.reconstructionMs, timings.yaraMs);
        consoleStream() << std::format("        other                {:>8} ms\n", other);
        consoleStream() << std::format("        total                {:>8} ms\n", timings.totalMs);
    }
}
