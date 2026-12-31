#include "ConsoleReport.hpp"

#include <format>
#include <iostream>
#include <string>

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

    void printRegion(ttdyara::Region const& region, bool verbose) {
        if (!region.matched() && !verbose) return;

        std::ostream& console = consoleStream();
        console << std::format(
            "{} {:#x} ({:#x} bytes, {})",
            region.matched() ? "[!]" : "[.]",
            region.base,
            region.size,
            region.executable ? "exec" : "data"
        );
        if (verbose) {
            console << std::format(" {} write(s), {} scan(s), stride {}, allocated {}", region.writeCount, region.scanCount, region.stride, region.allocatedText);
            if (!region.freedText.empty()) console << std::format(", freed {}", region.freedText);
        }
        console << '\n';

        for (ttdyara::RuleHit const& rule : region.rules) {
            // The namespace only says something when the rules set one
            std::string const name = (rule.ruleNamespace == "default")
                ? rule.identifier
                : rule.ruleNamespace + ":" + rule.identifier;
            console << std::format("    {} @ {}", name, rule.firstSeenText);
            if (verbose) console << std::format(" ({} scan(s) matched)", rule.scanCount);
            console << '\n';

            if (!verbose) continue;
            for (ttdyara::StringHit const& string : rule.strings) {
                console << std::format("        +{:#x} {} ({} bytes)\n", string.offset, string.identifier, string.length);
            }
        }

        if (!region.dumpFile.empty()) console << std::format("    dumped to {}\n", region.dumpFile);
    }

    void printOtherProcesses(std::vector<ttdyara::Process> const& processes, bool verbose) {
        if (processes.empty()) return;

        auto describe = [](ttdyara::Process const& process) {
            std::string text;
            auto add = [&text](uint32_t count, char const* what) {
                if (count != 0) text += std::format("{}{} {}", text.empty() ? "" : ", ", count, what);
            };
            add(process.allocations, "allocation(s)");
            add(process.mappings, "mapping(s)");
            add(process.protections, "protection change(s)");
            add(process.writes, "write(s)");
            if (process.writes != 0) text += std::format(" of {:#x} bytes", process.bytesWritten);
            add(process.releases, "release(s)");
            if (process.executable != 0) text += std::format("; {} asked for executable memory", process.executable);
            return text;
        };

        ttdyara::Process total;
        for (ttdyara::Process const& process : processes) {
            total.allocations += process.allocations;
            total.mappings += process.mappings;
            total.protections += process.protections;
            total.writes += process.writes;
            total.releases += process.releases;
            total.executable += process.executable;
            total.bytesWritten += process.bytesWritten;
        }

        std::ostream& console = consoleStream();
        console << std::format("[!] Touched other processes' memory through {} handle(s) from {}: {}\n", processes.size(), processes.front().firstText, describe(total));
        if (!verbose) return;

        for (ttdyara::Process const& process : processes) {
            console << std::format("    handle {:#x} from {}: {}\n", process.handle, process.firstText, describe(process));
        }
    }

    void printSummary(size_t regionCount, size_t matchedRegionCount, uint64_t totalMs) {
        consoleStream() << std::format(
            "[+] {} of {} region(s) matched in {:.1f} s\n",
            matchedRegionCount,
            regionCount,
            static_cast<double>(totalMs) / 1000.0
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
        consoleStream() << std::format("        reconstruct + scan   {:>8} ms (YARA {} ms over all threads)\n", timings.reconstructionMs, timings.yaraMs);
        consoleStream() << std::format("        other                {:>8} ms\n", other);
        consoleStream() << std::format("        total                {:>8} ms\n", timings.totalMs);
    }
}
