#ifndef TTDYARA_CLI_CONSOLEREPORT_HPP
#define TTDYARA_CLI_CONSOLEREPORT_HPP

#include <cstddef>
#include <cstdint>
#include <ostream>
#include <string_view>
#include <vector>

#include <ttdyara/ttdyara.hpp>

namespace cli {
    // Human-readable rendering of what the library reports. Everything here reads the public API,
    // so it doubles as a worked example of consuming it.

    // Where everything below, errors aside, is written. stdout unless the JSON report has claimed
    // it with "--json-out -", in which case the human output moves to stderr so stdout stays
    // parseable.
    std::ostream& consoleStream();
    void useStderrForConsole();

    // One log line, prefixed by severity: [+] info, [!] warning, [-] error, [.] debug
    void printLogLine(TtdYaraLogLevel level, std::string_view message);

    // One block per region that matched, printed as the region finishes. verbose adds the regions
    // that did not match and the offset of every matched string.
    void printRegion(ttdyara::Region const& region, bool verbose);

    // One line on memory operations aimed at other processes, silent when there were none. verbose
    // breaks it down by handle.
    void printOtherProcesses(std::vector<ttdyara::Process> const& processes, bool verbose);

    // The one line every run ends with
    void printSummary(size_t regionCount, size_t matchedRegionCount, uint64_t totalMs);

    // Where the run spent its time. replayPasses is the number that matters most: it is the count
    // of whole-trace replays, which is what dominates a large trace.
    void printTimings(TtdYaraTimings const& timings);
}

#endif
