#ifndef TTDYARA_CLI_CONSOLEREPORT_HPP
#define TTDYARA_CLI_CONSOLEREPORT_HPP

#include <cstddef>
#include <ostream>
#include <string_view>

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

    // One block per region, printed as the region finishes
    void printRegion(ttdyara::Region const& region);

    void printSummary(size_t regionCount, size_t matchedRegionCount);

    // Where the run spent its time. replayPasses is the number that matters most: it is the count
    // of whole-trace replays, which is what dominates a large trace.
    void printTimings(TtdYaraTimings const& timings);
}

#endif
