#ifndef TTDYARA_CLI_CLI_HPP
#define TTDYARA_CLI_CLI_HPP

#include <string>

#include <ttdyara/ttdyara.hpp>

namespace cli {
    // What one invocation asked for: the scan itself, plus where the results should go
    struct Options {
        ttdyara::ScanOptions scan;
        // Path for a machine-readable JSON report, "-" for stdout. Empty disables JSON output.
        std::string jsonOutPath;
        // Print where the run spent its time. Kept off the JSON so that document stays comparable
        // between runs of the same trace.
        bool showTimings = false;
    };

    enum class ParseResult { Ok, Help, Error };

    void printHelp();
    ParseResult parseCommandLine(int argc, char* argv[], Options& options);
}

#endif
