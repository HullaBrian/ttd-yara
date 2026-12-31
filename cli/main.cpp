#include "Cli.hpp"
#include "ConsoleReport.hpp"

#include <atomic>
#include <exception>
#include <fstream>
#include <iostream>
#include <string>

#include <fcntl.h>
#include <io.h>
#include <windows.h>

#include <ttdyara/ttdyara.hpp>

namespace {
    // Exit codes, as documented in the README
    constexpr int ExitOk = 0;
    constexpr int ExitBadArguments = 2;
    constexpr int ExitFailed = 3;
    constexpr int ExitCancelled = 4;

    // Set from the console control handler, which runs on its own thread
    std::atomic<bool> g_interrupted{ false };

    BOOL WINAPI onConsoleCtrl(DWORD type) {
        if (type != CTRL_C_EVENT && type != CTRL_BREAK_EVENT) return FALSE;

        // Returning TRUE keeps the process alive so the scan can unwind and the report so far can
        // still be printed
        g_interrupted.store(true, std::memory_order_relaxed);
        cli::consoleStream() << "[!] Stopping...\n";

        return TRUE;
    }

    bool writeJson(std::string const& path, std::string const& json) {
        if (path == "-") {
            // Binary, so the document comes out byte-identical to the file form rather than with
            // every newline translated to CRLF
            std::cout.flush();
            ::_setmode(::_fileno(stdout), _O_BINARY);
            std::cout << json;
            std::cout.flush();
            return true;
        }

        std::ofstream file(path, std::ios::binary | std::ios::trunc);
        if (!file) {
            std::cerr << "[-] Failed to open the JSON output file: " << path << '\n';
            return false;
        }

        file << json;
        if (!file) {
            std::cerr << "[-] Failed while writing the JSON output file: " << path << '\n';
            return false;
        }

        return true;
    }
}

int main(int argc, char* argv[]) {
    cli::Options options;

    switch (cli::parseCommandLine(argc, argv, options)) {
        case cli::ParseResult::Ok:
            break;
        case cli::ParseResult::Help:
            cli::printHelp();
            return ExitOk;
        default:
            cli::printHelp();
            return ExitBadArguments;
    }

    // stdout carries the JSON document on its own, or it could not be parsed
    if (options.jsonOutPath == "-") cli::useStderrForConsole();

    ::SetConsoleCtrlHandler(onConsoleCtrl, TRUE);

    // Everything below drives ttdyara.dll through its public API, the same way any other host
    // would: log lines, per-region results as they complete, and cooperative cancellation
    options.scan.onLog = cli::printLogLine;
    bool const verbose = options.scan.logLevel >= TTDYARA_LOG_DEBUG;
    options.scan.onRegion = [verbose](ttdyara::ReportView const& report, size_t regionIndex) {
        cli::printRegion(report.region(regionIndex), verbose);
    };
    options.scan.isCancelled = [] { return g_interrupted.load(std::memory_order_relaxed); };

    try {
        ttdyara::Report const report = ttdyara::scan(options.scan);

        cli::printOtherProcesses(report.otherProcesses(), verbose);
        cli::printSummary(report.regionCount(), report.matchedRegionCount(), report.timings().totalMs);

        if (options.showTimings) cli::printTimings(report.timings());

        if (!options.jsonOutPath.empty() && !writeJson(options.jsonOutPath, report.toJson())) {
            return ExitFailed;
        }
    } catch (ttdyara::Error const& e) {
        std::cerr << (e.cancelled() ? "[!] " : "[-] ") << e.what() << '\n';
        return e.cancelled() ? ExitCancelled : ExitFailed;
    } catch (std::exception const& e) {
        std::cerr << "[-] " << e.what() << '\n';
        return ExitFailed;
    }

    return ExitOk;
}
