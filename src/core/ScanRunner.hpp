#ifndef TTDYARA_CORE_SCANRUNNER_HPP
#define TTDYARA_CORE_SCANRUNNER_HPP

#include "../report/AnalysisReport.hpp"
#include "../report/Reporter.hpp"
#include "Cancel.hpp"
#include "Log.hpp"
#include "ScanOptions.hpp"

namespace ttdyara {
    // Runs one complete analysis: compile the rules, open the trace, discover the regions it
    // allocated, rebuild their contents over time and scan those states.
    //
    // This is the single entry point the C ABI and any C++ host share, and the only place that
    // names the concrete providers and scanning backend.
    //
    // Throws RulesError, TraceError or Cancelled. Both the reporter and the log are borrowed for
    // the duration of the call.
    report::AnalysisReport runScan(
        ScanOptions const& options,
        report::Reporter& reporter,
        Log const& log,
        CancelToken const& cancel
    );
}

#endif
