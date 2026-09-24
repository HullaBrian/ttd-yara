#ifndef TTDYARA_REPORT_REPORTER_HPP
#define TTDYARA_REPORT_REPORTER_HPP

#include "AnalysisReport.hpp"

#include <cstddef>

namespace ttdyara::report {
    // Output sink. Regions are reported as they complete so a long run can show progress, with the
    // full report handed over at the end for summaries.
    class Reporter {
        public:
            virtual ~Reporter() = default;

            virtual void onAnalysisStart(size_t regionCount) {}
            virtual void onRegionComplete(RegionReport const& regionReport) {}
            virtual void onAnalysisComplete(AnalysisReport const& analysisReport) {}
    };
}

#endif
