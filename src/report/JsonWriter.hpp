#ifndef TTDYARA_REPORT_JSONWRITER_HPP
#define TTDYARA_REPORT_JSONWRITER_HPP

#include "AnalysisReport.hpp"

#include <string>

namespace ttdyara::report {
    // Renders a whole report as one JSON document: per-region metadata plus every rule hit with its
    // namespace, identifier, matched strings (region-relative offset and absolute guest address),
    // and the TTD position where the rule was first seen.
    //
    // Addresses, offsets and sizes are emitted as hex strings rather than JSON numbers so that full
    // 64-bit values survive parsers that store numbers as doubles, which hold only 53 bits of
    // integer precision.
    std::string toJson(AnalysisReport const& report);
}

#endif
