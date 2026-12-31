#include "JsonWriter.hpp"

#include "../ttd/Memory.hpp"

#include <cstdint>
#include <format>
#include <ostream>
#include <sstream>

namespace ttdyara::report {
    namespace {
        // Escapes a string for inclusion in a JSON document. Rule names and dump file paths are the
        // only free-form text emitted, but they can carry backslashes (Windows paths) and non-ASCII
        // bytes.
        std::string jsonEscape(std::string const& in) {
            std::string out;
            out.reserve(in.size() + 2);

            for (unsigned char c : in) {
                switch (c) {
                    case '"':  out += "\\\""; break;
                    case '\\': out += "\\\\"; break;
                    case '\b': out += "\\b";  break;
                    case '\f': out += "\\f";  break;
                    case '\n': out += "\\n";  break;
                    case '\r': out += "\\r";  break;
                    case '\t': out += "\\t";  break;
                    default:
                        if (c < 0x20) {
                            out += std::format("\\u{:04x}", static_cast<unsigned>(c));
                        } else {
                            out += static_cast<char>(c);
                        }
                }
            }

            return out;
        }

        std::string hex(uint64_t value) {
            return std::format("\"{:#x}\"", value);
        }

        std::string quote(std::string const& value) {
            return std::format("\"{}\"", jsonEscape(value));
        }

        char const* classificationName(discovery::Classification classification) {
            return (classification == discovery::Classification::Executable) ? "executable" : "data";
        }

        void writeStrings(std::ostream& os, RegionReport const& region, RuleHit const& rule) {
            os << "          \"strings\": [";

            bool first = true;
            for (StringHit const& string : rule.firstMatchStrings) {
                os << (first ? "\n" : ",\n");
                first = false;

                os << "            {\n";
                os << std::format("              \"identifier\": {},\n", quote(string.identifier));
                os << std::format("              \"offset\": {},\n", hex(string.offset));
                os << std::format("              \"address\": {},\n", hex(region.base + string.offset));
                os << std::format("              \"length\": {}\n", string.length);
                os << "            }";
            }

            os << (first ? "]\n" : "\n          ]\n");
        }

        void writeRules(std::ostream& os, RegionReport const& region) {
            os << "      \"rules\": [";

            bool first = true;
            for (RuleHit const& rule : region.rules) {
                os << (first ? "\n" : ",\n");
                first = false;

                os << "        {\n";
                os << std::format("          \"namespace\": {},\n", quote(rule.ruleNamespace));
                os << std::format("          \"identifier\": {},\n", quote(rule.identifier));
                os << std::format("          \"scanCount\": {},\n", rule.scanCount);
                os << "          \"firstSeen\": {\n";
                os << std::format("            \"position\": {},\n", quote(ttd::positionToString(rule.firstSeen)));
                os << std::format("            \"sequence\": {},\n", hex(static_cast<uint64_t>(rule.firstSeen.Sequence)));
                os << std::format("            \"steps\": {}\n", hex(static_cast<uint64_t>(rule.firstSeen.Steps)));
                os << "          },\n";

                writeStrings(os, region, rule);

                os << "        }";
            }

            os << (first ? "]\n" : "\n      ]\n");
        }

        void writeReport(std::ostream& os, AnalysisReport const& report) {
            os << "{\n";
            os << "  \"summary\": {\n";
            os << std::format("    \"regionCount\": {},\n", report.regions.size());
            os << std::format("    \"matchedRegionCount\": {}\n", report.matchedRegionCount());
            os << "  },\n";
            // Timings are deliberately NOT emitted here. This document is the regression oracle for
            // every optimization: it has to stay byte-identical across runs of the same trace, and
            // elapsed milliseconds never are. They go out through TtdYaraReportGetTimings instead.
            os << "  \"regions\": [";

            bool first = true;
            for (RegionReport const& region : report.regions) {
                os << (first ? "\n" : ",\n");
                first = false;

                os << "    {\n";
                os << std::format("      \"base\": {},\n", hex(region.base));
                os << std::format("      \"size\": {},\n", hex(region.size));
                os << std::format("      \"classification\": \"{}\",\n", classificationName(region.classification));
                os << std::format("      \"allocatedAt\": {},\n", quote(ttd::positionToString(region.allocatedAt)));
                os << std::format("      \"freedAt\": {},\n", region.freed() ? quote(ttd::positionToString(region.freedAt)) : "null");
                os << std::format("      \"writeCount\": {},\n", region.writeCount);
                os << std::format("      \"scanCount\": {},\n", region.scanCount);
                os << std::format("      \"stride\": {},\n", region.stride);
                os << std::format("      \"matched\": {},\n", region.matched() ? "true" : "false");
                os << std::format("      \"dumpFile\": {},\n", region.dumpFilePath.empty() ? "null" : quote(region.dumpFilePath));

                writeRules(os, region);

                os << "    }";
            }

            os << (first ? "],\n" : "\n  ],\n");
            os << "  \"otherProcesses\": [";

            first = true;
            for (discovery::ProcessActivity const& activity : report.otherProcesses) {
                os << (first ? "\n" : ",\n");
                first = false;

                os << "    {\n";
                os << std::format("      \"handle\": {},\n", hex(activity.handle));
                os << std::format("      \"firstAt\": {},\n", quote(ttd::positionToString(activity.firstAt)));
                os << std::format("      \"allocations\": {},\n", activity.allocations);
                os << std::format("      \"mappings\": {},\n", activity.mappings);
                os << std::format("      \"protections\": {},\n", activity.protections);
                os << std::format("      \"writes\": {},\n", activity.writes);
                os << std::format("      \"releases\": {},\n", activity.releases);
                os << std::format("      \"executable\": {},\n", activity.executable);
                os << std::format("      \"bytesWritten\": {}\n", activity.bytesWritten);
                os << "    }";
            }

            os << (first ? "]\n" : "\n  ]\n");
            os << "}\n";
        }
    }

    std::string toJson(AnalysisReport const& report) {
        std::ostringstream out;
        writeReport(out, report);

        return out.str();
    }
}
