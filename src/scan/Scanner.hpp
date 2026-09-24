#ifndef TTDYARA_SCAN_SCANNER_HPP
#define TTDYARA_SCAN_SCANNER_HPP

#include <cstdint>
#include <string>
#include <vector>

namespace ttdyara::scan {
    struct StringMatch {
        std::string identifier;  // e.g. "$header"
        uint64_t offset = 0;     // offset of the match within the scanned buffer
        size_t length = 0;
    };

    struct RuleMatch {
        std::string ruleNamespace;
        std::string identifier;
        std::vector<StringMatch> strings;
    };

    // A scanning backend. YaraEngine is the only one today; the interface leaves room for others.
    class Scanner {
        public:
            virtual ~Scanner() = default;

            // Scans one reconstructed snapshot and returns every rule that matched
            virtual std::vector<RuleMatch> scan(uint8_t const* data, size_t size) = 0;
    };
}

#endif
