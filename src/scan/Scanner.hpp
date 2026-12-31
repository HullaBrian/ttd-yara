#ifndef TTDYARA_SCAN_SCANNER_HPP
#define TTDYARA_SCAN_SCANNER_HPP

#include <cstdint>
#include <memory>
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

    struct ScanResult {
        std::vector<RuleMatch> matches;
        int error = 0;  // the backend's own code; matches is empty when it is set
    };

    // One thread's scanning state. Reusing it between scans saves rebuilding the backend's
    // working buffers each time.
    class ScanSession {
        public:
            virtual ~ScanSession() = default;

            // Scans one reconstructed snapshot and returns every rule that matched
            virtual ScanResult scan(uint8_t const* data, size_t size) = 0;
    };

    // A scanning backend. YaraEngine is the only one today; the interface leaves room for others.
    class Scanner {
        public:
            virtual ~Scanner() = default;

            // Safe to call from any thread. Sessions are independent of each other, but must not
            // outlive the scanner.
            virtual std::unique_ptr<ScanSession> newSession() = 0;
    };
}

#endif
