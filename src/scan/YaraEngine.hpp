#ifndef TTDYARA_SCAN_YARAENGINE_HPP
#define TTDYARA_SCAN_YARAENGINE_HPP

#include "../core/Log.hpp"
#include "Scanner.hpp"

#include <memory>
#include <string>
#include <vector>

// Forward declared so that <yara.h> stays inside YaraEngine.cpp
struct YR_RULES;

namespace ttdyara::scan {
    // Owns the YARA library handle and the compiled rule set for the lifetime of the object.
    //
    // YARA's global initialization is not reference counted, so exactly one of these may exist at
    // a time in a process. The library serializes whole runs to keep that true.
    class YaraEngine : public Scanner {
        public:
            // Both throw std::runtime_error when the rules cannot be read or compiled
            static std::unique_ptr<YaraEngine> fromFile(std::string const& rulesFilePath, Log const& log);
            static std::unique_ptr<YaraEngine> fromSource(std::string const& rulesSource, Log const& log);

            ~YaraEngine() override;

            YaraEngine(YaraEngine const&) = delete;
            YaraEngine& operator=(YaraEngine const&) = delete;

            std::vector<RuleMatch> scan(uint8_t const* data, size_t size) override;
        private:
            // Initializes the library. Private: use the factories, which also compile the rules.
            explicit YaraEngine(Log const& log);

            Log m_log;
            YR_RULES* m_rules = nullptr;
            bool m_libraryInitialized = false;
    };
}

#endif
