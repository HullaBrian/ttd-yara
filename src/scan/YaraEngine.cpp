#include "YaraEngine.hpp"

#include "../core/Errors.hpp"
#include "../core/Text.hpp"

#include <cstdio>
#include <format>

#include <yara.h>

namespace ttdyara::scan {
    namespace {
        // Compiler diagnostics are logged as they are produced; errors also fail the compile
        void onCompilerMessage(int errorLevel, char const* fileName, int lineNumber, YR_RULE const*, char const* message, void* userData) {
            auto const* log = static_cast<Log const*>(userData);
            if (log == nullptr) return;

            LogLevel const level = (errorLevel == YARA_ERROR_LEVEL_ERROR) ? LogLevel::Error : LogLevel::Warn;
            log->write(level, std::format(
                "{}({}): {}",
                (fileName != nullptr) ? fileName : "<rules>",
                lineNumber,
                (message != nullptr) ? message : ""
            ));
        }

        // Called once per matching rule during a scan
        int onScanMessage(YR_SCAN_CONTEXT* context, int message, void* messageData, void* userData) {
            if (message != CALLBACK_MSG_RULE_MATCHING) return CALLBACK_CONTINUE;

            YR_RULE* rule = static_cast<YR_RULE*>(messageData);
            auto* matches = static_cast<std::vector<RuleMatch>*>(userData);

            RuleMatch ruleMatch;
            ruleMatch.ruleNamespace = (rule->ns != nullptr && rule->ns->name != nullptr) ? rule->ns->name : "default";
            ruleMatch.identifier = (rule->identifier != nullptr) ? rule->identifier : "<unnamed>";

            YR_STRING* string = nullptr;
            yr_rule_strings_foreach(rule, string) {
                YR_MATCH* match = nullptr;
                yr_string_matches_foreach(context, string, match) {
                    ruleMatch.strings.push_back(StringMatch{
                        (string->identifier != nullptr) ? string->identifier : "$",
                        static_cast<uint64_t>(match->base + match->offset),
                        static_cast<size_t>(match->match_length)
                    });
                }
            }

            matches->push_back(std::move(ruleMatch));

            return CALLBACK_CONTINUE;
        }

        // Compiled rules are read-only while scanning, so any number of these can share them
        class YaraSession : public ScanSession {
            public:
                explicit YaraSession(YR_RULES* rules) {
                    if (yr_scanner_create(rules, &this->m_scanner) != ERROR_SUCCESS) {
                        throw RulesError("Failed to create a YARA scanner");
                    }

                    yr_scanner_set_flags(this->m_scanner, SCAN_FLAGS_REPORT_RULES_MATCHING);
                }

                ~YaraSession() override { yr_scanner_destroy(this->m_scanner); }

                YaraSession(YaraSession const&) = delete;
                YaraSession& operator=(YaraSession const&) = delete;

                ScanResult scan(uint8_t const* data, size_t size) override {
                    ScanResult result;
                    if (data == nullptr || size == 0) return result;

                    yr_scanner_set_callback(this->m_scanner, onScanMessage, &result.matches);
                    result.error = yr_scanner_scan_mem(this->m_scanner, data, size);
                    if (result.error != ERROR_SUCCESS) result.matches.clear();

                    return result;
                }
            private:
                YR_SCANNER* m_scanner = nullptr;
        };

        // The compiler is only needed while the rules are being built, and every failure path below
        // has to release it
        class CompilerHandle {
            public:
                CompilerHandle() {
                    if (yr_compiler_create(&this->m_compiler) != ERROR_SUCCESS || this->m_compiler == nullptr) {
                        throw RulesError("Failed to create the YARA compiler");
                    }
                }

                ~CompilerHandle() {
                    if (this->m_compiler != nullptr) yr_compiler_destroy(this->m_compiler);
                }

                CompilerHandle(CompilerHandle const&) = delete;
                CompilerHandle& operator=(CompilerHandle const&) = delete;

                YR_COMPILER* get() const { return this->m_compiler; }
            private:
                YR_COMPILER* m_compiler = nullptr;
        };

        // Turns whatever the compiler accumulated into a rule set
        YR_RULES* finishCompile(CompilerHandle const& compiler) {
            YR_RULES* rules = nullptr;
            if (yr_compiler_get_rules(compiler.get(), &rules) != ERROR_SUCCESS || rules == nullptr) {
                throw RulesError("Failed to finalize the compiled YARA rules");
            }

            return rules;
        }
    }

    YaraEngine::YaraEngine(Log const& log)
        : m_log(log)
    {
        if (yr_initialize() != ERROR_SUCCESS) {
            throw RulesError("Failed to initialize the YARA library");
        }

        this->m_libraryInitialized = true;
    }

    YaraEngine::~YaraEngine() {
        if (this->m_rules != nullptr) {
            yr_rules_destroy(this->m_rules);
            this->m_rules = nullptr;
        }

        if (this->m_libraryInitialized) {
            yr_finalize();
            this->m_libraryInitialized = false;
        }
    }

    std::unique_ptr<YaraEngine> YaraEngine::fromFile(std::string const& rulesFilePath, Log const& log) {
        // Constructed first so that a failure anywhere below still runs the destructor and takes
        // the YARA library down with it
        std::unique_ptr<YaraEngine> engine(new YaraEngine(log));

        // The path arrives as UTF-8 across the C ABI. The narrow fopen would read it in the ANSI
        // code page instead and fail to find any file whose name is not plain ASCII.
        FILE* rulesFile = nullptr;
        if (_wfopen_s(&rulesFile, utf8ToWide(rulesFilePath).c_str(), L"r") != 0 || rulesFile == nullptr) {
            throw RulesError(std::format("Failed to open the YARA rule file at {}", rulesFilePath));
        }

        CompilerHandle compiler;
        yr_compiler_set_callback(compiler.get(), onCompilerMessage, const_cast<Log*>(&engine->m_log));

        int const errors = yr_compiler_add_file(compiler.get(), rulesFile, nullptr, rulesFilePath.c_str());
        fclose(rulesFile);

        if (errors > 0) {
            throw RulesError(std::format("{} error(s) while compiling {}", errors, rulesFilePath));
        }

        engine->m_rules = finishCompile(compiler);
        log.debug("Compiled {}", rulesFilePath);

        return engine;
    }

    std::unique_ptr<YaraEngine> YaraEngine::fromSource(std::string const& rulesSource, Log const& log) {
        std::unique_ptr<YaraEngine> engine(new YaraEngine(log));

        CompilerHandle compiler;
        yr_compiler_set_callback(compiler.get(), onCompilerMessage, const_cast<Log*>(&engine->m_log));

        int const errors = yr_compiler_add_string(compiler.get(), rulesSource.c_str(), nullptr);
        if (errors > 0) {
            throw RulesError(std::format("{} error(s) while compiling the supplied rules", errors));
        }

        engine->m_rules = finishCompile(compiler);
        log.debug("Compiled {} bytes of rules", rulesSource.size());

        return engine;
    }

    std::unique_ptr<ScanSession> YaraEngine::newSession() {
        return std::make_unique<YaraSession>(this->m_rules);
    }
}
