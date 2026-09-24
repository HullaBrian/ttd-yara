#ifndef TTDYARA_CORE_LOG_HPP
#define TTDYARA_CORE_LOG_HPP

#include <format>
#include <functional>
#include <string_view>
#include <utility>

namespace ttdyara {
    // Ordered by verbosity, so a message is emitted when its level is at or below the configured
    // one. Mirrors TtdYaraLogLevel in the public header.
    enum class LogLevel {
        None = 0,
        Error = 1,
        Warn = 2,
        Info = 3,
        Debug = 4
    };

    // Where the library's progress and diagnostic messages go. Nothing in the library writes to a
    // stream of its own: a default-constructed Log is silent, which is what a host that only wants
    // the returned report should pass. Messages carry no severity marker of their own, so a sink is
    // free to prefix, colour or drop them by level.
    class Log {
        public:
            using Sink = std::function<void(LogLevel, std::string_view)>;

            Log() = default;
            explicit Log(Sink sink, LogLevel level = LogLevel::Info)
                : m_sink(std::move(sink))
                , m_level(level)
            {}

            bool enabled(LogLevel level) const {
                return this->m_sink != nullptr && level != LogLevel::None && level <= this->m_level;
            }

            void write(LogLevel level, std::string_view message) const {
                if (this->enabled(level)) this->m_sink(level, message);
            }

            template <typename... Args>
            void error(std::format_string<Args...> fmt, Args&&... args) const {
                this->formatted(LogLevel::Error, fmt, std::forward<Args>(args)...);
            }

            template <typename... Args>
            void warn(std::format_string<Args...> fmt, Args&&... args) const {
                this->formatted(LogLevel::Warn, fmt, std::forward<Args>(args)...);
            }

            template <typename... Args>
            void info(std::format_string<Args...> fmt, Args&&... args) const {
                this->formatted(LogLevel::Info, fmt, std::forward<Args>(args)...);
            }

            template <typename... Args>
            void debug(std::format_string<Args...> fmt, Args&&... args) const {
                this->formatted(LogLevel::Debug, fmt, std::forward<Args>(args)...);
            }
        private:
            // Formatting only happens once the level has been cleared, so a silenced Log costs a
            // comparison per call site rather than a std::format
            template <typename... Args>
            void formatted(LogLevel level, std::format_string<Args...> fmt, Args&&... args) const {
                if (!this->enabled(level)) return;
                this->m_sink(level, std::format(fmt, std::forward<Args>(args)...));
            }

            Sink m_sink;
            LogLevel m_level = LogLevel::Info;
    };
}

#endif
