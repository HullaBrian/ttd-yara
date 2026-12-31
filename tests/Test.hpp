#ifndef TTDYARA_TESTS_TEST_HPP
#define TTDYARA_TESTS_TEST_HPP

#include <cstdint>
#include <format>
#include <string>
#include <utility>
#include <vector>

#include <TTD/IReplayEngine.h>

// Just enough of a test framework to need no package: TEST registers a function, CHECK and
// CHECK_EQ record a failure and carry on.
namespace test {
    struct Case {
        char const* name;
        void (*body)();
    };

    std::vector<Case>& cases();
    void fail(char const* file, int line, std::string const& what);

    struct Registration {
        Registration(char const* name, void (*body)()) { cases().push_back({ name, body }); }
    };

    template <typename Actual, typename Expected>
    void checkEqual(char const* file, int line, char const* text, Actual const& actual, Expected const& expected) {
        if (actual == expected) return;

        if constexpr (requires { std::formatter<Actual>().parse(std::declval<std::format_parse_context&>()); }) {
            fail(file, line, std::format("{}: got {}, expected {}", text, actual, expected));
        } else {
            fail(file, line, std::format("{}: values differ", text));
        }
    }

    inline TTD::Replay::Position at(uint64_t sequence, uint64_t steps = 0) {
        return TTD::Replay::Position{ static_cast<TTD::SequenceId>(sequence), static_cast<TTD::Replay::StepCount>(steps) };
    }
}

#define TEST(name) \
    static void name(); \
    static test::Registration const name##Registration(#name, &name); \
    static void name()

#define CHECK(condition) \
    do { if (!(condition)) test::fail(__FILE__, __LINE__, #condition); } while (false)

#define CHECK_EQ(actual, expected) test::checkEqual(__FILE__, __LINE__, #actual, actual, expected)

#endif
