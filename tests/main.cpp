#include "Test.hpp"

#include <exception>
#include <iostream>
#include <string_view>

namespace {
    int g_failures = 0;
}

std::vector<test::Case>& test::cases() {
    static std::vector<Case> all;
    return all;
}

void test::fail(char const* file, int line, std::string const& what) {
    ++g_failures;
    std::cerr << file << '(' << line << "): error: " << what << '\n';
}

// Runs every test, or only those whose name contains the first argument
int main(int argc, char* argv[]) {
    std::string_view const filter = (argc > 1) ? argv[1] : "";
    int ran = 0;
    int failed = 0;

    for (test::Case const& testCase : test::cases()) {
        if (std::string_view(testCase.name).find(filter) == std::string_view::npos) continue;

        ++ran;
        int const before = g_failures;
        try {
            testCase.body();
        } catch (std::exception const& e) {
            test::fail(testCase.name, 0, std::string("unexpected exception: ") + e.what());
        }
        if (g_failures == before) continue;

        ++failed;
        std::cerr << "FAILED " << testCase.name << '\n';
    }

    std::cout << ran - failed << " of " << ran << " test(s) passed\n";

    // A filter that matches nothing is a mistake, not a pass
    return (failed == 0 && ran > 0) ? 0 : 1;
}
