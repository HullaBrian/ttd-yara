#include "Test.hpp"

#include "../src/report/MatchAggregator.hpp"

#include <algorithm>
#include <numeric>
#include <vector>

using namespace ttdyara;
using report::MatchAggregator;
using report::RuleHit;
using test::at;

namespace {
    scan::RuleMatch match(std::string const& name, uint64_t offset, std::string const& ruleNamespace = "default") {
        return { ruleNamespace, name, { { "$s", offset, 4 } } };
    }
}

TEST(Aggregator_NothingAddedGivesNothing) {
    MatchAggregator aggregator;
    aggregator.add({}, 0, at(1));
    CHECK(aggregator.take().empty());
}

TEST(Aggregator_CollapsesARuleAcrossScans) {
    MatchAggregator aggregator;
    aggregator.add({ match("a", 10) }, 0, at(1));
    aggregator.add({ match("a", 20) }, 1, at(2));
    aggregator.add({ match("a", 30) }, 2, at(3));

    std::vector<RuleHit> const hits = aggregator.take();
    CHECK_EQ(hits.size(), size_t{ 1 });
    CHECK_EQ(hits[0].scanCount, 3u);
    CHECK(hits[0].firstSeen == at(1));
    CHECK_EQ(hits[0].firstMatchStrings.size(), size_t{ 1 });
    CHECK_EQ(hits[0].firstMatchStrings[0].offset, uint64_t{ 10 });
}

TEST(Aggregator_NamespacesKeepRulesApart) {
    MatchAggregator aggregator;
    aggregator.add({ match("a", 1, "x"), match("a", 2, "y") }, 0, at(1));

    std::vector<RuleHit> const hits = aggregator.take();
    CHECK_EQ(hits.size(), size_t{ 2 });
    CHECK_EQ(hits[0].ruleNamespace, std::string("x"));
    CHECK_EQ(hits[1].ruleNamespace, std::string("y"));
}

TEST(Aggregator_DoesNotDependOnTheOrderScansFinishIn) {
    std::vector<std::vector<scan::RuleMatch>> const scans = {
        { match("c", 1) },
        { match("b", 2), match("a", 3) },
        {},
        { match("a", 4), match("c", 5), match("d", 6) },
    };

    std::vector<size_t> order(scans.size());
    std::iota(order.begin(), order.end(), size_t{ 0 });
    do {
        MatchAggregator aggregator;
        for (size_t const index : order) aggregator.add(scans[index], index, at(100 + index));

        std::vector<RuleHit> const hits = aggregator.take();
        CHECK_EQ(hits.size(), size_t{ 4 });
        if (hits.size() != 4) return;

        // First seen first, and within one scan in the order the backend listed them
        char const* const names[] = { "c", "b", "a", "d" };
        unsigned const counts[] = { 2, 1, 2, 1 };
        uint64_t const sequences[] = { 100, 101, 101, 103 };
        uint64_t const offsets[] = { 1, 2, 3, 6 };
        for (size_t i = 0; i < 4; ++i) {
            CHECK_EQ(hits[i].identifier, std::string(names[i]));
            CHECK_EQ(hits[i].scanCount, counts[i]);
            CHECK(hits[i].firstSeen == at(sequences[i]));
            CHECK_EQ(hits[i].firstMatchStrings.size(), size_t{ 1 });
            CHECK_EQ(hits[i].firstMatchStrings[0].offset, offsets[i]);
        }
    } while (std::next_permutation(order.begin(), order.end()));
}

TEST(Aggregator_TakeResets) {
    MatchAggregator aggregator;
    aggregator.add({ match("a", 1) }, 0, at(1));
    CHECK_EQ(aggregator.take().size(), size_t{ 1 });
    CHECK(aggregator.take().empty());

    aggregator.add({ match("a", 2) }, 5, at(9));
    std::vector<RuleHit> const hits = aggregator.take();
    CHECK_EQ(hits.size(), size_t{ 1 });
    CHECK_EQ(hits[0].scanCount, 1u);
    CHECK(hits[0].firstSeen == at(9));
}
