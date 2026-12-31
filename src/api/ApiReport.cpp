#include "ApiReport.hpp"

#include "../report/JsonWriter.hpp"
#include "../ttd/Memory.hpp"

using namespace ttdyara;

void TtdYaraReport::add(report::RegionReport const& regionReport) {
    Region region;
    region.report = regionReport;

    region.firstSeenText.reserve(regionReport.rules.size());
    for (report::RuleHit const& rule : regionReport.rules) {
        region.firstSeenText.push_back(ttd::positionToString(rule.firstSeen));
    }

    region.allocatedText = ttd::positionToString(regionReport.allocatedAt);
    if (regionReport.freed()) region.freedText = ttd::positionToString(regionReport.freedAt);

    this->regions.push_back(std::move(region));

    std::lock_guard<std::mutex> const guard(this->m_jsonMutex);
    this->m_jsonBuilt = false;
}

void TtdYaraReport::setOtherProcesses(std::vector<discovery::ProcessActivity> const& activities) {
    this->otherProcesses.clear();
    for (discovery::ProcessActivity const& activity : activities) {
        this->otherProcesses.push_back({ activity, ttd::positionToString(activity.firstAt) });
    }

    std::lock_guard<std::mutex> const guard(this->m_jsonMutex);
    this->m_jsonBuilt = false;
}

size_t TtdYaraReport::matchedRegionCount() const {
    size_t matched = 0;
    for (Region const& region : this->regions) {
        if (region.report.matched()) ++matched;
    }

    return matched;
}

std::string const& TtdYaraReport::json() const {
    std::lock_guard<std::mutex> const guard(this->m_jsonMutex);
    if (this->m_jsonBuilt) return this->m_json;

    report::AnalysisReport analysisReport;
    analysisReport.regions.reserve(this->regions.size());
    for (Region const& region : this->regions) {
        analysisReport.regions.push_back(region.report);
    }

    for (Process const& process : this->otherProcesses) {
        analysisReport.otherProcesses.push_back(process.activity);
    }

    this->m_json = report::toJson(analysisReport);
    this->m_jsonBuilt = true;

    return this->m_json;
}
