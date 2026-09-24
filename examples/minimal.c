/*
 * Minimal C consumer of ttdyara.dll: scan a trace, print what matched, stop on demand.
 *
 * Build it against the DLL's import library (from a Visual Studio developer prompt, with the repo
 * built in Release x64):
 *
 *     cl /nologo /I include examples\minimal.c build\x64\Release\ttdyara.lib
 *     minimal.exe <trace.run> <rules.yar>
 *
 * Nothing here is C++: the whole API is plain C, so the same calls work from any language that can
 * call a Windows DLL.
 */

#include <stdio.h>
#include <string.h>

#include <ttdyara/ttdyara.h>

static void __cdecl onLog(TtdYaraLogLevel level, char const* message, void* userData) {
    (void)userData;
    printf("[%d] %s\n", (int)level, message);
}

/* Fires as each region finishes, so a long scan can report progress instead of going quiet */
static void __cdecl onRegion(TtdYaraReport const* report, uint32_t regionIndex, void* userData) {
    TtdYaraRegionInfo region;
    uint32_t ruleIndex;

    (void)userData;

    if (TtdYaraReportGetRegion(report, regionIndex, &region) != TTDYARA_OK) return;
    if (region.ruleCount == 0) return;

    printf("region %#llx (%#llx bytes, %s): %u rule(s)\n",
        (unsigned long long)region.base,
        (unsigned long long)region.size,
        region.executable ? "executable" : "data",
        region.ruleCount);

    for (ruleIndex = 0; ruleIndex < region.ruleCount; ++ruleIndex) {
        TtdYaraRuleInfo rule;
        uint32_t stringIndex;

        if (TtdYaraReportGetRule(report, regionIndex, ruleIndex, &rule) != TTDYARA_OK) continue;

        printf("  %s:%s first seen at %s\n", rule.ruleNamespace, rule.identifier, rule.firstSeenText);

        for (stringIndex = 0; stringIndex < rule.stringCount; ++stringIndex) {
            TtdYaraStringInfo string;
            if (TtdYaraReportGetString(report, regionIndex, ruleIndex, stringIndex, &string) != TTDYARA_OK) continue;

            printf("    %s at %#llx (%u bytes)\n",
                string.identifier,
                (unsigned long long)string.address,
                string.length);
        }
    }

    if (region.dumpFile != NULL) printf("  dumped to %s\n", region.dumpFile);
}

/* Return non-zero from here to stop a running scan; a host would poll its own UI or a signal */
static int __cdecl isCancelled(void* userData) {
    (void)userData;
    return 0;
}

int main(int argc, char* argv[]) {
    TtdYaraScanOptions options;
    TtdYaraReport* report = NULL;
    TtdYaraStatus status;

    if (argc < 3) {
        printf("usage: minimal <trace.run> <rules.yar>\n");
        return 2;
    }

    printf("ttdyara %#x\n", TtdYaraGetVersion());

    /* Always initialize: it stamps structSize and applies the balanced defaults */
    TtdYaraScanOptionsInit(&options);
    options.tracePath = argv[1];
    options.rulesPath = argv[2];
    options.logCallback = onLog;
    options.logLevel = TTDYARA_LOG_INFO;
    options.regionCallback = onRegion;
    options.cancelCallback = isCancelled;

    TtdYaraApplyModePreset(&options, TTDYARA_MODE_BALANCED);

    status = TtdYaraScan(&options, &report);
    if (status != TTDYARA_OK) {
        printf("scan failed (%d): %s\n", (int)status, TtdYaraGetLastError());
        return 3;
    }

    printf("scanned %u region(s), %u matched\n",
        TtdYaraReportRegionCount(report),
        TtdYaraReportMatchedRegionCount(report));

    /* The whole report as JSON, owned by the report handle */
    printf("%s", TtdYaraReportToJson(report));

    TtdYaraReportFree(report);

    return 0;
}
