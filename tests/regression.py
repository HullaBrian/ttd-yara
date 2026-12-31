"""Checks that a change to ttd-yara did not change what it reports, using real traces.

    python tests/regression.py record  <traces> <rules.yar> <baseline.json>
    python tests/regression.py compare <traces> <rules.yar> <baseline.json>

<traces> is a .run file or a directory searched for them. Record with a build you trust, compare
with the one under test. The baseline holds each region's shape and a hash of its rule results,
never what matched or where. Exits 1 when anything differs.
"""
import argparse
import concurrent.futures
import hashlib
import json
import pathlib
import subprocess
import sys

SHAPE = ("size", "classification", "freedAt", "writeCount", "scanCount", "stride")


def scan(exe, trace, rules, extra):
    run = subprocess.run([exe, trace, rules, "--json-out", "-", *extra], capture_output=True)
    if run.returncode != 0:
        raise RuntimeError(f"exit code {run.returncode}: {run.stderr.decode(errors='replace').strip()[-300:]}")
    report = json.loads(run.stdout)

    # Addresses are reused, so a region is known by its base and when it was allocated
    regions = {}
    for region in report["regions"]:
        rules_hash = hashlib.sha256(json.dumps(region["rules"], sort_keys=True).encode()).hexdigest()[:16]
        regions[f"{region['base']} @ {region['allocatedAt']}"] = {
            **{key: region[key] for key in SHAPE}, "ruleCount": len(region["rules"]), "rules": rules_hash}
    return {"regions": regions, "otherProcesses": report["otherProcesses"]}


def differences(before, after):
    old, new = before["regions"], after["regions"]
    for name in sorted(old.keys() | new.keys()):
        if name not in new:
            yield f"{name}: gone"
        elif name not in old:
            yield f"{name}: new"
        elif old[name] != new[name]:
            changed = (f"{key} {old[name][key]} -> {new[name][key]}" for key in new[name] if old[name][key] != new[name][key])
            yield f"{name}: " + ", ".join(changed)
    if before["otherProcesses"] != after["otherProcesses"]:
        yield "operations on other processes differ"


def main():
    root = pathlib.Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("record", "compare"))
    parser.add_argument("traces", type=pathlib.Path)
    parser.add_argument("rules", type=pathlib.Path)
    parser.add_argument("baseline", type=pathlib.Path)
    parser.add_argument("--exe", type=pathlib.Path, default=root / "build/x64/Release/ttd-yara.exe")
    parser.add_argument("--jobs", type=int, default=3, help="traces scanned at once; each scan is itself parallel")
    parser.add_argument("extra", nargs="*", help="options for ttd-yara, after --")
    options = parser.parse_args()

    single = options.traces.is_file()
    traces = [options.traces] if single else sorted(options.traces.rglob("*.run"))
    if not traces:
        sys.exit(f"no .run files in {options.traces}")
    names = {trace: trace.name if single else trace.relative_to(options.traces).as_posix() for trace in traces}
    baseline = json.loads(options.baseline.read_text()) if options.action == "compare" else {}

    results, failed = {}, False
    with concurrent.futures.ThreadPoolExecutor(options.jobs) as pool:
        exe = options.exe.resolve()
        pending = {trace: pool.submit(scan, exe, trace, options.rules, options.extra) for trace in traces}
        for trace, future in pending.items():
            name = names[trace]
            try:
                results[name] = future.result()
            except (RuntimeError, OSError, ValueError, KeyError) as error:
                failed = True
                print(f"FAILED    {name}: {error}")
                continue

            if options.action == "record":
                print(f"recorded  {name}: {len(results[name]['regions'])} region(s)")
                continue
            if name not in baseline:
                failed = True
                print(f"MISSING   {name}: not in the baseline")
                continue

            found = list(differences(baseline[name], results[name]))
            failed = failed or bool(found)
            print(f"{'DIFFERENT' if found else 'same     '} {name}")
            for line in found:
                print(f"    {line}")

    for name in sorted(baseline.keys() - set(names.values())) if not single else ():
        failed = True
        print(f"MISSING   {name}: in the baseline but not in {options.traces}")

    if options.action == "record" and not failed:
        options.baseline.write_text(json.dumps(results, indent=1, sort_keys=True))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
