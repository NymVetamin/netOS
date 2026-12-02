"""Account for mandatory Go scenarios in one uncached backend test run."""

import argparse
from collections import Counter
import csv
import json
import platform
import re
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MODULE = (ROOT / "backend/go.mod").read_text().splitlines()[0].split()[1] + "/"
TEST_LOCATION = re.compile(r"^\s+([A-Za-z0-9_.-]+_test\.go:[1-9][0-9]*):")


def discovered_tests(lines):
    names = set()
    for line in lines:
        event = json.loads(line)
        name = event.get("Output", "").strip()
        if event["Action"] == "output" and name.startswith("Test") and name.isidentifier():
            names.add((event["Package"], name))
    if not names:
        raise ValueError("Go listed no tests")
    return names


def report(contracts, events, discovered=(), min_passes=None):
    results = {}
    for row in contracts:
        key = (MODULE + row["package"], row["test"])
        if key in results or not all(row.values()):
            raise ValueError(f"invalid or duplicate contract: {key}")
        results[key] = {"expected": row["expected"], "outcomes": set()}
    if not results:
        raise ValueError("empty contract registry")
    if min_passes is not None:
        package, test, count = min_passes
        key = (MODULE + package, test)
        if key not in results or int(count) < 1:
            raise ValueError("minimum pass count requires a registered scenario and a positive count")
        results[key].update(required_passes=int(count), confirmed_passes=0)
    for key in sorted(discovered):
        if key not in results:
            results[key] = {"expected": None, "outcomes": set()}

    pending = {}
    partial_repeat = False

    def finish(package, success):
        nonlocal partial_repeat
        for test, action in pending.pop(package, {}).items():
            row = results[package, test]
            passed = success and action == "pass"
            row["outcomes"].add("pass" if passed else "incomplete")
            if passed and "required_passes" in row and not partial_repeat:
                row["confirmed_passes"] += 1
        if min_passes and package == MODULE + min_passes[0]:
            partial_repeat = False

    locations = {}
    for line in events:
        event = json.loads(line)
        package = event.get("Package")
        name = event.get("Test", "")
        action = event["Action"]
        if action == "run":
            locations.pop((package, name), None)
        if action == "output" and name:
            match = TEST_LOCATION.match(event.get("Output", ""))
            if match:
                locations[package, name] = match[1]
            continue
        if not name:
            if action in {"start", "pass", "fail", "skip"}:
                finish(package, action == "pass")
            continue
        if (package, name) in results:
            if action in {"run", "pass"}:
                pending.setdefault(package, {})[name] = action
            elif action in {"skip", "fail"}:
                pending.get(package, {}).pop(name, None)
        if action not in {"pass", "fail", "skip"}:
            continue
        location = locations.pop((package, name), None)
        candidate = name
        while candidate:
            result = results.get((package, candidate))
            if result is not None:
                if action != "pass":
                    result["outcomes"].add(action)
                    if "required_passes" in result:
                        partial_repeat = True
                if action == "skip" and candidate != name:
                    result.setdefault("skipped_subtests", []).append(name[len(candidate) + 1:])
                if action == "fail" and location:
                    result.setdefault("failure_sites", []).append(dict(test=name, last_location=location))
            candidate = candidate.rpartition("/")[0]
    for package in list(pending):
        finish(package, False)
    rows = []
    for (package, test), result in results.items():
        outcomes = result["outcomes"]
        if "fail" in outcomes:
            status = "FLAKY" if "pass" in outcomes else "FAIL"
        elif "skip" in outcomes:
            status = "SKIP"
        elif "pass" in outcomes and "incomplete" not in outcomes:
            status = "PASS"
        else:
            status = "NOT RUN"
        record = dict(package=package.removeprefix(MODULE), test=test, status=status)
        if "required_passes" in result:
            record.update(required_passes=result["required_passes"], confirmed_passes=result["confirmed_passes"])
            if status == "PASS" and result["confirmed_passes"] < result["required_passes"]:
                record["status"] = "NOT RUN"
        if result["expected"] is not None:
            record["expected"] = result["expected"]
        if "skipped_subtests" in result:
            record["skipped_subtests"] = result["skipped_subtests"]
        if "failure_sites" in result:
            record["failure_sites"] = result["failure_sites"]
        rows.append(record)
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", type=Path)
    parser.add_argument("output", type=Path)
    scope = parser.add_mutually_exclusive_group(required=True)
    scope.add_argument("--listed", type=Path, help="full list from the ordinary backend run")
    scope.add_argument("--contracts", type=Path, help="required scenarios for a dedicated environment")
    parser.add_argument("--sha", required=True, help="commit checked out when the run started")
    parser.add_argument("--min-passes", nargs=3, metavar=("PACKAGE", "TEST", "COUNT"),
                        help="require separate successful package runs for one registered scenario")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-f0-9]{40}", args.sha):
        parser.error("--sha requires a full commit SHA")
    discovered = set()
    if args.listed:
        with args.listed.open(encoding="utf-8-sig") as listing:
            discovered = discovered_tests(listing)
    with (args.contracts or ROOT / "docs/backend-contracts.tsv").open(encoding="utf-8") as registry:
        with args.events.open(encoding="utf-8-sig") as events:
            rows = report(csv.DictReader(registry, delimiter="\t"), events, discovered, args.min_passes)
    mandatory = [row for row in rows if "expected" in row]
    metadata = dict(sha=args.sha,
        os=platform.system(), arch=platform.machine(), scenarios=mandatory,
        inventory=rows, counts=Counter(row["status"] for row in rows))
    args.output.write_text(json.dumps(metadata, ensure_ascii=False, indent=2) + "\n",
                           encoding="utf-8")
    failures = 0
    for row in rows:
        if row["status"] != "PASS" and ("expected" in row or row["status"] != "SKIP"):
            print(row["status"], row["package"], row["test"])
            for site in row.get("failure_sites", []):
                print(" ", site["test"], site["last_location"])
            failures += 1
    passed = sum(row["status"] == "PASS" for row in mandatory)
    print(f"{passed}/{len(mandatory)} mandatory backend scenarios passed")
    print("All Go scenarios:", dict(metadata["counts"]))
    return int(failures > 0)


if __name__ == "__main__":
    raise SystemExit(main())
