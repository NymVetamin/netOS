"""Account for mandatory Go scenarios in one uncached backend test run."""

import argparse
import csv
import json
import platform
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MODULE = (ROOT / "backend/go.mod").read_text().splitlines()[0].split()[1] + "/"


def report(contracts, events):
    results = {}
    for row in contracts:
        key = (MODULE + row["package"], row["test"])
        if key in results or not all(row.values()):
            raise ValueError(f"invalid or duplicate contract: {key}")
        results[key] = {"expected": row["expected"], "outcomes": set()}
    if not results:
        raise ValueError("empty contract registry")

    finished = set()
    for line in events:
        event = json.loads(line)
        package = event.get("Package")
        name, _, subtest = event.get("Test", "").partition("/")
        action = event["Action"]
        if not name:
            if action == "pass":
                finished.add(package)
            elif action in {"start", "fail"}:
                finished.discard(package)
        result = results.get((package, name))
        if result is None:
            continue
        if action in {"fail", "skip"} or (action == "pass" and not subtest):
            result["outcomes"].add(action)
    rows = []
    for (package, test), result in results.items():
        outcomes = result["outcomes"]
        if "fail" in outcomes:
            status = "FLAKY" if "pass" in outcomes else "FAIL"
        elif "skip" in outcomes:
            status = "SKIP"
        elif "pass" in outcomes and package in finished:
            status = "PASS"
        else:
            status = "NOT RUN"
        rows.append(dict(package=package.removeprefix(MODULE), test=test,
                         expected=result["expected"], status=status))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("events", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    with (ROOT / "docs/backend-contracts.tsv").open(encoding="utf-8") as registry:
        with args.events.open(encoding="utf-8-sig") as events:
            rows = report(csv.DictReader(registry, delimiter="\t"), events)
    metadata = dict(sha=subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
        os=platform.system(), arch=platform.machine(), scenarios=rows)
    args.output.write_text(json.dumps(metadata, ensure_ascii=False, indent=2) + "\n",
                           encoding="utf-8")
    for row in rows:
        if row["status"] != "PASS":
            print(row["status"], row["package"], row["test"])
    passed = sum(row["status"] == "PASS" for row in rows)
    print(f"{passed}/{len(rows)} mandatory backend scenarios passed")
    return int(passed != len(rows))


if __name__ == "__main__":
    raise SystemExit(main())
