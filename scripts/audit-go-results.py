"""Reconcile Linux Go test results from one revision. Exit 1 for open scenarios."""

import argparse
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
import re
import subprocess


ROOT = Path(__file__).resolve().parents[1]
SOURCES = {
    "backend-contracts": "backend-contracts",
    "linux-api": "linux-api-contracts",
    "linux-host": "linux-host-contracts",
    "linux-integration": "linux-integration-contracts",
    "linux-netns": "linux-netns-contracts",
    "linux-awg": "linux-awg-contracts",
    "debian-system": "debian-system-contracts",
}


def reconcile(sha, reports, required):
    observations = defaultdict(list)
    baseline = {}
    arch = reports["backend-contracts"]["arch"]
    for source in SOURCES:
        report = reports[source]
        if (report["sha"], report["os"], report["arch"]) != (sha, "Linux", arch):
            raise ValueError(f"{source}: revision or environment mismatch")
        rows = report["inventory"]
        keys = {(r["package"], r["test"]) for r in rows}
        declared = {(r["package"], r["test"]) for r in rows if "expected" in r}
        if (not rows or len(keys) != len(rows) or declared != required[source]
                or Counter(r["status"] for r in rows) != report["counts"]):
            raise ValueError(f"{source}: empty, duplicate or unaccounted contracts")
        for r in rows:
            if r["status"] not in {"PASS", "SKIP", "FAIL", "FLAKY", "NOT RUN"}:
                raise ValueError(f"{source}: unknown result {r['status']}")
            key = (r["package"], r["test"].partition("/")[0])
            if source == "backend-contracts":
                if key[1] != r["test"]:
                    raise ValueError(f"{source}: expected a top-level test")
                baseline[key] = r
            else:
                observations[key].append(dict(source=source, test=r["test"], status=r["status"]))
    if observations.keys() - baseline.keys():
        raise ValueError("profile contains a test absent from the ordinary Linux inventory")
    results = []
    for (package, test), row in baseline.items():
        evidence = observations.get((package, test), [])
        status = row["status"]
        failing = [e["status"] for e in evidence if e["status"] != "PASS"]
        if failing:
            for outcome in ("FLAKY", "FAIL", "NOT RUN", "SKIP"):
                if outcome in [status, *failing]:
                    status = outcome
                    break
        elif status == "SKIP" and "expected" not in row:
            passed = {e["test"] for e in evidence}
            children = {test + "/" + child for child in row.get("skipped_subtests", [])}
            if test in passed and children <= passed:
                status = "PASS"
        results.append(dict(package=package, test=test, status=status, ordinary=row["status"], profiles=evidence))
    return dict(sha=sha, os="Linux", arch=arch, counts=Counter(r["status"] for r in results), inventory=results)


def stage_results(contracts, inventory):
    results = {(r["package"], r["test"]): r["status"] for r in inventory}
    stages = {}
    for row in contracts:
        stage = row["stage"]
        if not all(row.values()) or stage in stages:
            raise ValueError(f"invalid or duplicate apply stage: {stage}")
        stages[stage] = {**row, "status": results.get((row["package"], row["test"]), "NOT RUN")}
    if not stages:
        raise ValueError("empty apply registry")
    return list(stages.values())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sha")
    parser.add_argument("directory", type=Path, help="directory containing the downloaded JSON reports")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-f0-9]{40}", args.sha):
        parser.error("expected a full commit SHA")
    reports, required = {}, {}
    for source, registry in SOURCES.items():
        reports[source] = json.loads((args.directory / (source + ".json")).read_text(encoding="utf-8"))
        raw = subprocess.check_output(["git", "show", f"{args.sha}:docs/{registry}.tsv"], cwd=ROOT)
        contracts = list(csv.DictReader(raw.decode("utf-8").splitlines(), delimiter="\t"))
        required[source] = {(r["package"], r["test"]) for r in contracts}
        if not contracts or len(required[source]) != len(contracts):
            raise ValueError(f"{registry}: invalid registry")
    result = reconcile(args.sha, reports, required)
    raw = subprocess.check_output(["git", "show", f"{args.sha}:docs/apply-contracts.tsv"], cwd=ROOT)
    stages = stage_results(csv.DictReader(raw.decode("utf-8").splitlines(), delimiter="\t"), result["inventory"])
    result["apply_stages"] = stages
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result["counts"], sort_keys=True))
    unresolved = [r for r in result["inventory"] if r["status"] != "PASS"]
    for row in unresolved:
        print(row["status"], row["package"], row["test"])
    for row in stages:
        if row["status"] != "PASS":
            print(row["status"], "apply", row["stage"], row["test"])
    return int(bool(unresolved) or any(row["status"] != "PASS" for row in stages))


if __name__ == "__main__":
    raise SystemExit(main())
