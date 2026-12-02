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
    missing = [source for source in SOURCES if source not in reports]
    arch = next((reports[source]["arch"] for source in SOURCES if source in reports), None)
    for source in SOURCES:
        if source in missing:
            for package, test in sorted(required[source]):
                key = (package, test.partition("/")[0])
                if source == "backend-contracts":
                    baseline[key] = {"status": "NOT RUN"}
                else:
                    observations[key].append(dict(source=source, test=test, status="NOT RUN"))
            continue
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
    if "backend-contracts" in missing:
        for key in observations:
            baseline.setdefault(key, {"status": "NOT RUN"})
    elif observations.keys() - baseline.keys():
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
    return dict(sha=sha, os="Linux", arch=arch, missing_sources=missing,
                counts=Counter(r["status"] for r in results), inventory=results)


def contract_results(contracts, results, key):
    entries = {}
    for row in contracts:
        name = row[key]
        if not all(row.values()) or name in entries:
            raise ValueError(f"invalid or duplicate {key}: {name}")
        entries[name] = {**row, "status": results.get((row["package"], row["test"]), "NOT RUN")}
    if not entries:
        raise ValueError(f"empty {key} registry")
    return list(entries.values())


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
        path = args.directory / (source + ".json")
        if path.is_file():
            reports[source] = json.loads(path.read_text(encoding="utf-8"))
        raw = subprocess.check_output(["git", "show", f"{args.sha}:docs/{registry}.tsv"], cwd=ROOT)
        contracts = list(csv.DictReader(raw.decode("utf-8").splitlines(), delimiter="\t"))
        required[source] = {(r["package"], r["test"]) for r in contracts}
        if not contracts or len(required[source]) != len(contracts):
            raise ValueError(f"{registry}: invalid registry")
    result = reconcile(args.sha, reports, required)
    outcomes = {(r["package"], r["test"]): r["status"] for r in result["inventory"]}
    for name, key, field in (("apply", "stage", "apply_stages"), ("component", "component", "components"),
                             ("background", "task", "background"),
                             ("cli", "command", "cli"),
                             ("http-write", "operation", "http_writes"), ("http-read", "operation", "http_reads")):
        raw = subprocess.check_output(["git", "show", f"{args.sha}:docs/{name}-contracts.tsv"], cwd=ROOT)
        result[field] = contract_results(csv.DictReader(raw.decode("utf-8").splitlines(), delimiter="\t"),
                                         outcomes, key)
    raw = subprocess.check_output(["git", "show", f"{args.sha}:docs/http-contracts.tsv"], cwd=ROOT)
    operations = {"http_reads": set(), "http_writes": set()}
    for route in csv.DictReader(raw.decode().splitlines(), delimiter="\t"):
        field = "http_reads" if route["method"] in {"GET", "HEAD", "OPTIONS"} else "http_writes"
        operations[field].add(route["method"] + " " + route["pattern"])
    for field, routes in operations.items():
        documented = {r["operation"] for r in result[field]}
        for row in result[field]:
            if row["operation"] not in routes:
                row["status"] = "INVALID"
        for operation in sorted(routes - documented):
            result[field].append(dict(operation=operation, test="missing contract", status="NOT RUN"))
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result["counts"], sort_keys=True))
    unresolved = [r for r in result["inventory"] if r["status"] != "PASS"]
    for row in unresolved:
        print(row["status"], row["package"], row["test"])
    for field, key in (("apply_stages", "stage"), ("components", "component"),
                       ("background", "task"),
                       ("cli", "command"),
                       ("http_writes", "operation"), ("http_reads", "operation")):
        for row in result[field]:
            if row["status"] != "PASS":
                print(row["status"], key, row[key], row["test"])
                unresolved.append(row)
    for source in result["missing_sources"]:
        print("NOT RUN", "report", source)
    return int(bool(unresolved or result["missing_sources"]))


if __name__ == "__main__":
    raise SystemExit(main())
