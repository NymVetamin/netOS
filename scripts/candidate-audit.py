"""Summarize artifacts downloaded from one full test-audit run."""

import csv
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
PREVIOUS = {
    "amd64": "4dd53c1316eb47b7879984906ca9d49ba7ba0af000ae95d03c291102f9ad7b50",
    "arm64": "b9e9b147ed9f80b0d879f199fdc000aa0a5ec3151a317d38356c1a9f28cf9c39",
}


def registry(name, key):
    with (ROOT / "docs" / name).open(encoding="utf-8") as file:
        return {row[key] for row in csv.DictReader(file, delimiter="\t")}


def candidate_outcome(groups, findings_path):
    with findings_path.open(encoding="utf-8") as file:
        rows = csv.DictReader(file, delimiter="\t")
        if rows.fieldnames != ["id", "observed_sha", "evidence", "observation", "closure"]:
            raise ValueError("invalid open findings registry")
        findings = {}
        for row in rows:
            if None in row or not all(row.values()) or row["id"] in findings:
                raise ValueError("incomplete or duplicate open finding")
            findings[row["id"]] = row
    checks = "FAIL" if any(g["open"] for g in groups.values()) else "PASS"
    return dict(checks_status=checks, open_findings=findings, status="FAIL" if findings else checks)


def benchmark_results(output, contracts):
    samples = Counter()
    packages = {}
    package = ""
    for line in output.splitlines():
        fields = line.split()
        if line.startswith("pkg: "):
            package = line.removeprefix("pkg: ").removeprefix("github.com/netos-router/netos/")
        elif len(fields) >= 2 and fields[0] in ("ok", "FAIL"):
            packages[fields[1].removeprefix("github.com/netos-router/netos/")] = fields[0]
        elif line.startswith("Benchmark"):
            case = re.sub(r"-\d+$", "", fields[0])
            if (len(fields) != 8 or fields[3::2] != ["ns/op", "B/op", "allocs/op"]
                    or int(fields[1]) <= 0 or not 0 < float(fields[2]) < float("inf")
                    or min(int(fields[4]), int(fields[6])) < 0 or contracts.get(case) != package):
                raise ValueError(f"invalid benchmark result: {case}")
            samples[case] += 1
    for case, package in contracts.items():
        if packages.get(package) == "FAIL":
            yield case, "FAIL"
        elif samples[case] == 3 and packages.get(package) == "ok":
            yield case, "PASS"
        else:
            yield case, "NOT RUN" if samples[case] <= 3 else "INVALID"


def summarize(directory, sha, run, workflows, version):
    groups = {}
    hashes = {}
    assets = {}
    with (ROOT / "scripts/tests/debian-images.tsv").open(encoding="utf-8") as file:
        image_hashes = {r["arch"]: r["sha512"] for r in csv.DictReader(file, delimiter="\t")}

    def report(name, filename=None):
        path = directory / f"{name}-{sha}" / ((filename or name) + ".json")
        data = json.loads(path.read_text(encoding="utf-8"))
        if data["sha"] != sha:
            raise ValueError(f"{name}: SHA mismatch")
        return data

    def record(name, checks, expected=None):
        open_cases = {}
        cases = {}
        count = passed = executed = 0
        try:
            for case, status in checks:
                if name != "go":
                    if case in cases:
                        raise ValueError(f"duplicate check: {case}")
                    if expected is not None and case not in expected:
                        status = "INVALID"
                    cases[case] = status
                count += 1
                passed += status == "PASS"
                executed += status in {"PASS", "FAIL", "FLAKY"}
                if status != "PASS":
                    open_cases[case] = status
            if not count:
                raise ValueError("empty inventory")
        except (OSError, KeyError, TypeError, ValueError) as exc:
            open_cases["report"] = "NOT RUN" if isinstance(exc, FileNotFoundError) else "INVALID"
            groups[name] = {"reason": str(exc)}
        if expected is not None:
            missing = dict.fromkeys(sorted(expected - cases.keys()), "NOT RUN")
            cases.update(missing)
            open_cases.update(missing)
            count += len(missing)
        groups.setdefault(name, {}).update(total=count, executed=executed, passed=passed, open=open_cases)
        if name != "go":
            groups[name]["cases"] = cases

    def go():
        data = report("go-audit")
        groups["go"] = {"missing_sources": data.get("missing_sources", [])}
        for name, field, key in (("apply", "apply_stages", "stage"), ("components", "components", "component"),
                                 ("background", "background", "task"),
                                 ("cli", "cli", "command"),
                                 ("http-writes", "http_writes", "operation"), ("http-reads", "http_reads", "operation")):
            record(name, ((r[key], r["status"]) for r in data.get(field, [])), expected_groups[name])
        for row in data["inventory"]:
            yield row["package"] + "/" + row["test"], row["status"]

    def node():
        files = set(subprocess.check_output(["git", "ls-files", "--", "*.test.cjs", "*.test.mjs"],
                                            cwd=ROOT / "web", text=True).splitlines())
        try:
            data = report("node-tests")
        except FileNotFoundError:
            for name in sorted(files):
                yield name, "NOT RUN"
            raise
        groups["node"] = {"inventory_complete": not data["missing"] and files == data["files"].keys()
                          and all(data["files"].values())}
        for name in sorted(files | data["files"].keys()):
            rows = data["files"].get(name, [])
            if not rows or name not in files:
                yield name, "NOT RUN"
            names = Counter(row["name"] for row in rows)
            for row in rows:
                label = row["name"]
                if names[label] > 1:
                    label += f" (line {row['line']})"
                yield f"{name}: {label}", row["status"]
        if data["status"] != "PASS" or data["missing"]:
            yield "report", "FAIL"

    def browser():
        data = report("browser-contracts")
        assets.update(data["assets_sha256"])
        for case, row in data["scenarios"].items():
            yield case, row["status"]

    def binary(arch):
        name = "netosd-linux-" + arch
        with (directory / name / name).open("rb") as file:
            hashes[arch] = hashlib.file_digest(file, "sha256").hexdigest()
        yield name, "PASS"

    def guest(name, arch, upgrade):
        data = report(name, "debian-result")
        if (data["run_id"] != run or data["version"] != version or data["guest"] != "Debian 12 " + arch or data["ci_artifact"] is not True
                or data["sha256"] != hashes[arch] or data["previous_sha256"] != (PREVIOUS[arch] if upgrade else "")):
            raise ValueError("guest build, run or previous release mismatch")
        if data.get("image_sha512") != image_hashes[arch]:
            raise ValueError("guest Debian image mismatch")
        groups[name] = {"outcome": data["outcome"], "retry": data["upgrade_retry"], "image_sha512": data["image_sha512"]}
        if data["upgrade_retry"] != "" and not (
            upgrade and data["outcome"] == "failure" and data["upgrade_retry"] in ("success", "failure")
        ):
            yield name, "INVALID"
            return
        yield name, {"success": "PASS", "failure": "FAIL"}.get(data["outcome"], "NOT RUN")
        if name == "debian-result":
            if retry := data.get("uninstall_retry"):
                groups[name]["uninstall_retry"] = retry
                if data["outcome"] != "failure" or data.get("uninstall") != "FAIL" or retry not in {"PASS", "FAIL"}:
                    yield "full uninstall", "INVALID"
                    return
            yield "full uninstall", data.get("uninstall") or "NOT RUN"
            yield "network after uninstall reboot", data.get("uninstall_reboot") or "NOT RUN"
        elif name == "debian-upgrade":
            yield "CLI backup and restore", data.get("backup_restore") or "NOT RUN"
            yield "uninstall after missing gateway", data.get("uninstall_recovery") or "NOT RUN"
        elif name == "debian-result-arm64":
            yield "scheduled config conflict", data.get("scheduled_conflict") or "NOT RUN"

    def panel():
        data = report("installed-pages")
        yield "saved draft discard", data.get("draft_discard", "NOT RUN")
        for case, row in data["pages"].items():
            yield case, row["status"]
        if "amd64" in hashes:
            yield "installed binary", "PASS" if data["sha256"] == hashes["amd64"] else "FAIL"
        if assets:
            yield "served panel files", "PASS" if assets == data["assets_sha256"] else "FAIL"
        yield "browser session", "PASS" if data["status"] == "PASS" and data["page_errors"] == 0 else "FAIL"

    expected_groups = {"apply": registry("apply-contracts.tsv", "stage"),
                       "background": registry("background-contracts.tsv", "task"),
                       "cli": registry("cli-contracts.tsv", "command"),
                       "components": registry("component-contracts.tsv", "component"),
                       "http-writes": set(), "http-reads": set()}
    with (ROOT / "docs/http-contracts.tsv").open(encoding="utf-8") as file:
        for route in csv.DictReader(file, delimiter="\t"):
            group = "http-reads" if route["method"] in {"GET", "HEAD", "OPTIONS"} else "http-writes"
            expected_groups[group].add(route["method"] + " " + route["pattern"])
    record("go", go())
    for name in expected_groups:
        if name not in groups:
            cases = dict.fromkeys(sorted(expected_groups[name]), "NOT RUN")
            groups[name] = dict(total=len(cases), executed=0, passed=0, open=cases, cases=cases)
    record("node", node())
    with (ROOT / "docs/benchmark-contracts.tsv").open(encoding="utf-8") as file:
        benchmarks = {r["case"]: r["package"] for r in csv.DictReader(file, delimiter="\t")}

    def measured():
        data = report("benchmarks")
        if data["run_id"] != run:
            raise ValueError("benchmark run mismatch")
        yield from benchmark_results(data["output"], benchmarks)

    record("benchmarks", measured(), set(benchmarks))
    record("browser", browser(), registry("browser-contracts.tsv", "scenario"))
    for arch in PREVIOUS:
        record("binary-" + arch, binary(arch), {"netosd-linux-" + arch})
        for upgrade in (False, True):
            name = ("debian-upgrade" if upgrade else "debian-result") + ("-arm64" if arch == "arm64" else "")
            expected = {name}
            if arch == "amd64":
                expected.update({"CLI backup and restore", "uninstall after missing gateway"} if upgrade else {"full uninstall", "network after uninstall reboot"})
            elif not upgrade:
                expected.add("scheduled config conflict")
            record(name, guest(name, arch, upgrade), expected)
    record("installed-pages", panel(), registry("page-contracts.tsv", "page") |
           {"installed binary", "served panel files", "browser session", "saved draft discard"})
    record("workflows", ((name, {"success": "PASS", "failure": "FAIL"}.get(workflows[name]["result"], "NOT RUN"))
                         for name in ("ci", "linux", "awg", "audit")))
    return dict(sha=sha, run_id=run, version=version, sha256=hashes, groups=groups,
                **candidate_outcome(groups, ROOT / "docs/open-qa-findings.tsv"))


if __name__ == "__main__":
    directory, sha, run, workflows, version, output = sys.argv[1:]
    if subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip() != sha:
        sys.exit("checkout does not match candidate")
    result = summarize(Path(directory), sha, run, json.loads(workflows), version)
    Path(output).write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for name, group in result["groups"].items():
        print(name, group["passed"], "/", group["total"], group["open"])
    for key, finding in result["open_findings"].items():
        print("OPEN", key, finding["evidence"])
    sys.exit(result["status"] != "PASS")
