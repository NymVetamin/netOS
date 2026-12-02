"""Summarize artifacts downloaded from one full test-audit run."""

import csv
from collections import Counter
import hashlib
import json
from pathlib import Path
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


def summarize(directory, sha, run, workflows, version):
    groups = {}
    hashes = {}
    assets = {}

    def report(name, filename=None):
        path = directory / f"{name}-{sha}" / ((filename or name) + ".json")
        data = json.loads(path.read_text(encoding="utf-8"))
        if data["sha"] != sha:
            raise ValueError(f"{name}: SHA mismatch")
        return data

    def record(name, checks):
        open_cases = {}
        cases = {}
        count = passed = executed = 0
        try:
            for case, status in checks:
                if name != "go":
                    if case in cases:
                        raise ValueError(f"duplicate check: {case}")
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
        groups.setdefault(name, {}).update(total=count, executed=executed, passed=passed, open=open_cases)
        if name != "go":
            groups[name]["cases"] = cases

    def go():
        data = report("go-audit")
        groups["go"] = {"missing_sources": data.get("missing_sources", [])}
        record("apply", ((r["stage"], r["status"]) for r in data["apply_stages"]))
        record("components", ((r["component"], r["status"]) for r in data["components"]))
        for row in data["inventory"]:
            yield row["package"] + "/" + row["test"], row["status"]

    def node():
        data = report("node-tests")
        files = set(subprocess.check_output(["git", "ls-files", "--", "*.test.cjs", "*.test.mjs"],
                                            cwd=ROOT / "web", text=True).splitlines())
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
        expected = registry("browser-contracts.tsv", "scenario")
        for case in sorted(expected | data["scenarios"].keys()):
            yield case, data["scenarios"].get(case, {}).get("status", "NOT RUN") if case in expected else "INVALID"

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
        groups[name] = {"outcome": data["outcome"], "retry": data["upgrade_retry"]}
        if data["upgrade_retry"] != "" and not (
            upgrade and data["outcome"] == "failure" and data["upgrade_retry"] in ("success", "failure")
        ):
            yield name, "INVALID"
            return
        yield name, {"success": "PASS", "failure": "FAIL"}.get(data["outcome"], "NOT RUN")

    def panel():
        data = report("installed-pages")
        expected = registry("page-contracts.tsv", "page")
        for case in sorted(expected | data["pages"].keys()):
            yield case, data["pages"].get(case, {}).get("status", "NOT RUN") if case in expected else "INVALID"
        yield "installed binary", "PASS" if data["sha256"] == hashes["amd64"] else "FAIL"
        yield "served panel files", "PASS" if assets and assets == data["assets_sha256"] else "FAIL"
        yield "browser session", "PASS" if data["status"] == "PASS" and data["page_errors"] == 0 else "FAIL"

    record("go", go())
    for name in ("apply", "components"):
        if name not in groups:
            groups[name] = dict(total=0, executed=0, passed=0, open={"report": "NOT RUN"})
    record("node", node())
    record("browser", browser())
    for arch in PREVIOUS:
        record("binary-" + arch, binary(arch))
        for upgrade in (False, True):
            name = ("debian-upgrade" if upgrade else "debian-result") + ("-arm64" if arch == "arm64" else "")
            record(name, guest(name, arch, upgrade))
    record("installed-pages", panel())
    record("workflows", ((name, {"success": "PASS", "failure": "FAIL"}.get(workflows[name]["result"], "NOT RUN"))
                         for name in ("ci", "linux", "awg", "audit")))
    return dict(sha=sha, run_id=run, version=version, sha256=hashes, groups=groups,
                status="FAIL" if any(g["open"] for g in groups.values()) else "PASS")


if __name__ == "__main__":
    directory, sha, run, workflows, version, output = sys.argv[1:]
    if subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip() != sha:
        sys.exit("checkout does not match candidate")
    result = summarize(Path(directory), sha, run, json.loads(workflows), version)
    Path(output).write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for name, group in result["groups"].items():
        print(name, group["passed"], "/", group["total"], group["open"])
    sys.exit(result["status"] != "PASS")
