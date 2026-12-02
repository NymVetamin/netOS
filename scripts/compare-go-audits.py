"""Compare observed Go outcomes from two completed inventories."""

import argparse
from collections import Counter
import json
from pathlib import Path
import re


def inventory(report):
    rows = report["inventory"]
    states = {(row["package"], row["test"]): row["status"] for row in rows}
    if (not rows or len(states) != len(rows) or not re.fullmatch(r"[a-f0-9]{40}", report["sha"])
            or Counter(states.values()) != report["counts"]
            or set(states.values()) - {"PASS", "FAIL", "SKIP", "FLAKY", "NOT RUN"}):
        raise ValueError("invalid inventory or counts")
    return states


def compare(previous, current):
    old, new = inventory(previous), inventory(current)
    if any("backend-contracts" in report.get("missing_sources", []) for report in (previous, current)):
        return dict(status="incomplete_inventory", previous_sha=previous["sha"], current_sha=current["sha"],
                    previous_missing=previous.get("missing_sources", []), current_missing=current.get("missing_sources", []))
    if (previous["os"], previous["arch"]) != (current["os"], current["arch"]):
        raise ValueError("different operating systems or architectures")
    groups = {key: [] for key in ("added", "removed", "regressed", "now_passing", "still_open")}
    for (package, test), after in new.items():
        before = old.get((package, test))
        if before is None:
            group = "added"
        elif before == "PASS":
            if after == "PASS":
                continue
            group = "regressed"
        else:
            group = "now_passing" if after == "PASS" else "still_open"
        groups[group].append(dict(package=package, test=test, before=before, after=after))
    for (package, test), before in old.items():
        if (package, test) not in new:
            groups["removed"].append(dict(package=package, test=test, before=before, after=None))
    return dict(status="compared", previous_sha=previous["sha"], current_sha=current["sha"], changes=groups)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("previous", "current", "output"):
        parser.add_argument(key, type=Path)
    parser.add_argument("--previous-run")
    parser.add_argument("--current-run")
    args = parser.parse_args()
    result = compare(*(json.loads(path.read_bytes()) for path in (args.previous, args.current)))
    result.update(previous_run=args.previous_run, current_run=args.current_run)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(result["status"], json.dumps({key: len(rows) for key, rows in result.get("changes", {}).items()}))
