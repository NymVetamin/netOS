"""Compare named candidate checks outside the dedicated Go inventory."""

import json
from pathlib import Path
import sys


def compare(current, selection, previous):
    result = dict(current_sha=current["sha"], current_run=current["run_id"])
    if not selection:
        return dict(result, status="baseline_selection_unavailable")
    if (selection["current_sha"], selection["current_run"]) != (current["sha"], current["run_id"]):
        raise ValueError("baseline selection belongs to another run")
    if "previous_run" not in selection:
        return dict(result, status="no_previous_run")
    result.update(previous_sha=selection["previous_sha"], previous_run=selection["previous_run"])
    if previous is None:
        return dict(result, status="previous_report_unavailable")
    if (previous["sha"], previous["run_id"]) != (result["previous_sha"], result["previous_run"]):
        raise ValueError("previous candidate belongs to another run")
    if "open_findings" in current and "open_findings" in previous:
        old_ids, new_ids = previous["open_findings"].keys(), current["open_findings"].keys()
        result["findings_changes"] = dict(added=sorted(new_ids - old_ids), removed=sorted(old_ids - new_ids),
                                          still_open=sorted(old_ids & new_ids))
    changes, incomplete = [], []
    for name in sorted((previous["groups"].keys() | current["groups"].keys()) - {"go"}):
        before, after = [report["groups"].get(name, {}) for report in (previous, current)]
        if any(not group.get("cases") or "reason" in group or not group.get("inventory_complete", True)
               for group in (before, after)):
            incomplete.append(name)
            continue
        old, new = before["cases"], after["cases"]
        for case in sorted(old.keys() | new.keys()):
            a, b = old.get(case), new.get(case)
            if a == b == "PASS":
                continue
            if a is None:
                change = "added"
            elif b is None:
                change = "removed"
            elif a == "PASS":
                change = "regressed"
            elif b == "PASS":
                change = "now_passing"
            else:
                change = "still_open"
            changes.append(dict(group=name, case=case, before=a, after=b, change=change))
    return dict(result, status="partial" if incomplete else "compared", incomplete=incomplete, changes=changes)


if __name__ == "__main__":
    current, selection, previous, output = map(Path, sys.argv[1:])
    reports = [json.loads(p.read_bytes()) if p.is_file() else None for p in (selection, previous)]
    result = compare(json.loads(current.read_bytes()), *reports)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
