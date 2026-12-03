"""Run the registered production UI scenarios and record each outcome."""

import csv
import hashlib
import json
import os
import platform
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def run_scenarios(registry, tests, cwd):
    results = {}
    for row in registry:
        name = row["scenario"]
        if not name or not row["expected"] or name in results:
            raise ValueError(f"invalid or duplicate scenario: {name}")
        results[name] = dict(expected=row["expected"], status="NOT RUN")
    if not results:
        raise ValueError("empty browser registry")
    runnable = []
    for name in sorted(tests.keys() | results.keys()):
        if name not in tests:
            results[name]["reason"] = "missing script"
        elif name not in results:
            results[name] = dict(status="NOT RUN", reason="missing registry entry")
        else:
            runnable.append(name)
            continue
        print(name, results[name]["status"], flush=True)

    def execute(name):
        start = time.monotonic()
        try:
            proc = subprocess.run([sys.executable, tests[name]], cwd=cwd, timeout=300)
            results[name].update(status="PASS" if proc.returncode == 0 else "FAIL", exit_code=proc.returncode)
        except subprocess.TimeoutExpired:
            results[name].update(status="FAIL", reason="timeout")
        results[name]["seconds"] = round(time.monotonic() - start, 2)
        print(name, results[name]["status"], flush=True)

    # Scenarios mock the API per page and write distinct screenshots, so they share nothing.
    with ThreadPoolExecutor(max_workers=os.cpu_count() or 1) as pool:
        list(pool.map(execute, runnable))
    return results


def asset_hashes(assets):
    if not all((assets / name).is_file() for name in ("index.html", "app.js")):
        raise SystemExit("build the production UI first")
    return {f.relative_to(assets).as_posix(): hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(assets.rglob("*"))
             if f.is_file() and f.name != ".gitkeep"}


def main(output):
    tests = {p.name.removesuffix(".browser.py"): p for p in (ROOT / "web/tests").glob("*.browser.py")}
    files = asset_hashes(ROOT / "backend/internal/api/webdist")
    with (ROOT / "docs/browser-contracts.tsv").open(encoding="utf-8") as registry:
        results = run_scenarios(csv.DictReader(registry, delimiter="\t"), tests, ROOT)
    metadata = dict(sha=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
                    os=platform.system(), assets_sha256=files, scenarios=results)
    output.write_text(json.dumps(metadata, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    passed = sum(row["status"] == "PASS" for row in results.values())
    print(f"{passed}/{len(results)} browser scenarios passed")
    return int(passed != len(results))


if __name__ == "__main__":
    if sys.argv[1:] == ["--assets"]:
        print(json.dumps(asset_hashes(ROOT / "backend/internal/api/webdist")))
        sys.exit(0)
    raise SystemExit(main(Path(sys.argv[1])))
