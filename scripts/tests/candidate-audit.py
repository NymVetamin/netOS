import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest


audit = runpy.run_path(str(Path(__file__).resolve().parents[1] / "candidate-audit.py"))
compare = runpy.run_path(str(Path(__file__).resolve().parents[1] / "compare-candidate-audits.py"))["compare"]


class CandidateAuditTest(unittest.TestCase):
    def test_candidate_history(self):
        source = dict(sha="old", run_id="1", groups={"browser": {"cases": dict(a="PASS", b="FAIL", c="SKIP", d="PASS")}})
        current = dict(sha="new", run_id="2", groups={"browser": {"cases": dict(a="FAIL", b="PASS", c="FAIL", e="PASS")}})
        selection = dict(previous_sha="old", previous_run="1", current_sha="new", current_run="2")
        changes = compare(current, selection, source)["changes"]
        self.assertEqual([(r["case"], r["change"]) for r in changes],
                         list(zip("abcde", ["regressed", "now_passing", "still_open", "removed", "added"])))
        current["groups"]["browser"]["inventory_complete"] = False
        self.assertEqual(compare(current, selection, source)["changes"], [])
        self.assertEqual(compare(current, selection, source)["incomplete"], ["browser"])
        self.assertEqual(compare(current, selection, None)["status"], "previous_report_unavailable")
        source["run_id"] = "9"
        with self.assertRaises(ValueError):
            compare(current, selection, source)

    def test_guest_requires_same_binary_run_and_first_attempt(self):
        workflows = {key: {"result": "success"} for key in ("ci", "linux", "awg", "audit")}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / "netosd-linux-amd64"
            path.mkdir()
            binary = path / path.name
            binary.write_bytes(b"candidate")
            directory = root / "debian-upgrade-sha"
            directory.mkdir()
            data = dict(sha="sha", run_id="1", version="v1", guest="Debian 12 amd64", ci_artifact=True,
                        sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                        previous_sha256=audit["PREVIOUS"]["amd64"], outcome="success", upgrade_retry="")
            def result():
                (directory / "debian-result.json").write_text(json.dumps(data))
                summary = audit["summarize"](root, "sha", "1", workflows, "v1")
                self.assertEqual(summary["status"], "FAIL")
                self.assertEqual(summary["groups"]["node"]["open"], {"report": "NOT RUN"})
                return summary["groups"]["debian-upgrade"]
            self.assertEqual(result()["passed"], 1)
            data["version"] = "v2"
            self.assertEqual(result()["open"], {"report": "INVALID"})
            data["version"] = "v1"
            for retry in ("success", "failure"):
                data["upgrade_retry"] = retry
                self.assertEqual(result()["open"], {"debian-upgrade": "INVALID"})
            data.update(outcome="failure", upgrade_retry="success")
            self.assertEqual(result()["open"], {"debian-upgrade": "FAIL"})
            clean = root / "debian-result-sha"
            clean.mkdir()
            (clean / "debian-result.json").write_text(json.dumps({**data, "previous_sha256": ""}))
            group = audit["summarize"](root, "sha", "1", workflows, "v1")["groups"]["debian-result"]
            self.assertEqual(group["open"], {"debian-result": "INVALID"})
            binary.write_bytes(b"other")
            self.assertEqual(result()["open"], {"report": "INVALID"})
            binary.write_bytes(b"candidate")
            data["run_id"] = "2"
            self.assertEqual(result()["open"], {"report": "INVALID"})


if __name__ == "__main__":
    unittest.main()
