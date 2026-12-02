import csv
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest


audit = runpy.run_path(str(Path(__file__).resolve().parents[1] / "candidate-audit.py"))
compare = runpy.run_path(str(Path(__file__).resolve().parents[1] / "compare-candidate-audits.py"))["compare"]


class CandidateAuditTest(unittest.TestCase):
    def test_benchmark_requires_complete_measurements_and_package_success(self):
        case = "BenchmarkClientPollSnapshot/leases16/combinedtrue"
        row = f"{case}-4 20 123 ns/op 345 B/op 8 allocs/op\n"
        package = "github.com/netos-router/netos/internal/api"
        def result(rows, outcome):
            output = f"pkg: {package}\n{rows}{outcome} {package}\n"
            return dict(audit["benchmark_results"](output, {case: "internal/api"}))[case]
        self.assertEqual(result(row * 3, "ok"), "PASS")
        self.assertEqual(result(row * 2, "ok"), "NOT RUN")
        self.assertEqual(result(row * 3, ""), "NOT RUN")
        self.assertEqual(result(row * 3, "FAIL"), "FAIL")
        self.assertEqual(result(row * 4, "ok"), "INVALID")
        with self.assertRaises(ValueError):
            result(row.replace("ns/op", "ms/op"), "ok")

    def test_passing_rerun_keeps_unresolved_findings(self):
        source = audit["ROOT"] / "docs/open-qa-findings.tsv"
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "findings.tsv"
            header = source.read_text(encoding="utf-8").splitlines()[0] + "\n"
            row = "example\tsha\turl\tobserved error\tverified recovery\n"
            groups = {"go": {"open": {}}}
            path.write_text(header + row)
            result = audit["candidate_outcome"](groups, path)
            self.assertEqual((result["checks_status"], result["status"]), ("PASS", "FAIL"))
            self.assertIn("example", result["open_findings"])
            path.write_text(header)
            self.assertEqual(audit["candidate_outcome"](groups, path)["status"], "PASS")
            groups["go"]["open"]["test"] = "FAIL"
            self.assertEqual(audit["candidate_outcome"](groups, path)["status"], "FAIL")
            path.write_text(header + row + row)
            with self.assertRaises(ValueError):
                audit["candidate_outcome"](groups, path)

    def test_missing_evidence_keeps_registered_checks(self):
        workflows = {key: {"result": "success"} for key in ("ci", "linux", "awg", "audit")}
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / "go-audit-sha"
            path.mkdir()
            stages = audit["registry"]("apply-contracts.tsv", "stage")
            stage = min(stages)
            data = dict(sha="sha", apply_stages=[dict(stage=stage, status="PASS")],
                        inventory=[dict(package="p", test="T", status="PASS")])
            (path / "go-audit.json").write_text(json.dumps(data))
            groups = audit["summarize"](root, "sha", "1", workflows, "v1")["groups"]
            self.assertEqual(groups["apply"]["total"], len(stages))
            self.assertEqual(groups["apply"]["open"], dict.fromkeys(stages - {stage}, "NOT RUN"))
            self.assertEqual(groups["go"]["passed"], 1)
            for name in ("benchmarks", "browser", "components", "background", "cli", "http-writes", "http-reads", "installed-pages", "node", "debian-result"):
                group = groups[name]
                self.assertGreater(group["total"], 0)
                self.assertEqual(group["executed"], 0)
                self.assertEqual(set(group["cases"].values()), {"NOT RUN"})

    def test_candidate_history(self):
        source = dict(sha="old", run_id="1", groups={"browser": {"cases": dict(a="PASS", b="FAIL", c="SKIP", d="PASS")}})
        current = dict(sha="new", run_id="2", groups={"browser": {"cases": dict(a="FAIL", b="PASS", c="FAIL", e="PASS")}})
        selection = dict(previous_sha="old", previous_run="1", current_sha="new", current_run="2")
        source["open_findings"] = dict(a={}, b={})
        current["open_findings"] = dict(b={}, c={})
        comparison = compare(current, selection, source)
        self.assertEqual(comparison["findings_changes"], dict(added=["c"], removed=["a"], still_open=["b"]))
        changes = comparison["changes"]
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
        with Path(__file__).with_name("debian-images.tsv").open(encoding="utf-8") as file:
            images = {r["arch"]: r["sha512"] for r in csv.DictReader(file, delimiter="\t")}
        self.assertEqual(set(images), {"amd64", "arm64"})
        for digest in images.values():
            self.assertRegex(digest, r"^[0-9a-f]{128}$")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / "netosd-linux-amd64"
            path.mkdir()
            binary = path / path.name
            binary.write_bytes(b"candidate")
            directory = root / "debian-upgrade-sha"
            directory.mkdir()
            data = dict(sha="sha", run_id="1", version="v1", guest="Debian 12 amd64", ci_artifact=True, image_sha512=images["amd64"],
                        sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
                        previous_sha256=audit["PREVIOUS"]["amd64"], outcome="success", upgrade_retry="", backup_restore="PASS", uninstall_recovery="PASS")
            def result():
                (directory / "debian-result.json").write_text(json.dumps(data))
                summary = audit["summarize"](root, "sha", "1", workflows, "v1")
                self.assertEqual(summary["status"], "FAIL")
                return summary["groups"]["debian-upgrade"]
            self.assertEqual(result()["passed"], 3)
            for value, expected in (("", "NOT RUN"), ("FAIL", "FAIL")):
                data["uninstall_recovery"] = value
                self.assertEqual(result()["open"], {"uninstall after missing gateway": expected})
            data["uninstall_recovery"] = "PASS"
            for value, expected in (("", "NOT RUN"), ("FAIL", "FAIL")):
                data["backup_restore"] = value
                self.assertEqual(result()["open"], {"CLI backup and restore": expected})
            data["backup_restore"] = "PASS"
            data["version"] = "v2"
            invalid = {"report": "INVALID", "debian-upgrade": "NOT RUN", "CLI backup and restore": "NOT RUN", "uninstall after missing gateway": "NOT RUN"}
            self.assertEqual(result()["open"], invalid)
            data["version"] = "v1"
            for value in (None, images["arm64"]):
                data["image_sha512"] = value
                self.assertEqual(result()["open"], invalid)
            data["image_sha512"] = images["amd64"]
            for retry in ("success", "failure"):
                data["upgrade_retry"] = retry
                self.assertEqual(result()["open"], {"debian-upgrade": "INVALID", "CLI backup and restore": "NOT RUN", "uninstall after missing gateway": "NOT RUN"})
            data.update(outcome="failure", upgrade_retry="success")
            self.assertEqual(result()["open"], {"debian-upgrade": "FAIL"})
            clean = root / "debian-result-sha"
            clean.mkdir()
            (clean / "debian-result.json").write_text(json.dumps({**data, "previous_sha256": ""}))
            group = audit["summarize"](root, "sha", "1", workflows, "v1")["groups"]["debian-result"]
            self.assertEqual(group["open"], {"debian-result": "INVALID", "full uninstall": "NOT RUN", "network after uninstall reboot": "NOT RUN"})
            for outcome, expected in (("", "NOT RUN"), ("FAIL", "FAIL"), ("PASS", "PASS")):
                clean_data = {**data, "previous_sha256": "", "outcome": "success", "upgrade_retry": "", "uninstall": outcome}
                (clean / "debian-result.json").write_text(json.dumps(clean_data))
                group = audit["summarize"](root, "sha", "1", workflows, "v1")["groups"]["debian-result"]
                self.assertEqual(group["cases"]["full uninstall"], expected)
            for value, expected in (("", "NOT RUN"), ("FAIL", "FAIL"), ("PASS", "PASS")):
                (clean / "debian-result.json").write_text(json.dumps({**clean_data, "uninstall_reboot": value}))
                group = audit["summarize"](root, "sha", "1", workflows, "v1")["groups"]["debian-result"]
                self.assertEqual(group["cases"]["network after uninstall reboot"], expected)
            for first, retry, outcome, expected in (("FAIL", "PASS", "failure", "FAIL"), ("FAIL", "FAIL", "failure", "FAIL"),
                                                   ("PASS", "PASS", "success", "INVALID"), ("FAIL", "unknown", "failure", "INVALID")):
                record = {**clean_data, "uninstall": first, "uninstall_retry": retry, "outcome": outcome}
                (clean / "debian-result.json").write_text(json.dumps(record))
                group = audit["summarize"](root, "sha", "1", workflows, "v1")["groups"]["debian-result"]
                self.assertEqual((group["cases"]["full uninstall"], group["uninstall_retry"]), (expected, retry))
            arm = root / "netosd-linux-arm64"
            arm.mkdir()
            (arm / arm.name).write_bytes(b"candidate")
            guest = root / "debian-result-arm64-sha"
            guest.mkdir()
            arm_data = {**clean_data, "guest": "Debian 12 arm64", "image_sha512": images["arm64"]}
            for value, expected in ((None, "NOT RUN"), ("FAIL", "FAIL"), ("PASS", "PASS")):
                if value:
                    arm_data["scheduled_conflict"] = value
                (guest / "debian-result.json").write_text(json.dumps(arm_data))
                group = audit["summarize"](root, "sha", "1", workflows, "v1")["groups"]["debian-result-arm64"]
                self.assertEqual(group["cases"]["scheduled config conflict"], expected)
            binary.write_bytes(b"other")
            self.assertEqual(result()["open"], invalid)
            binary.write_bytes(b"candidate")
            data["run_id"] = "2"
            self.assertEqual(result()["open"], invalid)


if __name__ == "__main__":
    unittest.main()
