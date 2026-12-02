import json
import runpy
import unittest
from collections import Counter
from pathlib import Path


checker = runpy.run_path(str(Path(__file__).resolve().parents[1] / "backend-contracts.py"))
contract = dict(package="internal/example", test="TestRestore", expected="restored")


class ContractTest(unittest.TestCase):
    def test_comparison_accounts_for_removed_and_still_open_scenarios(self):
        compare = runpy.run_path(str(Path(__file__).resolve().parents[1] / "compare-go-audits.py"))["compare"]
        def report(states):
            return dict(sha="a" * 40, os="Linux", arch="x86_64", counts=Counter(states.values()),
                        inventory=[dict(package="p", test=k, status=v) for k, v in states.items()])
        old = report(dict(a="PASS", b="PASS", c="FAIL", d="SKIP", e="FAIL"))
        new = report(dict(a="PASS", b="FAIL", c="PASS", d="NOT RUN", f="SKIP"))
        groups = compare(old, new)["changes"]
        self.assertEqual({key: [r["test"] for r in rows] for key, rows in groups.items()},
                         dict(added=["f"], removed=["e"], regressed=["b"], now_passing=["c"], still_open=["d"]))
        self.assertEqual(groups["still_open"][0]["before"], "SKIP")
        self.assertEqual(groups["still_open"][0]["after"], "NOT RUN")
        incomplete = compare(old, {**new, "missing_sources": ["backend-contracts"]})
        self.assertEqual(incomplete["status"], "incomplete_inventory")
        self.assertNotIn("changes", incomplete)
        with self.assertRaises(ValueError):
            compare(old, {**new, "arch": "arm64"})
        with self.assertRaises(ValueError):
            compare(old, {**new, "counts": {}})

    def test_apply_stage_needs_its_named_scenario(self):
        lookup = runpy.run_path(str(Path(__file__).resolve().parents[1] / "audit-go-results.py"))["contract_results"]
        def check(rows, inventory):
            return lookup(rows, {(r["package"], r["test"]): r["status"] for r in inventory}, "stage")
        stage = {**contract, "stage": "restore"}
        self.assertEqual(check([stage], [{**contract, "test": "TestOther", "status": "PASS"}])[0]["status"], "NOT RUN")
        for outcome in ("PASS", "SKIP", "FAIL", "FLAKY"):
            self.assertEqual(check([stage], [{**contract, "status": outcome}])[0]["status"], outcome)
        with self.assertRaises(ValueError):
            check([stage, stage], [])

    def test_same_revision_audit(self):
        audit = runpy.run_path(str(Path(__file__).resolve().parents[1] / "audit-go-results.py"))
        base = dict(package="p", test="TestOne", status="SKIP", skipped_subtests=["two"])
        def verify(child, outcome="PASS", sha="abc", mandatory=False, missing=()):
            reports, required = {}, {}
            for name in audit["SOURCES"]:
                row = {**base, "expected": "result", "status": outcome}
                if name == "backend-contracts":
                    row = {**base}
                    if mandatory:
                        row["expected"] = "ordinary contract"
                elif name == "linux-awg":
                    row["test"] += "/" + child
                required[name] = {(row["package"], row["test"])} if "expected" in row else set()
                reports[name] = dict(sha=sha if name == "linux-awg" else "abc", os="Linux", arch="x86_64",
                                     inventory=[row], counts=Counter([row["status"]]))
            for name in missing:
                del reports[name]
            result = audit["reconcile"]("abc", reports, required)
            self.assertEqual(set(result["missing_sources"]), set(missing))
            return result["inventory"][0]["status"]
        self.assertEqual(verify("two"), "PASS")
        self.assertEqual(verify("other"), "SKIP")
        self.assertEqual(verify("two", mandatory=True), "SKIP")
        self.assertEqual(verify("two", outcome="FAIL"), "FAIL")
        self.assertEqual(verify("two", missing=["linux-awg"]), "NOT RUN")
        self.assertEqual(verify("two", missing=["backend-contracts"]), "NOT RUN")
        self.assertEqual(verify("two", missing=list(audit["SOURCES"])), "NOT RUN")
        with self.assertRaises(ValueError):
            verify("two", sha="wrong")

    def test_terminal_evidence(self):
        cases = [
            ([], "NOT RUN"),
            ([("TestOther", "pass"), ("", "pass")], "NOT RUN"),
            ([("TestRestore", "pass")], "NOT RUN"),
            ([("TestRestore", "pass"), ("", "pass")], "PASS"),
            ([("TestRestore/old", "skip"), ("TestRestore", "pass"), ("", "pass")], "SKIP"),
            ([("TestRestore", "fail"), ("", "fail")], "FAIL"),
            ([("TestRestore", "fail"), ("TestRestore", "pass"), ("", "pass")], "FLAKY"),
            ([("TestRestore", "pass"), ("", "pass"), ("", "start"), ("TestOther", "fail"), ("", "fail")], "PASS"),
            ([("TestRestore", "pass"), ("", "fail"), ("", "start"), ("TestOther", "pass"), ("", "pass")], "NOT RUN"),
            ([("TestRestore", "pass"), ("", "pass"), ("", "start"), ("TestRestore", "run")], "NOT RUN"),
            ([("TestRestore", "pass"), ("", "start"), ("TestOther", "pass"), ("", "pass")], "NOT RUN"),
        ]
        for events, expected in cases:
            with self.subTest(events=events):
                lines = [json.dumps(dict(Package=checker["MODULE"] + contract["package"],
                                         Test=test, Action=action)) for test, action in events]
                self.assertEqual(checker["report"]([contract], lines)[0]["status"], expected)

    def test_registry_integrity(self):
        for rows in ([], [contract, contract]):
            with self.assertRaises(ValueError):
                checker["report"](rows, [])

    def test_repeat_requires_distinct_completed_packages(self):
        test = contract["test"]
        package = contract["package"]
        def verify(events):
            lines = [json.dumps(dict(Package=checker["MODULE"] + package, Test=name, Action=action))
                     for name, action in events]
            row = checker["report"]([contract], lines, min_passes=(package, test, 2))[0]
            return row["status"], row["confirmed_passes"], row["required_passes"]
        success = [(test, "pass"), ("", "pass")]
        self.assertEqual(verify(success), ("NOT RUN", 1, 2))
        self.assertEqual(verify([(test, "pass")] + success), ("NOT RUN", 1, 2))
        self.assertEqual(verify(success * 2), ("PASS", 2, 2))
        self.assertEqual(verify(success + [(test, "pass")]), ("NOT RUN", 1, 2))
        self.assertEqual(verify(success + [(test + "/child", "skip")] + success), ("SKIP", 1, 2))
        self.assertEqual(verify(success * 2 + [(test, "fail"), ("", "fail")]), ("FLAKY", 2, 2))

    def test_failed_subtest_location_excludes_output_text(self):
        events = []
        for action, child, output in [("output", "a", "    a_test.go:12: private fixture"),
                                      ("output", "b", "    b_test.go:31: another fixture"),
                                      ("pass", "b", ""), ("fail", "a", "")]:
            events.append(json.dumps(dict(Package=checker["MODULE"] + contract["package"],
                                          Test="TestRestore/" + child, Action=action, Output=output)))
        row = checker["report"]([contract], events)[0]
        self.assertEqual(row["failure_sites"], [dict(test="TestRestore/a", last_location="a_test.go:12")])
        self.assertNotIn("fixture", json.dumps(row))

    def test_exact_subtest_needs_its_own_result(self):
        required = {**contract, "test": "TestRestore/selected"}
        package = checker["MODULE"] + contract["package"]
        def result(names):
            events = [json.dumps(dict(Package=package, Test=name, Action="pass")) for name in names]
            return checker["report"]([required], events)[0]["status"]
        self.assertEqual(result(["TestRestore/other", "TestRestore", ""]), "NOT RUN")
        self.assertEqual(result(["TestRestore/selected", "TestRestore", ""]), "PASS")

    def test_listed_test_missing_from_filtered_run(self):
        package = checker["MODULE"] + contract["package"]
        listed = checker["discovered_tests"]([json.dumps(dict(Package=package, Action="output", Output="TestExtra\n"))])
        rows = checker["report"]([contract], [], listed)
        self.assertEqual(rows[1], dict(package=contract["package"], test="TestExtra", status="NOT RUN"))
        with self.assertRaises(ValueError):
            checker["discovered_tests"]([])


if __name__ == "__main__":
    unittest.main()
