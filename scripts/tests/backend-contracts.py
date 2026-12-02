import json
import runpy
import unittest
from pathlib import Path


checker = runpy.run_path(str(Path(__file__).resolve().parents[1] / "backend-contracts.py"))
contract = dict(package="internal/example", test="TestRestore", expected="restored")


class ContractTest(unittest.TestCase):
    def test_terminal_evidence(self):
        cases = [
            ([], "NOT RUN"),
            ([("TestOther", "pass"), ("", "pass")], "NOT RUN"),
            ([("TestRestore", "pass")], "NOT RUN"),
            ([("TestRestore", "pass"), ("", "pass")], "PASS"),
            ([("TestRestore/old", "skip"), ("TestRestore", "pass"), ("", "pass")], "SKIP"),
            ([("TestRestore", "fail"), ("", "fail")], "FAIL"),
            ([("TestRestore", "fail"), ("TestRestore", "pass"), ("", "pass")], "FLAKY"),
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


if __name__ == "__main__":
    unittest.main()
