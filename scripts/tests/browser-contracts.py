import runpy
import tempfile
import unittest
from pathlib import Path


run = runpy.run_path(str(Path(__file__).resolve().parents[1] / "browser-contracts.py"))["run_scenarios"]


class BrowserContractsTest(unittest.TestCase):
    def test_inventory_and_continued_execution(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            tests = {}
            for name, code in (("bad", 1), ("new", 0), ("ok", 0)):
                tests[name] = root / (name + ".py")
                tests[name].write_text(f"raise SystemExit({code})")
            rows = [dict(scenario=name, expected="result") for name in ("bad", "deleted", "ok")]
            result = run(rows, tests, root)
            self.assertEqual({name: row["status"] for name, row in result.items()},
                             dict(bad="FAIL", new="NOT RUN", deleted="NOT RUN", ok="PASS"))
            for invalid in ([], [rows[0], rows[0]]):
                with self.assertRaises(ValueError):
                    run(invalid, {}, root)


if __name__ == "__main__":
    unittest.main()
