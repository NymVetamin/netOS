import hashlib
from pathlib import Path
import runpy
import tempfile
import unittest


verify = runpy.run_path(str(Path(__file__).resolve().parents[1] / "verify-release-candidate.py"))["verify"]


class ReleaseCandidateTest(unittest.TestCase):
    def test_release_files_match_approved_build(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            hashes = {}
            for arch in ("amd64", "arm64"):
                image = arch.encode()
                (root / ("netosd-linux-" + arch)).write_bytes(image)
                hashes[arch] = hashlib.sha256(image).hexdigest()
            groups = {mode + arch: dict(outcome="success", retry="", open={})
                      for mode in ("debian-result", "debian-upgrade") for arch in ("", "-arm64")}
            report = dict(sha="abc", version="v1", run_id="17", status="PASS", sha256=hashes, groups=groups)
            for key, wrong in (("sha", "def"), ("version", "v2"), ("run_id", "18"), ("status", "FAIL"),
                               ("sha256", {"amd64": hashes["amd64"]})):
                with self.subTest(key=key), self.assertRaises(ValueError):
                    verify({**report, key: wrong}, root, "abc", "v1", "17")
            verify(report, root, "abc", "v1", "17")
            groups["debian-upgrade-arm64"]["retry"] = "success"
            with self.assertRaisesRegex(ValueError, "debian-upgrade-arm64"):
                verify(report, root, "abc", "v1", "17")
            groups["debian-upgrade-arm64"]["retry"] = ""
            for arch, digest in hashes.items():
                name = "netosd-linux-" + arch
                self.assertEqual((root / (name + ".sha256")).read_bytes(), f"{digest}  {name}\n".encode())
            (root / "netosd-linux-arm64").write_bytes(b"arm65")
            with self.assertRaisesRegex(ValueError, "arm64"):
                verify(report, root, "abc", "v1", "17")


if __name__ == "__main__":
    unittest.main()
