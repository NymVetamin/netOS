"""Verify the exact four release assets against one successful candidate audit."""

import hashlib
import json
from pathlib import Path
import sys


def verify(report, directory, sha, version, run):
    if (report["sha"], report["version"], report["run_id"], report["status"]) != (sha, version, run, "PASS"):
        raise ValueError("candidate SHA, version, workflow run or outcome mismatch")
    if set(report["sha256"]) != {"amd64", "arm64"}:
        raise ValueError("candidate must contain both architectures")
    for mode in ("debian-result", "debian-upgrade"):
        for arch in ("", "-arm64"):
            group = report["groups"][mode + arch]
            if group["outcome"] != "success" or group["retry"] or group["open"]:
                raise ValueError(f"{mode}{arch}: first installation attempt did not pass")
    sums = {}
    for arch, expected in report["sha256"].items():
        name = "netosd-linux-" + arch
        with (directory / name).open("rb") as binary:
            digest = hashlib.file_digest(binary, "sha256").hexdigest()
        if digest != expected:
            raise ValueError(f"{name}: audited digest mismatch")
        sums[name] = digest
    for name, digest in sums.items():
        (directory / (name + ".sha256")).write_bytes(f"{digest}  {name}\n".encode("ascii"))


if __name__ == "__main__":
    report, directory, sha, version, run = sys.argv[1:]
    verify(json.loads(Path(report).read_text(encoding="utf-8")), Path(directory), sha, version, run)
