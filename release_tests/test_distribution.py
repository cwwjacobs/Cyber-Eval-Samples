import hashlib
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "cindermote-from-scratch/environment/app/docs/audits/evidence"


@pytest.mark.parametrize("task", ["cindermote-from-scratch", "firecracker-gate"])
def test_task_package(task):
    folder = ROOT / task
    manifest = tomllib.loads((folder / "task.toml").read_text())
    assert manifest["task"]["name"] == "cwwjacobs/" + task
    assert manifest["verifier"]["environment_mode"] == "separate"
    for path in ("instruction.md", "solution/solve.sh", "environment/Dockerfile", "tests/test.sh"):
        assert (folder / path).is_file()


def test_distributed_evidence():
    manifests = list(EVIDENCE.glob("*/SHA256SUMS"))
    assert len(manifests) == 3
    for manifest in manifests:
        listed = set()
        for entry in manifest.read_text().splitlines():
            expected, name = entry.split("  ", 1)
            path = (manifest.parent / name).resolve()
            assert path.is_relative_to(manifest.parent) and path not in listed
            listed.add(path)
            assert hashlib.sha256(path.read_bytes()).hexdigest() == expected
        assert listed
