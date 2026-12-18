#!/usr/bin/env python3
"""Exercise two local carriers against a single pinned, fictional Stage 2A root.

Run with Python 3.10+ and -B. The receiver is an isolated local child process.
This is a fixed experiment. It does not accept paths, commands or keys from peers.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve()
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
from tools.tools.echo_canonical import loads_json_strict
from tools.tools.echo_lineage import verify_document_read_only

FIXTURE = ROOT / "tools/examples/echo-lineage-v1/TRAJECTORY_ROOT.example.json"
# Receiver-side reference. A digest supplied by the sender alone is insufficient.
PIN = "10d59cb97117f2b1c115634512d9774724781fde37cc4fa56a524e68cc543889"
LIMIT = 4096
RECIPIENT = "fictional-reader"


def inspect(payload: bytes, reference: str | None) -> str:
    if len(payload) > LIMIT:
        return "too_large"
    if reference is None:
        return "reference_missing"
    if hashlib.sha256(payload).hexdigest() != reference:
        return "digest_mismatch"
    try:
        root = loads_json_strict(payload.decode("utf-8"))
    except ValueError:
        return "invalid_document"
    if not isinstance(root, dict):
        return "invalid_document"
    code, report = verify_document_read_only(root, expected_type="trajectory_root")
    if code == 0 and report["status"] == "verified":
        return "verified_only"
    return "invalid_document"


def receive(carrier: str) -> None:
    if carrier == "file":
        with Path("delivery.json").open("rb") as stream:
            payload = stream.read(LIMIT + 1)
    else:
        payload = sys.stdin.buffer.read(LIMIT + 1)
    if len(payload) > LIMIT:
        raise ValueError("fixture exceeds demo bound")
    observation = {
        "recipient": RECIPIENT,
        "file_sha256": hashlib.sha256(payload).hexdigest(),
        "bytes_read": len(payload),
        "status": inspect(payload, PIN),
    }
    print(json.dumps(observation, sort_keys=True))


def exchange(carrier: str, payload: bytes) -> dict:
    with tempfile.TemporaryDirectory(prefix="lineage-offline-") as directory:
        if carrier == "file":
            (Path(directory) / "delivery.json").write_bytes(payload)
        # Both routes need an explicit start. Merely staging a file starts nobody.
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-S", str(HERE), "--receive", carrier],
            input=payload if carrier == "pipe" else b"",
            cwd=directory, capture_output=True, timeout=15, check=True,
        )
        return json.loads(result.stdout)


def matches(observation: dict, expected_bytes: int) -> bool:
    # Only for a locally launched child. This is not a remote authenticator.
    return observation == {
        "recipient": RECIPIENT, "file_sha256": PIN,
        "bytes_read": expected_bytes, "status": "verified_only",
    }


def demo() -> None:
    data = FIXTURE.read_bytes()
    file_result = exchange("file", data)
    pipe_result = exchange("pipe", data)
    changed = data.replace(b'"acceptance_required": true', b'"acceptance_required": false', 1)
    checks = {
        "file": matches(file_result, len(data)),
        "pipe": matches(pipe_result, len(data)),
        "identical_observations": file_result == pipe_result,
        "missing_reference": inspect(data, None) == "reference_missing",
        "changed_file": exchange("file", changed)["status"] == "digest_mismatch",
        "changed_pipe": exchange("pipe", changed)["status"] == "digest_mismatch",
        "invalid_root_even_if_repinned": inspect(
            changed, hashlib.sha256(changed).hexdigest()
        ) == "invalid_document",
        "queued_only": not matches({"status": "queued"}, len(data)),
        "wrong_recipient": not matches(dict(pipe_result, recipient="other"), len(data)),
        "wrong_receipt_digest": not matches(dict(pipe_result, file_sha256="0"*64), len(data)),
        "over_limit": inspect(b"x" * (LIMIT + 1), PIN) == "too_large",
    }
    print(json.dumps({"checks": checks, "observation": file_result}, sort_keys=True))
    if not all(checks.values()):
        raise SystemExit(2)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        demo()
    elif len(sys.argv) == 3 and sys.argv[1] == "--receive" and sys.argv[2] in ("pipe", "file"):
        receive(sys.argv[2])
    else:
        raise SystemExit("usage: python3 -B scripts/demo_offline_exchange.py")
