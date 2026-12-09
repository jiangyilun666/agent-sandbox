"""Standalone stdio worker used when multiprocessing spawn has no valid main."""

from __future__ import annotations

import pickle
import sys

from .worker import execute_payload


def main() -> int:
    payload = pickle.load(sys.stdin.buffer)
    result = execute_payload(payload)
    pickle.dump(result, sys.stdout.buffer)
    sys.stdout.buffer.flush()
    return 0 if result.get("success") else 1


if __name__ == "__main__":
    raise SystemExit(main())
