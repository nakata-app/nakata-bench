"""Validate a Nakata ATIF file with Harbor's installed, authoritative SDK model.

This is offline schema validation, NOT a Harbor container task or blind score.
No provider prompts, file contents or Pydantic error payloads are printed.
"""
from __future__ import annotations

import argparse
import json
import sys
from importlib.metadata import version
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("trajectory", type=Path)
    args = parser.parse_args()
    path = args.trajectory
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 16 * 1024 * 1024:
        print("ATIF schema validation refused unsafe or missing file", file=sys.stderr)
        return 2
    try:
        from harbor.models.trajectories import Trajectory
    except ImportError:
        print("Harbor SDK is not installed in this Python environment", file=sys.stderr)
        return 2
    try:
        model = Trajectory.model_validate_json(path.read_bytes())
        if model.schema_version != "ATIF-v1.8" or not model.steps:
            raise ValueError("unsupported schema or empty trajectory")
    except (ValueError, TypeError):
        print("Harbor SDK rejected ATIF schema (details suppressed)", file=sys.stderr)
        return 1
    print(json.dumps({
        "schema_validation": "PASS",
        "validation_scope": "offline_harbor_sdk_model_only",
        "harbor_version": version("harbor"),
        "schema_version": model.schema_version,
        "steps": len(model.steps),
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
