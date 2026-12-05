#!/usr/bin/env python3
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""Evaluate the GitHub Actions needs envelope supplied via CI_NEEDS."""

import json
import os
import sys
from enum import Enum
from typing import assert_never


class Lane(Enum):
    CORE = "core-quality"
    MUTATION = "mutation-tests"
    SECURITY = "security-check"
    BUILD_LOGIC = "build-logic-validation"
    GO = "go-validation"
    OPTIONAL_INTEGRATIONS = "optional-integrations"
    CONFINED_HELPER = "confined-helper-kernel"


class Result(Enum):
    SUCCESS = "success"
    FAILURE = "failure"
    CANCELLED = "cancelled"
    SKIPPED = "skipped"
    MISSING = ""
    UNKNOWN = "unknown"


class Outcome(Enum):
    REQUIRED_SUCCESS = "required-success"
    OPTIONAL_SKIP = "optional-skip"
    REJECTED = "rejected"


def evaluate(lane: Lane, result: Result, go_enabled: bool) -> Outcome:
    """Every lane requires success except skipped Go with both opt-ins disabled."""
    match result:
        case Result.SUCCESS:
            return Outcome.REQUIRED_SUCCESS
        case Result.SKIPPED:
            return Outcome.OPTIONAL_SKIP if lane is Lane.GO and not go_enabled else Outcome.REJECTED
        case Result.FAILURE | Result.CANCELLED | Result.MISSING | Result.UNKNOWN:
            return Outcome.REJECTED
        case unreachable:
            assert_never(unreachable)


class _DuplicateEvidenceKey(ValueError):
    """The input repeated a key within one JSON object."""


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateEvidenceKey(f"duplicate key {key!r}")
        result[key] = value
    return result


def main() -> int:
    try:
        needs = json.loads(os.environ.get("CI_NEEDS", ""), object_pairs_hook=_unique_object)
    except json.JSONDecodeError:
        print("CI_NEEDS must contain valid JSON", file=sys.stderr)
        return 1
    except _DuplicateEvidenceKey as failure:
        print(f"CI_NEEDS has a {failure}", file=sys.stderr)
        return 1
    if not isinstance(needs, dict):
        print("CI_NEEDS must be an object keyed by job ID", file=sys.stderr)
        return 1
    unexpected = needs.keys() - {lane.value for lane in Lane}
    if unexpected:
        print(f"Unexpected required jobs: {sorted(unexpected)!r}", file=sys.stderr)
    go_enabled = os.environ.get("GO_VARIABLE") == "true" or os.environ.get("GO_INPUT") == "true"
    outcomes: list[Outcome] = []
    for lane in Lane:
        job = needs.get(lane.value, {})
        raw = job.get("result", "") if isinstance(job, dict) else None
        try:
            result = Result(raw)
        except ValueError:
            result = Result.UNKNOWN
        outcome = evaluate(lane, result, go_enabled)
        outcomes.append(outcome)
        print(f"{lane.value}: result={result.value or 'missing'} outcome={outcome.value}")
    return int(bool(unexpected) or Outcome.REJECTED in outcomes)


if __name__ == "__main__":
    raise SystemExit(main())
