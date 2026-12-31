#!/usr/bin/env python3
"""Validate Agent OS v1 JSON Schemas and positive/negative contract fixtures."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[1]
CONTRACT_DIR = ROOT / "docs" / "contracts" / "agentos" / "v1"
FIXTURE_PATH = ROOT / "tests" / "agentos" / "contract-fixtures.json"


def load_json(path: Path):
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"cannot load {path}: {exc}") from exc


def main() -> int:
    common_schema = load_json(CONTRACT_DIR / "common.schema.json")
    schemas = {
        "action-envelope": load_json(CONTRACT_DIR / "action-envelope.schema.json"),
        "audit-event": load_json(CONTRACT_DIR / "audit-event.schema.json"),
    }

    Draft202012Validator.check_schema(common_schema)
    for name, schema in schemas.items():
        try:
            Draft202012Validator.check_schema(schema)
        except Exception as exc:
            raise RuntimeError(f"invalid {name} schema: {exc}") from exc

    registry = Registry().with_resource(
        "common.schema.json", Resource.from_contents(common_schema)
    )
    fixtures = load_json(FIXTURE_PATH)
    cases = fixtures.get("cases")
    if not isinstance(cases, list) or not cases:
        raise RuntimeError("fixture file must contain a non-empty 'cases' array")

    failures = 0
    for case in cases:
        name = case.get("name", "<unnamed>")
        schema_name = case.get("schema")
        expected_valid = case.get("valid")
        if schema_name not in schemas or not isinstance(expected_valid, bool):
            print(f"FAIL {name}: invalid fixture metadata", file=sys.stderr)
            failures += 1
            continue

        validator = Draft202012Validator(
            schemas[schema_name], registry=registry, format_checker=FormatChecker()
        )
        errors = sorted(
            validator.iter_errors(case.get("document")),
            key=lambda error: list(error.absolute_path),
        )
        actual_valid = not errors
        if actual_valid != expected_valid:
            failures += 1
            print(f"FAIL {name}: expected valid={expected_valid}, got {actual_valid}")
            for error in errors:
                location = ".".join(str(part) for part in error.absolute_path) or "<root>"
                print(f"  {location}: {error.message}")
        else:
            print(f"PASS {name}")

    if failures:
        print(f"Agent OS contract validation failed: {failures}/{len(cases)} fixture(s)")
        return 1
    print(f"Agent OS contract validation passed: {len(cases)} fixture(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
