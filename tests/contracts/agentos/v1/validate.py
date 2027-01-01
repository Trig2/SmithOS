#!/usr/bin/env python3
"""Validate Agent OS v1 JSON Schema documents against positive/negative fixtures."""
from __future__ import annotations

import json
import sys
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker, RefResolver

ROOT = Path(__file__).resolve().parents[4]
SCHEMA_DIR = ROOT / "docs" / "contracts" / "agentos" / "v1"
FIXTURE_DIR = Path(__file__).resolve().parent


def load_json(path: Path):
    with path.open(encoding="utf-8") as stream:
        return json.load(stream)


def validator_for(schema_name: str) -> Draft202012Validator:
    schema_path = SCHEMA_DIR / schema_name
    schema = load_json(schema_path)
    Draft202012Validator.check_schema(schema)
    resolver = RefResolver(
        base_uri=SCHEMA_DIR.as_uri() + "/",
        referrer=schema,
    )
    return Draft202012Validator(
        schema,
        resolver=resolver,
        format_checker=FormatChecker(),
    )


def main() -> int:
    validators = {
        "action": validator_for("action-envelope.schema.json"),
        "audit": validator_for("audit-event.schema.json"),
    }
    fixtures = sorted(FIXTURE_DIR.glob("*.json"))
    if not fixtures:
        print("ERROR: no contract fixtures found", file=sys.stderr)
        return 2

    failures = 0
    for fixture in fixtures:
        name = fixture.name
        expected_valid = name.startswith("valid-")
        if not (expected_valid or name.startswith("invalid-")):
            print(f"ERROR: fixture must use valid-/invalid- prefix: {name}")
            failures += 1
            continue

        contract = "audit" if "audit" in name else "action"
        payload = load_json(fixture)
        errors = list(validators[contract].iter_errors(payload))
        passed = (not errors) if expected_valid else bool(errors)
        if passed:
            print(f"PASS {name}")
        else:
            failures += 1
            expectation = "valid" if expected_valid else "invalid"
            print(f"FAIL {name}: expected {expectation} payload")
            for error in errors[:5]:
                location = ".".join(str(part) for part in error.absolute_path) or "<root>"
                print(f"  {location}: {error.message}")

    if failures:
        print(f"\n{failures} contract fixture(s) failed.")
        return 1
    print(f"\nAll {len(fixtures)} Agent OS v1 contract fixtures passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
