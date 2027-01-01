#!/usr/bin/env python3
"""Validate SmithOS cross-platform client v1 JSON Schema contracts."""
import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[4]
SCHEMA_DIR = ROOT / "docs/contracts/client/v1"
FIXTURE_DIR = Path(__file__).resolve().parent

CASES = [
    ("capability-catalog.schema.json", "valid-capability-catalog.json", True),
    ("capability-catalog.schema.json", "invalid-capability-identity.json", False),
    ("task-create.schema.json", "valid-task-create.json", True),
    ("task-create.schema.json", "invalid-task-create-identity.json", False),
    ("task-status.schema.json", "valid-task-status.json", True),
    ("task-status.schema.json", "invalid-task-status-client-state.json", False),
]


def load_json(path):
    with path.open(encoding="utf-8") as stream:
        return json.load(stream)


def main():
    schemas = {}
    for schema_path in SCHEMA_DIR.glob("*.schema.json"):
        schema = load_json(schema_path)
        Draft202012Validator.check_schema(schema)
        schemas[schema_path.name] = Draft202012Validator(
            schema, format_checker=FormatChecker()
        )

    failures = []
    for schema_name, fixture_name, expected_valid in CASES:
        validator = schemas[schema_name]
        fixture = load_json(FIXTURE_DIR / fixture_name)
        errors = sorted(validator.iter_errors(fixture), key=lambda error: list(error.path))
        actual_valid = not errors
        if actual_valid != expected_valid:
            failures.append(f"{fixture_name}: expected valid={expected_valid}, got {actual_valid}")
            for error in errors:
                failures.append(f"  {list(error.path)}: {error.message}")
        else:
            print(f"PASS {fixture_name}")

    if failures:
        raise SystemExit("\n".join(failures))

    print(f"Validated {len(schemas)} schemas and {len(CASES)} fixtures.")


if __name__ == "__main__":
    main()
