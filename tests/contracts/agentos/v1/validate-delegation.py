#!/usr/bin/env python3
"""Validate Agent OS workload identity and delegation contract fixtures."""
import json
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[4]
SCHEMA_DIR = ROOT / "docs/contracts/agentos/v1"
FIXTURE_DIR = ROOT / "tests/contracts/agentos/v1"
CASES = [
    ("workload-identity.schema.json", "valid-workload-identity.json", True),
    ("workload-identity.schema.json", "invalid-workload-human-token.json", False),
    ("delegation-grant.schema.json", "valid-delegation-grant.json", True),
    ("delegation-grant.schema.json", "invalid-delegation-wildcard.json", False),
    ("execution-authorization.schema.json", "valid-execution-authorization.json", True),
    ("execution-authorization.schema.json", "invalid-execution-identity-claims.json", False),
]

def load(path):
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)

def main():
    for schema_name in ("workload-identity.schema.json", "delegation-grant.schema.json", "execution-authorization.schema.json"):
        Draft202012Validator.check_schema(load(SCHEMA_DIR / schema_name))
    for schema_name, fixture_name, should_pass in CASES:
        validator = Draft202012Validator(load(SCHEMA_DIR / schema_name), format_checker=FormatChecker())
        errors = sorted(validator.iter_errors(load(FIXTURE_DIR / fixture_name)), key=lambda error: str(list(error.path)))
        if should_pass and errors:
            raise SystemExit(f"FAIL {fixture_name}: unexpectedly invalid: {errors[0].message}")
        if not should_pass and not errors:
            raise SystemExit(f"FAIL {fixture_name}: unexpectedly valid")
        print(f"PASS {fixture_name}: {'accepted' if should_pass else 'rejected as expected'}")
    print(f"Validated {len(CASES)} Agent OS delegation fixtures.")

if __name__ == "__main__":
    main()
