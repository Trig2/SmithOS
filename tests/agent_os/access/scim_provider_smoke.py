"""Opt-in live SCIM smoke probe for dedicated Entra ID and Okta test tenants.

The probe acts as a SCIM client against SmithOS. It does not connect to either
identity provider, configure provisioning jobs, or claim provider certification.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import uuid
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


_TOKEN = re.compile(r"^sos_scim_[A-Za-z0-9_-]{32,128}$")
_RESOURCE_ID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
_PROFILES = {
    "entra": {
        "label": "Microsoft Entra ID test tenant",
        "user_display_name": "SmithOS Entra Interop Probe",
        "group_display_name": "SmithOS Entra Interop Probe Group",
    },
    "okta": {
        "label": "Okta test tenant",
        "user_display_name": "SmithOS Okta Interop Probe",
        "group_display_name": "SmithOS Okta Interop Probe Group",
    },
}


class ProbeError(RuntimeError):
    pass


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def validate_base_url(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("SCIM base URL must be a string")
    parsed = urlsplit(value)
    local = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
    if parsed.scheme != "https" and not (parsed.scheme == "http" and local):
        raise ValueError("SCIM base URL must use HTTPS (HTTP is allowed only for loopback)")
    if not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("SCIM base URL must not contain credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("SCIM base URL must not contain a query or fragment")
    if parsed.path.rstrip("/") != "/scim/v2":
        raise ValueError("SCIM base URL path must end in /scim/v2")
    return value.rstrip("/")


def validate_token(value: str) -> str:
    if not isinstance(value, str) or not _TOKEN.fullmatch(value):
        raise ValueError("SCIM token does not match the deployment token format")
    return value


class SCIMProbe:
    def __init__(self, base_url: str, token: str, timeout: float = 10.0):
        self.base_url = validate_base_url(base_url)
        self.token = validate_token(token)
        if not 1 <= timeout <= 60:
            raise ValueError("timeout must be between 1 and 60 seconds")
        self.timeout = timeout
        self.opener = build_opener(_NoRedirect())

    def request(self, method: str, resource: str, body=None):
        if not resource.startswith("/") or ".." in resource.split("/"):
            raise ValueError("invalid SCIM resource path")
        data = None if body is None else json.dumps(body, separators=(",", ":")).encode("utf-8")
        headers = {
            "Accept": "application/scim+json",
            "Authorization": "Bearer " + self.token,
        }
        if data is not None:
            headers["Content-Type"] = "application/scim+json"
        request = Request(self.base_url + resource, data=data, headers=headers, method=method)
        try:
            response = self.opener.open(request, timeout=self.timeout)
        except HTTPError as error:
            response = error
        except (URLError, TimeoutError, OSError) as error:
            raise ProbeError(f"{method} {resource} failed: {type(error).__name__}") from None
        with response:
            status = response.status
            raw = response.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ProbeError(f"{method} {resource} returned an oversized response")
        if status in (204, 304) or not raw:
            return status, None
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ProbeError(f"{method} {resource} returned invalid JSON (HTTP {status})") from None
        return status, payload

    def expect(self, method: str, resource: str, expected: int, body=None):
        status, payload = self.request(method, resource, body)
        if status != expected:
            detail = payload.get("detail", "no SCIM error detail") if isinstance(payload, dict) else "no response body"
            raise ProbeError(f"{method} {resource}: expected HTTP {expected}, got {status}: {detail}")
        return payload


def _resource_id(payload):
    if not isinstance(payload, dict):
        return None
    value = payload.get("id")
    if not isinstance(value, str) or not _RESOURCE_ID.fullmatch(value):
        return None
    try:
        return value if str(uuid.UUID(value)) == value.lower() else None
    except ValueError:
        return None


def run_probe(probe: SCIMProbe, profile: str):
    config = _PROFILES[profile]
    print(f"Running disposable SCIM smoke probe for {config['label']}")
    for resource in ("/ServiceProviderConfig", "/Schemas", "/ResourceTypes"):
        probe.expect("GET", resource, 200)
        print(f"  PASS discovery {resource}")

    suffix = uuid.uuid4().hex
    user_id = None
    group_id = None
    failures = []
    try:
        user = probe.expect("POST", "/Users", 201, {
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
            "externalId": "smithos-probe-" + suffix,
            "userName": "smithos-probe-" + suffix,
            "displayName": config["user_display_name"],
            "name": {"givenName": "SmithOS", "familyName": "Interop Probe"},
            "emails": [
                {"value": "smithos-probe-" + suffix + "@example.test", "type": "work", "primary": True},
                {"value": "smithos-home-" + suffix + "@example.test", "type": "home", "primary": False},
            ],
            "active": True,
        })
        user_id = _resource_id(user)
        if not isinstance(user_id, str) or not user_id:
            raise ProbeError("POST /Users did not return a resource id")
        print("  PASS create User")

        fetched = probe.expect("GET", "/Users/" + user_id, 200)
        if not isinstance(fetched, dict) or fetched.get("userName") != "smithos-probe-" + suffix:
            raise ProbeError("GET /Users returned a different user")
        if not isinstance(fetched.get("name"), dict) or fetched["name"].get("givenName") != "SmithOS" or fetched["name"].get("familyName") != "Interop Probe":
            raise ProbeError("GET /Users did not round-trip Name attributes")
        emails = fetched.get("emails")
        if not isinstance(emails, list) or len(emails) != 2 or not any(
            isinstance(item, dict) and item.get("type") == "work" and item.get("primary") is True
            for item in emails
        ) or not any(isinstance(item, dict) and item.get("type") == "home" for item in emails):
            raise ProbeError("GET /Users did not round-trip both work and home emails")
        print("  PASS read User, Name and multi-valued Emails")

        profile_updated = probe.expect("PATCH", "/Users/" + user_id, 200, {
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [
                {"op": "replace", "path": "name.givenName", "value": "SmithOS Updated"},
                {"op": "replace", "path": 'emails[type eq "work"].value',
                 "value": "smithos-updated-" + suffix + "@example.test"},
            ],
        })
        profile_emails = profile_updated.get("emails") if isinstance(profile_updated, dict) else None
        if (not isinstance(profile_updated, dict)
                or not isinstance(profile_updated.get("name"), dict)
                or profile_updated["name"].get("givenName") != "SmithOS Updated"):
            raise ProbeError("PATCH /Users did not persist name.givenName")
        if not isinstance(profile_emails, list) or not any(
            isinstance(item, dict) and item.get("type") == "work"
            and item.get("value") == "smithos-updated-" + suffix + "@example.test"
            for item in profile_emails
        ) or not any(isinstance(item, dict) and item.get("type") == "home" for item in profile_emails):
            raise ProbeError("filtered email PATCH did not update only the work address")
        print("  PASS PATCH Name and filtered work Email while preserving home Email")

        updated = probe.expect("PATCH", "/Users/" + user_id, 200, {
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "displayName",
                            "value": config["user_display_name"] + " Updated"}],
        })
        if not isinstance(updated, dict) or updated.get("displayName") != config["user_display_name"] + " Updated":
            raise ProbeError("PATCH /Users did not persist displayName")
        print("  PASS PATCH User displayName")

        deactivated = probe.expect("PATCH", "/Users/" + user_id, 200, {
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "active", "value": False}],
        })
        if not isinstance(deactivated, dict) or deactivated.get("active") is not False:
            raise ProbeError("PATCH /Users did not deactivate the User")
        print("  PASS deactivate User")

        group = probe.expect("POST", "/Groups", 201, {
            "schemas": ["urn:ietf:params:scim:schemas:core:2.0:Group"],
            "externalId": "smithos-probe-group-" + suffix,
            "displayName": config["group_display_name"] + " " + suffix[:8],
            "members": [{"value": user_id}],
        })
        group_id = _resource_id(group)
        if not isinstance(group_id, str) or not group_id:
            raise ProbeError("POST /Groups did not return a resource id")
        if not isinstance(group, dict) or not any(isinstance(m, dict) and m.get("value") == user_id for m in group.get("members", [])):
            raise ProbeError("POST /Groups did not persist the User membership")
        print("  PASS create Group with User membership")

        group_read = probe.expect("GET", "/Groups/" + group_id, 200)
        if not isinstance(group_read, dict) or not any(isinstance(m, dict) and m.get("value") == user_id for m in group_read.get("members", [])):
            raise ProbeError("GET /Groups did not return the expected membership")
        print("  PASS read Group")

        removed = probe.expect("PATCH", "/Groups/" + group_id, 200, {
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "remove", "path": 'members[value eq "' + user_id + '"]'}],
        })
        if not isinstance(removed, dict) or removed.get("members") != []:
            raise ProbeError("PATCH /Groups did not remove the User membership")
        print("  PASS remove Group membership")

        restored = probe.expect("PATCH", "/Groups/" + group_id, 200, {
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "add", "path": "members", "value": [{"value": user_id}]}],
        })
        if not isinstance(restored, dict) or not any(
            isinstance(member, dict) and member.get("value") == user_id
            for member in restored.get("members", [])
        ):
            raise ProbeError("PATCH /Groups did not restore the User membership")
        print("  PASS add Group membership")
    finally:
        if group_id:
            try:
                probe.expect("DELETE", "/Groups/" + group_id, 204)
                print("  PASS cleanup Group")
            except ProbeError as error:
                failures.append(str(error))
        if user_id:
            try:
                probe.expect("DELETE", "/Users/" + user_id, 204)
                print("  PASS cleanup User")
            except ProbeError as error:
                failures.append(str(error))
    if failures:
        raise ProbeError("Cleanup requires operator attention: " + "; ".join(failures))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True, choices=sorted(_PROFILES))
    parser.add_argument("--execute", action="store_true",
                        help="perform disposable create/read/PATCH/delete requests")
    parser.add_argument("--timeout", type=float, default=10.0)
    args = parser.parse_args(argv)
    if not args.execute:
        parser.error("no requests sent; pass --execute to run against a dedicated test tenant")
    base_url = os.environ.get("SMITHOS_SCIM_BASE_URL", "")
    token = os.environ.get("SMITHOS_SCIM_TOKEN", "")
    try:
        probe = SCIMProbe(base_url, token, args.timeout)
        run_probe(probe, args.profile)
    except (ValueError, ProbeError) as error:
        print(f"SCIM probe failed: {error}", file=sys.stderr)
        return 1
    print("SCIM smoke probe completed. This is not provider certification.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
