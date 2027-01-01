"""Root-only administrative CLI for the local Agent OS Access database."""
from __future__ import annotations

import argparse
import json
import os
import grp
import pwd
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile
from datetime import timedelta

from .service import (
    AccessService, AuthenticatedUser, Operation, ProvisioningContext,
    WorkloadIdentity,
)

DEFAULT_STATE = Path("/var/lib/agent-os/access")
DEFAULT_PEERS = Path("/etc/agent-os/access-peers.json")
DEFAULT_POLICY = Path("/etc/agent-os/access-policy.json")


def _read_root_json(path: Path) -> dict:
    if path.is_symlink():
        raise PermissionError(f"refusing symlink: {path}")
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        raise PermissionError(f"must be a root-owned, non-group/world-writable regular file: {path}")
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("configuration must be a JSON object")
    return value


def _atomic_root_json(path: Path, value: dict) -> None:
    path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".agent-os-", dir=path.parent)
    try:
        os.fchmod(fd, 0o640)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chown(temporary, 0, 0)
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _policy(path: Path):
    config = _read_root_json(path)
    entries = config.get("allow")
    if not isinstance(entries, list):
        raise ValueError("policy must contain an allow array")
    allowed = set()
    fields = {"principal", "workload", "tenant", "action", "resource_type", "resource_id"}
    for item in entries:
        if not isinstance(item, dict) or set(item) != fields:
            raise ValueError("each allow entry must have exact principal/workload/tenant/action/resource scope")
        allowed.add(tuple(item[key] for key in ("principal", "workload", "tenant", "action", "resource_type", "resource_id")))
    return lambda principal, workload, tenant, operation: (
        principal, workload, tenant, operation.action, operation.resource_type, operation.resource_id
    ) in allowed


def _require_maintenance_mode() -> None:
    """Fail closed unless socket and service are both stopped."""
    for unit in ("agent-os-access.socket", "agent-os-access.service"):
        result = subprocess.run([
            "/usr/bin/systemctl", "is-active", "--quiet", unit,
        ], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if result.returncode == 0:
            raise RuntimeError(f"{unit} is active; stop socket and service before administration")
        if result.returncode not in (3, 4):
            raise RuntimeError(f"cannot establish inactive state for {unit}")

def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agent-os-admin", description="Root-only Agent OS Access administration")
    parser.add_argument("--state-dir", type=Path, default=DEFAULT_STATE)
    parser.add_argument("--peers", type=Path, default=DEFAULT_PEERS)
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    commands = parser.add_subparsers(dest="command", required=True)

    provision = commands.add_parser("provision-workload")
    provision.add_argument("--uid", type=int, required=True)
    provision.add_argument("--tenant", required=True)
    provision.add_argument("--subject", required=True)
    provision.add_argument("--type", choices=("agent", "tool_runner", "agent_os_service", "connector"), required=True)
    provision.add_argument("--runtime", required=True)
    provision.add_argument("--admin", default="admin:local-root")

    issue = commands.add_parser("issue-delegation")
    issue.add_argument("--principal", required=True)
    issue.add_argument("--tenant", required=True)
    issue.add_argument("--workload", required=True)
    issue.add_argument("--runtime", required=True)
    issue.add_argument("--type", choices=("agent", "tool_runner", "agent_os_service", "connector"), required=True)
    issue.add_argument("--task", required=True)
    issue.add_argument("--audience", required=True)
    issue.add_argument("--action", action="append", required=True, help="ACTION:RESOURCE_TYPE:RESOURCE_ID (repeatable)")
    issue.add_argument("--policy-version", required=True)
    issue.add_argument("--ttl-seconds", type=int, default=180)
    issue.add_argument("--max-operations", type=int, default=20)

    revoke = commands.add_parser("revoke-delegation")
    revoke.add_argument("--delegation", required=True)
    revoke.add_argument("--principal", required=True)
    revoke.add_argument("--tenant", required=True)

    policy = commands.add_parser("replace-policy")
    policy.add_argument("--input", type=Path, required=True, help="JSON file containing {allow:[exact-scope entries]}")

    audit = commands.add_parser("list-audit")\n    audit.add_argument("--tenant", required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    if os.geteuid() != 0:
        print("agent-os-admin must run as root", file=sys.stderr)
        return 77
    args = _parser().parse_args(argv)
    try:
        _require_maintenance_mode()
        args.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(args.state_dir, 0o700)
        database = args.state_dir / "access.db"
        service = AccessService(database, _policy(args.policy))
        service_user = pwd.getpwnam("agent-os")
        service_group = grp.getgrnam("agent-os")
        os.chown(database, service_user.pw_uid, service_group.gr_gid)
        os.chmod(database, 0o600)

        if args.command == "provision-workload":
            if not 1 <= args.uid <= 2**31 - 1:
                raise ValueError("UID must be a non-system positive workload UID")
            peers = _read_root_json(args.peers)
            mappings = peers.setdefault("peers", {})
            if not isinstance(mappings, dict) or str(args.uid) in mappings:
                raise ValueError("peer UID already exists or peer map is malformed")
            identity = WorkloadIdentity(args.subject, args.tenant, args.type, args.runtime)
            service.register_workload(
                ProvisioningContext(args.admin, args.tenant, True, True), identity
            )
            mappings[str(args.uid)] = {
                "subject": identity.subject, "tenant_id": identity.tenant_id,
                "workload_type": identity.workload_type,
                "runtime_instance_id": identity.runtime_instance_id,
            }
            _atomic_root_json(args.peers, peers)
            print(json.dumps({"registered": identity.subject, "uid": args.uid}))
        elif args.command == "issue-delegation":
            operations = []
            for item in args.action:
                parts = item.split(":", 2)
                if len(parts) != 3:
                    raise ValueError("each --action must be ACTION:RESOURCE_TYPE:RESOURCE_ID")
                operations.append(Operation(*parts))
            identity = WorkloadIdentity(args.workload, args.tenant, args.type, args.runtime)
            grant = service.issue_delegation(
                AuthenticatedUser(args.principal, args.tenant, True), identity,
                task_id=args.task, audience=args.audience, operations=operations,
                policy_version=args.policy_version,
                ttl=timedelta(seconds=args.ttl_seconds),
                max_operations=args.max_operations,
            )
            print(json.dumps({"delegation_id": grant}))
        elif args.command == "revoke-delegation":
            service.revoke_delegation(
                delegation_id=args.delegation, actor_id=args.principal,
                tenant_id=args.tenant, is_administrator=True,
            )
            print(json.dumps({"revoked": args.delegation}))
        elif args.command == "replace-policy":
            new_policy = json.loads(args.input.read_text(encoding="utf-8"))
            if not isinstance(new_policy, dict) or not isinstance(new_policy.get("allow"), list):
                raise ValueError("policy input must be an object containing an allow array")
            # Validate the complete policy before replacing the live file.
            temporary = args.policy.with_name(args.policy.name + ".validation")
            try:
                _atomic_root_json(temporary, new_policy)
                _policy(temporary)
            finally:
                temporary.unlink(missing_ok=True)
            _atomic_root_json(args.policy, new_policy)
            subprocess.run(["/usr/bin/systemctl", "restart", "agent-os-access.service"], check=True)
            subprocess.run(["/usr/bin/systemctl", "start", "agent-os-access.socket"], check=True)
            print(json.dumps({"policy_updated": True, "service_restarted": True, "socket_started": True}))
        elif args.command == "list-audit":
            print(json.dumps(service.list_audit_events(tenant_id=args.tenant, limit=100), default=str))
        return 0
    except (AccessDenied, OSError, ValueError, KeyError, RuntimeError, json.JSONDecodeError, subprocess.CalledProcessError) as exc:
        print(f"agent-os-admin: {exc}", file=sys.stderr)
        return 1


class AccessError(Exception):
    pass


if __name__ == "__main__":
    raise SystemExit(main())
