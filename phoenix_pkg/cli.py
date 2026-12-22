"""CLI verbs, formatting, argument parsing, and entrypoint for declarative-phoenix."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .atomic_io import atomic_write_text, atomic_write_yaml
from .config import load_manifest, validate_manifest
from .errors import PhoenixError
from .models import ApplyActionResult
from .readers import (
    get_live_docker_containers,
    get_live_docker_status,
    get_live_systemd_state,
    get_live_ufw_rules,
)
from .reconciler import (
    apply_docker_change,
    apply_systemd_change,
    apply_ufw_change,
    compute_diff,
    is_systemd_in_sync,
)

GREEN = "\033[32m"
RED = "\033[31m"
YELLOW = "\033[33m"
RESET = "\033[0m"
BOLD = "\033[1m"


def cmd_diff(
    manifest: dict[str, Any],
    *,
    output_path: str | Path | None = None,
) -> list[dict[str, Any]]:
    """Compute and display items drifted from the desired manifest state."""
    systemd_entries = manifest.get("systemd") or []
    live_systemd = {
        svc["name"]: get_live_systemd_state(svc["name"])
        for svc in systemd_entries
    }
    live_docker = get_live_docker_containers()
    live_ufw = get_live_ufw_rules()
    changes = compute_diff(manifest, live_systemd, live_docker, live_ufw=live_ufw)

    if output_path is not None:
        out = Path(output_path)
        if out.suffix.lower() == ".json":
            atomic_write_text(out, json.dumps(changes, indent=2) + "\n")
        else:
            atomic_write_yaml(out, changes)

    if not changes:
        print(f"{GREEN}No drift — manifest matches live state.{RESET}")
        return changes

    for change in changes:
        print(f"~ {change}")
    return changes


def cmd_status(manifest: dict[str, Any]) -> dict[str, int]:
    """Print a colorized table comparing desired manifest state to live state."""
    rows: list[tuple[str, str, str, str, str, str]] = []
    ok = drift = missing = 0

    for svc in manifest.get("systemd") or []:
        actual = get_live_systemd_state(svc["name"])
        desired = svc["state"]
        if is_systemd_in_sync(desired, actual):
            status, color = "OK", GREEN
            ok += 1
        elif actual in ("inactive", "failed"):
            status, color = "DRIFT", RED
            drift += 1
        else:
            status, color = "UNKNOWN", YELLOW
            missing += 1
        rows.append(("systemd", svc["name"], desired, actual, status, color))

    for ctr in manifest.get("docker") or []:
        actual = get_live_docker_status(ctr["name"])
        desired = "running"
        if actual == "running":
            status, color = "OK", GREEN
            ok += 1
        elif actual == "missing":
            status, color = "MISSING", RED
            missing += 1
        elif actual == "unknown":
            status, color = "UNKNOWN", YELLOW
            missing += 1
        else:
            status, color = "DRIFT", RED
            drift += 1
        rows.append(("docker", ctr["name"], desired, actual, status, color))

    live_ufw = get_live_ufw_rules()
    live_rules = {
        (
            int(r["port"]),
            str(r.get("protocol", "tcp")).lower(),
            str(r.get("action", "ALLOW")).upper(),
        )
        for r in live_ufw
    }
    live_ports = {
        (int(r["port"]), str(r.get("protocol", "tcp")).lower())
        for r in live_ufw
    }
    for rule in manifest.get("ufw") or []:
        port = int(rule["port"])
        proto = str(rule.get("protocol", "tcp")).lower()
        desired_action = str(rule.get("action", "ALLOW")).upper()
        if (port, proto, desired_action) in live_rules:
            status, color = "OK", GREEN
            ok += 1
        elif (port, proto) in live_ports:
            status, color = "DRIFT", RED
            drift += 1
        else:
            status, color = "MISSING", RED
            missing += 1
        rows.append(("ufw", f"{port}/{proto}", desired_action, "—", status, color))

    hdr = f"{BOLD}{'TYPE':<10}{'NAME':<30}{'DESIRED':<12}{'ACTUAL':<12}STATUS{RESET}"
    print(hdr)
    print("─" * 74)
    for typ, name, desired, actual, status, color in rows:
        print(f"{typ:<10}{name:<30}{desired:<12}{actual:<12}{color}{status}{RESET}")
    print("─" * 74)
    print(f"{GREEN}{ok} ok{RESET}  {RED}{drift} drift  {missing} missing{RESET}")
    return {"ok": ok, "drift": drift, "missing": missing}


def cmd_apply(
    manifest: dict[str, Any],
    dry_run: bool = False,
) -> list[ApplyActionResult]:
    """Reconcile live state to match the manifest (or print actions in dry-run mode)."""
    systemd_entries = manifest.get("systemd") or []
    live_systemd = {
        svc["name"]: get_live_systemd_state(svc["name"])
        for svc in systemd_entries
    }
    live_docker = get_live_docker_containers()
    live_ufw = get_live_ufw_rules()
    changes = compute_diff(manifest, live_systemd, live_docker, live_ufw=live_ufw)

    if not changes:
        print("Nothing to apply.")
        return []

    results: list[ApplyActionResult] = []
    for change in changes:
        change_type = change.get("type")
        if change_type == "systemd":
            results.append(apply_systemd_change(change, dry_run))
        elif change_type == "docker":
            results.append(apply_docker_change(change, dry_run))
        elif change_type == "ufw":
            results.append(apply_ufw_change(change, dry_run))
        else:
            prefix = "[dry-run] " if dry_run else ""
            print(f"{prefix}manual action needed: {change}")
            results.append(
                ApplyActionResult(
                    change=dict(change),
                    commands=(),
                    succeeded=True,
                    dry_run=dry_run,
                    message="manual action needed",
                )
            )
    return results


def cmd_validate(manifest: dict[str, Any]) -> dict[str, Any]:
    """Validate a manifest dictionary and print a summary."""
    normalized = validate_manifest(manifest)
    print(
        f"{GREEN}Valid manifest:{RESET} "
        f"{len(normalized['systemd'])} systemd, "
        f"{len(normalized['docker'])} docker, "
        f"{len(normalized['ufw'])} ufw, "
        f"{len(normalized['env_vars'])} env_vars"
    )
    return normalized


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(description="declarative-phoenix manifest tool")
    parser.add_argument("manifest", help="path to YAML manifest")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="show live vs desired state table")

    diff_p = sub.add_parser("diff", help="show only items that drift from desired state")
    diff_p.add_argument(
        "--output",
        "-o",
        default=None,
        help="atomically write drift report to a YAML or JSON file",
    )

    apply_p = sub.add_parser("apply", help="reconcile live state to manifest")
    apply_p.add_argument("--dry-run", action="store_true")

    sub.add_parser("validate", help="validate manifest syntax and schema")
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning a POSIX exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        manifest = load_manifest(args.manifest)
        if args.cmd == "status":
            cmd_status(manifest)
        elif args.cmd == "diff":
            cmd_diff(manifest, output_path=args.output)
        elif args.cmd == "apply":
            results = cmd_apply(manifest, dry_run=args.dry_run)
            if any(not r.succeeded for r in results):
                return 1
        elif args.cmd == "validate":
            cmd_validate(manifest)
    except PhoenixError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0
