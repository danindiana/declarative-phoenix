"""Drift computation and reconciliation actions for systemd, Docker, and UFW."""

from __future__ import annotations

import shlex
import sys
from typing import Any

from .errors import CommandError, UnsafeArgumentError
from .models import ApplyActionResult
from .readers import get_live_ufw_rules
from .runner import DEFAULT_TIMEOUT, DOCKER_PULL_TIMEOUT, run_command
from .validators import (
    validate_docker_image,
    validate_docker_name,
    validate_from_ip,
    validate_port,
    validate_protocol,
    validate_systemd_state,
    validate_systemd_unit,
    validate_ufw_action,
)


def is_systemd_in_sync(desired: str, actual: str) -> bool:
    """Return True when the live systemd state satisfies the desired state."""
    return (desired == "running" and actual == "active") or (
        desired == "enabled" and actual in ("active", "inactive")
    )


def check_docker_drift(
    desired: list[dict[str, Any]],
    live: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Compute image and port drift between desired and live Docker containers."""
    drift: list[dict[str, Any]] = []
    live_map = {ctr["name"]: ctr for ctr in live}

    for desired_ctr in desired:
        name = desired_ctr["name"]
        if name not in live_map:
            drift.append(
                {
                    "type": "docker",
                    "container": name,
                    "field": "image",
                    "desired": desired_ctr["image"],
                    "actual": None,
                }
            )
            continue

        live_ctr = live_map[name]

        if desired_ctr["image"] != live_ctr.get("image"):
            drift.append(
                {
                    "type": "docker",
                    "container": name,
                    "field": "image",
                    "desired": desired_ctr["image"],
                    "actual": live_ctr.get("image"),
                }
            )

        live_ports = live_ctr.get("ports") or {}
        desired_ports = desired_ctr.get("ports") or {}
        for manifest_port, manifest_host in desired_ports.items():
            actual_host = live_ports.get(str(manifest_port))
            if actual_host != str(manifest_host):
                drift.append(
                    {
                        "type": "docker",
                        "container": name,
                        "field": "ports",
                        "desired": {manifest_port: manifest_host},
                        "actual": {manifest_port: actual_host},
                    }
                )

    return drift


def compute_diff(
    manifest: dict[str, Any],
    live_systemd: dict[str, str],
    live_docker: list[dict[str, Any]],
    live_ufw: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Compute the full list of drifted items across systemd, Docker, and UFW."""
    changes: list[dict[str, Any]] = []

    for svc in manifest.get("systemd") or []:
        actual = live_systemd.get(svc["name"], "unknown")
        desired = svc["state"]
        if not is_systemd_in_sync(desired, actual):
            changes.append(
                {
                    "type": "systemd",
                    "name": svc["name"],
                    "desired": desired,
                    "actual": actual,
                }
            )

    changes.extend(check_docker_drift(manifest.get("docker") or [], live_docker))

    ufw_rules = get_live_ufw_rules() if live_ufw is None else live_ufw
    live_ufw_exact = {
        (int(r["port"]), str(r.get("protocol", "tcp")).lower(), str(r.get("action", "ALLOW")).upper())
        for r in ufw_rules
    }
    live_ufw_by_port: dict[tuple[int, str], set[str]] = {}
    for r in ufw_rules:
        key = (int(r["port"]), str(r.get("protocol", "tcp")).lower())
        live_ufw_by_port.setdefault(key, set()).add(str(r.get("action", "ALLOW")).upper())

    for rule in manifest.get("ufw") or []:
        port = validate_port(rule["port"])
        proto = validate_protocol(rule.get("protocol", "tcp"))
        action = validate_ufw_action(rule.get("action", "ALLOW"))
        if (port, proto, action) not in live_ufw_exact:
            existing_actions = live_ufw_by_port.get((port, proto))
            actual_val = ",".join(sorted(existing_actions)) if existing_actions else "missing"
            change: dict[str, Any] = {
                "type": "ufw",
                "port": port,
                "protocol": proto,
                "action": action,
                "desired": "present",
                "actual": actual_val,
            }
            if rule.get("from_ip"):
                change["from_ip"] = rule["from_ip"]
            changes.append(change)

    return changes


def apply_systemd_change(
    change: dict[str, Any],
    dry_run: bool,
    *,
    timeout: float = DEFAULT_TIMEOUT,
) -> ApplyActionResult:
    """Apply (or dry-run) a single systemd reconciliation change."""
    name = validate_systemd_unit(change["name"])
    desired = validate_systemd_state(change["desired"])
    action = "start" if desired == "running" else "enable"
    cmd = ("systemctl", action, "--", name)
    prefix = "[dry-run] " if dry_run else ""
    print(f"{prefix}systemctl {action} {name}")

    if dry_run:
        return ApplyActionResult(
            change=dict(change),
            commands=(cmd,),
            succeeded=True,
            dry_run=True,
        )

    try:
        result = run_command(cmd, timeout=timeout, check=False)
    except CommandError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return ApplyActionResult(
            change=dict(change),
            commands=(cmd,),
            succeeded=False,
            dry_run=False,
            error=str(exc),
        )

    if not result.ok:
        detail = result.stderr.strip() or f"exit code {result.returncode}"
        print(f"ERROR: systemctl {action} {name} failed: {detail}", file=sys.stderr)
        return ApplyActionResult(
            change=dict(change),
            commands=(cmd,),
            succeeded=False,
            dry_run=False,
            error=detail,
        )

    return ApplyActionResult(
        change=dict(change),
        commands=(cmd,),
        succeeded=True,
        dry_run=False,
    )


def apply_docker_change(
    change: dict[str, Any],
    dry_run: bool,
    *,
    timeout: float = DOCKER_PULL_TIMEOUT,
) -> ApplyActionResult:
    """Apply (or dry-run) a single Docker drift change."""
    prefix = "[dry-run] " if dry_run else ""
    container = validate_docker_name(change["container"])
    field_name = change.get("field")

    if field_name == "image":
        image = validate_docker_image(change["desired"])
        missing_container = "actual" in change and change["actual"] is None
        cmds: list[tuple[str, ...]] = [("docker", "pull", image)]
        if not missing_container:
            cmds.append(("docker", "restart", container))

        executed: list[tuple[str, ...]] = []
        for cmd in cmds:
            print(f"{prefix}{' '.join(cmd)}")
            executed.append(cmd)
            if dry_run:
                continue
            try:
                res = run_command(cmd, timeout=timeout, check=False)
            except CommandError as exc:
                print(f"ERROR: {exc}", file=sys.stderr)
                return ApplyActionResult(
                    change=dict(change),
                    commands=tuple(executed),
                    succeeded=False,
                    dry_run=False,
                    error=str(exc),
                )
            if not res.ok:
                detail = res.stderr.strip() or f"exit code {res.returncode}"
                print(f"ERROR: {' '.join(cmd)} failed: {detail}", file=sys.stderr)
                return ApplyActionResult(
                    change=dict(change),
                    commands=tuple(executed),
                    succeeded=False,
                    dry_run=False,
                    error=detail,
                )

        if missing_container:
            quoted_name = shlex.quote(container)
            quoted_img = shlex.quote(image)
            msg = (
                f"Container {container!r} does not exist; create it manually with "
                f"`docker run -d --name {quoted_name} {quoted_img}`"
            )
            print(f"{prefix}WARNING: {msg}")
            return ApplyActionResult(
                change=dict(change),
                commands=tuple(executed),
                succeeded=True,
                dry_run=dry_run,
                message=msg,
            )

        return ApplyActionResult(
            change=dict(change),
            commands=tuple(executed),
            succeeded=True,
            dry_run=dry_run,
        )

    if field_name == "ports":
        desired_ports = change.get("desired")
        if desired_ports is None:
            desired_ports = {}
        if not isinstance(desired_ports, dict):
            raise UnsafeArgumentError(
                f"Docker ports change 'desired' must be a mapping, got {type(desired_ports).__name__}"
            )
        validated_pairs = [
            (validate_port(c_port), validate_port(h_port))
            for c_port, h_port in desired_ports.items()
        ]
        port_args = " ".join(f"-p {c_p}:{h_p}" for c_p, h_p in validated_pairs)
        quoted_name = shlex.quote(container)
        print(f"{prefix}WARNING: port changes require container recreation.")
        print(f"{prefix}  docker stop {quoted_name} && docker rm {quoted_name}")
        print(f"{prefix}  docker run -d --name {quoted_name} {port_args} <image>")
        return ApplyActionResult(
            change=dict(change),
            commands=(),
            succeeded=True,
            dry_run=dry_run,
            message="port changes require manual container recreation",
        )

    msg = f"Unsupported docker drift field: {field_name!r}"
    print(f"{prefix}WARNING: {msg}", file=sys.stderr)
    return ApplyActionResult(
        change=dict(change),
        commands=(),
        succeeded=False,
        dry_run=dry_run,
        error=msg,
    )


def apply_ufw_change(
    change: dict[str, Any],
    dry_run: bool,
    *,
    timeout: float = DEFAULT_TIMEOUT,
) -> ApplyActionResult:
    """Apply (or dry-run) a single UFW firewall rule change."""
    port = validate_port(change["port"])
    protocol = validate_protocol(change.get("protocol", "tcp"))

    if "action" in change and change["action"] is not None:
        action = validate_ufw_action(change["action"]).lower()
    else:
        action = "allow" if change.get("desired") == "present" else "deny"

    raw_from_ip = change.get("from_ip")
    from_ip = validate_from_ip(raw_from_ip) if raw_from_ip else "Anywhere"

    if from_ip != "Anywhere":
        cmd: tuple[str, ...] = (
            "sudo",
            "ufw",
            action,
            "from",
            from_ip,
            "to",
            "any",
            "port",
            str(port),
            "proto",
            protocol,
        )
    else:
        cmd = ("sudo", "ufw", action, f"{port}/{protocol}")

    prefix = "[dry-run] " if dry_run else ""
    print(f"{prefix}{' '.join(cmd)}")

    if dry_run:
        return ApplyActionResult(
            change=dict(change),
            commands=(cmd,),
            succeeded=True,
            dry_run=True,
        )

    try:
        result = run_command(cmd, timeout=timeout, check=False)
    except CommandError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return ApplyActionResult(
            change=dict(change),
            commands=(cmd,),
            succeeded=False,
            dry_run=False,
            error=str(exc),
        )

    if not result.ok:
        detail = result.stderr.strip() or f"exit code {result.returncode}"
        print(f"ERROR: {' '.join(cmd)} failed: {detail}", file=sys.stderr)
        return ApplyActionResult(
            change=dict(change),
            commands=(cmd,),
            succeeded=False,
            dry_run=False,
            error=detail,
        )

    return ApplyActionResult(
        change=dict(change),
        commands=(cmd,),
        succeeded=True,
        dry_run=False,
    )
