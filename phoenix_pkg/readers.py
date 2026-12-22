"""Live-state readers for UFW, Docker, and systemd."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .atomic_io import safe_read_text
from .errors import AtomicWriteError, CommandError, CommandTimeoutError
from .runner import DEFAULT_TIMEOUT, SYSTEMCTL_QUERY_TIMEOUT, run_command
from .validators import (
    DEFAULT_CGROUP_ROOT,
    resolve_cgroup_pids_path,
    validate_docker_id,
    validate_docker_name,
    validate_systemd_unit,
)

_UFW_LINE_RE = re.compile(
    r"^\s*\[\s*\d+\]\s+"
    r"(?P<port>\d+)(?:/(?P<proto>[A-Za-z]+))?"
    r"(?:\s+\(v6\))?(?:\s+on\s+\S+)?(?:\s+\(v6\))?"
    r"\s+(?P<action>ALLOW|DENY)(?:\s+(?:IN|OUT|FWD))?"
    r"\s+(?P<rest>.+?)\s*$",
    re.IGNORECASE,
)


def parse_ufw_rules(stdout: str) -> list[dict[str, Any]]:
    """Parse ``ufw status numbered`` output into structured rule dicts."""
    rules: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        match = _UFW_LINE_RE.match(line)
        if not match:
            continue
        port = int(match.group("port"))
        if not 1 <= port <= 65535:
            continue
        proto = (match.group("proto") or "tcp").lower()
        if proto not in {"tcp", "udp"}:
            continue
        action = match.group("action").upper()
        rest = match.group("rest").split("#", 1)[0].strip()
        from_ip = rest if rest else "Anywhere"
        rules.append(
            {
                "port": port,
                "protocol": proto,
                "action": action,
                "from_ip": from_ip,
            }
        )
    return rules


def get_live_ufw_rules(*, timeout: float = DEFAULT_TIMEOUT) -> list[dict[str, Any]]:
    """Query live UFW rules via ``sudo ufw status numbered``."""
    result = run_command(
        ["sudo", "ufw", "status", "numbered"],
        timeout=timeout,
        check=True,
    )
    return parse_ufw_rules(result.stdout)


def parse_docker_inspect(stdout: str) -> dict[str, Any] | None:
    """Parse ``docker inspect --format '{{json .}}'`` output safely."""
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None

    raw_name = data.get("Name")
    config = data.get("Config")
    if not isinstance(raw_name, str) or not isinstance(config, dict):
        return None
    image = config.get("Image")
    if not isinstance(image, str):
        return None

    host_config = data.get("HostConfig")
    port_bindings = (
        host_config.get("PortBindings") if isinstance(host_config, dict) else None
    ) or {}
    ports: dict[str, str] = {}
    if isinstance(port_bindings, dict):
        for container_port, bindings in port_bindings.items():
            if not isinstance(container_port, str):
                continue
            port_num = container_port.split("/")[0]
            if isinstance(bindings, list) and bindings and isinstance(bindings[0], dict):
                host_port = bindings[0].get("HostPort", "")
                if host_port is not None:
                    ports[port_num] = str(host_port)

    return {
        "name": raw_name.lstrip("/"),
        "image": image,
        "ports": ports,
    }


def get_live_docker_containers(*, timeout: float = DEFAULT_TIMEOUT) -> list[dict[str, Any]]:
    """Return running Docker containers with their images and published ports."""
    ids_result = run_command(["docker", "ps", "-q"], timeout=timeout, check=True)
    containers: list[dict[str, Any]] = []
    for raw_cid in ids_result.stdout.split():
        cid = validate_docker_id(raw_cid)
        inspect = run_command(
            ["docker", "inspect", "--format", "{{json .}}", cid],
            timeout=timeout,
            check=False,
        )
        if not inspect.ok:
            continue
        parsed = parse_docker_inspect(inspect.stdout)
        if parsed is not None:
            containers.append(parsed)
    return containers


def get_live_docker_status(name: str, *, timeout: float = DEFAULT_TIMEOUT) -> str:
    """Return the live status string for a Docker container (or 'missing' / 'unknown')."""
    safe_name = validate_docker_name(name)
    try:
        result = run_command(
            ["docker", "inspect", "--format", "{{.State.Status}}", safe_name],
            timeout=timeout,
            check=False,
        )
    except CommandError:
        return "unknown"
    if result.ok:
        state = result.stdout.strip()
        return state if state else "unknown"
    return "missing"


def get_live_systemd_state(
    name: str,
    *,
    timeout: float = SYSTEMCTL_QUERY_TIMEOUT,
    cgroup_root: Path = DEFAULT_CGROUP_ROOT,
) -> str:
    """Query systemd unit active state via systemctl, falling back to cgroup pids.current."""
    safe_name = validate_systemd_unit(name)
    try:
        result = run_command(
            ["systemctl", "is-active", "--", safe_name],
            timeout=timeout,
            check=False,
        )
        state = result.stdout.strip()
        if state:
            return state
    except (CommandTimeoutError, CommandError):
        pass

    cgroup_path = resolve_cgroup_pids_path(safe_name, base_dir=cgroup_root)
    try:
        content = safe_read_text(cgroup_path, max_bytes=64, allow_symlinks=False).strip()
        return "active" if int(content) > 0 else "inactive"
    except (AtomicWriteError, OSError, ValueError):
        pass

    return "unknown"
