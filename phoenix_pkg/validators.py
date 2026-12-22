"""Strict input, identifier, and path validators to prevent injection and traversal."""

from __future__ import annotations

import ipaddress
import re
from pathlib import Path
from typing import Any

from .errors import UnsafeArgumentError

_SYSTEMD_UNIT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,255}$")
_DOCKER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_DOCKER_ID_RE = re.compile(r"^[0-9a-fA-F]{12,64}$")
_DOCKER_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}$")
_ENV_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,255}$")

VALID_SYSTEMD_STATES = frozenset({"running", "enabled"})
VALID_PROTOCOLS = frozenset({"tcp", "udp"})
VALID_UFW_ACTIONS = frozenset({"ALLOW", "DENY"})
DEFAULT_CGROUP_ROOT = Path("/sys/fs/cgroup/system.slice")


def _ensure_clean_str(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise UnsafeArgumentError(f"{label} must be a string, got {type(value).__name__}")
    if not value:
        raise UnsafeArgumentError(f"{label} must not be empty")
    if "\x00" in value:
        raise UnsafeArgumentError(f"{label} must not contain NUL bytes")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise UnsafeArgumentError(f"{label} must not contain control characters")
    return value


def validate_systemd_unit(name: Any) -> str:
    """Validate a systemd unit name against option injection and path traversal."""
    unit = _ensure_clean_str(name, "systemd unit name")
    if "/" in unit or "\\" in unit or ".." in unit:
        raise UnsafeArgumentError(f"Invalid systemd unit name {unit!r}: path characters not allowed")
    if not _SYSTEMD_UNIT_RE.fullmatch(unit):
        raise UnsafeArgumentError(f"Invalid systemd unit name {unit!r}")
    return unit


def validate_systemd_state(state: Any) -> str:
    """Validate a desired systemd service state."""
    val = _ensure_clean_str(state, "systemd state")
    if val not in VALID_SYSTEMD_STATES:
        allowed = ", ".join(sorted(VALID_SYSTEMD_STATES))
        raise UnsafeArgumentError(f"Invalid systemd state {val!r}; expected one of: {allowed}")
    return val


def validate_docker_name(name: Any) -> str:
    """Validate a Docker container name."""
    val = _ensure_clean_str(name, "docker container name")
    if ".." in val or not _DOCKER_NAME_RE.fullmatch(val):
        raise UnsafeArgumentError(f"Invalid docker container name {val!r}")
    return val


def validate_docker_id(cid: Any) -> str:
    """Validate a Docker container ID (hex string)."""
    val = _ensure_clean_str(cid, "docker container ID")
    if not _DOCKER_ID_RE.fullmatch(val):
        raise UnsafeArgumentError(f"Invalid docker container ID {val!r}")
    return val


def validate_docker_image(image: Any) -> str:
    """Validate a Docker image reference."""
    val = _ensure_clean_str(image, "docker image")
    if ".." in val or not _DOCKER_IMAGE_RE.fullmatch(val):
        raise UnsafeArgumentError(f"Invalid docker image reference {val!r}")
    return val


def validate_port(port: Any) -> int:
    """Validate a TCP/UDP port number (1..65535), rejecting booleans."""
    if isinstance(port, bool):
        raise UnsafeArgumentError(f"Invalid port {port!r}: boolean is not a valid port")
    if isinstance(port, int):
        port_int = port
    elif isinstance(port, str):
        stripped = _ensure_clean_str(port, "port").strip()
        if not (stripped.isascii() and stripped.isdigit()):
            raise UnsafeArgumentError(f"Invalid port {port!r}: must be an integer 1..65535")
        port_int = int(stripped)
    else:
        raise UnsafeArgumentError(f"Invalid port {port!r}: expected int or numeric string")

    if not 1 <= port_int <= 65535:
        raise UnsafeArgumentError(f"Invalid port {port_int}: must be between 1 and 65535")
    return port_int


def validate_protocol(protocol: Any) -> str:
    """Validate a network protocol ('tcp' or 'udp')."""
    val = _ensure_clean_str(protocol, "protocol").lower()
    if val not in VALID_PROTOCOLS:
        allowed = ", ".join(sorted(VALID_PROTOCOLS))
        raise UnsafeArgumentError(f"Invalid protocol {protocol!r}; expected one of: {allowed}")
    return val


def validate_ufw_action(action: Any) -> str:
    """Validate a UFW action ('ALLOW' or 'DENY')."""
    val = _ensure_clean_str(action, "ufw action").upper()
    if val not in VALID_UFW_ACTIONS:
        allowed = ", ".join(sorted(VALID_UFW_ACTIONS))
        raise UnsafeArgumentError(f"Invalid ufw action {action!r}; expected one of: {allowed}")
    return val


def validate_from_ip(from_ip: Any) -> str:
    """Validate a UFW source address ('Anywhere', 'any', IP, or CIDR)."""
    val = _ensure_clean_str(from_ip, "ufw from_ip").strip()
    if not val:
        raise UnsafeArgumentError("ufw from_ip must not be empty")
    if val.lower() in {"anywhere", "any"}:
        return "Anywhere"
    if any(ch.isspace() for ch in val):
        raise UnsafeArgumentError(f"Invalid ufw from_ip {from_ip!r}: whitespace not allowed")
    try:
        ipaddress.ip_network(val, strict=False)
    except ValueError as exc:
        raise UnsafeArgumentError(
            f"Invalid ufw from_ip {from_ip!r}: must be 'Anywhere' or a valid IP/CIDR"
        ) from exc
    return val


def validate_env_var_name(name: Any) -> str:
    """Validate a POSIX environment variable name."""
    val = _ensure_clean_str(name, "env var name")
    if not _ENV_VAR_NAME_RE.fullmatch(val):
        raise UnsafeArgumentError(f"Invalid environment variable name {val!r}")
    return val


def resolve_cgroup_pids_path(
    unit_name: str,
    *,
    base_dir: Path = DEFAULT_CGROUP_ROOT,
) -> Path:
    """Resolve the cgroup pids.current path for a systemd unit safely within base_dir."""
    safe_name = validate_systemd_unit(unit_name)
    service_dir = safe_name if safe_name.endswith(".service") else f"{safe_name}.service"

    if "\x00" in str(base_dir):
        raise UnsafeArgumentError("cgroup base_dir must not contain NUL bytes")
    try:
        base_resolved = base_dir.resolve()
        unit_path = base_resolved / service_dir
        pids_path = unit_path / "pids.current"

        # Reject symlinks along the constructed cgroup subpath
        if unit_path.is_symlink() or pids_path.is_symlink():
            raise UnsafeArgumentError(f"Refusing to follow symlink in cgroup path for {safe_name!r}")

        resolved = pids_path.resolve()
    except UnsafeArgumentError:
        raise
    except (OSError, ValueError) as exc:
        raise UnsafeArgumentError(f"Invalid cgroup path for {safe_name!r}: {exc}") from exc
    try:
        resolved.relative_to(base_resolved)
    except ValueError as exc:
        raise UnsafeArgumentError(
            f"Resolved cgroup path {resolved} escapes base directory {base_resolved}"
        ) from exc

    return resolved
