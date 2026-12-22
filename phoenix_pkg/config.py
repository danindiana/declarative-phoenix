"""Safe YAML manifest loading, schema validation, and atomic saving."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from .atomic_io import DEFAULT_MAX_READ_BYTES, atomic_write_yaml, safe_read_text
from .errors import AtomicWriteError, ManifestValidationError, UnsafeArgumentError
from .models import DockerContainer, EnvVar, Manifest, SystemdService, UfwRule
from .validators import (
    validate_docker_image,
    validate_docker_name,
    validate_env_var_name,
    validate_from_ip,
    validate_port,
    validate_protocol,
    validate_systemd_state,
    validate_systemd_unit,
    validate_ufw_action,
)

ALLOWED_TOP_LEVEL_KEYS = frozenset({"systemd", "docker", "ufw", "env_vars"})
ALLOWED_SYSTEMD_KEYS = frozenset({"name", "state"})
ALLOWED_DOCKER_KEYS = frozenset({"name", "image", "ports"})
ALLOWED_UFW_KEYS = frozenset({"port", "protocol", "action", "from_ip"})
ALLOWED_ENV_KEYS = frozenset({"name", "value"})


def _check_unknown_keys(
    mapping: dict[str, Any],
    allowed: frozenset[str],
    context: str,
    *,
    strict: bool,
) -> None:
    if not strict:
        return
    unknown = sorted(set(mapping.keys()) - allowed)
    if unknown:
        valid = ", ".join(sorted(allowed))
        raise ManifestValidationError(
            f"{context}: unknown field(s) {unknown}; allowed fields: {valid}"
        )


def _require_list_section(data: dict[str, Any], key: str) -> list[Any]:
    raw = data.get(key)
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ManifestValidationError(
            f"Section '{key}' must be a list, got {type(raw).__name__}"
        )
    return raw


def _parse_systemd_section(raw_list: list[Any], *, strict: bool) -> tuple[SystemdService, ...]:
    services: list[SystemdService] = []
    seen: set[str] = set()
    for idx, entry in enumerate(raw_list):
        ctx = f"systemd[{idx}]"
        if not isinstance(entry, dict):
            raise ManifestValidationError(
                f"{ctx}: must be a mapping, got {type(entry).__name__}"
            )
        _check_unknown_keys(entry, ALLOWED_SYSTEMD_KEYS, ctx, strict=strict)
        if "name" not in entry:
            raise ManifestValidationError(f"{ctx}: missing required field 'name'")
        if "state" not in entry:
            raise ManifestValidationError(f"{ctx}: missing required field 'state'")
        try:
            name = validate_systemd_unit(entry["name"])
            state = validate_systemd_state(entry["state"])
        except UnsafeArgumentError as exc:
            raise ManifestValidationError(f"{ctx}: {exc}") from exc
        canonical = name[:-8] if name.endswith(".service") else name
        if canonical in seen:
            raise ManifestValidationError(f"{ctx}: duplicate systemd service {name!r}")
        seen.add(canonical)
        services.append(SystemdService(name=name, state=state))
    return tuple(services)


def _parse_docker_section(raw_list: list[Any], *, strict: bool) -> tuple[DockerContainer, ...]:
    containers: list[DockerContainer] = []
    seen: set[str] = set()
    used_host_ports: set[str] = set()
    for idx, entry in enumerate(raw_list):
        ctx = f"docker[{idx}]"
        if not isinstance(entry, dict):
            raise ManifestValidationError(
                f"{ctx}: must be a mapping, got {type(entry).__name__}"
            )
        _check_unknown_keys(entry, ALLOWED_DOCKER_KEYS, ctx, strict=strict)
        if "name" not in entry:
            raise ManifestValidationError(f"{ctx}: missing required field 'name'")
        if "image" not in entry:
            raise ManifestValidationError(f"{ctx}: missing required field 'image'")
        try:
            name = validate_docker_name(entry["name"])
            image = validate_docker_image(entry["image"])
        except UnsafeArgumentError as exc:
            raise ManifestValidationError(f"{ctx}: {exc}") from exc
        if name in seen:
            raise ManifestValidationError(f"{ctx}: duplicate docker container {name!r}")
        seen.add(name)

        raw_ports = entry.get("ports")
        ports_pairs: list[tuple[str, str]] = []
        seen_container_ports: set[str] = set()
        if raw_ports is not None:
            if not isinstance(raw_ports, dict):
                raise ManifestValidationError(
                    f"{ctx}.ports: must be a mapping, got {type(raw_ports).__name__}"
                )
            for c_port, h_port in raw_ports.items():
                try:
                    c_valid = str(validate_port(c_port))
                    h_valid = str(validate_port(h_port))
                except UnsafeArgumentError as exc:
                    raise ManifestValidationError(
                        f"{ctx}.ports[{c_port!r}]: {exc}"
                    ) from exc
                if c_valid in seen_container_ports:
                    raise ManifestValidationError(
                        f"{ctx}.ports: duplicate container port {c_valid!r}"
                    )
                if h_valid in used_host_ports:
                    raise ManifestValidationError(
                        f"{ctx}.ports: duplicate host port {h_valid!r}"
                    )
                seen_container_ports.add(c_valid)
                used_host_ports.add(h_valid)
                ports_pairs.append((c_valid, h_valid))

        containers.append(
            DockerContainer(name=name, image=image, ports=tuple(ports_pairs))
        )
    return tuple(containers)


def _parse_ufw_section(raw_list: list[Any], *, strict: bool) -> tuple[UfwRule, ...]:
    rules: list[UfwRule] = []
    seen: set[tuple[int, str, str]] = set()
    for idx, entry in enumerate(raw_list):
        ctx = f"ufw[{idx}]"
        if not isinstance(entry, dict):
            raise ManifestValidationError(
                f"{ctx}: must be a mapping, got {type(entry).__name__}"
            )
        _check_unknown_keys(entry, ALLOWED_UFW_KEYS, ctx, strict=strict)
        if "port" not in entry:
            raise ManifestValidationError(f"{ctx}: missing required field 'port'")
        try:
            port = validate_port(entry["port"])
            protocol = validate_protocol(entry.get("protocol", "tcp"))
            action = validate_ufw_action(entry.get("action", "ALLOW"))
            from_ip = validate_from_ip(entry.get("from_ip", "Anywhere"))
        except UnsafeArgumentError as exc:
            raise ManifestValidationError(f"{ctx}: {exc}") from exc
        rule_key = (port, protocol, from_ip)
        if rule_key in seen:
            raise ManifestValidationError(
                f"{ctx}: duplicate ufw rule for {port}/{protocol} from {from_ip}"
            )
        seen.add(rule_key)
        rules.append(UfwRule(port=port, protocol=protocol, action=action, from_ip=from_ip))
    return tuple(rules)


def _parse_env_vars_section(raw_list: list[Any], *, strict: bool) -> tuple[EnvVar, ...]:
    env_vars: list[EnvVar] = []
    seen: set[str] = set()
    for idx, entry in enumerate(raw_list):
        ctx = f"env_vars[{idx}]"
        if not isinstance(entry, dict):
            raise ManifestValidationError(
                f"{ctx}: must be a mapping, got {type(entry).__name__}"
            )
        _check_unknown_keys(entry, ALLOWED_ENV_KEYS, ctx, strict=strict)
        if "name" not in entry:
            raise ManifestValidationError(f"{ctx}: missing required field 'name'")
        if "value" not in entry or entry["value"] is None:
            raise ManifestValidationError(f"{ctx}: missing required field 'value'")
        val = entry["value"]
        if isinstance(val, (dict, list, bool)):
            raise ManifestValidationError(
                f"{ctx}.value: must be a scalar string/number, got {type(val).__name__}"
            )
        str_val = str(val)
        if "\x00" in str_val:
            raise ManifestValidationError(f"{ctx}.value: must not contain NUL bytes")
        try:
            name = validate_env_var_name(entry["name"])
        except UnsafeArgumentError as exc:
            raise ManifestValidationError(f"{ctx}: {exc}") from exc
        if name in seen:
            raise ManifestValidationError(f"{ctx}: duplicate env_var {name!r}")
        seen.add(name)
        env_vars.append(EnvVar(name=name, value=str_val))
    return tuple(env_vars)


def parse_manifest(data: Any, *, strict: bool = True) -> Manifest:
    """Validate raw parsed YAML data and return a typed ``Manifest``."""
    if not isinstance(data, dict):
        raise ManifestValidationError(
            f"Manifest root must be a YAML mapping, got {type(data).__name__}"
        )

    _check_unknown_keys(data, ALLOWED_TOP_LEVEL_KEYS, "manifest", strict=strict)

    systemd = _parse_systemd_section(_require_list_section(data, "systemd"), strict=strict)
    docker = _parse_docker_section(_require_list_section(data, "docker"), strict=strict)
    ufw = _parse_ufw_section(_require_list_section(data, "ufw"), strict=strict)
    env_vars = _parse_env_vars_section(_require_list_section(data, "env_vars"), strict=strict)

    return Manifest(systemd=systemd, docker=docker, ufw=ufw, env_vars=env_vars)


def validate_manifest(data: Any, *, strict: bool = True) -> dict[str, Any]:
    """Validate raw manifest data and return a normalized dictionary."""
    return parse_manifest(data, strict=strict).to_dict()


def load_manifest_model(
    path: str | Path,
    *,
    strict: bool = True,
    max_bytes: int = DEFAULT_MAX_READ_BYTES,
) -> Manifest:
    """Read, safely parse with ``yaml.safe_load``, and validate a manifest file."""
    try:
        raw_text = safe_read_text(path, max_bytes=max_bytes)
    except AtomicWriteError as exc:
        raise ManifestValidationError(f"Failed to read manifest '{path}': {exc}") from exc

    try:
        parsed = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise ManifestValidationError(f"Failed to parse YAML in '{path}': {exc}") from exc

    return parse_manifest(parsed, strict=strict)


def load_manifest(
    path: str | Path,
    *,
    strict: bool = True,
    max_bytes: int = DEFAULT_MAX_READ_BYTES,
) -> dict[str, Any]:
    """Load and validate a YAML manifest file, returning a normalized dict."""
    return load_manifest_model(path, strict=strict, max_bytes=max_bytes).to_dict()


def save_manifest(
    manifest: dict[str, Any] | Manifest,
    path: str | Path,
    *,
    strict: bool = True,
    mode: int | None = None,
) -> Path:
    """Validate and atomically write a manifest to ``path``."""
    if isinstance(manifest, Manifest):
        normalized = manifest.to_dict()
    else:
        normalized = validate_manifest(manifest, strict=strict)
    return atomic_write_yaml(path, normalized, mode=mode)
