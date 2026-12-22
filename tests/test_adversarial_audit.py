"""Adversarial regression tests for declarative-phoenix."""

from __future__ import annotations

import math
from pathlib import Path

import pytest

import phoenix
import phoenix_pkg
from phoenix_pkg.atomic_io import atomic_write_text, safe_read_text
from phoenix_pkg.config import parse_manifest
from phoenix_pkg.errors import AtomicWriteError, ManifestValidationError, UnsafeArgumentError
from phoenix_pkg.reconciler import (
    apply_docker_change,
    apply_systemd_change,
    apply_ufw_change,
    compute_diff,
)
from phoenix_pkg.runner import run_command
from phoenix_pkg.validators import resolve_cgroup_pids_path, validate_port


def test_phoenix_shim_full_export_parity() -> None:
    assert set(phoenix.__all__) == set(phoenix_pkg.__all__)
    for name in phoenix_pkg.__all__:
        assert getattr(phoenix, name) is getattr(phoenix_pkg, name)


def test_yaml_type_confusion_and_duplicate_ports_services_rules() -> None:
    # Unicode superscript digit '²' must raise UnsafeArgumentError (not unhandled ValueError)
    with pytest.raises(UnsafeArgumentError):
        validate_port("²")
    with pytest.raises(UnsafeArgumentError):
        validate_port("٢٢")
    with pytest.raises(UnsafeArgumentError):
        validate_port(True)

    # bool as int, None, nested lists rejected in manifest
    with pytest.raises(ManifestValidationError):
        parse_manifest({"ufw": [{"port": False}]})
    with pytest.raises(ManifestValidationError):
        parse_manifest({"ufw": [{"port": 80, "protocol": None}]})
    with pytest.raises(ManifestValidationError):
        parse_manifest({"systemd": [[{"name": "nginx", "state": "running"}]]})
    with pytest.raises(ManifestValidationError):
        parse_manifest({"env_vars": [{"name": "DEBUG", "value": True}]})
    with pytest.raises(ManifestValidationError):
        parse_manifest({"env_vars": [{"name": "A", "value": "x\x00y"}]})

    # Canonical systemd alias duplicates ("nginx" and "nginx.service")
    with pytest.raises(ManifestValidationError, match="duplicate systemd"):
        parse_manifest(
            {
                "systemd": [
                    {"name": "nginx", "state": "running"},
                    {"name": "nginx.service", "state": "enabled"},
                ]
            }
        )

    # Duplicate container ports via int vs str keys in YAML dict
    with pytest.raises(ManifestValidationError, match="duplicate container port"):
        parse_manifest(
            {
                "docker": [
                    {"name": "web", "image": "nginx:1", "ports": {80: 8080, "80": 8081}}
                ]
            }
        )

    # Duplicate host ports across containers
    with pytest.raises(ManifestValidationError, match="duplicate host port"):
        parse_manifest(
            {
                "docker": [
                    {"name": "web1", "image": "nginx:1", "ports": {"80": "8080"}},
                    {"name": "web2", "image": "nginx:1", "ports": {"80": "8080"}},
                ]
            }
        )

    # Duplicate UFW rule on same (port, protocol, from_ip)
    with pytest.raises(ManifestValidationError, match="duplicate ufw"):
        parse_manifest(
            {
                "ufw": [
                    {"port": 22, "protocol": "tcp", "action": "ALLOW", "from_ip": "Anywhere"},
                    {"port": 22, "protocol": "tcp", "action": "DENY", "from_ip": "any"},
                ]
            }
        )

    # Duplicate env var names
    with pytest.raises(ManifestValidationError, match="duplicate env_var"):
        parse_manifest(
            {
                "env_vars": [
                    {"name": "APP_ENV", "value": "prod"},
                    {"name": "APP_ENV", "value": "dev"},
                ]
            }
        )


def test_ufw_docker_systemd_command_and_argument_injection_blocked() -> None:
    # Leading '-', spaces, newlines, shell metachars
    for bad in ("-v", "--privileged", "foo bar", "foo\nbar", "foo;id", "foo|sh", "foo$(id)"):
        with pytest.raises(UnsafeArgumentError):
            apply_systemd_change({"name": bad, "desired": "running"}, dry_run=True)
        with pytest.raises(UnsafeArgumentError):
            apply_docker_change(
                {"container": bad, "field": "image", "desired": "alpine:3"}, dry_run=True
            )
        with pytest.raises(UnsafeArgumentError):
            apply_docker_change(
                {"container": "safe", "field": "image", "desired": bad}, dry_run=True
            )
        with pytest.raises(UnsafeArgumentError):
            apply_ufw_change(
                {"port": 80, "protocol": "tcp", "action": "ALLOW", "from_ip": bad}, dry_run=True
            )

    # Malformed non-dict desired ports in apply_docker_change raises UnsafeArgumentError
    with pytest.raises(UnsafeArgumentError):
        apply_docker_change(
            {"container": "safe", "field": "ports", "desired": ["80:80"]}, dry_run=True
        )

    # compute_diff rejects boolean port type confusion
    with pytest.raises(UnsafeArgumentError):
        compute_diff({"ufw": [{"port": True}]}, {}, [], live_ufw=[])

    # run_command rejects NaN/Inf timeouts
    for bad_t in (math.nan, math.inf, -math.inf, True, 0):
        with pytest.raises(UnsafeArgumentError):
            run_command(["echo", "hi"], timeout=bad_t)


def test_atomic_write_symlink_parent_and_safe_read_nofollow(tmp_path: Path) -> None:
    real_dir = tmp_path / "real"
    real_dir.mkdir()
    sym_parent = tmp_path / "sym_parent"
    sym_parent.symlink_to(real_dir)

    # Writing through a symlinked parent directory is rejected when follow_symlinks=False
    with pytest.raises(AtomicWriteError, match="symlinked parent"):
        atomic_write_text(sym_parent / "out.yaml", "data: 1\n")

    # Broken target symlink is also rejected
    broken = real_dir / "broken.yaml"
    broken.symlink_to(tmp_path / "nonexistent_victim.yaml")
    with pytest.raises(AtomicWriteError, match="symlink"):
        atomic_write_text(broken, "data: 1\n")

    # Long filename (>200 chars) succeeds without ENAMETOOLONG on temp file prefix
    long_name = real_dir / ("a" * 220 + ".yaml")
    atomic_write_text(long_name, "ok: true\n")
    assert safe_read_text(long_name, allow_symlinks=False) == "ok: true\n"

    # safe_read_text rejects symlink with allow_symlinks=False and rejects bool max_bytes
    sym_file = real_dir / "link.yaml"
    sym_file.symlink_to(long_name)
    with pytest.raises(AtomicWriteError, match="symlink"):
        safe_read_text(sym_file, allow_symlinks=False)
    with pytest.raises(AtomicWriteError, match="positive int"):
        safe_read_text(long_name, max_bytes=True)


def test_cgroup_path_traversal_and_nul_base_dir(tmp_path: Path) -> None:
    with pytest.raises(UnsafeArgumentError):
        resolve_cgroup_pids_path("../etc/passwd", base_dir=tmp_path)
    with pytest.raises(UnsafeArgumentError):
        resolve_cgroup_pids_path("nginx", base_dir=Path("/tmp/\x00bad"))
