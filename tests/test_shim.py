"""Tests verifying 100% backwards compatibility of the phoenix.py shim."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import phoenix
import phoenix_pkg

PROJECT_ROOT = Path(__file__).resolve().parent.parent

LEGACY_SYMBOLS = (
    "get_live_ufw_rules",
    "get_live_docker_containers",
    "get_live_systemd_state",
    "check_docker_drift",
    "compute_diff",
    "GREEN",
    "RED",
    "YELLOW",
    "RESET",
    "BOLD",
    "cmd_diff",
    "cmd_status",
    "apply_docker_change",
    "apply_ufw_change",
    "cmd_apply",
    "load_manifest",
    "main",
)


def test_all_legacy_symbols_reexported_and_identical() -> None:
    for name in LEGACY_SYMBOLS:
        assert hasattr(phoenix, name), f"Missing legacy symbol: {name}"
        assert getattr(phoenix, name) is getattr(phoenix_pkg, name)


def test_shim_load_manifest_and_compute_diff() -> None:
    manifest = phoenix.load_manifest(str(PROJECT_ROOT / "worlock.yaml"))
    assert len(manifest["systemd"]) == 4

    drift = phoenix.check_docker_drift(
        manifest["docker"],
        [{"name": "open-webui", "image": "ghcr.io/open-webui/open-webui:main", "ports": {"3000": "3000"}}],
    )
    assert drift == []


def test_shim_cli_entrypoint_help_and_validate() -> None:
    help_proc = subprocess.run(
        [sys.executable, str(PROJECT_ROOT / "phoenix.py"), "--help"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert help_proc.returncode == 0
    assert "declarative-phoenix" in help_proc.stdout

    val_proc = subprocess.run(
        [
            sys.executable,
            str(PROJECT_ROOT / "phoenix.py"),
            str(PROJECT_ROOT / "worlock.yaml"),
            "validate",
        ],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert val_proc.returncode == 0
    assert "Valid manifest" in val_proc.stdout
