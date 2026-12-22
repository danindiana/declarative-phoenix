"""Tests for drift detection and reconciliation actions."""

from __future__ import annotations

from unittest.mock import patch

import pytest

from phoenix_pkg.errors import CommandTimeoutError, UnsafeArgumentError
from phoenix_pkg.models import CommandResult
from phoenix_pkg.reconciler import (
    apply_docker_change,
    apply_systemd_change,
    apply_ufw_change,
    check_docker_drift,
    compute_diff,
    is_systemd_in_sync,
)


class TestDiffLogic:
    def test_systemd_sync_truth_table(self) -> None:
        assert is_systemd_in_sync("running", "active") is True
        assert is_systemd_in_sync("running", "inactive") is False
        assert is_systemd_in_sync("enabled", "active") is True
        assert is_systemd_in_sync("enabled", "inactive") is True
        assert is_systemd_in_sync("enabled", "failed") is False
        assert is_systemd_in_sync("enabled", "unknown") is False

    def test_docker_drift_missing_image_ports_and_null_ports(self) -> None:
        desired = [
            {"name": "missing-app", "image": "alpine:3", "ports": {"80": "80"}},
            {"name": "web", "image": "nginx:2", "ports": {"80": "8080"}},
            {"name": "no-ports", "image": "busybox:1", "ports": None},
        ]
        live = [
            {"name": "web", "image": "nginx:1", "ports": {"80": "80"}},
            {"name": "no-ports", "image": "busybox:1", "ports": {}},
        ]
        drift = check_docker_drift(desired, live)
        assert drift == [
            {
                "type": "docker",
                "container": "missing-app",
                "field": "image",
                "desired": "alpine:3",
                "actual": None,
            },
            {
                "type": "docker",
                "container": "web",
                "field": "image",
                "desired": "nginx:2",
                "actual": "nginx:1",
            },
            {
                "type": "docker",
                "container": "web",
                "field": "ports",
                "desired": {"80": "8080"},
                "actual": {"80": "80"},
            },
        ]

    def test_compute_diff_detects_ufw_action_mismatch_and_uses_injected_live_ufw(self) -> None:
        manifest = {
            "systemd": [{"name": "nginx", "state": "running"}],
            "docker": [],
            "ufw": [
                {"port": 22, "protocol": "tcp", "action": "ALLOW"},
                {"port": 53, "protocol": "udp", "action": "DENY", "from_ip": "10.0.0.0/8"},
                {"port": 3000, "protocol": "tcp", "action": "ALLOW"},
            ],
        }
        live_ufw = [
            {"port": 22, "protocol": "tcp", "action": "ALLOW", "from_ip": "Anywhere"},
            {"port": 53, "protocol": "udp", "action": "ALLOW", "from_ip": "Anywhere"},
        ]
        changes = compute_diff(
            manifest,
            live_systemd={"nginx": "active"},
            live_docker=[],
            live_ufw=live_ufw,
        )
        assert changes == [
            {
                "type": "ufw",
                "port": 53,
                "protocol": "udp",
                "action": "DENY",
                "desired": "present",
                "actual": "ALLOW",
                "from_ip": "10.0.0.0/8",
            },
            {
                "type": "ufw",
                "port": 3000,
                "protocol": "tcp",
                "action": "ALLOW",
                "desired": "present",
                "actual": "missing",
            },
        ]

    def test_compute_diff_handles_null_manifest_sections(self) -> None:
        manifest = {"systemd": None, "docker": None, "ufw": None}
        assert compute_diff(manifest, {}, [], live_ufw=[]) == []


class TestApplyActions:
    def test_apply_systemd_dry_run_runs_no_subprocesses(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        with patch("phoenix_pkg.reconciler.run_command") as mock_run:
            res = apply_systemd_change(
                {"type": "systemd", "name": "nginx", "desired": "running", "actual": "inactive"},
                dry_run=True,
            )
        mock_run.assert_not_called()
        assert res.succeeded is True
        assert res.dry_run is True
        assert "[dry-run] systemctl start nginx" in capsys.readouterr().out

    def test_apply_systemd_live_success_and_failure(self) -> None:
        with patch(
            "phoenix_pkg.reconciler.run_command",
            return_value=CommandResult(("systemctl",), 0, "", ""),
        ) as mock_run:
            res = apply_systemd_change(
                {"type": "systemd", "name": "backup-timer", "desired": "enabled"},
                dry_run=False,
            )
        assert res.succeeded is True
        mock_run.assert_called_once_with(
            ("systemctl", "enable", "--", "backup-timer"), timeout=15.0, check=False
        )

        with patch(
            "phoenix_pkg.reconciler.run_command",
            return_value=CommandResult(("systemctl",), 1, "", "Access denied"),
        ):
            res_fail = apply_systemd_change(
                {"type": "systemd", "name": "nginx", "desired": "running"},
                dry_run=False,
            )
        assert res_fail.succeeded is False
        assert "Access denied" in res_fail.error

    def test_apply_docker_image_stops_before_restart_if_pull_fails(self) -> None:
        change = {
            "type": "docker",
            "container": "open-webui",
            "field": "image",
            "desired": "ghcr.io/open-webui/open-webui:main",
            "actual": "ghcr.io/open-webui/open-webui:old",
        }
        with patch(
            "phoenix_pkg.reconciler.run_command",
            return_value=CommandResult(("docker", "pull"), 1, "", "unauthorized"),
        ) as mock_run:
            res = apply_docker_change(change, dry_run=False)

        assert res.succeeded is False
        assert mock_run.call_count == 1  # restart MUST NOT be invoked after pull failure
        assert "unauthorized" in res.error

    def test_apply_docker_missing_container_pulls_and_warns_without_restart(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        change = {
            "type": "docker",
            "container": "open-webui",
            "field": "image",
            "desired": "ghcr.io/open-webui/open-webui:main",
            "actual": None,
        }
        with patch(
            "phoenix_pkg.reconciler.run_command",
            return_value=CommandResult(("docker", "pull"), 0, "Pulled", ""),
        ) as mock_run:
            res = apply_docker_change(change, dry_run=False)

        assert res.succeeded is True
        assert mock_run.call_count == 1
        assert "does not exist" in capsys.readouterr().out

    def test_apply_docker_ports_prints_advisory_only(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        change = {
            "type": "docker",
            "container": "open-webui",
            "field": "ports",
            "desired": {"3000": "3000"},
            "actual": {"3000": "3001"},
        }
        with patch("phoenix_pkg.reconciler.run_command") as mock_run:
            res = apply_docker_change(change, dry_run=False)
        mock_run.assert_not_called()
        assert res.succeeded is True
        out = capsys.readouterr().out
        assert "port changes require container recreation" in out
        assert "-p 3000:3000" in out

    def test_apply_ufw_respects_action_and_from_ip(self) -> None:
        change_subnet = {
            "type": "ufw",
            "port": 22222,
            "protocol": "tcp",
            "action": "ALLOW",
            "from_ip": "192.168.1.0/24",
            "desired": "present",
        }
        with patch(
            "phoenix_pkg.reconciler.run_command",
            return_value=CommandResult(("sudo",), 0, "Rule added", ""),
        ) as mock_run:
            res = apply_ufw_change(change_subnet, dry_run=False)
        assert res.succeeded is True
        mock_run.assert_called_once_with(
            (
                "sudo",
                "ufw",
                "allow",
                "from",
                "192.168.1.0/24",
                "to",
                "any",
                "port",
                "22222",
                "proto",
                "tcp",
            ),
            timeout=15.0,
            check=False,
        )

        # Legacy change dict without action/from_ip
        legacy = {"type": "ufw", "port": 3000, "protocol": "tcp", "desired": "present"}
        with patch("phoenix_pkg.reconciler.run_command") as mock_run2:
            res_dry = apply_ufw_change(legacy, dry_run=True)
        mock_run2.assert_not_called()
        assert res_dry.commands == (("sudo", "ufw", "allow", "3000/tcp"),)

    def test_apply_ufw_handles_timeout_gracefully(self) -> None:
        change = {"type": "ufw", "port": 443, "protocol": "tcp", "action": "DENY"}
        with patch(
            "phoenix_pkg.reconciler.run_command",
            side_effect=CommandTimeoutError("timed out"),
        ):
            res = apply_ufw_change(change, dry_run=False)
        assert res.succeeded is False
        assert "timed out" in res.error

    def test_apply_rejects_unsafe_arguments_even_when_called_directly(self) -> None:
        with pytest.raises(UnsafeArgumentError):
            apply_systemd_change({"name": "--evil", "desired": "running"}, dry_run=True)
        with pytest.raises(UnsafeArgumentError):
            apply_docker_change(
                {"container": "ok", "field": "image", "desired": "-q; id"}, dry_run=True
            )
        with pytest.raises(UnsafeArgumentError):
            apply_ufw_change({"port": 99999, "protocol": "tcp", "desired": "present"}, dry_run=True)
