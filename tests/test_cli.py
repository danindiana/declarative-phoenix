"""Tests for CLI verbs, flags, formatting, atomic output, and exit codes."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from phoenix_pkg.cli import cmd_apply, cmd_diff, cmd_status, main
from phoenix_pkg.models import CommandResult

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class TestCliVerbs:
    def test_cmd_status_counts_and_action_display(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        manifest = {
            "systemd": [
                {"name": "nginx", "state": "running"},
                {"name": "ollama", "state": "running"},
            ],
            "docker": [
                {"name": "open-webui", "image": "img:1", "ports": {}},
                {"name": "missing-ctr", "image": "img:2", "ports": {}},
            ],
            "ufw": [
                {"port": 22222, "protocol": "tcp", "action": "ALLOW"},
                {"port": 53, "protocol": "udp", "action": "DENY"},
            ],
        }
        with (
            patch(
                "phoenix_pkg.cli.get_live_systemd_state",
                side_effect=lambda name: "active" if name == "nginx" else "inactive",
            ),
            patch(
                "phoenix_pkg.cli.get_live_docker_status",
                side_effect=lambda name: "running" if name == "open-webui" else "missing",
            ),
            patch(
                "phoenix_pkg.cli.get_live_ufw_rules",
                return_value=[
                    {"port": 22222, "protocol": "tcp", "action": "ALLOW", "from_ip": "Anywhere"},
                    {"port": 53, "protocol": "udp", "action": "ALLOW", "from_ip": "Anywhere"},
                ],
            ),
        ):
            counts = cmd_status(manifest)

        assert counts == {"ok": 3, "drift": 2, "missing": 1}
        out = capsys.readouterr().out
        assert "53/udp" in out
        assert "DENY" in out

    def test_cmd_diff_no_drift_and_atomic_json_output(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        manifest = {"systemd": [{"name": "nginx", "state": "running"}], "docker": [], "ufw": []}
        out_json = tmp_path / "drift.json"

        with (
            patch("phoenix_pkg.cli.get_live_systemd_state", return_value="active"),
            patch("phoenix_pkg.cli.get_live_docker_containers", return_value=[]),
            patch("phoenix_pkg.cli.get_live_ufw_rules", return_value=[]),
        ):
            changes = cmd_diff(manifest, output_path=out_json)

        assert changes == []
        assert json.loads(out_json.read_text(encoding="utf-8")) == []
        assert "No drift" in capsys.readouterr().out

    def test_cmd_apply_idempotent_noop(self, capsys: pytest.CaptureFixture[str]) -> None:
        manifest = {"systemd": [{"name": "nginx", "state": "running"}], "docker": [], "ufw": []}
        with (
            patch("phoenix_pkg.cli.get_live_systemd_state", return_value="active"),
            patch("phoenix_pkg.cli.get_live_docker_containers", return_value=[]),
            patch("phoenix_pkg.cli.get_live_ufw_rules", return_value=[]),
            patch("phoenix_pkg.reconciler.run_command") as mock_run,
        ):
            results = cmd_apply(manifest, dry_run=False)

        assert results == []
        mock_run.assert_not_called()
        assert "Nothing to apply." in capsys.readouterr().out


class TestMainEntrypoint:
    def test_main_validate_worlock_yaml(self, capsys: pytest.CaptureFixture[str]) -> None:
        rc = main([str(PROJECT_ROOT / "worlock.yaml"), "validate"])
        assert rc == 0
        assert "Valid manifest" in capsys.readouterr().out

    def test_main_missing_manifest_returns_1(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        rc = main([str(tmp_path / "nope.yaml"), "status"])
        assert rc == 1
        assert "Error:" in capsys.readouterr().err

    def test_main_apply_dry_run_returns_0(self) -> None:
        with (
            patch("phoenix_pkg.cli.get_live_systemd_state", return_value="inactive"),
            patch("phoenix_pkg.cli.get_live_docker_containers", return_value=[]),
            patch("phoenix_pkg.cli.get_live_ufw_rules", return_value=[]),
            patch("phoenix_pkg.reconciler.run_command") as mock_run,
        ):
            rc = main([str(PROJECT_ROOT / "worlock.yaml"), "apply", "--dry-run"])

        assert rc == 0
        mock_run.assert_not_called()

    def test_main_apply_returns_1_when_any_command_fails(self, tmp_path: Path) -> None:
        manifest_file = tmp_path / "m.yaml"
        manifest_file.write_text("systemd:\n  - name: nginx\n    state: running\n", encoding="utf-8")

        with (
            patch("phoenix_pkg.cli.get_live_systemd_state", return_value="inactive"),
            patch("phoenix_pkg.cli.get_live_docker_containers", return_value=[]),
            patch("phoenix_pkg.cli.get_live_ufw_rules", return_value=[]),
            patch(
                "phoenix_pkg.reconciler.run_command",
                return_value=CommandResult(("systemctl",), 1, "", "failed"),
            ),
        ):
            rc = main([str(manifest_file), "apply"])

        assert rc == 1

    def test_main_diff_with_output_yaml(self, tmp_path: Path) -> None:
        manifest_file = tmp_path / "m.yaml"
        manifest_file.write_text("systemd:\n  - name: nginx\n    state: running\n", encoding="utf-8")
        out_file = tmp_path / "report.yaml"

        with (
            patch("phoenix_pkg.cli.get_live_systemd_state", return_value="inactive"),
            patch("phoenix_pkg.cli.get_live_docker_containers", return_value=[]),
            patch("phoenix_pkg.cli.get_live_ufw_rules", return_value=[]),
        ):
            rc = main([str(manifest_file), "diff", "--output", str(out_file)])

        assert rc == 0
        assert "nginx" in out_file.read_text(encoding="utf-8")
