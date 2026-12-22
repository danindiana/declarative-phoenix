"""Tests for live-state readers (UFW, Docker, systemd + cgroup fallback)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import pytest

from phoenix_pkg.errors import CommandError, CommandTimeoutError, UnsafeArgumentError
from phoenix_pkg.models import CommandResult
from phoenix_pkg.readers import (
    get_live_docker_containers,
    get_live_docker_status,
    get_live_systemd_state,
    get_live_ufw_rules,
    parse_docker_inspect,
    parse_ufw_rules,
)


class TestParseUfwRules:
    def test_parses_all_standard_ufw_formats(self) -> None:
        sample = """\
Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 22222/tcp on enp7s0        ALLOW IN    Anywhere
[ 2] 3000                       ALLOW IN    192.168.1.0/24
[ 3] 443/tcp                    ALLOW IN    Anywhere
[ 4] 53/udp                     DENY IN     10.0.0.0/8                 # block dns
[ 5] 22/tcp (v6)                ALLOW IN    Anywhere (v6)
[ 6] 8080/tcp on eth0 (v6)      ALLOW OUT   fe80::/64                  # ipv6 iface
[ 7] 99999/tcp                  ALLOW IN    Anywhere
"""
        rules = parse_ufw_rules(sample)
        assert rules == [
            {"port": 22222, "protocol": "tcp", "action": "ALLOW", "from_ip": "Anywhere"},
            {"port": 3000, "protocol": "tcp", "action": "ALLOW", "from_ip": "192.168.1.0/24"},
            {"port": 443, "protocol": "tcp", "action": "ALLOW", "from_ip": "Anywhere"},
            {"port": 53, "protocol": "udp", "action": "DENY", "from_ip": "10.0.0.0/8"},
            {"port": 22, "protocol": "tcp", "action": "ALLOW", "from_ip": "Anywhere (v6)"},
            {"port": 8080, "protocol": "tcp", "action": "ALLOW", "from_ip": "fe80::/64"},
        ]

    def test_get_live_ufw_rules_propagates_failure(self) -> None:
        with patch(
            "phoenix_pkg.readers.run_command",
            side_effect=CommandError("permission denied", returncode=1),
        ):
            with pytest.raises(CommandError, match="permission denied"):
                get_live_ufw_rules()


class TestDockerReaders:
    def test_parse_docker_inspect_valid_and_edge_cases(self) -> None:
        payload = json.dumps(
            {
                "Name": "/open-webui",
                "Config": {"Image": "ghcr.io/open-webui/open-webui:main"},
                "HostConfig": {
                    "PortBindings": {
                        "3000/tcp": [{"HostIp": "", "HostPort": "3000"}],
                        "8080/udp": None,
                    }
                },
            }
        )
        parsed = parse_docker_inspect(payload)
        assert parsed == {
            "name": "open-webui",
            "image": "ghcr.io/open-webui/open-webui:main",
            "ports": {"3000": "3000"},
        }

        assert parse_docker_inspect("not-json") is None
        assert parse_docker_inspect("[]") is None
        assert parse_docker_inspect('{"Name": "/x"}') is None

    def test_get_live_docker_containers_handles_vanished_container(self) -> None:
        cid1 = "abcdef123456"
        cid2 = "123456abcdef"
        inspect_json = json.dumps(
            {
                "Name": "/web",
                "Config": {"Image": "nginx:1"},
                "HostConfig": {"PortBindings": {}},
            }
        )
        responses = [
            CommandResult(("docker", "ps", "-q"), 0, f"{cid1}\n{cid2}\n", ""),
            CommandResult(("docker", "inspect", "--format", "{{json .}}", cid1), 0, inspect_json, ""),
            CommandResult(("docker", "inspect", "--format", "{{json .}}", cid2), 1, "", "No such"),
        ]
        with patch("phoenix_pkg.readers.run_command", side_effect=responses):
            containers = get_live_docker_containers()

        assert containers == [{"name": "web", "image": "nginx:1", "ports": {}}]

    def test_get_live_docker_status(self) -> None:
        with patch(
            "phoenix_pkg.readers.run_command",
            return_value=CommandResult(("docker",), 0, "running\n", ""),
        ):
            assert get_live_docker_status("open-webui") == "running"

        with patch(
            "phoenix_pkg.readers.run_command",
            return_value=CommandResult(("docker",), 1, "", "No such object"),
        ):
            assert get_live_docker_status("open-webui") == "missing"

        with patch(
            "phoenix_pkg.readers.run_command",
            side_effect=CommandTimeoutError("timed out"),
        ):
            assert get_live_docker_status("open-webui") == "unknown"

        with pytest.raises(UnsafeArgumentError):
            get_live_docker_status("--format")


class TestSystemdReader:
    def test_systemctl_active(self) -> None:
        with patch(
            "phoenix_pkg.readers.run_command",
            return_value=CommandResult(("systemctl",), 0, "active\n", ""),
        ) as mock_run:
            assert get_live_systemd_state("nginx") == "active"

        mock_run.assert_called_once_with(
            ["systemctl", "is-active", "--", "nginx"],
            timeout=3.0,
            check=False,
        )

    def test_falls_back_to_cgroup_on_timeout(self, tmp_path: Path) -> None:
        svc_dir = tmp_path / "nginx.service"
        svc_dir.mkdir()
        (svc_dir / "pids.current").write_text("5\n", encoding="utf-8")

        with patch(
            "phoenix_pkg.readers.run_command",
            side_effect=CommandTimeoutError("dbus timeout"),
        ):
            assert get_live_systemd_state("nginx", cgroup_root=tmp_path) == "active"

        (svc_dir / "pids.current").write_text("0\n", encoding="utf-8")
        with patch(
            "phoenix_pkg.readers.run_command",
            side_effect=CommandTimeoutError("dbus timeout"),
        ):
            assert get_live_systemd_state("nginx", cgroup_root=tmp_path) == "inactive"

    def test_returns_unknown_when_both_fail(self, tmp_path: Path) -> None:
        with patch(
            "phoenix_pkg.readers.run_command",
            side_effect=CommandError("systemctl not found"),
        ):
            assert get_live_systemd_state("missing-svc", cgroup_root=tmp_path) == "unknown"

    def test_rejects_traversal_and_flag_injection(self, tmp_path: Path) -> None:
        with pytest.raises(UnsafeArgumentError):
            get_live_systemd_state("../../etc/passwd", cgroup_root=tmp_path)
        with pytest.raises(UnsafeArgumentError):
            get_live_systemd_state("--help", cgroup_root=tmp_path)
