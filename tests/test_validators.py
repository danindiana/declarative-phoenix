"""Tests for input, identifier, and path validators."""

from __future__ import annotations

from pathlib import Path

import pytest

from phoenix_pkg.errors import UnsafeArgumentError
from phoenix_pkg.validators import (
    resolve_cgroup_pids_path,
    validate_docker_id,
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


class TestSystemdValidators:
    @pytest.mark.parametrize("name", ["nginx", "backup-timer", "foo_bar", "app@1.service", "a:b"])
    def test_valid_unit_names(self, name: str) -> None:
        assert validate_systemd_unit(name) == name

    @pytest.mark.parametrize(
        "bad",
        [
            "",
            "-H",
            "--help",
            "../../etc/passwd",
            "foo/bar",
            "foo\\bar",
            "nginx; id",
            "nginx\nfoo",
            "nginx\x00",
            "foo..bar",
            123,
            None,
        ],
    )
    def test_invalid_unit_names(self, bad: object) -> None:
        with pytest.raises(UnsafeArgumentError):
            validate_systemd_unit(bad)

    @pytest.mark.parametrize("state", ["running", "enabled"])
    def test_valid_states(self, state: str) -> None:
        assert validate_systemd_state(state) == state

    @pytest.mark.parametrize("bad", ["active", "stopped", "disabled", "", None, 1])
    def test_invalid_states(self, bad: object) -> None:
        with pytest.raises(UnsafeArgumentError):
            validate_systemd_state(bad)


class TestDockerValidators:
    @pytest.mark.parametrize("name", ["open-webui", "my_app.1", "a"])
    def test_valid_names(self, name: str) -> None:
        assert validate_docker_name(name) == name

    @pytest.mark.parametrize("bad", ["", "-f", "--all", "a/b", "a..b", "name;rm", "a b", None])
    def test_invalid_names(self, bad: object) -> None:
        with pytest.raises(UnsafeArgumentError):
            validate_docker_name(bad)

    def test_docker_id(self) -> None:
        cid = "a1b2c3d4e5f6"
        assert validate_docker_id(cid) == cid
        with pytest.raises(UnsafeArgumentError):
            validate_docker_id("short")
        with pytest.raises(UnsafeArgumentError):
            validate_docker_id("--format")
        with pytest.raises(UnsafeArgumentError):
            validate_docker_id("zzzzzzzzzzzz")

    @pytest.mark.parametrize(
        "img",
        [
            "nginx:latest",
            "ghcr.io/open-webui/open-webui:main",
            "registry.local:5000/app@sha256:abcdef123456",
        ],
    )
    def test_valid_images(self, img: str) -> None:
        assert validate_docker_image(img) == img

    @pytest.mark.parametrize("bad", ["", "-q", "img; id", "img name", "a/../b", "img\n", None])
    def test_invalid_images(self, bad: object) -> None:
        with pytest.raises(UnsafeArgumentError):
            validate_docker_image(bad)


class TestNetworkAndEnvValidators:
    @pytest.mark.parametrize(("raw", "expected"), [(1, 1), (3000, 3000), ("65535", 65535)])
    def test_valid_ports(self, raw: object, expected: int) -> None:
        assert validate_port(raw) == expected

    @pytest.mark.parametrize("bad", [0, -1, 65536, True, False, "0", "3000/tcp", "abc", None])
    def test_invalid_ports(self, bad: object) -> None:
        with pytest.raises(UnsafeArgumentError):
            validate_port(bad)

    def test_protocol(self) -> None:
        assert validate_protocol("TCP") == "tcp"
        assert validate_protocol("udp") == "udp"
        with pytest.raises(UnsafeArgumentError):
            validate_protocol("icmp")

    def test_ufw_action(self) -> None:
        assert validate_ufw_action("allow") == "ALLOW"
        assert validate_ufw_action("DENY") == "DENY"
        with pytest.raises(UnsafeArgumentError):
            validate_ufw_action("REJECT")

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("Anywhere", "Anywhere"),
            ("any", "Anywhere"),
            ("192.168.1.0/24", "192.168.1.0/24"),
            ("10.0.0.1", "10.0.0.1"),
            ("fe80::/64", "fe80::/64"),
        ],
    )
    def test_valid_from_ip(self, raw: str, expected: str) -> None:
        assert validate_from_ip(raw) == expected

    @pytest.mark.parametrize("bad", ["", "not-an-ip", "192.168.1.1; id", "--foo", "10.0.0.1 /24"])
    def test_invalid_from_ip(self, bad: str) -> None:
        with pytest.raises(UnsafeArgumentError):
            validate_from_ip(bad)

    def test_env_var_name(self) -> None:
        assert validate_env_var_name("OLLAMA_HOST") == "OLLAMA_HOST"
        assert validate_env_var_name("_PRIVATE") == "_PRIVATE"
        with pytest.raises(UnsafeArgumentError):
            validate_env_var_name("1INVALID")
        with pytest.raises(UnsafeArgumentError):
            validate_env_var_name("BAD-NAME")


class TestCgroupPathResolution:
    def test_resolves_safely_within_root(self, tmp_path: Path) -> None:
        svc_dir = tmp_path / "nginx.service"
        svc_dir.mkdir()
        pids = svc_dir / "pids.current"
        pids.write_text("4\n", encoding="utf-8")

        resolved = resolve_cgroup_pids_path("nginx", base_dir=tmp_path)
        assert resolved == pids.resolve()

    def test_rejects_path_traversal(self, tmp_path: Path) -> None:
        with pytest.raises(UnsafeArgumentError):
            resolve_cgroup_pids_path("../../etc/passwd", base_dir=tmp_path)

    def test_rejects_symlink_unit_dir(self, tmp_path: Path) -> None:
        outside = tmp_path / "outside"
        outside.mkdir()
        slice_dir = tmp_path / "slice"
        slice_dir.mkdir()
        (slice_dir / "evil.service").symlink_to(outside)

        with pytest.raises(UnsafeArgumentError):
            resolve_cgroup_pids_path("evil", base_dir=slice_dir)

    def test_rejects_symlink_pids_file(self, tmp_path: Path) -> None:
        secret = tmp_path / "secret.txt"
        secret.write_text("1", encoding="utf-8")
        svc_dir = tmp_path / "slice" / "evil.service"
        svc_dir.mkdir(parents=True)
        (svc_dir / "pids.current").symlink_to(secret)

        with pytest.raises(UnsafeArgumentError):
            resolve_cgroup_pids_path("evil", base_dir=tmp_path / "slice")
