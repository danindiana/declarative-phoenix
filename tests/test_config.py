"""Tests for YAML loading safety and manifest schema validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from phoenix_pkg.config import (
    load_manifest,
    load_manifest_model,
    parse_manifest,
    save_manifest,
    validate_manifest,
)
from phoenix_pkg.errors import ManifestValidationError

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class TestWorlockManifest:
    def test_loads_real_worlock_yaml(self) -> None:
        manifest = load_manifest(PROJECT_ROOT / "worlock.yaml")
        assert len(manifest["systemd"]) == 4
        assert manifest["systemd"][0] == {"name": "nginx", "state": "running"}
        assert manifest["docker"][0]["name"] == "open-webui"
        assert manifest["docker"][0]["ports"] == {"3000": "3000"}
        assert len(manifest["ufw"]) == 3
        assert manifest["ufw"][0]["port"] == 22222
        assert manifest["ufw"][0]["from_ip"] == "192.168.1.0/24"
        assert len(manifest["env_vars"]) == 2

    def test_loads_typed_model(self) -> None:
        model = load_manifest_model(PROJECT_ROOT / "worlock.yaml")
        assert model.systemd[0].name == "nginx"
        assert model.docker[0].ports_dict() == {"3000": "3000"}
        assert model.ufw[0].action == "ALLOW"


class TestYamlSafetyAndSchema:
    def test_rejects_python_object_yaml_tag(self, tmp_path: Path) -> None:
        evil = tmp_path / "evil.yaml"
        evil.write_text("!!python/object/apply:os.system ['echo pwned']\n", encoding="utf-8")
        with pytest.raises(ManifestValidationError, match="parse YAML"):
            load_manifest(evil)

    def test_rejects_empty_yaml(self, tmp_path: Path) -> None:
        empty = tmp_path / "empty.yaml"
        empty.write_text("", encoding="utf-8")
        with pytest.raises(ManifestValidationError, match="YAML mapping"):
            load_manifest(empty)

    def test_rejects_list_root(self, tmp_path: Path) -> None:
        bad = tmp_path / "list.yaml"
        bad.write_text("- item1\n- item2\n", encoding="utf-8")
        with pytest.raises(ManifestValidationError, match="YAML mapping"):
            load_manifest(bad)

    def test_rejects_missing_file(self, tmp_path: Path) -> None:
        with pytest.raises(ManifestValidationError, match="Failed to read"):
            load_manifest(tmp_path / "nonexistent.yaml")

    def test_handles_null_sections(self) -> None:
        normalized = validate_manifest(
            {"systemd": None, "docker": None, "ufw": None, "env_vars": None}
        )
        assert normalized == {"systemd": [], "docker": [], "ufw": [], "env_vars": []}

    def test_rejects_unknown_top_level_key_in_strict_mode(self) -> None:
        with pytest.raises(ManifestValidationError, match="unknown field"):
            parse_manifest({"system": []})
        # Non-strict mode tolerates extra keys
        assert parse_manifest({"system": []}, strict=False).systemd == ()

    def test_rejects_duplicate_systemd_units(self) -> None:
        data = {
            "systemd": [
                {"name": "nginx", "state": "running"},
                {"name": "nginx", "state": "enabled"},
            ]
        }
        with pytest.raises(ManifestValidationError, match="duplicate systemd"):
            parse_manifest(data)

    def test_rejects_duplicate_docker_containers(self) -> None:
        data = {
            "docker": [
                {"name": "app", "image": "nginx:1"},
                {"name": "app", "image": "nginx:2"},
            ]
        }
        with pytest.raises(ManifestValidationError, match="duplicate docker"):
            parse_manifest(data)

    def test_rejects_missing_required_fields(self) -> None:
        with pytest.raises(ManifestValidationError, match="missing required field 'state'"):
            parse_manifest({"systemd": [{"name": "nginx"}]})
        with pytest.raises(ManifestValidationError, match="missing required field 'image'"):
            parse_manifest({"docker": [{"name": "app"}]})
        with pytest.raises(ManifestValidationError, match="missing required field 'port'"):
            parse_manifest({"ufw": [{"protocol": "tcp"}]})
        with pytest.raises(ManifestValidationError, match="missing required field 'value'"):
            parse_manifest({"env_vars": [{"name": "FOO"}]})

    def test_rejects_bool_and_invalid_ports(self) -> None:
        with pytest.raises(ManifestValidationError, match="boolean"):
            parse_manifest({"ufw": [{"port": True}]})
        with pytest.raises(ManifestValidationError, match="between 1 and 65535"):
            parse_manifest({"ufw": [{"port": 70000}]})

    def test_rejects_injection_in_manifest_fields(self) -> None:
        with pytest.raises(ManifestValidationError):
            parse_manifest({"systemd": [{"name": "../../etc/passwd", "state": "running"}]})
        with pytest.raises(ManifestValidationError):
            parse_manifest({"docker": [{"name": "--privileged", "image": "alpine:latest"}]})
        with pytest.raises(ManifestValidationError):
            parse_manifest({"ufw": [{"port": 22, "from_ip": "127.0.0.1; rm -rf /"}]})

    def test_normalizes_int_docker_ports_to_strings(self) -> None:
        m = validate_manifest(
            {"docker": [{"name": "web", "image": "nginx:1", "ports": {80: 8080}}]}
        )
        assert m["docker"][0]["ports"] == {"80": "8080"}

    def test_save_manifest_atomic_roundtrip(self, tmp_path: Path) -> None:
        out = tmp_path / "saved.yaml"
        original = load_manifest(PROJECT_ROOT / "worlock.yaml")
        save_manifest(original, out, mode=0o600)
        reloaded = load_manifest(out)
        assert reloaded == original
