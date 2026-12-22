"""Tests for atomic and symlink-safe file I/O helpers."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from phoenix_pkg.atomic_io import (
    atomic_write_bytes,
    atomic_write_text,
    atomic_write_yaml,
    safe_read_text,
)
from phoenix_pkg.errors import AtomicWriteError


class TestAtomicWrite:
    def test_creates_new_file_with_no_leftover_temps(self, tmp_path: Path) -> None:
        target = tmp_path / "manifest.yaml"
        result = atomic_write_text(target, "hello: world\n")

        assert result == target
        assert target.read_text(encoding="utf-8") == "hello: world\n"
        assert list(tmp_path.iterdir()) == [target]

    def test_preserves_existing_permissions(self, tmp_path: Path) -> None:
        target = tmp_path / "secret.conf"
        target.write_text("old", encoding="utf-8")
        os.chmod(target, 0o600)

        atomic_write_text(target, "new")

        assert target.read_text(encoding="utf-8") == "new"
        assert stat.S_IMODE(target.stat().st_mode) == 0o600

    def test_explicit_mode_applied(self, tmp_path: Path) -> None:
        target = tmp_path / "config.yaml"
        atomic_write_bytes(target, b"abc", mode=0o640)
        assert stat.S_IMODE(target.stat().st_mode) == 0o640

    def test_refuses_symlink_by_default(self, tmp_path: Path) -> None:
        victim = tmp_path / "victim.txt"
        victim.write_text("untouched", encoding="utf-8")
        link = tmp_path / "link.txt"
        link.symlink_to(victim)

        with pytest.raises(AtomicWriteError, match="symlink"):
            atomic_write_text(link, "overwritten")

        assert victim.read_text(encoding="utf-8") == "untouched"
        assert link.is_symlink()

    def test_follow_symlinks_when_explicitly_enabled(self, tmp_path: Path) -> None:
        real = tmp_path / "real.txt"
        real.write_text("before", encoding="utf-8")
        link = tmp_path / "link.txt"
        link.symlink_to(real)

        atomic_write_text(link, "after", follow_symlinks=True)

        assert real.read_text(encoding="utf-8") == "after"
        assert link.is_symlink()

    def test_refuses_directory_target(self, tmp_path: Path) -> None:
        subdir = tmp_path / "dir"
        subdir.mkdir()

        with pytest.raises(AtomicWriteError, match="directory"):
            atomic_write_text(subdir, "data")

    def test_refuses_missing_parent(self, tmp_path: Path) -> None:
        with pytest.raises(AtomicWriteError, match="Parent directory"):
            atomic_write_text(tmp_path / "missing" / "file.txt", "data")

    def test_refuses_empty_and_nul_paths(self) -> None:
        with pytest.raises(AtomicWriteError):
            atomic_write_text("", "data")
        with pytest.raises(AtomicWriteError):
            atomic_write_text("/tmp/bad\x00name", "data")

    def test_cleans_up_temp_file_on_replace_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path / "data.txt"
        target.write_text("original", encoding="utf-8")

        def boom(src: object, dst: object) -> None:
            raise OSError("disk full")

        monkeypatch.setattr(os, "replace", boom)

        with pytest.raises(AtomicWriteError, match="disk full"):
            atomic_write_text(target, "corrupted")

        # Original file untouched and no temp files left behind
        assert target.read_text(encoding="utf-8") == "original"
        assert list(tmp_path.iterdir()) == [target]

    def test_atomic_write_yaml_roundtrip(self, tmp_path: Path) -> None:
        target = tmp_path / "out.yaml"
        payload = {"systemd": [{"name": "nginx", "state": "running"}]}
        atomic_write_yaml(target, payload)
        content = target.read_text(encoding="utf-8")
        assert "nginx" in content
        assert "running" in content


class TestSafeReadText:
    def test_reads_regular_file(self, tmp_path: Path) -> None:
        f = tmp_path / "ok.txt"
        f.write_text("hello", encoding="utf-8")
        assert safe_read_text(f) == "hello"

    def test_rejects_oversized_file(self, tmp_path: Path) -> None:
        f = tmp_path / "big.txt"
        f.write_text("x" * 100, encoding="utf-8")
        with pytest.raises(AtomicWriteError, match="exceeds maximum"):
            safe_read_text(f, max_bytes=50)

    def test_rejects_directory(self, tmp_path: Path) -> None:
        with pytest.raises(AtomicWriteError, match="directory"):
            safe_read_text(tmp_path)

    def test_rejects_symlink_when_disallowed(self, tmp_path: Path) -> None:
        real = tmp_path / "real.txt"
        real.write_text("ok", encoding="utf-8")
        link = tmp_path / "link.txt"
        link.symlink_to(real)
        with pytest.raises(AtomicWriteError, match="symlink"):
            safe_read_text(link, allow_symlinks=False)
