"""Tests for safe subprocess execution, timeouts, and error handling."""

from __future__ import annotations

import subprocess
from unittest.mock import patch

import pytest

from phoenix_pkg.errors import CommandError, CommandTimeoutError, UnsafeArgumentError
from phoenix_pkg.runner import run_command


class TestRunCommand:
    def test_enforces_shell_false_and_timeout(self) -> None:
        fake = subprocess.CompletedProcess(["echo", "hi"], 0, stdout="hi\n", stderr="")
        with patch("phoenix_pkg.runner.subprocess.run", return_value=fake) as mock_run:
            res = run_command(["echo", "hi"], timeout=5.0)

        assert res.ok
        assert res.stdout == "hi\n"
        assert res.cmd == ("echo", "hi")
        mock_run.assert_called_once_with(
            ["echo", "hi"],
            shell=False,
            capture_output=True,
            text=True,
            timeout=5.0,
            check=False,
        )

    def test_rejects_bare_string_command(self) -> None:
        with pytest.raises(UnsafeArgumentError, match="not a bare string"):
            run_command("echo hi")  # type: ignore[arg-type]

    def test_rejects_empty_and_nul_args(self) -> None:
        with pytest.raises(UnsafeArgumentError, match="empty"):
            run_command([])
        with pytest.raises(UnsafeArgumentError, match="NUL"):
            run_command(["echo", "bad\x00arg"])
        with pytest.raises(UnsafeArgumentError, match="str"):
            run_command(["echo", 123])  # type: ignore[list-item]

    @pytest.mark.parametrize("bad_timeout", [0, -5, False, True, "10"])
    def test_rejects_invalid_timeout(self, bad_timeout: object) -> None:
        with pytest.raises(UnsafeArgumentError, match="Timeout"):
            run_command(["echo", "hi"], timeout=bad_timeout)  # type: ignore[arg-type]

    def test_timeout_raises_command_timeout_error(self) -> None:
        exc = subprocess.TimeoutExpired(
            cmd=["sleep", "10"], timeout=1.0, output=b"partial", stderr=b"err"
        )
        with patch("phoenix_pkg.runner.subprocess.run", side_effect=exc):
            with pytest.raises(CommandTimeoutError) as info:
                run_command(["sleep", "10"], timeout=1.0)

        assert info.value.stdout == "partial"
        assert info.value.stderr == "err"
        assert info.value.cmd == ("sleep", "10")

    def test_missing_binary_raises_command_error(self) -> None:
        with patch("phoenix_pkg.runner.subprocess.run", side_effect=FileNotFoundError("no such")):
            with pytest.raises(CommandError, match="not found"):
                run_command(["nonexistent-bin"])

    def test_check_true_raises_on_nonzero_returncode(self) -> None:
        fake = subprocess.CompletedProcess(["ufw", "status"], 1, stdout="", stderr="denied\n")
        with patch("phoenix_pkg.runner.subprocess.run", return_value=fake):
            with pytest.raises(CommandError, match="denied") as info:
                run_command(["ufw", "status"], check=True)
        assert info.value.returncode == 1
        assert info.value.stderr == "denied\n"
