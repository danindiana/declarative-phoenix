"""Safe subprocess runner enforcing shell=False, timeouts, and structured errors."""

from __future__ import annotations

import math
import subprocess
from collections.abc import Sequence

from .errors import CommandError, CommandTimeoutError, UnsafeArgumentError
from .models import CommandResult

DEFAULT_TIMEOUT: float = 15.0
SYSTEMCTL_QUERY_TIMEOUT: float = 3.0
DOCKER_PULL_TIMEOUT: float = 300.0


def _validate_command(cmd: Sequence[str]) -> list[str]:
    if isinstance(cmd, (str, bytes)):
        raise UnsafeArgumentError(
            "Command must be a sequence of string arguments, not a bare string"
        )
    argv = list(cmd)
    if not argv:
        raise UnsafeArgumentError("Command argument list must not be empty")
    for idx, arg in enumerate(argv):
        if not isinstance(arg, str):
            raise UnsafeArgumentError(
                f"Command argument[{idx}] must be str, got {type(arg).__name__}"
            )
        if "\x00" in arg:
            raise UnsafeArgumentError(f"Command argument[{idx}] contains a NUL byte")
    if not argv[0].strip():
        raise UnsafeArgumentError("Command executable must not be empty")
    return argv


def _decode_stream(data: str | bytes | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def run_command(
    cmd: Sequence[str],
    *,
    timeout: float = DEFAULT_TIMEOUT,
    check: bool = False,
) -> CommandResult:
    """Execute an external command safely without a shell and with a mandatory timeout.

    Always invokes ``subprocess.run(..., shell=False, capture_output=True, text=True)``.
    Raises ``CommandTimeoutError`` on timeout and ``CommandError`` on missing executable,
    OS errors, or non-zero returncode when ``check=True``.
    """
    argv = _validate_command(cmd)
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise UnsafeArgumentError(f"Timeout must be a finite positive number, got {timeout!r}")

    try:
        completed = subprocess.run(
            argv,
            shell=False,
            capture_output=True,
            text=True,
            timeout=float(timeout),
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise CommandTimeoutError(
            f"Command timed out after {timeout}s: {' '.join(argv)}",
            cmd=argv,
            stdout=_decode_stream(exc.stdout),
            stderr=_decode_stream(exc.stderr),
        ) from exc
    except FileNotFoundError as exc:
        raise CommandError(
            f"Command executable not found: {argv[0]!r}",
            cmd=argv,
            stderr=str(exc),
        ) from exc
    except OSError as exc:
        raise CommandError(
            f"Failed to execute command {' '.join(argv)}: {exc}",
            cmd=argv,
            stderr=str(exc),
        ) from exc

    result = CommandResult(
        cmd=tuple(argv),
        returncode=completed.returncode,
        stdout=completed.stdout or "",
        stderr=completed.stderr or "",
    )

    if check and not result.ok:
        detail = result.stderr.strip() or result.stdout.strip() or f"exit code {result.returncode}"
        raise CommandError(
            f"Command failed (exit {result.returncode}): {' '.join(argv)}: {detail}",
            cmd=argv,
            returncode=result.returncode,
            stdout=result.stdout,
            stderr=result.stderr,
        )

    return result
