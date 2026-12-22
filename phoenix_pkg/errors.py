"""Custom exception hierarchy for declarative-phoenix."""

from __future__ import annotations


class PhoenixError(Exception):
    """Base exception for all declarative-phoenix errors."""


class ManifestValidationError(PhoenixError):
    """Raised when a manifest file cannot be read, parsed, or validated."""


class UnsafeArgumentError(PhoenixError):
    """Raised when an argument, identifier, or path fails safety validation."""


class CommandError(PhoenixError):
    """Raised when an external command fails or cannot be executed."""

    def __init__(
        self,
        message: str,
        *,
        cmd: list[str] | tuple[str, ...] | None = None,
        returncode: int | None = None,
        stdout: str = "",
        stderr: str = "",
    ) -> None:
        super().__init__(message)
        self.cmd: tuple[str, ...] = tuple(cmd) if cmd is not None else ()
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class CommandTimeoutError(CommandError):
    """Raised when an external command exceeds its timeout."""


class AtomicWriteError(PhoenixError):
    """Raised when an atomic file write fails or encounters an unsafe target."""
