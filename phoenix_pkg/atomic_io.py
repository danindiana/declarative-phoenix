"""Atomic and symlink-safe file I/O helpers."""

from __future__ import annotations

import errno
import os
import stat
import tempfile
from pathlib import Path
from typing import Any

import yaml

from .errors import AtomicWriteError

DEFAULT_FILE_MODE = 0o644
DEFAULT_MAX_READ_BYTES = 10 * 1024 * 1024  # 10 MiB


def _validate_path(path: str | Path) -> Path:
    raw = str(path)
    if not raw or not raw.strip():
        raise AtomicWriteError("File path must not be empty")
    if "\x00" in raw:
        raise AtomicWriteError("File path must not contain NUL bytes")
    return Path(raw)


def _fsync_directory(dir_path: Path) -> None:
    """Best-effort fsync on a directory to make os.replace durable."""
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    try:
        dir_fd = os.open(dir_path, flags)
    except OSError as exc:
        if exc.errno in {errno.EACCES, errno.EINVAL, errno.EBADF, errno.EROFS}:
            return
        raise AtomicWriteError(f"Failed to open directory {dir_path} for fsync: {exc}") from exc

    try:
        os.fsync(dir_fd)
    except OSError as exc:
        if exc.errno not in {errno.EINVAL, errno.EBADF, errno.EROFS, errno.EACCES}:
            raise AtomicWriteError(f"Failed to fsync directory {dir_path}: {exc}") from exc
    finally:
        os.close(dir_fd)


def _write_all(fd: int, data: bytes) -> None:
    """Write all bytes to an OS file descriptor, handling short writes."""
    view = memoryview(data)
    written = 0
    total = len(data)
    while written < total:
        n = os.write(fd, view[written:])
        if n <= 0:
            raise AtomicWriteError("Short write returned 0 bytes")
        written += n


def atomic_write_bytes(
    path: str | Path,
    data: bytes,
    *,
    mode: int | None = None,
    follow_symlinks: bool = False,
) -> Path:
    """Atomically write bytes to ``path`` using temp file + fsync + os.replace.

    - Writes to a unique temporary file in the same directory (same filesystem).
    - Refuses symlink targets by default to defend against symlink attacks.
    - Refuses directories and non-regular files.
    - Preserves existing file permissions when ``mode`` is omitted, applying the
      target mode via ``os.fchmod`` before ``os.replace`` so there is never an
      insecure permission window.
    - Cleans up the temporary file on any error.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise AtomicWriteError(f"data must be bytes, got {type(data).__name__}")

    target = _validate_path(path)
    parent = target.parent

    if not parent.exists():
        raise AtomicWriteError(f"Parent directory does not exist: {parent}")
    if not follow_symlinks and parent.is_symlink():
        raise AtomicWriteError(f"Refusing to write through symlinked parent directory: {parent}")
    if not parent.is_dir():
        raise AtomicWriteError(f"Parent path is not a directory: {parent}")

    existing_mode: int | None = None
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        st = None
    except OSError as exc:
        raise AtomicWriteError(f"Cannot stat target path {target}: {exc}") from exc

    if st is not None:
        if stat.S_ISLNK(st.st_mode):
            if not follow_symlinks:
                raise AtomicWriteError(f"Refusing to overwrite symlink: {target}")
            target = target.resolve()
            parent = target.parent
            try:
                st = os.lstat(target)
            except FileNotFoundError:
                st = None
            except OSError as exc:
                raise AtomicWriteError(f"Cannot stat resolved target {target}: {exc}") from exc

        if st is not None:
            if stat.S_ISDIR(st.st_mode):
                raise AtomicWriteError(f"Refusing to overwrite directory: {target}")
            if not stat.S_ISREG(st.st_mode):
                raise AtomicWriteError(f"Target path is not a regular file: {target}")
            existing_mode = stat.S_IMODE(st.st_mode)

    if mode is not None:
        if isinstance(mode, bool) or not isinstance(mode, int) or mode < 0 or mode > 0o7777:
            raise AtomicWriteError(f"Invalid file mode: {mode!r}")
        target_mode = stat.S_IMODE(mode)
    elif existing_mode is not None:
        target_mode = existing_mode
    else:
        target_mode = DEFAULT_FILE_MODE

    fd: int | None = None
    tmp_path: Path | None = None
    try:
        safe_prefix = f".{target.name[:64]}."
        fd, tmp_name = tempfile.mkstemp(
            prefix=safe_prefix,
            suffix=".tmp",
            dir=parent,
        )
        tmp_path = Path(tmp_name)

        _write_all(fd, bytes(data))
        os.fsync(fd)
        os.fchmod(fd, target_mode)
        os.close(fd)
        fd = None

        if not follow_symlinks:
            # Re-verify target did not become a symlink between initial lstat and replace
            try:
                post_st = os.lstat(target)
                if stat.S_ISLNK(post_st.st_mode):
                    raise AtomicWriteError(f"Refusing to overwrite symlink: {target}")
            except FileNotFoundError:
                pass

        os.replace(tmp_path, target)
        tmp_path = None  # Replaced successfully; do not unlink
        _fsync_directory(parent)
        return target
    except AtomicWriteError:
        raise
    except OSError as exc:
        raise AtomicWriteError(f"Atomic write failed for {target}: {exc}") from exc
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def atomic_write_text(
    path: str | Path,
    content: str,
    *,
    encoding: str = "utf-8",
    mode: int | None = None,
    follow_symlinks: bool = False,
) -> Path:
    """Atomically write UTF-8 (or specified encoding) text to ``path``."""
    if not isinstance(content, str):
        raise AtomicWriteError(f"content must be str, got {type(content).__name__}")
    return atomic_write_bytes(
        path,
        content.encode(encoding),
        mode=mode,
        follow_symlinks=follow_symlinks,
    )


def atomic_write_yaml(
    path: str | Path,
    data: Any,
    *,
    mode: int | None = None,
    follow_symlinks: bool = False,
) -> Path:
    """Safely serialize ``data`` with ``yaml.safe_dump`` and write atomically."""
    try:
        dumped = yaml.safe_dump(data, sort_keys=False, default_flow_style=False)
    except yaml.YAMLError as exc:
        raise AtomicWriteError(f"Failed to serialize YAML: {exc}") from exc
    return atomic_write_text(
        path,
        dumped,
        mode=mode,
        follow_symlinks=follow_symlinks,
    )


def safe_read_text(
    path: str | Path,
    *,
    max_bytes: int = DEFAULT_MAX_READ_BYTES,
    encoding: str = "utf-8",
    allow_symlinks: bool = True,
) -> str:
    """Safely read a regular file up to ``max_bytes``."""
    target = _validate_path(path)
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise AtomicWriteError(f"max_bytes must be a positive int, got {max_bytes!r}")

    flags = os.O_RDONLY
    if not allow_symlinks and hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK

    try:
        fd = os.open(target, flags)
    except FileNotFoundError as exc:
        raise AtomicWriteError(f"File not found: {target}") from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise AtomicWriteError(f"Refusing to read symlink: {target}") from exc
        if exc.errno == errno.EISDIR:
            raise AtomicWriteError(f"Expected a file, got a directory: {target}") from exc
        raise AtomicWriteError(f"Cannot access file {target}: {exc}") from exc

    try:
        st = os.fstat(fd)
        if stat.S_ISDIR(st.st_mode):
            raise AtomicWriteError(f"Expected a file, got a directory: {target}")
        if not stat.S_ISREG(st.st_mode):
            raise AtomicWriteError(f"Refusing to read non-regular file: {target}")

        with os.fdopen(fd, "rb") as f:
            fd = -1  # owned by file object now
            raw = f.read(max_bytes + 1)
    except AtomicWriteError:
        raise
    except OSError as exc:
        raise AtomicWriteError(f"Failed to read file {target}: {exc}") from exc
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass

    if len(raw) > max_bytes:
        raise AtomicWriteError(
            f"File {target} exceeds maximum allowed size of {max_bytes} bytes"
        )

    try:
        return raw.decode(encoding)
    except UnicodeDecodeError as exc:
        raise AtomicWriteError(f"File {target} is not valid {encoding}: {exc}") from exc
