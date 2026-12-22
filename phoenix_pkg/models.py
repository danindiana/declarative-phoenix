"""Data models for declarative-phoenix manifests and reconciliation results."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class SystemdService:
    """Desired state of a systemd unit."""

    name: str
    state: str

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "state": self.state}


@dataclass(frozen=True)
class DockerContainer:
    """Desired state of a Docker container."""

    name: str
    image: str
    ports: tuple[tuple[str, str], ...] = ()

    def ports_dict(self) -> dict[str, str]:
        return dict(self.ports)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "image": self.image,
            "ports": self.ports_dict(),
        }


@dataclass(frozen=True)
class UfwRule:
    """Desired UFW firewall rule."""

    port: int
    protocol: str = "tcp"
    action: str = "ALLOW"
    from_ip: str = "Anywhere"

    def to_dict(self) -> dict[str, Any]:
        return {
            "port": self.port,
            "protocol": self.protocol,
            "action": self.action,
            "from_ip": self.from_ip,
        }


@dataclass(frozen=True)
class EnvVar:
    """Informational environment variable declaration."""

    name: str
    value: str

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "value": self.value}


@dataclass(frozen=True)
class Manifest:
    """Validated declarative manifest."""

    systemd: tuple[SystemdService, ...] = ()
    docker: tuple[DockerContainer, ...] = ()
    ufw: tuple[UfwRule, ...] = ()
    env_vars: tuple[EnvVar, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "systemd": [svc.to_dict() for svc in self.systemd],
            "docker": [ctr.to_dict() for ctr in self.docker],
            "ufw": [rule.to_dict() for rule in self.ufw],
            "env_vars": [ev.to_dict() for ev in self.env_vars],
        }


@dataclass(frozen=True)
class CommandResult:
    """Captured result of an executed subprocess."""

    cmd: tuple[str, ...]
    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        return self.returncode == 0


@dataclass(frozen=True)
class ApplyActionResult:
    """Outcome of applying (or dry-running) a single reconciliation change."""

    change: dict[str, Any] = field(default_factory=dict)
    commands: tuple[tuple[str, ...], ...] = ()
    succeeded: bool = True
    dry_run: bool = False
    message: str = ""
    error: str = ""
