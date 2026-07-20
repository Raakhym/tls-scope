from __future__ import annotations

from dataclasses import asdict, dataclass, field
from hashlib import sha1
from typing import Any


@dataclass(slots=True)
class Risk:
    code: str
    severity: str
    title: str
    detail: str

    def as_dict(self) -> dict[str, str]:
        return asdict(self)


@dataclass(slots=True)
class CertificateInfo:
    subject: str = ""
    issuer: str = ""
    common_name: str = ""
    sans: list[str] = field(default_factory=list)
    not_before: str = ""
    not_after: str = ""
    serial: str = ""
    signature_algorithm: str = ""
    public_key_algorithm: str = ""
    public_key_bits: int | None = None
    sha256_fingerprint: str = ""
    self_signed: bool = False

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class Packet:
    number: int
    timestamp: float
    size: int
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    transport: str
    protocol: str
    info: str = ""
    tcp_flags: str = ""
    stream: str = ""
    handshake_types: list[str] = field(default_factory=list)
    tls_version: str = ""
    sni: str = ""
    alpn: list[str] = field(default_factory=list)
    cipher: str = ""
    cipher_name: str = ""
    certificate_hex: str = ""
    quic_version: str = ""
    direction: str = "unknown"
    session_id: str = ""

    @property
    def endpoint_pair(self) -> tuple[tuple[str, int], tuple[str, int]]:
        return (self.src_ip, self.src_port), (self.dst_ip, self.dst_port)

    @property
    def canonical_key(self) -> str:
        left, right = sorted(self.endpoint_pair)
        return f"{self.transport}|{left[0]}:{left[1]}|{right[0]}:{right[1]}"

    def make_session_id(self) -> str:
        return sha1(self.canonical_key.encode("utf-8"), usedforsecurity=False).hexdigest()[:12]

    def as_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data.pop("certificate_hex", None)
        return data


@dataclass(slots=True)
class Session:
    id: str
    transport: str
    protocol: str
    client_ip: str
    client_port: int
    server_ip: str
    server_port: int
    started_at: float
    last_seen: float
    state: str = "new"
    tls_version: str = ""
    sni: str = ""
    alpn: list[str] = field(default_factory=list)
    cipher: str = ""
    cipher_name: str = ""
    quic_version: str = ""
    packets_up: int = 0
    packets_down: int = 0
    bytes_up: int = 0
    bytes_down: int = 0
    certificate: CertificateInfo | None = None
    certificate_visibility: str = "not_seen"
    risks: list[Risk] = field(default_factory=list)
    last_info: str = ""

    @property
    def five_tuple(self) -> str:
        return (
            f"{self.client_ip}:{self.client_port} → "
            f"{self.server_ip}:{self.server_port}/{self.transport}"
        )

    @property
    def risk_level(self) -> str:
        levels = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        if not self.risks:
            return "safe"
        return max(self.risks, key=lambda risk: levels.get(risk.severity, 0)).severity

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "transport": self.transport,
            "protocol": self.protocol,
            "client_ip": self.client_ip,
            "client_port": self.client_port,
            "server_ip": self.server_ip,
            "server_port": self.server_port,
            "five_tuple": self.five_tuple,
            "started_at": self.started_at,
            "last_seen": self.last_seen,
            "state": self.state,
            "tls_version": self.tls_version,
            "sni": self.sni,
            "alpn": self.alpn,
            "cipher": self.cipher,
            "cipher_name": self.cipher_name,
            "quic_version": self.quic_version,
            "packets_up": self.packets_up,
            "packets_down": self.packets_down,
            "bytes_up": self.bytes_up,
            "bytes_down": self.bytes_down,
            "certificate": self.certificate.as_dict() if self.certificate else None,
            "certificate_visibility": self.certificate_visibility,
            "risks": [risk.as_dict() for risk in self.risks],
            "risk_level": self.risk_level,
            "last_info": self.last_info,
        }
