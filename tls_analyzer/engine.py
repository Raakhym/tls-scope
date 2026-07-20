from __future__ import annotations

import csv
import ipaddress
import json
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Callable

from .certificates import parse_and_analyze_certificate
from .models import CertificateInfo, Packet, Risk, Session


SERVICE_PORTS = {443, 4443, 8443, 9443, 10443}
INSECURE_TLS = {"SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1"}
WEAK_CIPHER_MARKERS = ("NULL", "RC4", "3DES", "DES_", "EXPORT", "anon")


class AuditLog:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self._lock = threading.Lock()

    def write(self, event: str, session: Session, **extra: Any) -> None:
        record = {
            "event": event,
            "logged_at": time.time(),
            "session": session.as_dict(),
            **extra,
        }
        with self._lock, self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")


class TrafficEngine:
    def __init__(
        self,
        local_addresses: set[str] | None = None,
        log_path: Path | None = None,
        packet_limit: int = 600,
        session_limit: int = 2_000,
    ) -> None:
        self.local_addresses = set(local_addresses or set())
        self.sessions: dict[str, Session] = {}
        self.packets: deque[dict[str, Any]] = deque(maxlen=packet_limit)
        self._recent_bytes: deque[tuple[float, int, str]] = deque()
        self._lock = threading.RLock()
        self._listeners: list[Callable[[str, dict[str, Any]], None]] = []
        self._session_limit = session_limit
        self.audit = AuditLog(log_path or Path("runtime/logs/sessions.jsonl"))
        self.started_at = time.time()
        self.total_packets = 0
        self.total_bytes = 0

    def subscribe(self, listener: Callable[[str, dict[str, Any]], None]) -> Callable[[], None]:
        with self._lock:
            self._listeners.append(listener)

        def unsubscribe() -> None:
            with self._lock:
                if listener in self._listeners:
                    self._listeners.remove(listener)

        return unsubscribe

    def _emit(self, event: str, payload: dict[str, Any]) -> None:
        with self._lock:
            listeners = list(self._listeners)
        for listener in listeners:
            try:
                listener(event, payload)
            except Exception:
                continue

    def add_local_addresses(self, values: set[str]) -> None:
        with self._lock:
            self.local_addresses.update(value for value in values if value)

    def _is_local(self, address: str) -> bool:
        if address in self.local_addresses:
            return True
        try:
            ip = ipaddress.ip_address(address)
            # Loopback is always this host. Private addresses are not assumed to
            # be local because they can be remote peers on the same LAN/VPN.
            return ip.is_loopback
        except ValueError:
            return False

    def _choose_client(self, packet: Packet) -> tuple[str, int, str, int]:
        if self._is_local(packet.src_ip) and not self._is_local(packet.dst_ip):
            return packet.src_ip, packet.src_port, packet.dst_ip, packet.dst_port
        if self._is_local(packet.dst_ip) and not self._is_local(packet.src_ip):
            return packet.dst_ip, packet.dst_port, packet.src_ip, packet.src_port
        if packet.dst_port in SERVICE_PORTS or packet.src_port > packet.dst_port:
            return packet.src_ip, packet.src_port, packet.dst_ip, packet.dst_port
        return packet.dst_ip, packet.dst_port, packet.src_ip, packet.src_port

    @staticmethod
    def _base_risks(session: Session) -> list[Risk]:
        risks: list[Risk] = []
        if session.tls_version in INSECURE_TLS:
            risks.append(Risk("legacy_tls", "critical", "Устаревшая версия TLS", session.tls_version))
        cipher_text = f"{session.cipher} {session.cipher_name}"
        marker = next((item for item in WEAK_CIPHER_MARKERS if item.lower() in cipher_text.lower()), "")
        if marker:
            risks.append(Risk("weak_cipher", "high", "Слабый шифр", session.cipher_name or session.cipher))
        return risks

    def _direction(self, packet: Packet, session: Session) -> str:
        if packet.src_ip == session.client_ip and packet.src_port == session.client_port:
            return "uplink"
        if packet.src_ip == session.server_ip and packet.src_port == session.server_port:
            return "downlink"
        return "unknown"

    def ingest(self, packet: Packet) -> Session:
        packet.session_id = packet.make_session_id()
        now = packet.timestamp or time.time()
        with self._lock:
            session = self.sessions.get(packet.session_id)
            is_new = session is None
            if session is None:
                client_ip, client_port, server_ip, server_port = self._choose_client(packet)
                session = Session(
                    id=packet.session_id,
                    transport=packet.transport,
                    protocol=packet.protocol,
                    client_ip=client_ip,
                    client_port=client_port,
                    server_ip=server_ip,
                    server_port=server_port,
                    started_at=now,
                    last_seen=now,
                )
                if len(self.sessions) >= self._session_limit:
                    oldest = min(self.sessions.values(), key=lambda item: item.last_seen)
                    self.sessions.pop(oldest.id, None)
                self.sessions[session.id] = session

            packet.direction = self._direction(packet, session)
            before = self._metadata_signature(session)
            session.last_seen = now
            session.protocol = "QUIC" if packet.protocol == "QUIC" else session.protocol or packet.protocol
            session.last_info = packet.info
            if packet.direction == "uplink":
                session.packets_up += 1
                session.bytes_up += packet.size
            elif packet.direction == "downlink":
                session.packets_down += 1
                session.bytes_down += packet.size

            if packet.sni:
                session.sni = packet.sni
            if packet.alpn:
                session.alpn = list(dict.fromkeys(session.alpn + packet.alpn))
            if packet.tls_version:
                session.tls_version = packet.tls_version
            if packet.quic_version:
                session.quic_version = packet.quic_version
                if not session.tls_version:
                    session.tls_version = "TLS 1.3"
            if packet.cipher and ("2" in packet.handshake_types or "1" not in packet.handshake_types):
                session.cipher = packet.cipher
                session.cipher_name = packet.cipher_name

            if "1" in packet.handshake_types:
                session.state = "client_hello"
            if "2" in packet.handshake_types:
                session.state = "server_hello"
            if "11" in packet.handshake_types:
                session.state = "certificate"
            if packet.protocol in {"TLS", "QUIC"} and not packet.handshake_types and session.state != "new":
                session.state = "established"

            cert_risks: list[Risk] = []
            if packet.certificate_hex and session.certificate is None:
                cert, cert_risks, visibility = parse_and_analyze_certificate(packet.certificate_hex, session.sni)
                session.certificate = cert
                session.certificate_visibility = visibility
            elif session.certificate:
                _, cert_risks, _ = parse_and_analyze_certificate(packet.certificate_hex, session.sni) if packet.certificate_hex else (session.certificate, [], "parsed")
                if not cert_risks:
                    from .certificates import analyze_certificate

                    cert_risks = analyze_certificate(session.certificate, session.sni)
            elif session.tls_version == "TLS 1.3" or session.protocol == "QUIC":
                session.certificate_visibility = "encrypted_without_keylog"

            combined = self._base_risks(session) + cert_risks
            session.risks = list({risk.code: risk for risk in combined}.values())
            after = self._metadata_signature(session)

            self.total_packets += 1
            self.total_bytes += packet.size
            self._recent_bytes.append((now, packet.size, packet.direction))
            self._trim_rates(now)
            packet_data = packet.as_dict()
            self.packets.append(packet_data)
            session_data = session.as_dict()
            stats = self._stats_unlocked(now)

        if is_new:
            self.audit.write("session_started", session)
        elif before != after:
            self.audit.write("session_updated", session)
        self._emit("packet", packet_data)
        self._emit("session", session_data)
        self._emit("stats", stats)
        return session

    @staticmethod
    def _metadata_signature(session: Session) -> tuple[Any, ...]:
        return (
            session.state,
            session.tls_version,
            session.sni,
            tuple(session.alpn),
            session.cipher,
            session.certificate_visibility,
            tuple(risk.code for risk in session.risks),
        )

    def _trim_rates(self, now: float) -> None:
        cutoff = now - 5.0
        while self._recent_bytes and self._recent_bytes[0][0] < cutoff:
            self._recent_bytes.popleft()

    def _stats_unlocked(self, now: float | None = None) -> dict[str, Any]:
        now = now or time.time()
        self._trim_rates(now)
        if self._recent_bytes:
            span = max(1.0, now - self._recent_bytes[0][0])
        else:
            span = 1.0
        up = sum(size for _, size, direction in self._recent_bytes if direction == "uplink") * 8 / span
        down = sum(size for _, size, direction in self._recent_bytes if direction == "downlink") * 8 / span
        risky = sum(1 for session in self.sessions.values() if session.risks)
        protocols: dict[str, int] = {}
        for session in self.sessions.values():
            protocols[session.protocol] = protocols.get(session.protocol, 0) + 1
        return {
            "sessions": len(self.sessions),
            "risky_sessions": risky,
            "safe_sessions": len(self.sessions) - risky,
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "uplink_bps": round(up),
            "downlink_bps": round(down),
            "protocols": protocols,
            "uptime": round(time.time() - self.started_at),
        }

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return self._stats_unlocked()

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            sessions = sorted(self.sessions.values(), key=lambda item: item.last_seen, reverse=True)
            return {
                "sessions": [session.as_dict() for session in sessions],
                "packets": list(reversed(self.packets)),
                "stats": self._stats_unlocked(),
                "local_addresses": sorted(self.local_addresses),
            }

    def reset(self) -> None:
        with self._lock:
            self.sessions.clear()
            self.packets.clear()
            self._recent_bytes.clear()
            self.total_packets = 0
            self.total_bytes = 0
            self.started_at = time.time()
        self._emit("reset", self.snapshot())

    def decorate_session(
        self,
        session_id: str,
        certificate: CertificateInfo | None,
        risks: list[Risk],
        visibility: str = "parsed",
    ) -> None:
        """Attach deterministic enrichment (used by demo/replay adapters)."""
        with self._lock:
            session = self.sessions.get(session_id)
            if session is None:
                return
            session.certificate = certificate
            session.certificate_visibility = visibility
            base = self._base_risks(session)
            session.risks = list({risk.code: risk for risk in base + risks}.values())
            payload = session.as_dict()
        self.audit.write("session_enriched", session)
        self._emit("session", payload)

    def export_csv(self) -> str:
        output = __import__("io").StringIO()
        columns = [
            "id", "client_ip", "client_port", "server_ip", "server_port", "transport",
            "protocol", "tls_version", "sni", "alpn", "cipher_name", "bytes_up",
            "bytes_down", "risk_level", "risks", "started_at", "last_seen",
        ]
        writer = csv.DictWriter(output, fieldnames=columns)
        writer.writeheader()
        with self._lock:
            for session in sorted(self.sessions.values(), key=lambda item: item.started_at):
                row = session.as_dict()
                row["alpn"] = ",".join(session.alpn)
                row["risks"] = ",".join(risk.code for risk in session.risks)
                writer.writerow({key: row.get(key, "") for key in columns})
        return output.getvalue()
