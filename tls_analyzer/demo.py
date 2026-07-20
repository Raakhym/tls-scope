from __future__ import annotations

import datetime as dt
import random
import threading
import time
from dataclasses import dataclass
from typing import Callable

from .engine import TrafficEngine
from .models import CertificateInfo, Packet, Risk


@dataclass(frozen=True, slots=True)
class DemoFlow:
    server_ip: str
    port: int
    transport: str
    protocol: str
    sni: str
    alpn: tuple[str, ...]
    tls_version: str
    cipher: str
    cipher_name: str
    weight: int
    risk: str = ""


FLOWS = (
    DemoFlow("104.18.33.45", 443, "UDP", "QUIC", "api.openai.com", ("h3",), "TLS 1.3", "0x1301", "TLS_AES_128_GCM_SHA256", 8),
    DemoFlow("140.82.121.4", 443, "TCP", "TLS", "github.com", ("h2", "http/1.1"), "TLS 1.3", "0x1302", "TLS_AES_256_GCM_SHA384", 6),
    DemoFlow("142.250.74.110", 443, "UDP", "QUIC", "www.google.com", ("h3",), "TLS 1.3", "0x1301", "TLS_AES_128_GCM_SHA256", 9),
    DemoFlow("151.101.1.69", 443, "TCP", "TLS", "cdn.example.net", ("h2",), "TLS 1.3", "0x1303", "TLS_CHACHA20_POLY1305_SHA256", 5),
    DemoFlow("203.0.113.24", 443, "TCP", "TLS", "legacy-payroll.local", ("http/1.1",), "TLS 1.0", "0x000a", "TLS_RSA_WITH_3DES_EDE_CBC_SHA", 2, "legacy"),
    DemoFlow("198.51.100.17", 8443, "TCP", "TLS", "camera.office.local", ("http/1.1",), "TLS 1.2", "0xc02f", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 2, "self_signed"),
    DemoFlow("192.0.2.80", 443, "TCP", "TLS", "expired.badssl.test", ("http/1.1",), "TLS 1.2", "0xc02f", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 1, "expired"),
)


class DemoGenerator:
    def __init__(
        self,
        engine: TrafficEngine,
        status_callback: Callable[[dict], None] | None = None,
        local_ip: str = "192.168.1.42",
    ) -> None:
        self.engine = engine
        self.status_callback = status_callback or (lambda _: None)
        self.local_ip = local_ip
        self.engine.add_local_addresses({local_ip})
        self._stop = threading.Event()
        self.thread: threading.Thread | None = None
        self.number = 0
        self.started = 0.0
        self.known: set[str] = set()
        self.random = random.Random(742_650)

    @property
    def running(self) -> bool:
        return bool(self.thread and self.thread.is_alive())

    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        self.started = time.time()
        self.thread = threading.Thread(target=self._run, daemon=True, name="demo-traffic")
        self.thread.start()
        self.status_callback(self.status())

    def stop(self) -> None:
        self._stop.set()
        if self.thread and self.thread is not threading.current_thread():
            self.thread.join(timeout=2)
        self.status_callback(self.status())

    def _run(self) -> None:
        choices = list(FLOWS)
        weights = [flow.weight for flow in choices]
        while not self._stop.wait(self.random.uniform(0.18, 0.55)):
            flow = self.random.choices(choices, weights=weights, k=1)[0]
            self._emit_burst(flow)

    def _emit_burst(self, flow: DemoFlow) -> None:
        client_port = 49_000 + list(FLOWS).index(flow) * 137
        up_size = self.random.randint(75, 1_350)
        down_size = self.random.randint(180, 8_200)
        first = self._packet(flow, True, client_port, up_size)
        is_new = first.make_session_id() not in self.known
        if is_new:
            first.handshake_types = ["1"]
            first.info = "Client Hello"
        session = self.engine.ingest(first)
        if is_new:
            self.known.add(session.id)
            hello = self._packet(flow, False, client_port, 1_420, server_hello=True)
            session = self.engine.ingest(hello)
            self._decorate(session.id, flow)
        else:
            self.engine.ingest(self._packet(flow, False, client_port, down_size))

    def _packet(
        self,
        flow: DemoFlow,
        uplink: bool,
        client_port: int,
        size: int,
        server_hello: bool = False,
    ) -> Packet:
        self.number += 1
        src_ip, src_port = (self.local_ip, client_port) if uplink else (flow.server_ip, flow.port)
        dst_ip, dst_port = (flow.server_ip, flow.port) if uplink else (self.local_ip, client_port)
        handshake = ["2"] if server_hello else []
        info = "Client Hello" if handshake == ["1"] else "Server Hello" if server_hello else "Application Data"
        return Packet(
            number=self.number,
            timestamp=time.time(),
            size=size,
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            transport=flow.transport,
            protocol=flow.protocol,
            info=info,
            handshake_types=handshake,
            tls_version=flow.tls_version,
            sni=flow.sni if uplink else "",
            alpn=list(flow.alpn),
            cipher=flow.cipher if server_hello else "",
            cipher_name=flow.cipher_name if server_hello else "",
            quic_version="QUIC v1" if flow.protocol == "QUIC" else "",
        )

    def _decorate(self, session_id: str, flow: DemoFlow) -> None:
        now = dt.datetime.now(dt.timezone.utc)
        not_after = now + dt.timedelta(days=210)
        self_signed = flow.risk == "self_signed"
        if flow.risk == "expired":
            not_after = now - dt.timedelta(days=43)
        cert = CertificateInfo(
            subject=f"CN={flow.sni}, O=TLS Scope Demo",
            issuer=f"CN={'Office Lab Root' if self_signed else 'Demo Trust CA'}, O=TLS Scope Demo",
            common_name=flow.sni,
            sans=[flow.sni],
            not_before=(now - dt.timedelta(days=90)).isoformat(),
            not_after=not_after.isoformat(),
            serial=f"74:26:50:{list(FLOWS).index(flow):02x}",
            signature_algorithm="sha256WithRSAEncryption",
            public_key_algorithm="RSA",
            public_key_bits=2048,
            sha256_fingerprint=("74:" * 31 + f"{list(FLOWS).index(flow):02X}"),
            self_signed=self_signed,
        )
        risks: list[Risk] = []
        if flow.risk == "self_signed":
            risks.append(Risk("cert_self_signed", "high", "Самоподписанный сертификат", cert.subject))
        if flow.risk == "expired":
            risks.append(Risk("cert_expired", "critical", "Сертификат просрочен", cert.not_after))
        self.engine.decorate_session(session_id, cert, risks)

    def status(self) -> dict:
        return {
            "mode": "demo",
            "running": self.running,
            "available": True,
            "interface": "Synthetic laptop traffic",
            "local_address": self.local_ip,
            "capture_file": "",
            "packet_count": self.number,
            "error": "",
            "started_at": self.started,
        }
