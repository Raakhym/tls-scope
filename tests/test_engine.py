import tempfile
import unittest
from pathlib import Path

from tls_analyzer.engine import TrafficEngine
from tls_analyzer.models import Packet


def packet(number: int, up: bool, version: str = "TLS 1.3", cipher_name: str = "") -> Packet:
    local = ("192.168.1.42", 51234)
    remote = ("1.1.1.1", 443)
    source, destination = (local, remote) if up else (remote, local)
    return Packet(
        number=number,
        timestamp=1_720_000_000 + number / 10,
        size=500 if up else 1500,
        src_ip=source[0], src_port=source[1], dst_ip=destination[0], dst_port=destination[1],
        transport="TCP", protocol="TLS", info="Client Hello" if up else "Server Hello",
        handshake_types=["1"] if up else ["2"], tls_version=version,
        sni="example.com" if up else "", alpn=["h2"], cipher="0x1301" if not up else "",
        cipher_name=cipher_name,
    )


class TrafficEngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.engine = TrafficEngine({"192.168.1.42"}, Path(self.temp.name) / "sessions.jsonl")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_reverse_packets_are_glued_into_one_session(self) -> None:
        first = self.engine.ingest(packet(1, True))
        second = self.engine.ingest(packet(2, False, cipher_name="TLS_AES_128_GCM_SHA256"))
        self.assertEqual(first.id, second.id)
        self.assertEqual(len(self.engine.sessions), 1)
        self.assertEqual(second.packets_up, 1)
        self.assertEqual(second.packets_down, 1)
        self.assertEqual(second.bytes_up, 500)
        self.assertEqual(second.bytes_down, 1500)
        self.assertEqual(second.client_ip, "192.168.1.42")
        self.assertEqual(second.sni, "example.com")

    def test_legacy_tls_and_weak_cipher_are_risky(self) -> None:
        self.engine.ingest(packet(1, True, version="TLS 1.0"))
        session = self.engine.ingest(packet(2, False, version="TLS 1.0", cipher_name="TLS_RSA_WITH_3DES_EDE_CBC_SHA"))
        codes = {risk.code for risk in session.risks}
        self.assertIn("legacy_tls", codes)
        self.assertIn("weak_cipher", codes)
        self.assertEqual(session.risk_level, "critical")

    def test_csv_contains_five_tuple_columns(self) -> None:
        self.engine.ingest(packet(1, True))
        exported = self.engine.export_csv()
        self.assertIn("client_ip", exported)
        self.assertIn("server_ip", exported)
        self.assertIn("example.com", exported)


if __name__ == "__main__":
    unittest.main()
