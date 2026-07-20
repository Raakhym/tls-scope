import tempfile
import unittest
from pathlib import Path

from tls_analyzer.capture import TsharkCapture
from tls_analyzer.engine import TrafficEngine
from tls_analyzer.parser import TSHARK_FIELDS


class CaptureCommandTests(unittest.TestCase):
    def test_command_has_live_fields_filters_pcap_and_keylog(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            engine = TrafficEngine({"10.0.0.2"}, root / "audit.jsonl")
            capture = TsharkCapture(engine, root)
            capture.tshark_path = "tshark"
            capture.supported_fields = lambda: set(TSHARK_FIELDS)  # type: ignore[method-assign]
            command, fields, output = capture.build_command("3", "tcp", "tls or quic", "keys.log")
            self.assertIn("-i", command)
            self.assertIn("3", command)
            self.assertIn("-w", command)
            self.assertIn("-P", command)
            self.assertIn("tls.keylog_file:keys.log", command)
            self.assertIn("tls.handshake.extensions_server_name", fields)
            self.assertEqual(output.suffix, ".pcapng")


if __name__ == "__main__":
    unittest.main()
