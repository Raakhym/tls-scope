import tempfile
import unittest
from pathlib import Path

from tls_analyzer.capture import TsharkCapture
from tls_analyzer.engine import TrafficEngine
from tls_analyzer.parser import TSHARK_FIELDS


class CaptureCommandTests(unittest.TestCase):
    def test_live_analysis_and_pcap_archive_use_separate_commands(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            engine = TrafficEngine({"10.0.0.2"}, root / "audit.jsonl")
            capture = TsharkCapture(engine, root)
            capture.tshark_path = "tshark"
            capture.supported_fields = lambda: set(TSHARK_FIELDS)  # type: ignore[method-assign]
            command, fields, output = capture.build_command("3", "tcp", "tls or quic", "keys.log")
            archive_command = capture.build_archive_command("3", "tcp", output)

            self.assertIn("-i", command)
            self.assertIn("3", command)
            self.assertIn("-Y", command)
            self.assertNotIn("-w", command)
            self.assertIn("tls.keylog_file:keys.log", command)
            self.assertIn("tls.handshake.extensions_server_name", fields)

            self.assertIn("-w", archive_command)
            self.assertIn(str(output), archive_command)
            self.assertIn("-f", archive_command)
            self.assertNotIn("-Y", archive_command)
            self.assertEqual(output.suffix, ".pcapng")

    def test_detailed_tshark_error_reaches_status_callback(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            statuses: list[dict] = []
            engine = TrafficEngine({"10.0.0.2"}, root / "audit.jsonl")
            capture = TsharkCapture(engine, root, status_callback=statuses.append)

            capture._set_error("tshark завершился с кодом 1")
            capture._set_error("tshark: неверный интерфейс", overwrite=True)

            self.assertEqual(capture.last_error, "tshark: неверный интерфейс")
            self.assertEqual(statuses[-1]["error"], "tshark: неверный интерфейс")


if __name__ == "__main__":
    unittest.main()
