import unittest

from tls_analyzer.parser import CIPHER_NAMES, TsharkRowParser


class TsharkParserTests(unittest.TestCase):
    def test_client_hello_metadata(self) -> None:
        fields = [
            "frame.number", "frame.time_epoch", "frame.len", "ip.src", "tcp.srcport",
            "ip.dst", "tcp.dstport", "_ws.col.Protocol", "_ws.col.Info",
            "tls.handshake.type", "tls.handshake.extensions.supported_version",
            "tls.handshake.extensions_server_name", "tls.handshake.extensions_alpn_str",
        ]
        line = "\t".join([
            "42", "1720000000.125", "517", "192.168.1.42", "51234", "1.1.1.1", "443",
            "TLSv1.3", "Client Hello", "1", "0x0304|0x0303", "example.com", "h2|http/1.1",
        ])
        packet = TsharkRowParser(fields).parse_line(line)
        self.assertIsNotNone(packet)
        assert packet is not None
        self.assertEqual(packet.protocol, "TLS")
        self.assertEqual(packet.tls_version, "TLS 1.3")
        self.assertEqual(packet.sni, "example.com")
        self.assertEqual(packet.alpn, ["h2", "http/1.1"])
        self.assertEqual(packet.transport, "TCP")

    def test_server_hello_selected_cipher(self) -> None:
        fields = [
            "frame.number", "frame.time_epoch", "frame.len", "ip.src", "tcp.srcport",
            "ip.dst", "tcp.dstport", "_ws.col.Protocol", "tls.handshake.type",
            "tls.handshake.extensions.supported_version", "tls.handshake.ciphersuite",
        ]
        line = "\t".join(["43", "1720000000.2", "1514", "1.1.1.1", "443", "192.168.1.42", "51234", "TLSv1.3", "2", "0x0304", "0x1301"])
        packet = TsharkRowParser(fields).parse_line(line)
        assert packet is not None
        self.assertEqual(packet.cipher_name, CIPHER_NAMES["0x1301"])

    def test_non_transport_row_is_ignored(self) -> None:
        fields = ["frame.number", "frame.time_epoch", "ip.src", "ip.dst"]
        self.assertIsNone(TsharkRowParser(fields).parse_line("1\t1.0\t10.0.0.1\t10.0.0.2"))


if __name__ == "__main__":
    unittest.main()
