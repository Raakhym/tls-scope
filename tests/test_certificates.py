import datetime as dt
import unittest

from tls_analyzer.certificates import analyze_certificate, hostname_matches, parse_certificate


def tlv(tag: int, value: bytes) -> bytes:
    if len(value) < 128:
        length = bytes([len(value)])
    else:
        raw = len(value).to_bytes((len(value).bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + length + value


def oid(value: bytes) -> bytes:
    return tlv(0x06, value)


def algorithm(value: bytes) -> bytes:
    return tlv(0x30, oid(value) + tlv(0x05, b""))


def name(common_name: str) -> bytes:
    attribute = tlv(0x30, oid(b"\x55\x04\x03") + tlv(0x0C, common_name.encode()))
    return tlv(0x30, tlv(0x31, attribute))


def sample_certificate() -> bytes:
    sha256_rsa = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"
    rsa = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01"
    rsa_key = tlv(0x30, tlv(0x02, b"\x00" + b"\x91" * 256) + tlv(0x02, b"\x01\x00\x01"))
    spki = tlv(0x30, algorithm(rsa) + tlv(0x03, b"\x00" + rsa_key))
    validity = tlv(0x30, tlv(0x17, b"250101000000Z") + tlv(0x17, b"270101000000Z"))
    san_value = tlv(0x30, tlv(0x82, b"example.com") + tlv(0x82, b"*.example.net"))
    extension = tlv(0x30, oid(b"\x55\x1d\x11") + tlv(0x04, san_value))
    extensions = tlv(0xA3, tlv(0x30, extension))
    subject = name("example.com")
    tbs = tlv(0x30,
        tlv(0xA0, tlv(0x02, b"\x02")) + tlv(0x02, b"\x01") + algorithm(sha256_rsa)
        + subject + validity + subject + spki + extensions
    )
    return tlv(0x30, tbs + algorithm(sha256_rsa) + tlv(0x03, b"\x00" + b"\x42" * 32))


class CertificateTests(unittest.TestCase):
    def test_parse_x509_metadata(self) -> None:
        cert = parse_certificate(sample_certificate())
        self.assertEqual(cert.common_name, "example.com")
        self.assertEqual(cert.sans, ["example.com", "*.example.net"])
        self.assertEqual(cert.public_key_algorithm, "RSA")
        self.assertEqual(cert.public_key_bits, 2048)
        self.assertTrue(cert.self_signed)
        self.assertEqual(len(cert.sha256_fingerprint.split(":")), 32)

    def test_hostname_matching_is_single_label_wildcard(self) -> None:
        self.assertTrue(hostname_matches("*.example.com", "api.example.com"))
        self.assertFalse(hostname_matches("*.example.com", "deep.api.example.com"))

    def test_expired_and_self_signed_risks(self) -> None:
        cert = parse_certificate(sample_certificate())
        risks = analyze_certificate(cert, "example.com", dt.datetime(2028, 1, 1, tzinfo=dt.timezone.utc))
        codes = {risk.code for risk in risks}
        self.assertIn("cert_expired", codes)
        self.assertIn("cert_self_signed", codes)


if __name__ == "__main__":
    unittest.main()
