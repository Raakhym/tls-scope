from __future__ import annotations

import csv
import io
import re
from typing import Mapping

from .models import Packet


TSHARK_FIELDS: tuple[str, ...] = (
    "frame.number",
    "frame.time_epoch",
    "frame.len",
    "ip.src",
    "ipv6.src",
    "tcp.srcport",
    "udp.srcport",
    "ip.dst",
    "ipv6.dst",
    "tcp.dstport",
    "udp.dstport",
    "_ws.col.Protocol",
    "_ws.col.Info",
    "tcp.flags.str",
    "tcp.stream",
    "udp.stream",
    "tls.handshake.type",
    "tls.handshake.version",
    "tls.record.version",
    "tls.handshake.extensions.supported_version",
    "tls.handshake.extensions_server_name",
    "tls.handshake.extensions_alpn_str",
    "tls.handshake.ciphersuite",
    "tls.handshake.certificate",
    "quic.version",
    "quic.long.packet_type",
    "quic.dcid",
    "quic.scid",
)

PSEUDO_FIELDS = {"_ws.col.Protocol", "_ws.col.Info"}

TLS_VERSIONS = {
    "0x0002": "SSL 2.0",
    "0x0300": "SSL 3.0",
    "0x0301": "TLS 1.0",
    "0x0302": "TLS 1.1",
    "0x0303": "TLS 1.2",
    "0x0304": "TLS 1.3",
}

QUIC_VERSIONS = {
    "0x00000001": "QUIC v1",
    "0x6b3343cf": "QUIC v2",
    "0x00000000": "Version negotiation",
}

CIPHER_NAMES = {
    "0x0000": "TLS_NULL_WITH_NULL_NULL",
    "0x0004": "TLS_RSA_WITH_RC4_128_MD5",
    "0x0005": "TLS_RSA_WITH_RC4_128_SHA",
    "0x000a": "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    "0x002f": "TLS_RSA_WITH_AES_128_CBC_SHA",
    "0x0035": "TLS_RSA_WITH_AES_256_CBC_SHA",
    "0x009c": "TLS_RSA_WITH_AES_128_GCM_SHA256",
    "0x009d": "TLS_RSA_WITH_AES_256_GCM_SHA384",
    "0xc02f": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "0xc030": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "0x1301": "TLS_AES_128_GCM_SHA256",
    "0x1302": "TLS_AES_256_GCM_SHA384",
    "0x1303": "TLS_CHACHA20_POLY1305_SHA256",
}


def split_values(value: str) -> list[str]:
    return [item.strip() for item in value.split("|") if item.strip()]


def _first(*values: str) -> str:
    return next((value for value in values if value), "")


def _integer(value: str, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def normalize_hex(value: str, width: int = 4) -> str:
    raw = value.strip().lower()
    try:
        return f"0x{int(raw, 0):0{width}x}"
    except ValueError:
        return raw


def select_tls_version(row: Mapping[str, str], handshake_types: list[str]) -> str:
    supported = split_values(row.get("tls.handshake.extensions.supported_version", ""))
    handshake = split_values(row.get("tls.handshake.version", ""))
    record = split_values(row.get("tls.record.version", ""))

    # A ServerHello carries the negotiated supported_version. A ClientHello can
    # carry an offered list, where the highest version is the most useful hint.
    candidates = supported if supported else handshake if handshake else record
    normalized = [normalize_hex(value) for value in candidates]
    if "2" in handshake_types and normalized:
        chosen = normalized[-1]
    elif normalized:
        chosen = max(normalized, key=lambda item: list(TLS_VERSIONS).index(item) if item in TLS_VERSIONS else -1)
    else:
        return ""
    return TLS_VERSIONS.get(chosen, chosen)


def protocol_name(column: str, transport: str, has_tls: bool, has_quic: bool) -> str:
    upper = column.upper()
    if has_quic or "QUIC" in upper:
        return "QUIC"
    if has_tls or any(token in upper for token in ("TLS", "SSL")):
        return "TLS"
    return upper or transport


class TsharkRowParser:
    def __init__(self, fields: list[str] | tuple[str, ...] = TSHARK_FIELDS) -> None:
        self.fields = list(fields)

    def parse_header(self, line: str) -> None:
        parsed = self._csv_row(line)
        if parsed and parsed[0] == "frame.number":
            self.fields = parsed

    @staticmethod
    def _csv_row(line: str) -> list[str]:
        return next(csv.reader(io.StringIO(line), delimiter="\t", quotechar='"'))

    def parse_line(self, line: str) -> Packet | None:
        if not line.strip():
            return None
        values = self._csv_row(line.rstrip("\r\n"))
        if values and values[0] == "frame.number":
            self.fields = values
            return None
        if len(values) < len(self.fields):
            values.extend([""] * (len(self.fields) - len(values)))
        row = dict(zip(self.fields, values, strict=False))

        src_ip = _first(row.get("ip.src", ""), row.get("ipv6.src", ""))
        dst_ip = _first(row.get("ip.dst", ""), row.get("ipv6.dst", ""))
        tcp_src = row.get("tcp.srcport", "")
        tcp_dst = row.get("tcp.dstport", "")
        udp_src = row.get("udp.srcport", "")
        udp_dst = row.get("udp.dstport", "")
        transport = "TCP" if tcp_src or tcp_dst else "UDP" if udp_src or udp_dst else "IP"
        src_port = _integer(_first(tcp_src, udp_src))
        dst_port = _integer(_first(tcp_dst, udp_dst))
        if not src_ip or not dst_ip or not src_port or not dst_port:
            return None

        handshake_types = split_values(row.get("tls.handshake.type", ""))
        sni_values = split_values(row.get("tls.handshake.extensions_server_name", ""))
        alpn = list(dict.fromkeys(split_values(row.get("tls.handshake.extensions_alpn_str", ""))))
        cipher_values = split_values(row.get("tls.handshake.ciphersuite", ""))
        cipher = normalize_hex(cipher_values[-1]) if cipher_values else ""
        has_tls = bool(handshake_types or row.get("tls.record.version") or row.get("tls.handshake.version"))
        has_quic = bool(row.get("quic.version") or row.get("quic.dcid") or row.get("quic.scid"))
        column_protocol = row.get("_ws.col.Protocol", "")
        qraw = split_values(row.get("quic.version", ""))
        qversion = normalize_hex(qraw[0], width=8) if qraw else ""

        certs = split_values(row.get("tls.handshake.certificate", ""))
        leaf_cert = ""
        for value in certs:
            cleaned = re.sub(r"[^0-9a-fA-F]", "", value)
            if len(cleaned) > 128:
                leaf_cert = cleaned
                break

        return Packet(
            number=_integer(row.get("frame.number", "")),
            timestamp=float(row.get("frame.time_epoch", "0") or 0),
            size=_integer(row.get("frame.len", "")),
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            transport=transport,
            protocol=protocol_name(column_protocol, transport, has_tls, has_quic),
            info=row.get("_ws.col.Info", ""),
            tcp_flags=row.get("tcp.flags.str", ""),
            stream=_first(row.get("tcp.stream", ""), row.get("udp.stream", "")),
            handshake_types=handshake_types,
            tls_version=select_tls_version(row, handshake_types),
            sni=sni_values[0] if sni_values else "",
            alpn=alpn,
            cipher=cipher,
            cipher_name=CIPHER_NAMES.get(cipher, "") if cipher else "",
            certificate_hex=leaf_cert,
            quic_version=QUIC_VERSIONS.get(qversion, qversion) if qversion else "",
        )
