from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
from dataclasses import dataclass
from typing import Iterator

from .models import CertificateInfo, Risk


OID_NAMES = {
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.10045.2.1": "EC",
    "1.3.101.112": "Ed25519",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
}


class DerError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class TLV:
    tag: int
    value: bytes


def read_tlv(data: bytes, offset: int = 0) -> tuple[TLV, int]:
    if offset + 2 > len(data):
        raise DerError("truncated DER element")
    tag = data[offset]
    first_len = data[offset + 1]
    cursor = offset + 2
    if first_len & 0x80:
        count = first_len & 0x7F
        if count == 0 or count > 4 or cursor + count > len(data):
            raise DerError("invalid DER length")
        length = int.from_bytes(data[cursor : cursor + count], "big")
        cursor += count
    else:
        length = first_len
    end = cursor + length
    if end > len(data):
        raise DerError("DER value exceeds input")
    return TLV(tag, data[cursor:end]), end


def children(element: TLV) -> Iterator[TLV]:
    cursor = 0
    while cursor < len(element.value):
        child, cursor = read_tlv(element.value, cursor)
        yield child
    if cursor != len(element.value):
        raise DerError("invalid DER container")


def decode_oid(value: bytes) -> str:
    if not value:
        return ""
    first = value[0]
    parts = [min(first // 40, 2), first - 40 * min(first // 40, 2)]
    current = 0
    for byte in value[1:]:
        current = (current << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(current)
            current = 0
    return ".".join(str(part) for part in parts)


def decode_text(element: TLV) -> str:
    encodings = {
        0x0C: "utf-8",  # UTF8String
        0x13: "ascii",  # PrintableString
        0x16: "ascii",  # IA5String
        0x14: "latin-1",  # TeletexString
        0x1E: "utf-16-be",  # BMPString
    }
    encoding = encodings.get(element.tag, "utf-8")
    return element.value.decode(encoding, errors="replace")


def parse_name(element: TLV) -> tuple[str, dict[str, list[str]]]:
    attrs: dict[str, list[str]] = {}
    rendered: list[str] = []
    for rdn_set in children(element):
        for attribute in children(rdn_set):
            pair = list(children(attribute))
            if len(pair) < 2 or pair[0].tag != 0x06:
                continue
            oid = decode_oid(pair[0].value)
            key = OID_NAMES.get(oid, oid)
            value = decode_text(pair[1])
            attrs.setdefault(key, []).append(value)
            rendered.append(f"{key}={value}")
    return ", ".join(rendered), attrs


def parse_time(element: TLV) -> dt.datetime:
    raw = element.value.decode("ascii")
    if element.tag == 0x17:  # UTCTime
        parsed = dt.datetime.strptime(raw, "%y%m%d%H%M%SZ")
    elif element.tag == 0x18:  # GeneralizedTime
        parsed = dt.datetime.strptime(raw, "%Y%m%d%H%M%SZ")
    else:
        raise DerError("unsupported certificate time")
    return parsed.replace(tzinfo=dt.timezone.utc)


def algorithm_oid(element: TLV) -> str:
    parts = list(children(element))
    return decode_oid(parts[0].value) if parts and parts[0].tag == 0x06 else ""


def parse_public_key(element: TLV) -> tuple[str, int | None]:
    parts = list(children(element))
    if len(parts) < 2:
        return "", None
    oid = algorithm_oid(parts[0])
    name = OID_NAMES.get(oid, oid)
    bit_string = parts[1].value
    if not bit_string:
        return name, None
    key_data = bit_string[1:]  # first byte is the count of unused bits
    if name == "RSA":
        try:
            rsa_seq, _ = read_tlv(key_data)
            rsa_parts = list(children(rsa_seq))
            modulus = rsa_parts[0].value.lstrip(b"\x00")
            return name, len(modulus) * 8
        except (DerError, IndexError):
            return name, None
    if name == "EC" and key_data[:1] == b"\x04":
        return name, ((len(key_data) - 1) // 2) * 8
    if name == "Ed25519":
        return name, 256
    return name, len(key_data) * 8


def parse_sans(extension_wrapper: TLV) -> list[str]:
    sans: list[str] = []
    try:
        inner, _ = read_tlv(extension_wrapper.value)
        for name in children(inner):
            if name.tag == 0x82:  # [2] dNSName
                sans.append(name.value.decode("ascii", errors="replace"))
            elif name.tag == 0x87:  # [7] iPAddress
                sans.append(str(ipaddress.ip_address(name.value)))
    except (DerError, ValueError):
        pass
    return sans


def parse_extensions(element: TLV) -> list[str]:
    sans: list[str] = []
    try:
        sequence, _ = read_tlv(element.value)
        for extension in children(sequence):
            parts = list(children(extension))
            if len(parts) < 2 or parts[0].tag != 0x06:
                continue
            oid = decode_oid(parts[0].value)
            value = parts[-1]
            if oid == "2.5.29.17" and value.tag == 0x04:
                sans.extend(parse_sans(value))
    except DerError:
        pass
    return sans


def parse_certificate(der: bytes) -> CertificateInfo:
    root, consumed = read_tlv(der)
    if root.tag != 0x30 or consumed != len(der):
        raise DerError("not an X.509 DER certificate")
    certificate_parts = list(children(root))
    if len(certificate_parts) < 3:
        raise DerError("incomplete X.509 certificate")
    tbs = list(children(certificate_parts[0]))
    index = 1 if tbs and tbs[0].tag == 0xA0 else 0
    if len(tbs) < index + 7:
        raise DerError("incomplete TBSCertificate")

    serial_element = tbs[index]
    issuer_element = tbs[index + 2]
    validity_element = tbs[index + 3]
    subject_element = tbs[index + 4]
    spki_element = tbs[index + 5]
    issuer, _ = parse_name(issuer_element)
    subject, subject_attrs = parse_name(subject_element)
    validity = list(children(validity_element))
    not_before = parse_time(validity[0])
    not_after = parse_time(validity[1])
    public_algorithm, public_bits = parse_public_key(spki_element)
    signature_oid = algorithm_oid(certificate_parts[1])

    sans: list[str] = []
    for item in tbs[index + 6 :]:
        if item.tag == 0xA3:
            sans = parse_extensions(item)
            break

    return CertificateInfo(
        subject=subject,
        issuer=issuer,
        common_name=(subject_attrs.get("CN") or [""])[0],
        sans=list(dict.fromkeys(sans)),
        not_before=not_before.isoformat(),
        not_after=not_after.isoformat(),
        serial=serial_element.value.hex(":"),
        signature_algorithm=OID_NAMES.get(signature_oid, signature_oid),
        public_key_algorithm=public_algorithm,
        public_key_bits=public_bits,
        sha256_fingerprint=":".join(f"{byte:02X}" for byte in hashlib.sha256(der).digest()),
        self_signed=bool(subject and subject == issuer),
    )


def hostname_matches(pattern: str, hostname: str) -> bool:
    pattern = pattern.lower().rstrip(".")
    hostname = hostname.lower().rstrip(".")
    if pattern == hostname:
        return True
    if pattern.startswith("*."):
        suffix = pattern[1:]
        return hostname.endswith(suffix) and hostname.count(".") == pattern.count(".")
    return False


def analyze_certificate(cert: CertificateInfo, sni: str, now: dt.datetime | None = None) -> list[Risk]:
    now = now or dt.datetime.now(dt.timezone.utc)
    risks: list[Risk] = []
    try:
        not_before = dt.datetime.fromisoformat(cert.not_before)
        not_after = dt.datetime.fromisoformat(cert.not_after)
        if now < not_before:
            risks.append(Risk("cert_not_yet_valid", "high", "Сертификат ещё не действует", cert.not_before))
        if now > not_after:
            risks.append(Risk("cert_expired", "critical", "Сертификат просрочен", cert.not_after))
        elif not_after - now <= dt.timedelta(days=30):
            days = max(0, (not_after - now).days)
            risks.append(Risk("cert_expires_soon", "medium", "Срок сертификата истекает", f"Осталось {days} дн."))
    except ValueError:
        risks.append(Risk("cert_time_invalid", "medium", "Некорректный срок сертификата", "Не удалось разобрать validity"))

    if cert.self_signed:
        risks.append(Risk("cert_self_signed", "high", "Самоподписанный сертификат", cert.subject))
    signature = cert.signature_algorithm.lower()
    if "md5" in signature or "sha1" in signature:
        risks.append(Risk("weak_signature", "high", "Слабая подпись сертификата", cert.signature_algorithm))
    if cert.public_key_algorithm == "RSA" and cert.public_key_bits and cert.public_key_bits < 2048:
        risks.append(Risk("weak_rsa_key", "high", "Короткий RSA-ключ", f"{cert.public_key_bits} бит"))
    if cert.public_key_algorithm == "EC" and cert.public_key_bits and cert.public_key_bits < 256:
        risks.append(Risk("weak_ec_key", "high", "Короткий EC-ключ", f"{cert.public_key_bits} бит"))
    if sni:
        names = cert.sans or ([cert.common_name] if cert.common_name else [])
        if names and not any(hostname_matches(name, sni) for name in names):
            risks.append(Risk("hostname_mismatch", "critical", "Имя узла не совпадает", f"SNI {sni}; сертификат: {', '.join(names[:4])}"))
    return risks


def parse_and_analyze_certificate(certificate_hex: str, sni: str) -> tuple[CertificateInfo | None, list[Risk], str]:
    try:
        der = bytes.fromhex(certificate_hex)
        cert = parse_certificate(der)
        return cert, analyze_certificate(cert, sni), "parsed"
    except (ValueError, DerError) as exc:
        return None, [Risk("cert_parse_failed", "medium", "Сертификат не разобран", str(exc))], "malformed"
