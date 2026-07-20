# TLS Scope — TLS Traffic Analyzer

[![CI](https://github.com/Raakhym/tls-scope/actions/workflows/ci.yml/badge.svg)](https://github.com/Raakhym/tls-scope/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)
[![License: MIT](https://img.shields.io/badge/License-MIT-43d7a1.svg)](LICENSE)

Локальная утилита для захвата и анализа TLS/SSL/QUIC-трафика в реальном времени. Приложение показывает ноутбук как источник трафика, разделяет uplink/downlink, склеивает пакеты в двунаправленные сессии по нормализованному 5-tuple и подсвечивает небезопасные соединения.

## Что реализовано

- live capture выбранного интерфейса через TShark + Npcap;
- TLS ClientHello/ServerHello: версия, SNI, ALPN, cipher suite;
- QUIC Initial: QUIC version и вложенные TLS-метаданные;
- направление трафика относительно локального endpoint;
- корреляция прямого и обратного потока в одну сессию;
- X.509: subject, issuer, SAN, validity, signature, key type/size, fingerprint;
- правила риска: legacy TLS, слабый cipher, expired/not-yet-valid, hostname mismatch, self-signed, SHA-1/MD5, слабый ключ;
- live-карта, список сессий, packet trace, фильтры и инспектор сессии;
- JSONL audit log, CSV/JSON export и PCAPNG для Wireshark;
- детерминированный demo-режим без внешних зависимостей;
- backend только на Python Standard Library.
