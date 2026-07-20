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

## Быстрый запуск demo

Нужен Python 3.10+.

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\start-demo.ps1
```

Откроется `http://127.0.0.1:8765`. Demo генерирует TLS 1.0/1.2/1.3 и QUIC-потоки, включая expired, self-signed и weak-cipher сценарии.

Альтернативно:

```powershell
python -m tls_analyzer --demo
```

## Live capture на Windows

1. Установить Wireshark и отметить Npcap в установщике.
2. Запустить PowerShell от имени администратора, если Npcap не настроен для non-admin capture.
3. Выполнить `.\start-live.ps1`.
4. В UI выбрать `Live interface`, сетевой адаптер и нажать «Начать захват».

TShark ищется в `PATH` и в стандартном каталоге `C:\Program Files\Wireshark\tshark.exe`.

## CLI

```text
python -m tls_analyzer [--host 127.0.0.1] [--port 8765]
                       [--runtime-dir runtime] [--tshark PATH]
                       [--demo] [--no-browser]
```

## Проверка

```powershell
python -m unittest discover -s tests -v
node --check tls_analyzer\static\app.js
```

## Данные на диске

- `runtime/logs/sessions.jsonl` — append-only аудит событий сессий;
- `runtime/captures/*.pcapng` — live capture, пригодный для Wireshark;
- экспорт CSV/JSON доступен из интерфейса.

`runtime/` исключён из Git, поскольку сетевые адреса, SNI и пакеты могут быть чувствительными.

## Ограничения, которые важно объяснить на собеседовании

- В TLS 1.3 сертификат сервера зашифрован после ServerHello; для его пассивного анализа нужен key log клиентского процесса.
- ECH может скрыть реальный SNI.
- QUIC допускает migration: один логический connection может сменить 5-tuple. Текущая версия коррелирует по 5-tuple; production-версия должна дополнительно учитывать QUIC Connection ID.
- Это анализатор метаданных, а не MITM: он не подменяет сертификаты и не расшифровывает payload без переданных session keys.
- Базовая X.509-проверка не заменяет полноценный path validation, OCSP/CRL и trust store ОС.

Полное руководство: [outputs/GUIDE_RU.md](outputs/GUIDE_RU.md).

## Архитектура

```mermaid
flowchart LR
    NIC["Сетевой интерфейс"] --> NPCAP["Npcap / libpcap"]
    NPCAP --> TSHARK["TShark dissectors"]
    TSHARK --> PARSER["Field parser"]
    PARSER --> CORR["5-tuple correlator"]
    CORR --> RISK["TLS + X.509 risk engine"]
    CORR --> AUDIT["JSONL / CSV / PCAPNG"]
    RISK --> SSE["SSE event stream"]
    SSE --> UI["Flow map · Sessions · Trace"]
```

## Официальная база реализации

- [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html)
- [Wireshark TLS display fields](https://www.wireshark.org/docs/dfref/t/tls.html)
- [Wireshark QUIC display fields](https://www.wireshark.org/docs/dfref/q/quic.html)
