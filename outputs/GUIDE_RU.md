# TLS Scope: полный гайд по приложению

Версия: 1.0
Назначение: тестовое задание «TLS Traffic Analyzer» для профиля DPI / network security.

---

## 1. Что это за приложение

TLS Scope — локальный пассивный анализатор защищённого сетевого трафика. Он получает пакеты с выбранного интерфейса, извлекает открытые метаданные TLS/SSL/QUIC, определяет направление относительно ноутбука, объединяет два направления в одну сессию и применяет правила информационной безопасности.

Приложение не является MITM-прокси и не подменяет сертификаты. Payload остаётся зашифрованным, если пользователь явно не передал session keys через `SSLKEYLOGFILE`.

В терминах задания реализовано:

| Требование | Реализация |
|---|---|
| Захват указанного интерфейса | TShark через Npcap/libpcap, интерфейс выбирается в UI |
| 5-tuple | client IP, client port, server IP, server port, TCP/UDP |
| Версия протокола | SSL 2/3, TLS 1.0–1.3, QUIC v1/v2 при наличии поля |
| SNI | `tls.handshake.extensions_server_name` |
| ALPN | `tls.handshake.extensions_alpn_str` |
| Сертификат сервера | Разбор DER X.509 из Certificate handshake при его видимости |
| Небезопасные соединения | Severity + отдельные findings в таблице и инспекторе |
| Uplink / downlink | Вычисляются относительно локальных IP ноутбука |
| «Склейка» направлений | Канонический direction-independent 5-tuple |
| Trace как в Wireshark | Пакетная таблица: номер, время, направление, endpoints, протокол, размер, info |
| Логи | Append-only JSONL, CSV/JSON export, PCAPNG |

## 2. Архитектура и поток данных

```mermaid
flowchart LR
    A["NIC ноутбука"] --> B["Npcap / libpcap"]
    B --> C["TShark capture + dissectors"]
    C --> D["TSV field parser"]
    D --> E["Canonical 5-tuple"]
    E --> F["Session state machine"]
    F --> G["TLS / QUIC metadata"]
    F --> H["X.509 parser"]
    G --> I["Risk engine"]
    H --> I
    I --> J["SSE live events"]
    I --> K["JSONL / CSV"]
    C --> L["PCAPNG"]
    J --> M["Flow map / Sessions / Trace"]
```

### 2.1 Capture layer

Live capture использует два согласованных процесса TShark:

1. анализатор использует `-i`, BPF-фильтр `-f`, display filter `-Y`, `-T fields` и `-l` для передачи разобранных полей с минимальной задержкой;
2. архиватор использует тот же интерфейс и BPF-фильтр, но пишет оригинальные кадры через `-w ...pcapng`.

Разделение необходимо, поскольку TShark не разрешает одновременно применять live display filter `-Y` и сохранять исходные пакеты через `-w`. Опциональный `-o tls.keylog_file:...` передаётся процессу-анализатору.

Перед запуском приложение читает `tshark -G fields` и не добавляет неподдерживаемые конкретной версией Wireshark поля. Это уменьшает зависимость от версии dissector API.

### 2.2 Корреляция сессий

Для каждого пакета строится ключ:

```text
transport | min(ip:port A, ip:port B) | max(ip:port A, ip:port B)
```

Поэтому пакеты `client → server` и `server → client` дают один и тот же session ID. Роли client/server выбираются так:

1. локальный адрес считается client для исходящего соединения;
2. если локальный адрес — destination, это downlink;
3. при отсутствии достоверного локального адреса используется эвристика service/ephemeral port;
4. локальный IP можно явно указать при запуске capture.

Такой механизм подходит для обычного TLS/TCP и большинства QUIC-сессий. Для production DPI корреляцию QUIC следует расширить по Destination/Source Connection ID, поскольку QUIC поддерживает migration между сетями и смену 5-tuple.

### 2.3 Состояние сессии

Пример переходов:

```text
new → client_hello → server_hello → certificate → established
```

Потерянный или начатый посередине capture не ломает сессию: состояние и метаданные обновляются по мере появления доступных полей.

## 3. Установка на Windows

### 3.1 Обязательное

1. Python 3.10 или новее.
2. Для live capture: Wireshark с компонентом Npcap.
3. Права на чтение выбранного сетевого интерфейса.

Установка через `winget`, если он доступен:

```powershell
winget install Python.Python.3.12
winget install WiresharkFoundation.Wireshark
```

В установщике Wireshark:

- оставить TShark;
- установить Npcap;
- для захвата без администратора разрешить соответствующий режим Npcap, если это допустимо политикой компании.

Проверка:

```powershell
python --version
& "C:\Program Files\Wireshark\tshark.exe" --version
& "C:\Program Files\Wireshark\tshark.exe" -D
```

Python-пакеты устанавливать не нужно: backend использует Standard Library.

### 3.2 Первый запуск — demo

Из корня проекта:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\start-demo.ps1
```

Или напрямую:

```powershell
python -m tls_analyzer --demo
```

Откроется `http://127.0.0.1:8765`.

Demo детерминированно создаёт:

- TLS 1.3 + HTTP/2;
- QUIC v1 + HTTP/3;
- TLS 1.0 + 3DES;
- self-signed сертификат;
- просроченный сертификат;
- нормальные TLS 1.2/1.3 соединения.

Demo нужен для презентации, CI и разработки UI. Он явно маркируется в шапке и не выдаётся за реальный перехват.

### 3.3 Live capture

```powershell
.\start-live.ps1
```

Дальше:

1. нажать «Настроить захват»;
2. выбрать `Live interface`;
3. выбрать Wi‑Fi, Ethernet или VPN-адаптер;
4. при необходимости указать локальный IP;
5. проверить capture/display filters;
6. нажать «Начать захват»;
7. открыть в браузере несколько HTTPS-сайтов или выполнить `curl https://example.com`.

Если Npcap требует повышенных прав, закрыть приложение и запустить PowerShell от имени администратора.

## 4. TLS 1.3, QUIC и SSLKEYLOGFILE

В TLS 1.2 и старше Certificate handshake обычно виден пассивному наблюдателю. В TLS 1.3 сертификат идёт после ServerHello в зашифрованной части handshake. QUIC также использует TLS 1.3. Поэтому без ключей пассивно обычно доступны:

- IP/порты и transport;
- ClientHello;
- SNI, если нет ECH;
- ALPN offers;
- supported/selected TLS version;
- QUIC version и Connection ID;
- объём, время и направление трафика.

Сертификат TLS 1.3/QUIC становится доступен dissector после передачи key log от самого клиентского процесса.

### Пример с отдельным Chrome-процессом

Полностью закрыть Chrome, затем в том же PowerShell:

```powershell
$env:SSLKEYLOGFILE = "$PWD\runtime\sslkeys.log"
Start-Process "$env:ProgramFiles\Google\Chrome\Application\chrome.exe"
```

В поле `SSLKEYLOGFILE` окна capture указать получившийся абсолютный путь.

Важно: key log позволяет расшифровать соответствующие TLS-сессии в PCAP. Его нужно защищать как чувствительный секрет, не коммитить и не передавать третьим лицам. Приложение исключает `*.keylog` и `runtime/` из Git.

## 5. Экран «Обзор»

### Верхние метрики

- `UPLINK` — скорость исходящих байтов за скользящее окно около 5 секунд;
- `DOWNLINK` — скорость входящих байтов;
- `СЕССИИ` — количество уникальных нормализованных 5-tuple;
- `ТРЕБУЮТ ВНИМАНИЯ` — сессии хотя бы с одним finding.

### Карта потоков

Слева расположен локальный ноутбук. В центре — Session Correlator. Справа — четыре самых свежих remote endpoints.

- бирюзовый импульс — uplink;
- синий импульс — downlink;
- красная ветка/endpoint — в сессии есть security finding;
- подпись endpoint показывает SNI или IP, протокол и negotiated/observed version.

Карта визуализирует ключевую идею DPI: пакет анализируется отдельно, но решение и статистика формируются на уровне двунаправленной сессии.

### Live rate

Две линии показывают uplink/downlink за последние 60 точек времени. Масштаб общий, поэтому отношение направлений видно напрямую.

### Активные сессии

Компактный список последних сессий. Нажатие по строке открывает Session Inspector.

## 6. Экран «Сессии»

Колонки:

- `Risk` — максимальная severity;
- `5-tuple` — client endpoint, server endpoint и TCP/UDP;
- `SNI` — имя из ClientHello, отдельно показывается server IP;
- `Protocol` — TLS или QUIC;
- `Version` — TLS/SSL/QUIC version;
- `ALPN` — HTTP/2 (`h2`), HTTP/3 (`h3`), `http/1.1` и другие значения;
- `Cipher` — выбранный suite, если он наблюдался;
- `↑ / ↓` — объёмы двух направлений;
- `State` — стадия handshake/established.

Поиск работает по всей структуре сессии: SNI, IP, портам, ALPN, cipher и finding-кодам. Кнопки «Все / С риском / Без риска» добавляют security-фильтр.

## 7. Session Inspector

Инспектор открывается по строке сессии и содержит четыре блока.

1. `Connection`: 5-tuple, transport, protocol, version, SNI, ALPN, cipher, state.
2. `Traffic`: пакеты и байты uplink/downlink, начало и последняя активность.
3. `Security findings`: название, severity и конкретная причина.
4. `Server certificate`: видимость сертификата и, если он разобран, X.509-поля.

Статусы видимости сертификата:

| Статус | Значение |
|---|---|
| `parsed` | DER получен и разобран |
| `encrypted_without_keylog` | TLS 1.3/QUIC, нужен key log |
| `malformed` | байты наблюдались, но DER не разобран |
| `not_seen` | Certificate handshake не попал в capture |

## 8. Экран «Трейс»

Это облегчённый packet list в духе Wireshark:

| Поле | Смысл |
|---|---|
| No. | `frame.number` |
| Time | локальное время с миллисекундами |
| Dir | `UP`, `DOWN` или unknown |
| Source / Destination | IP:port исходного пакета, без перестановки |
| Protocol | колонка dissector/нормализованный TLS/QUIC |
| Length | размер кадра |
| Info | ClientHello, ServerHello, Application Data и т. п. |

Фильтр ищет по packet fields и SNI связанной сессии. Protocol chips оставляют ALL/TLS/QUIC/TCP. В памяти UI держится ограниченное число свежих пакетов, чтобы live rendering не деградировал.

## 9. Правила безопасности

| Код | Severity | Условие |
|---|---:|---|
| `legacy_tls` | critical | SSL 2/3, TLS 1.0 или TLS 1.1 |
| `weak_cipher` | high | NULL, RC4, 3DES/DES, EXPORT или anonymous suite |
| `cert_expired` | critical | `now > notAfter` |
| `cert_not_yet_valid` | high | `now < notBefore` |
| `cert_expires_soon` | medium | до `notAfter` не более 30 дней |
| `hostname_mismatch` | critical | SNI не совпадает с SAN/CN, включая одноуровневый wildcard |
| `cert_self_signed` | high | issuer и subject совпадают; это эвристика, не доказательство подписи |
| `weak_signature` | high | MD5 или SHA-1 |
| `weak_rsa_key` | high | RSA < 2048 bit |
| `weak_ec_key` | high | EC < 256 bit |
| `cert_parse_failed` | medium | Certificate handshake получен, но DER не разобран |

Максимальный finding определяет badge сессии. Все findings сохраняются и отображаются отдельно.

### Что сознательно не объявляется «проверенным»

Текущая версия не строит и не валидирует полную цепочку до системного trust anchor, не проверяет OCSP/CRL/Certificate Transparency и не выполняет криптографическую проверку каждой подписи цепочки. Для тестового задания это честно отделено от разбора и статических risk rules.

## 10. Фильтры захвата

### Capture filter (BPF)

Выполняется до dissector и уменьшает нагрузку/объём PCAP.

```text
tcp or udp
```

Только типичный HTTPS:

```text
tcp port 443 or udp port 443
```

Конкретный хост:

```text
host 203.0.113.10 and (tcp or udp)
```

### Display filter

Выполняется после разбора и определяет поток live-событий:

```text
tls or quic or tcp.port == 443 or udp.port == 443
```

Порты включены намеренно: capture может начаться после handshake, когда пакет уже выглядит как TCP/UDP encrypted payload.

## 11. Логи и экспорт

### JSONL audit

Путь: `runtime/logs/sessions.jsonl`.

Каждая строка — самостоятельный JSON-объект:

```json
{
  "event": "session_updated",
  "logged_at": 1784460000.0,
  "session": {
    "id": "f29d50796ae0",
    "five_tuple": "192.168.1.42:51234 → 104.18.33.45:443/UDP",
    "protocol": "QUIC",
    "tls_version": "TLS 1.3",
    "sni": "api.example.com",
    "alpn": ["h3"],
    "risk_level": "safe"
  }
}
```

Лог append-only. Кнопка «Очистить» очищает только оперативный state, но не удаляет audit trail.

### CSV / JSON

Меню экспорта отдаёт текущий snapshot сессий. CSV записывается с UTF-8 BOM для корректного открытия русских полей в Excel.

### PCAPNG

Live capture сохраняет оригинальные кадры в `runtime/captures/`. Список доступен через меню экспорта. Файл можно открыть в Wireshark и использовать для независимой проверки вывода анализатора.

PCAPNG и логи могут содержать чувствительные метаданные. Не отправлять их без разрешения владельца сети.

## 12. HTTP API

Локальный сервер по умолчанию слушает только `127.0.0.1:8765`.

| Method | Endpoint | Назначение |
|---|---|---|
| GET | `/api/status` | состояние capture и environment |
| GET | `/api/interfaces` | интерфейсы из `tshark -D` |
| GET | `/api/snapshot` | сессии, пакеты, stats |
| GET | `/api/events` | Server-Sent Events |
| POST | `/api/capture/start` | demo/live start |
| POST | `/api/capture/stop` | stop |
| POST | `/api/reset` | очистка RAM state |
| GET | `/api/export/sessions.csv` | CSV export |
| GET | `/api/export/sessions.json` | JSON export |
| GET | `/api/captures` | список PCAPNG |

## 13. CLI

```text
python -m tls_analyzer [options]
```

| Option | Default | Описание |
|---|---|---|
| `--host` | `127.0.0.1` | bind address |
| `--port` | `8765` | HTTP port |
| `--runtime-dir` | `runtime` | логи и capture |
| `--tshark` | auto | явный путь к executable |
| `--demo` | off | сразу запустить demo |
| `--no-browser` | off | не открывать UI автоматически |

Не следует без необходимости менять bind на `0.0.0.0`: в API нет аутентификации, поскольку он рассчитан на локальное использование.

## 14. Структура проекта

```text
tls_analyzer/
  __main__.py       CLI entrypoint
  capture.py        TShark process, interfaces, fields, local IP discovery
  parser.py         TShark TSV → Packet, TLS/QUIC normalization
  engine.py         session correlation, direction, stats, audit/export
  certificates.py   минимальный DER X.509 parser + risk rules
  demo.py           deterministic traffic generator
  models.py         Packet, Session, CertificateInfo, Risk
  server.py         HTTP API + SSE + static files
  static/
    index.html
    styles.css
    app.js
tests/               unit tests parser/correlation/X.509/capture command
outputs/GUIDE_RU.md  этот документ
start-demo.ps1
start-live.ps1
```

## 15. Тестирование

```powershell
python -m unittest discover -s tests -v
```

Покрываются:

- ClientHello: TLS version, SNI, ALPN;
- ServerHello: selected cipher;
- отбрасывание строк без transport endpoints;
- двунаправленная склейка и счётчики;
- legacy TLS / 3DES findings;
- CSV schema;
- DER X.509, SAN, RSA bits, fingerprint;
- hostname wildcard;
- expired/self-signed findings;
- параметры команды TShark, PCAPNG и keylog.

JavaScript syntax check:

```powershell
node --check tls_analyzer\static\app.js
```

## 16. Troubleshooting

### TShark / Npcap не найдены

- проверить `C:\Program Files\Wireshark\tshark.exe`;
- переустановить Wireshark с TShark и Npcap;
- либо передать `--tshark "полный\путь\tshark.exe"`;
- demo остаётся доступным.

### В списке нет интерфейсов

- выполнить `tshark -D` вручную;
- проверить Npcap service;
- попробовать PowerShell от администратора;
- проверить корпоративную политику endpoint protection.

### Live capture запускается и сразу останавливается

- посмотреть текст ошибки TShark в верхней панели приложения;
- убедиться, что используется актуальная версия TLS Scope с раздельными процессами анализа и PCAPNG-архива;
- выполнить `tshark -D` и выбрать номер активного Wi-Fi/Ethernet/VPN;
- проверить capture filter командой `tshark -i <номер> -f "tcp or udp"`;
- если Npcap установлен в режиме только для администраторов, запустить приложение из PowerShell от имени администратора.

### Пакетов нет

- выбрать активный Wi‑Fi/Ethernet/VPN;
- временно вернуть BPF к `tcp or udp`;
- открыть новый HTTPS-сеанс после старта capture;
- проверить, не идёт ли трафик через другой VPN/виртуальный адаптер;
- для localhost на Windows может понадобиться Npcap Loopback Adapter.

### SNI пустой

Возможные причины: capture начат после ClientHello, session resumption, ECH, не-TLS протокол на выбранном порту, потеря пакета, либо dissector не смог reassembly.

### Сертификат TLS 1.3 не виден

Это ожидаемо без key log. Запустить клиентский процесс с `SSLKEYLOGFILE` и передать этот файл analyzer/TShark.

### QUIC виден как UDP

- обновить Wireshark;
- убедиться, что захвачен QUIC Initial;
- проверить UDP/443 в capture/display filter;
- браузер может fallback на HTTP/2/TCP.

### Порт 8765 занят

```powershell
python -m tls_analyzer --demo --port 8877
```

## 17. Сценарий презентации на собеседовании — 6 минут

1. **30 сек.** Сформулировать задачу: «Пассивно забираю трафик интерфейса, TShark выполняет protocol dissection, моё ядро коррелирует сессии и применяет policy rules».
2. **60 сек.** Запустить demo и показать карту: ноутбук, uplink/downlink, correlator, remote endpoints.
3. **60 сек.** Открыть Sessions и объяснить direction-independent key. Показать QUIC/h3 и TLS/h2.
4. **60 сек.** Открыть risky TLS 1.0 + 3DES: два независимых finding, severity critical.
5. **60 сек.** Открыть expired/self-signed certificate, показать X.509 fields и fingerprint.
6. **45 сек.** Показать packet trace и объяснить разницу packet-level и flow/session-level анализа.
7. **45 сек.** Переключиться на live interface, сгенерировать `curl https://example.com`, скачать PCAPNG.
8. **45 сек.** Честно назвать ограничения TLS 1.3/ECH/QUIC migration и рассказать, как расширить в production.

Хорошая формулировка для DPI-команды:

> «Dissector отвечает за корректный разбор протокола, session engine — за нормализацию направлений и state, policy engine — за решение. Эти слои можно независимо масштабировать и тестировать».

## 18. Что улучшить для production DPI

- корреляция QUIC по Connection ID и обработка migration;
- TCP reassembly в собственном worker pipeline либо extcap/dumpcap fan-out;
- JA4/JA4+ fingerprints и detection policy;
- полноценный certificate path validation, OCSP/CRL/CT;
- поддержка ECH outer/inner metadata при наличии ключей;
- loss counters, capture buffer telemetry и backpressure;
- bounded disk ring buffer (`-b filesize`, `-b files`);
- RBAC, authentication и TLS для удалённого UI;
- Kafka/NATS для событий, ClickHouse/OpenSearch для flow history;
- Prometheus metrics и structured health checks;
- WinDivert/eBPF/PF_RING/AF_XDP в зависимости от платформы и throughput;
- PCAP redaction и data-retention policy;
- signature/policy DSL вместо жёстко заданных правил.

## 19. Контекст DPI и СОРМ

Для DPI важны не только протокольные поля, но и потоковая модель: направление, длительность, объём, state, fingerprints и устойчивый session identity. TLS Scope демонстрирует именно этот переход от packet к flow.

Для систем законного перехвата и СОРМ техническая реализация должна существовать вместе с правовым основанием, разграничением доступа, аудитом действий, минимизацией данных и сроками хранения. Этот проект — локальный диагностический прототип. Его нельзя использовать для перехвата чужого трафика без полномочий и разрешения владельца сети.

## 20. Официальные ссылки

- [TShark manual](https://www.wireshark.org/docs/man-pages/tshark.html)
- [Wireshark TLS field reference](https://www.wireshark.org/docs/dfref/t/tls.html)
- [Wireshark QUIC field reference](https://www.wireshark.org/docs/dfref/q/quic.html)
- [Wireshark X.509 field reference](https://www.wireshark.org/docs/dfref/x/x509af.html)
