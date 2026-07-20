from __future__ import annotations

import json
import ipaddress
import mimetypes
import queue
import threading
import time
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .capture import TsharkCapture
from .demo import DemoGenerator
from .engine import TrafficEngine


class EventHub:
    def __init__(self) -> None:
        self._clients: set[queue.Queue[tuple[str, dict[str, Any]]]] = set()
        self._lock = threading.Lock()

    def publish(self, event: str, payload: dict[str, Any]) -> None:
        with self._lock:
            clients = list(self._clients)
        for client in clients:
            try:
                client.put_nowait((event, payload))
            except queue.Full:
                try:
                    client.get_nowait()
                    client.put_nowait((event, payload))
                except (queue.Empty, queue.Full):
                    pass

    def register(self) -> queue.Queue[tuple[str, dict[str, Any]]]:
        client: queue.Queue[tuple[str, dict[str, Any]]] = queue.Queue(maxsize=256)
        with self._lock:
            self._clients.add(client)
        return client

    def unregister(self, client: queue.Queue[tuple[str, dict[str, Any]]]) -> None:
        with self._lock:
            self._clients.discard(client)


class AnalyzerApplication:
    def __init__(self, base_dir: Path, runtime_dir: Path, tshark_path: str = "") -> None:
        self.base_dir = base_dir
        self.static_dir = base_dir / "tls_analyzer" / "static"
        self.runtime_dir = runtime_dir
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        self.hub = EventHub()
        from .capture import discover_local_addresses

        self.engine = TrafficEngine(
            local_addresses=discover_local_addresses(),
            log_path=runtime_dir / "logs" / "sessions.jsonl",
        )
        self.engine.subscribe(self.hub.publish)
        self.capture = TsharkCapture(self.engine, runtime_dir, tshark_path, self._capture_status)
        self.demo = DemoGenerator(self.engine, self._capture_status)
        self.active_mode = "idle"

    def _capture_status(self, payload: dict[str, Any]) -> None:
        if payload.get("running"):
            self.active_mode = str(payload.get("mode", "idle"))
        elif self.active_mode == payload.get("mode"):
            self.active_mode = "idle"
        self.hub.publish("capture", self.status())

    def status(self) -> dict[str, Any]:
        live = self.capture.status()
        demo = self.demo.status()
        active = demo if self.demo.running else live if self.capture.running else {
            "mode": "idle",
            "running": False,
            "available": True,
            "interface": "",
            "capture_file": "",
            "packet_count": self.engine.total_packets,
            "error": live.get("error", ""),
        }
        return {
            **active,
            "active_mode": self.active_mode,
            "live_available": self.capture.available,
            "tshark_path": live.get("tshark_path", ""),
            "tshark_version": live.get("tshark_version", "not installed"),
            "local_addresses": sorted(self.engine.local_addresses),
        }

    def start_capture(self, options: dict[str, Any]) -> dict[str, Any]:
        mode = str(options.get("mode", "live"))
        self.stop_capture()
        if mode == "demo":
            self.demo.start()
        elif mode == "live":
            interface = str(options.get("interface", "")).strip()
            if not interface:
                raise ValueError("Выберите интерфейс захвата")
            keylog = str(options.get("keylog_file", "")).strip()
            if keylog and not Path(keylog).is_file():
                raise ValueError("Указанный key log не найден")
            extra_local = str(options.get("local_address", "")).strip()
            if extra_local:
                try:
                    ipaddress.ip_address(extra_local)
                except ValueError as exc:
                    raise ValueError("Локальный IP имеет неверный формат") from exc
                self.engine.add_local_addresses({extra_local})
            capture_filter = str(options.get("capture_filter", "tcp or udp"))
            display_filter = str(
                options.get("display_filter", "tls or quic or tcp.port == 443 or udp.port == 443")
            )
            if len(capture_filter) > 1_024 or len(display_filter) > 2_048:
                raise ValueError("Фильтр слишком длинный")
            self.capture.start(
                interface=interface,
                capture_filter=capture_filter,
                display_filter=display_filter,
                keylog_file=keylog,
            )
        else:
            raise ValueError("Неизвестный режим захвата")
        return self.status()

    def stop_capture(self) -> dict[str, Any]:
        if self.demo.running:
            self.demo.stop()
        if self.capture.running:
            self.capture.stop()
        return self.status()

    def capture_files(self) -> list[dict[str, Any]]:
        capture_dir = self.runtime_dir / "captures"
        if not capture_dir.exists():
            return []
        return [
            {"name": path.name, "size": path.stat().st_size, "modified": path.stat().st_mtime}
            for path in sorted(capture_dir.glob("*.pcapng"), key=lambda item: item.stat().st_mtime, reverse=True)
        ]


class AnalyzerHandler(BaseHTTPRequestHandler):
    server_version = "TLSScope/1.0"

    @property
    def app(self) -> AnalyzerApplication:
        return self.server.app  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:
        if self.path != "/api/events":
            super().log_message(format, *args)

    def _json(self, payload: Any, status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _error(self, message: str, status: int = 400) -> None:
        self._json({"ok": False, "error": message}, status)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length > 1_048_576:
            raise ValueError("Слишком большой запрос")
        if not length:
            return {}
        data = json.loads(self.rfile.read(length).decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Ожидается JSON-объект")
        return data

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path == "/api/status":
            self._json(self.app.status())
        elif path == "/api/interfaces":
            self._json({"interfaces": [item.as_dict() for item in self.app.capture.list_interfaces()]})
        elif path == "/api/snapshot":
            payload = self.app.engine.snapshot()
            payload["capture"] = self.app.status()
            self._json(payload)
        elif path == "/api/events":
            self._events()
        elif path == "/api/export/sessions.json":
            self._download(
                json.dumps(self.app.engine.snapshot()["sessions"], ensure_ascii=False, indent=2).encode("utf-8"),
                "application/json; charset=utf-8",
                "tls-sessions.json",
            )
        elif path == "/api/export/sessions.csv":
            self._download(self.app.engine.export_csv().encode("utf-8-sig"), "text/csv; charset=utf-8", "tls-sessions.csv")
        elif path == "/api/captures":
            self._json({"captures": self.app.capture_files()})
        elif path.startswith("/api/captures/"):
            self._serve_capture(path.rsplit("/", 1)[-1])
        else:
            self._serve_static(path)

    def do_POST(self) -> None:  # noqa: N802
        try:
            if self.path == "/api/capture/start":
                self._json({"ok": True, "capture": self.app.start_capture(self._read_json())})
            elif self.path == "/api/capture/stop":
                self._json({"ok": True, "capture": self.app.stop_capture()})
            elif self.path == "/api/reset":
                self.app.engine.reset()
                self.app.demo.known.clear()
                self._json({"ok": True})
            else:
                self._error("Маршрут не найден", HTTPStatus.NOT_FOUND)
        except (ValueError, RuntimeError, FileNotFoundError, json.JSONDecodeError) as exc:
            self._error(str(exc))
        except OSError as exc:
            self._error(f"Ошибка запуска захвата: {exc}", HTTPStatus.INTERNAL_SERVER_ERROR)

    def _events(self) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        client = self.app.hub.register()
        initial = self.app.engine.snapshot()
        initial["capture"] = self.app.status()
        try:
            self._write_event("snapshot", initial)
            while True:
                try:
                    event, payload = client.get(timeout=15)
                    self._write_event(event, payload)
                except queue.Empty:
                    self.wfile.write(b": heartbeat\n\n")
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass
        finally:
            self.app.hub.unregister(client)

    def _write_event(self, event: str, payload: dict[str, Any]) -> None:
        data = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        self.wfile.write(f"event: {event}\ndata: {data}\n\n".encode("utf-8"))
        self.wfile.flush()

    def _download(self, body: bytes, content_type: str, filename: str) -> None:
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _serve_capture(self, raw_name: str) -> None:
        name = Path(urllib.parse.unquote(raw_name)).name
        path = self.app.runtime_dir / "captures" / name
        if not path.is_file() or path.suffix.lower() != ".pcapng":
            self._error("Файл захвата не найден", HTTPStatus.NOT_FOUND)
            return
        self._download(path.read_bytes(), "application/vnd.tcpdump.pcap", name)

    def _serve_static(self, request_path: str) -> None:
        relative = "index.html" if request_path in {"", "/"} else urllib.parse.unquote(request_path.lstrip("/"))
        candidate = (self.app.static_dir / relative).resolve()
        try:
            candidate.relative_to(self.app.static_dir.resolve())
        except ValueError:
            self._error("Недопустимый путь", HTTPStatus.FORBIDDEN)
            return
        if not candidate.is_file():
            self._error("Ресурс не найден", HTTPStatus.NOT_FOUND)
            return
        body = candidate.read_bytes()
        content_type = mimetypes.guess_type(candidate.name)[0] or "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8" if content_type.startswith("text/") else content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'")
        self.end_headers()
        self.wfile.write(body)


class AnalyzerHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: tuple[str, int], app: AnalyzerApplication) -> None:
        super().__init__(address, AnalyzerHandler)
        self.app = app


def serve(app: AnalyzerApplication, host: str, port: int) -> None:
    server = AnalyzerHTTPServer((host, port), app)
    print(f"TLS Scope доступен: http://{host}:{port}")
    try:
        server.serve_forever(poll_interval=0.4)
    except KeyboardInterrupt:
        pass
    finally:
        app.stop_capture()
        server.server_close()
