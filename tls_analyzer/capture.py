from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .engine import TrafficEngine
from .parser import PSEUDO_FIELDS, TSHARK_FIELDS, TsharkRowParser


WINDOWS_NO_WINDOW = 0x08000000


@dataclass(slots=True)
class CaptureInterface:
    id: str
    label: str

    def as_dict(self) -> dict[str, str]:
        return {"id": self.id, "label": self.label}


def find_tshark(explicit: str = "") -> str | None:
    candidates = [
        explicit,
        shutil.which("tshark") or "",
        r"C:\Program Files\Wireshark\tshark.exe",
        r"C:\Program Files (x86)\Wireshark\tshark.exe",
        "/usr/bin/tshark",
        "/usr/local/bin/tshark",
        "/opt/homebrew/bin/tshark",
    ]
    return next((str(Path(value)) for value in candidates if value and Path(value).is_file()), None)


def discover_local_addresses() -> set[str]:
    addresses = {"127.0.0.1", "::1"}
    try:
        hostname = socket.gethostname()
        for item in socket.getaddrinfo(hostname, None):
            addresses.add(item[4][0].split("%", 1)[0])
    except OSError:
        pass
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.connect(("8.8.8.8", 80))
        addresses.add(probe.getsockname()[0])
        probe.close()
    except OSError:
        pass
    return addresses


class TsharkCapture:
    def __init__(
        self,
        engine: TrafficEngine,
        runtime_dir: Path,
        tshark_path: str = "",
        status_callback: Callable[[dict], None] | None = None,
    ) -> None:
        self.engine = engine
        self.runtime_dir = runtime_dir
        self.tshark_path = find_tshark(tshark_path)
        self.status_callback = status_callback or (lambda _: None)
        self.process: subprocess.Popen[str] | None = None
        self.archive_process: subprocess.Popen[str] | None = None
        self.thread: threading.Thread | None = None
        self.stderr_thread: threading.Thread | None = None
        self.archive_stderr_thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self.last_error = ""
        self.interface = ""
        self.capture_file = ""
        self.packet_count = 0

    @property
    def available(self) -> bool:
        return bool(self.tshark_path)

    @property
    def running(self) -> bool:
        return bool(self.process and self.process.poll() is None)

    def _run_utility(self, args: list[str], timeout: int = 12) -> subprocess.CompletedProcess[str]:
        if not self.tshark_path:
            raise FileNotFoundError("tshark не найден")
        flags = WINDOWS_NO_WINDOW if os.name == "nt" else 0
        return subprocess.run(
            [self.tshark_path, *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=flags,
        )

    def version(self) -> str:
        if not self.tshark_path:
            return "not installed"
        try:
            first = self._run_utility(["--version"], 5).stdout.splitlines()[0]
            return first.strip()
        except (OSError, subprocess.TimeoutExpired, IndexError):
            return "unknown"

    def list_interfaces(self) -> list[CaptureInterface]:
        if not self.tshark_path:
            return []
        try:
            result = self._run_utility(["-D"])
        except (OSError, subprocess.TimeoutExpired):
            return []
        interfaces: list[CaptureInterface] = []
        for line in result.stdout.splitlines():
            match = re.match(r"\s*(\d+)\.\s+(.+)$", line)
            if match:
                interfaces.append(CaptureInterface(match.group(1), match.group(2).strip()))
        return interfaces

    def supported_fields(self) -> set[str]:
        if not self.tshark_path:
            return set()
        try:
            result = self._run_utility(["-G", "fields"], 25)
        except (OSError, subprocess.TimeoutExpired):
            return set(TSHARK_FIELDS)
        fields: set[str] = set()
        for line in result.stdout.splitlines():
            columns = line.split("\t")
            if len(columns) > 2 and columns[0] == "F":
                fields.add(columns[2])
        return fields

    def build_command(
        self,
        interface: str,
        capture_filter: str,
        display_filter: str,
        keylog_file: str = "",
    ) -> tuple[list[str], list[str], Path]:
        if not self.tshark_path:
            raise FileNotFoundError("tshark не найден. Установите Wireshark с Npcap или включите demo-режим.")
        available = self.supported_fields()
        fields = [name for name in TSHARK_FIELDS if name in available or name in PSEUDO_FIELDS]
        timestamp = time.strftime("%Y%m%d-%H%M%S")
        capture_dir = self.runtime_dir / "captures"
        capture_dir.mkdir(parents=True, exist_ok=True)
        capture_path = capture_dir / f"tls-scope-{timestamp}.pcapng"
        command = [
            self.tshark_path,
            "-l",
            "-n",
            "-i",
            interface,
            "-f",
            capture_filter or "tcp or udp",
            "-Y",
            display_filter or "tls or quic or tcp.port == 443 or udp.port == 443",
            "-T",
            "fields",
            "-E",
            "header=y",
            "-E",
            "separator=/t",
            "-E",
            "quote=d",
            "-E",
            "occurrence=a",
            "-E",
            "aggregator=|",
        ]
        if keylog_file:
            command.extend(["-o", f"tls.keylog_file:{keylog_file}"])
        for name in fields:
            command.extend(["-e", name])
        return command, fields, capture_path

    def build_archive_command(
        self,
        interface: str,
        capture_filter: str,
        capture_path: Path,
    ) -> list[str]:
        if not self.tshark_path:
            raise FileNotFoundError("tshark не найден. Установите Wireshark с Npcap или включите demo-режим.")
        return [
            self.tshark_path,
            "-n",
            "-q",
            "-i",
            interface,
            "-f",
            capture_filter or "tcp or udp",
            "-w",
            str(capture_path),
        ]

    def start(
        self,
        interface: str,
        capture_filter: str = "tcp or udp",
        display_filter: str = "tls or quic or tcp.port == 443 or udp.port == 443",
        keylog_file: str = "",
    ) -> None:
        with self._lock:
            if self.running:
                raise RuntimeError("захват уже запущен")
            command, fields, capture_path = self.build_command(
                interface, capture_filter, display_filter, keylog_file
            )
            archive_command = self.build_archive_command(interface, capture_filter, capture_path)
            flags = WINDOWS_NO_WINDOW if os.name == "nt" else 0
            self._stop.clear()
            self.last_error = ""
            self.packet_count = 0
            self.interface = interface
            self.capture_file = capture_path.name
            self.archive_process = subprocess.Popen(
                archive_command,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                creationflags=flags,
            )
            try:
                self.process = subprocess.Popen(
                    command,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    bufsize=1,
                    creationflags=flags,
                )
            except BaseException:
                self._terminate_process(self.archive_process)
                self.archive_process = None
                raise
            parser = TsharkRowParser(fields)
            self.thread = threading.Thread(target=self._consume, args=(parser,), daemon=True, name="tshark-reader")
            self.stderr_thread = threading.Thread(
                target=self._consume_stderr,
                args=(self.process, "tshark"),
                daemon=True,
                name="tshark-stderr",
            )
            self.archive_stderr_thread = threading.Thread(
                target=self._consume_stderr,
                args=(self.archive_process, "tshark archive"),
                daemon=True,
                name="tshark-archive-stderr",
            )
            self.thread.start()
            self.stderr_thread.start()
            self.archive_stderr_thread.start()
        self.status_callback(self.status())

    def _consume(self, parser: TsharkRowParser) -> None:
        process = self.process
        if not process or not process.stdout:
            return
        try:
            for line in process.stdout:
                if self._stop.is_set():
                    break
                try:
                    packet = parser.parse_line(line)
                    if packet:
                        self.packet_count += 1
                        self.engine.ingest(packet)
                except (ValueError, UnicodeError) as exc:
                    self._set_error(f"Ошибка разбора пакета: {exc}", overwrite=True)
        finally:
            return_code = process.wait()
            if not self._stop.is_set():
                message = (
                    f"tshark завершился с кодом {return_code}"
                    if return_code
                    else "tshark неожиданно завершил live capture"
                )
                self._set_error(message)
                self._terminate_process(self.archive_process)
            self.status_callback(self.status())

    def _consume_stderr(self, process: subprocess.Popen[str] | None, source: str) -> None:
        if not process or not process.stderr:
            return
        messages: list[str] = []
        for line in process.stderr:
            text = line.strip()
            if text and not text.startswith("Capturing on") and not text.endswith("packets captured"):
                messages.append(text)
                messages = messages[-4:]
        return_code = process.wait()
        if messages and not self._stop.is_set() and return_code != 0:
            detail = " | ".join(messages)
            message = (
                detail
                if source == "tshark" and detail.lower().startswith("tshark:")
                else f"{source}: {detail}"
            )
            self._set_error(message, overwrite=True)

    def _set_error(self, message: str, overwrite: bool = False) -> None:
        changed = False
        with self._lock:
            if overwrite or not self.last_error:
                self.last_error = message
                changed = True
        if changed:
            self.status_callback(self.status())

    @staticmethod
    def _terminate_process(process: subprocess.Popen[str] | None) -> None:
        if not process or process.poll() is not None:
            return
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=3)

    def stop(self) -> None:
        with self._lock:
            process = self.process
            archive_process = self.archive_process
            self._stop.set()
            self._terminate_process(process)
            self._terminate_process(archive_process)
            self.process = None
            self.archive_process = None
        self.status_callback(self.status())

    def status(self) -> dict:
        return {
            "mode": "live",
            "running": self.running,
            "archive_running": bool(self.archive_process and self.archive_process.poll() is None),
            "available": self.available,
            "tshark_path": self.tshark_path or "",
            "tshark_version": self.version() if self.available else "not installed",
            "interface": self.interface,
            "capture_file": self.capture_file,
            "packet_count": self.packet_count,
            "error": self.last_error,
        }
