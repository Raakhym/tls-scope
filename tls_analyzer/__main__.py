from __future__ import annotations

import argparse
import threading
import webbrowser
from pathlib import Path

from .server import AnalyzerApplication, serve


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Real-time TLS/SSL/QUIC traffic analyzer")
    parser.add_argument("--host", default="127.0.0.1", help="HTTP bind address")
    parser.add_argument("--port", default=8765, type=int, help="HTTP port")
    parser.add_argument("--runtime-dir", default="runtime", help="Logs and PCAPNG output directory")
    parser.add_argument("--tshark", default="", help="Explicit path to tshark")
    parser.add_argument("--demo", action="store_true", help="Start synthetic traffic immediately")
    parser.add_argument("--no-browser", action="store_true", help="Do not open the dashboard")
    return parser


def main() -> None:
    args = build_parser().parse_args()
    base_dir = Path(__file__).resolve().parent.parent
    runtime_dir = Path(args.runtime_dir)
    if not runtime_dir.is_absolute():
        runtime_dir = base_dir / runtime_dir
    app = AnalyzerApplication(base_dir, runtime_dir, args.tshark)
    if args.demo:
        app.demo.start()
    if not args.no_browser:
        threading.Timer(0.8, lambda: webbrowser.open(f"http://{args.host}:{args.port}")).start()
    serve(app, args.host, args.port)


if __name__ == "__main__":
    main()
