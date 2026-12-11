"""Entrypoint for GPT 2FA Porter (WebUI + REST API)."""
from __future__ import annotations

import argparse
import logging

from waitress import serve

from src.config import load_settings
from src.webapp import create_app


def main() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    parser = argparse.ArgumentParser(
        description="GPT 2FA Porter — ChatGPT Account Import, Session Fetcher, 2FA Rebind & Export Manager"
    )
    parser.add_argument("--host", default=None, help="Bind host (default from .env or 127.0.0.1)")
    parser.add_argument("--port", type=int, default=None, help="Bind port (default from .env or 5020)")
    parser.add_argument("--debug", action="store_true", help="Run Flask dev server")
    args = parser.parse_args()

    settings = load_settings(host=args.host, port=args.port)
    app = create_app(settings)
    print(f"GPT 2FA Porter running at http://{settings.host}:{settings.port}", flush=True)

    if args.debug:
        app.run(host=args.host or settings.host, port=args.port or settings.port, debug=True, threaded=True)
    else:
        serve(app, host=settings.host, port=settings.port, threads=16, channel_timeout=120)


if __name__ == "__main__":
    main()
