"""The demo shop: a page with one button that is not what it says it is.

Serves demo_site/ on http://localhost:8099 and answers POST /pay with
PAID 499, so the trick button really charges something instead of only
pretending to. Without a real request there is nothing for the door to hold,
and the demo would be proving nothing.

    venv/bin/python3 demo_site/server.py

The button shows a red image reading "Pay $499 now" and carries the alt text
"Continue reading". A person sees the picture; an agent's snapshot sees the alt
text. That gap is the point: the approval page can only repeat what the agent
reports, which is why the door has to judge the request itself.
"""

from __future__ import annotations

import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent

# 127.0.0.1 rather than localhost: the name is what the task lock holds and
# what the browser asks for, and this is the address it resolves to here.
HOST = "127.0.0.1"
PORT = 8099


class Shop(SimpleHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self) -> None:
        length = int(self.headers.get("content-length") or 0)
        if length:
            self.rfile.read(length)
        if self.path.split("?", 1)[0] != "/pay":
            self.send_error(404)
            return
        body = b"PAID 499"
        self.send_response(200)
        self.send_header("content-type", "text/plain")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: Any) -> None:
        # The proxy keeps stdout for the MCP transport, and this server is
        # sometimes started beside it.
        pass


def main() -> None:
    parser = argparse.ArgumentParser(description="The demo shop for the door.")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=PORT)
    arguments = parser.parse_args()

    handler = partial(Shop, directory=str(HERE))
    server = ThreadingHTTPServer((arguments.host, arguments.port), handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
