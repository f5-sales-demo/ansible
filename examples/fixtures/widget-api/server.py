"""Serve synthetic responses for the XC health and OpenAPI tutorials."""

import argparse
import json
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY_BYTES = 4096


class FixtureHandler(BaseHTTPRequestHandler):
    """Serve a health probe and a small JSON request fixture."""

    def respond(self, status: HTTPStatus, body: bytes) -> None:
        """Return a bounded, identifiable JSON response."""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Ansible-Fixture", "widget-v1")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        """Serve the health route and reject other GET requests."""
        if self.path == "/healthz":
            self.respond(HTTPStatus.OK, b'{"healthy":true}')
        else:
            self.respond(HTTPStatus.NOT_FOUND, b'{"error":"not found"}')

    def do_POST(self) -> None:
        """Accept a widget JSON object so XC can demonstrate field validation."""
        if self.path != "/widgets":
            self.respond(HTTPStatus.NOT_FOUND, b'{"error":"not found"}')
            return
        if self.headers.get_content_type() != "application/json":
            self.respond(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, b'{"error":"use application/json"}')
            return
        length = self.headers.get("Content-Length", "")
        if not length.isascii() or not length.isdecimal() or len(length) > 4:
            self.respond(HTTPStatus.BAD_REQUEST, b'{"error":"invalid content length"}')
            return
        size = int(length)
        if not 1 <= size <= MAX_BODY_BYTES:
            self.respond(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, b'{"error":"request too large"}')
            return
        try:
            document = json.loads(self.rfile.read(size))
        except (UnicodeError, ValueError):
            document = None
        if not isinstance(document, dict):
            self.respond(HTTPStatus.BAD_REQUEST, b'{"error":"expected a JSON object"}')
            return
        self.respond(HTTPStatus.OK, b'{"accepted":true}')

    def setup(self) -> None:
        """Bound reads from clients that leave a request incomplete."""
        self.request.settimeout(5)
        super().setup()

    def log_message(self, *_args: object) -> None:
        """Keep request data out of fixture logs."""


def main() -> None:
    """Run the fixture on a dedicated listener."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8081)
    args = parser.parse_args()
    with ThreadingHTTPServer((args.listen, args.port), FixtureHandler) as server:
        server.serve_forever()


if __name__ == "__main__":
    main()
