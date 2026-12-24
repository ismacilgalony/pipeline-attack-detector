import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Sink:
    def __init__(self):
        self.received = []
        received = self.received

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.record()

            def do_POST(self):
                self.record()

            def record(self):
                size = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(size).decode(errors="replace")
                received.append(f"{self.headers.get('Host')} {self.path} {body}")
                self.send_response(204)
                self.end_headers()

            def log_message(self, *arguments):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]

    def __enter__(self):
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *arguments):
        self.server.shutdown()
        self.server.server_close()

    def got(self, secret: str) -> bool:
        return any(secret in request for request in self.received)
