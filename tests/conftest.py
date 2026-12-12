"""Servidores HTTP locais e auxiliares; nenhum teste depende da internet."""
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from utils.http_client import HTTPResponse
from utils.url_utils import split_url


def make_response(headers=(), url="https://example.com/", status=200, body=b""):
    return HTTPResponse(split_url(url), status, list(headers), body)


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        self.server.requested.append(self.path)
        if self.server.app:
            route = (*self.server.app(self.path), 0)
        else:
            route = self.server.routes.get(self.path, (404, [], b"", 0))
        status, headers, body, delay = route
        time.sleep(delay)
        try:
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass  # o cliente encerrou (teste de timeout)

    def do_POST(self):  # noqa: N802
        """Registra qualquer POST: o scanner nunca deve enviá-los."""
        self.server.posted.append(self.path)
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args):
        pass


class LocalServer:
    def __init__(self):
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.httpd.daemon_threads = True
        self.httpd.routes = {}
        self.httpd.requested = []
        self.httpd.posted = []
        self.httpd.app = None  # função(caminho) -> (status, cabeçalhos, corpo)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def route(self, path, status=200, headers=(), body=b"", delay=0):
        self.httpd.routes[path] = (status, list(headers), body, delay)


    @property
    def posted(self):
        return self.httpd.posted

    @property
    def requested(self):
        return self.httpd.requested

    def app(self, func):
        self.httpd.app = func


@pytest.fixture
def server():
    srv = LocalServer()
    thread = threading.Thread(target=srv.httpd.serve_forever, daemon=True)
    thread.start()
    yield srv
    srv.httpd.shutdown()
    srv.httpd.server_close()
