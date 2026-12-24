"""A website for Integration/linux.sh, with answers that crash or fill Swift's network code on Linux."""
import http.server
import ssl
import sys
import time


class Site(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        known = self.headers.get("Authorization") == "Bearer made-up-token"
        if self.path == "/crash":
            self.answer(302, b"", {"Location": "//[::1]:99999/x"})
        elif self.path == "/slow":
            time.sleep(10)
            self.answer(200, b"{}", {})
        elif self.path == "/endless":
            self.send_response(302)
            self.send_header("Location", "https://localhost/other")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            part = b"10000\r\n" + b"x" * 65536 + b"\r\n"
            try:
                while True:
                    self.wfile.write(part)
            except OSError:
                self.close_connection = True
        else:
            self.answer(200 if known else 401, b'{"method":"%s"}' % self.command.encode(), {})

    do_POST = do_GET

    def answer(self, status, body, headers):
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        print(self.command, self.path, flush=True)


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Site)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(sys.argv[1], sys.argv[2])
server.socket = context.wrap_socket(server.socket, server_side=True)
print("port", server.server_port, flush=True)
server.serve_forever()
