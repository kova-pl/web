"""Exercise the production transports with real sockets and temporary files."""

import contextlib
import gzip
import http.client
import os
from pathlib import Path
import platform
import socket
import ssl
import subprocess
import tempfile
import time

from verify_web_e2e import UNIT_TEST_DIR, find_free_port, resolve_kova_bin, run_checked


@contextlib.contextmanager
def server(binary, **settings):
    port = find_free_port()
    env = {**os.environ, "WEB_PORT": str(port), **settings}
    proc = subprocess.Popen([binary], cwd=binary.parent, env=env)
    try:
        deadline = time.monotonic() + 8
        while True:
            if proc.poll() is not None:
                raise RuntimeError(f"server exited with {proc.returncode}")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1):
                    break
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)
        yield port
    finally:
        if proc.poll() is None:
            proc.terminate()
        try:
            assert proc.wait(timeout=8) == 0
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise


def request(port, path, **headers):
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as conn:
        conn.request("GET", path, headers=headers)
        response = conn.getresponse()
        return response.status, response.headers, response.read()


def plain(port, compressed):
    assert request(port, "/")[2] == b"none"
    # Middleware can return SSE before the oversized request reaches the 413 handler.
    for media in ("application/octet-stream", "multipart/form-data; boundary=x"):
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as conn:
            conn.request("POST", "/permit", b"x" * 68001, {"Content-Type": media})
            response = conn.getresponse()
            assert response.status == 200
            assert response.read() == b"data: 1\n\n", media
        assert request(port, "/")[0] == 200
    for size, media, detail in [
        (68001, "application/octet-stream", b"server limit"),
        (68001, "multipart/form-data; boundary=x", b"server limit"),
        (70001, "text/plain", b"limit of 70000 bytes"),
    ]:
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as conn:
            conn.request("POST", "/", b"x" * size, {
                "Content-Type": media, "X-Request-Id": "large", "Origin": "https://example.test",
            })
            response = conn.getresponse()
            assert response.status == 413 and detail in response.read()
            assert response.headers["X-Request-Id"] == "large"
            assert response.headers["Access-Control-Allow-Origin"] == "*"
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as conn:
        conn.request("GET", "/assets/big.bin")
        assert conn.getresponse().read() == b"\x00\xff" * 50000
        conn.request("GET", "/")
        assert conn.getresponse().read() == b"none"
    assert request(port, "/assets/escape")[0] == 404
    assert request(port, "/assets/", **{"Accept-Encoding": "gzip"})[2] == compressed
    assert request(port, "/assets/", Range="bytes=1-3")[2] == b"bcd"
    _, headers, full = request(port, "/assets/")
    tag = headers["ETag"]
    status, _, part = request(port, "/assets/", Range="bytes=1-3", **{"If-Range": tag})
    assert status == 206 and part == b"bcd"
    for stale in ['"old"', "W/" + tag, "Wed, 21 Oct 2015 07:28:00 GMT"]:
        status, headers, body = request(port, "/assets/", Range="bytes=1-3", **{"If-Range": stale})
        assert status == 200 and body == full and "Content-Range" not in headers
    status, _, body = request(port, "/assets/", Range="bytes=1-3",
                              **{"If-Range": tag, "Accept-Encoding": "gzip"})
    assert status == 200 and body == compressed
    status, headers, events = request(port, "/events", Origin="https://example.test")
    assert status == 200 and headers["Content-Type"].startswith("text/event-stream")
    assert headers["Cache-Control"] == "no-cache"
    assert headers["X-Request-Id"] and headers["Access-Control-Allow-Origin"] == "*"
    assert events == b"event: update\ndata: hello\n\ndata: world\n\n"
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(b"GET /chat HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\n"
                     b"Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                     b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
        with sock.makefile("rb") as stream:
            assert stream.readline() == b"HTTP/1.1 101 Switching Protocols\r\n"
            assert http.client.parse_headers(stream)["Sec-WebSocket-Accept"] == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
            assert request(port, "/events")[0] == 503
            sock.sendall(bytes([129, 130, 1, 2, 3, 4, 105, 107]))
            assert stream.read(4) == b"\x81\x02hi"
    assert request(port, "/events")[0] == 200
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as conn:
        chunks = iter([b'--x\r\nContent-Disposition: form-data; name="file"\r\n\r\n',
                       b'\xff' * 65537, b'\r\n-', b'-x--\r\n'])
        conn.request("POST", "/", chunks, {"Content-Type": "multipart/form-data; boundary=x"},
                     encode_chunked=True)
        assert conn.getresponse().read() == b"65537"
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=5)) as conn:
        chunks = iter([b'--x\r\nContent-Disposition: form-data; name="file"\r\n\r\n',
                       b'a' * 70000, b'\r\n--x--\r\n'])
        conn.request("POST", "/", chunks, {"Content-Type": "multipart/form-data; boundary=x"},
                     encode_chunked=True)
        assert conn.getresponse().status == 413


def secure(port, cert, key):
    context = ssl.create_default_context(cafile=cert)
    context.set_alpn_protocols(["http/1.1"])
    try:
        with contextlib.closing(http.client.HTTPSConnection("localhost", port, context=context, timeout=5)) as conn:
            conn.request("GET", "/")
            conn.getresponse()
    except (ssl.SSLError, ConnectionResetError, http.client.RemoteDisconnected):
        pass
    else:
        raise AssertionError("mTLS allowed a missing certificate")
    context.load_cert_chain(cert, key)
    with contextlib.closing(http.client.HTTPSConnection("localhost", port, context=context, timeout=5)) as conn:
        conn.request("GET", "/")
        assert conn.getresponse().read() == b"http/1.1"
        conn.request("GET", "/peer")
        assert conn.getresponse().read() == b"127.0.0.1"
    context.set_alpn_protocols(["http/1.1", "h2"])
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        with context.wrap_socket(raw, server_hostname="localhost") as tls:
            assert tls.selected_alpn_protocol() == "h2"
            assert tls.recv(100) == b"h2 selected"


def main():
    with tempfile.TemporaryDirectory(prefix="web-protocols-") as tmp:
        root = Path(tmp)
        binary = root / "live"
        build_cmd = [str(resolve_kova_bin()), "build", "tests/live.kova", "-o", str(binary)]
        if platform.system() == "Linux":
            # std.tls loads system OpenSSL dynamically via dlopen, requiring glibc on Linux.
            build_cmd.append("--libc=gnu")
        run_checked(build_cmd, UNIT_TEST_DIR, "build:live")
        assets = root / "assets"
        assets.mkdir()
        data = b"abcdef012345"
        compressed = gzip.compress(data, mtime=42)
        (assets / "index.html").write_bytes(data)
        (assets / "index.html.gz").write_bytes(compressed)
        (assets / "big.bin").write_bytes(b"\x00\xff" * 50000)
        (assets / "escape").symlink_to(binary)
        with server(binary) as port:
            plain(port, compressed)
        cert, key = root / "cert.pem", root / "key.pem"
        subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                        "-keyout", key, "-out", cert], check=True, capture_output=True, timeout=30)
        with server(binary, WEB_CERT=cert, WEB_KEY=key, WEB_CA=cert) as port:
            secure(port, cert, key)
    print("Production protocol checks passed")


if __name__ == "__main__":
    main()
