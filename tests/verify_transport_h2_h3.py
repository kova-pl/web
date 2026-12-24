#!/usr/bin/env python3
"""End-to-end verification for `kova-pl/web` Tier 2A HTTP/2, QUIC, and HTTP/3 transport.

Verifies:
1. CEO hard requirement: zero vendor/library names in public Kova transport modules
   and private C ABI header (`native/include/kova_web_transport_abi.h`).
2. Native pure-C build (`libkova_web_transport.a`) and C ABI loopback tests (`ctest`).
3. Full Kova loopback suite (`tests/unit/tests/transport_h2_h3_test.kova`) under
   `--sanitize=mem` (zero leaks):
   - HTTP/2 sans-IO multiplexed streams, streaming DATA, flow control, PING, GOAWAY
   - HTTP/2 TCP (`h2c`) multiplexed client<->server + `web.Router`
   - HTTP/2 TLS 1.3 ALPN (`h2`) client<->server + `web.Router`
   - QUIC localhost UDP handshake, bidi/uni streams, RFC 9221 datagrams
   - HTTP/3 localhost UDP QPACK multiplexed client<->server + `web.Router` + `Alt-Svc`
4. External RFC 9113 wire interoperability via `curl`:
   - `curl --http2-prior-knowledge` against `H2Listener.bind_h2c`
   - `curl --http2 --cacert` against `H2Listener.bind_tls`
   - `curl --http2 --cacert` against `WebServer.with_tls(TlsConfig.with_h2(serve_h2_tls_stream))`
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from verify_web_e2e import UNIT_TEST_DIR, resolve_kova_bin

REPO_ROOT = Path(__file__).resolve().parent.parent
NATIVE_BUILD_DIR = REPO_ROOT / "native" / "build"

FORBIDDEN_VENDORS = (
    "nghttp2",
    "ngtcp2",
    "nghttp3",
    "quiche",
    "quinn",
    "openssl",
    "boringssl",
    "gnutls",
    "wolfssl",
)


def check_backend_agnostic_surface() -> None:
    targets = sorted((REPO_ROOT / "src" / "transport").glob("*.kova"))
    targets.append(REPO_ROOT / "src" / "middleware.kova")
    targets.append(REPO_ROOT / "native" / "include" / "kova_web_transport_abi.h")
    assert targets, "No transport public files found"
    # Substring match (no \b) so prefixed/suffixed identifiers cannot slip past.
    pattern = re.compile("(" + "|".join(FORBIDDEN_VENDORS) + ")", re.IGNORECASE)
    violations: list[str] = []
    for path in targets:
        text = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), 1):
            m = pattern.search(line)
            if m:
                violations.append(f"{path.relative_to(REPO_ROOT)}:{lineno}: matched '{m.group(1)}'")
    if violations:
        raise AssertionError("Vendor name leaked into public API/ABI:\n" + "\n".join(violations))
    print(f"  [PASS] Backend-agnostic audit: 0 vendor names across {len(targets)} public API/ABI files")


def ensure_native_built() -> list[str]:
    link_args_file = NATIVE_BUILD_DIR / "link_args.txt"
    archive = NATIVE_BUILD_DIR / "libkova_web_transport.a"
    if not archive.is_file() or not link_args_file.is_file():
        cmd = [sys.executable, str(REPO_ROOT / "scripts" / "build_native.py")]
        subprocess.run(cmd, check=True)
    else:
        subprocess.run(
            ["ctest", "--test-dir", str(NATIVE_BUILD_DIR), "--output-on-failure"],
            check=True,
        )
    flags = [ln.strip() for ln in link_args_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
    print(f"  [PASS] Native pure-C archive + C ABI loopback tests ({len(flags)} link flags)")
    return flags


def generate_self_signed_cert(root: Path) -> tuple[Path, Path]:
    cert = root / "cert.pem"
    key = root / "key.pem"
    subprocess.run(
        [
            "openssl", "req", "-newkey", "rsa:2048", "-nodes", "-x509", "-days", "1",
            "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
            "-keyout", str(key), "-out", str(cert),
        ],
        check=True,
        capture_output=True,
        timeout=30,
    )
    return cert, key


def start_interop_server(binary: Path, env_extra: dict[str, str]) -> tuple[subprocess.Popen[str], int]:
    env = {**os.environ, **env_extra}
    proc = subprocess.Popen(
        [str(binary)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    assert proc.stdout is not None
    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        line = proc.stdout.readline()
        if line.startswith("READY:"):
            return proc, int(line.split(":", 1)[1].strip())
        if proc.poll() is not None:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"interop server exited early ({proc.returncode}): {err}")
        time.sleep(0.02)
    proc.kill()
    raise RuntimeError("Timed out waiting for interop server READY line")


def stop_proc(proc: subprocess.Popen[str], graceful: bool = False) -> None:
    if proc.poll() is None:
        if graceful:
            proc.send_signal(signal.SIGTERM)
        else:
            proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def run_curl_h2_interop(kova_bin: Path, link_flags: list[str], tmp: Path, cert: Path, key: Path) -> None:
    is_ci = bool(os.environ.get("CI"))
    curl = shutil.which("curl")
    if not curl:
        if is_ci:
            raise AssertionError("curl is required in CI for HTTP/2 wire interoperability checks")
        print("  [SKIP] curl not available")
        return
    ver = subprocess.check_output([curl, "--version"], text=True)
    if "HTTP2" not in ver:
        if is_ci:
            raise AssertionError("curl with HTTP2 support is required in CI")
        print("  [SKIP] curl lacks HTTP2 support")
        return

    server_bin = tmp / "h2_interop_server"
    cmd = [str(kova_bin), "build", "tests/h2_interop_server.kova", "-o", str(server_bin), *link_flags]
    subprocess.run(cmd, cwd=str(UNIT_TEST_DIR), check=True)

    # 1. h2c prior-knowledge interop (2 connections: GET + POST)
    proc, port = start_interop_server(
        server_bin,
        {"H2_MODE": "h2c", "H2_MAX_CONNS": "2", "H2_MAX_REQS": "1"},
    )
    try:
        out1 = subprocess.check_output(
            [curl, "-fsS", "--http2-prior-knowledge", f"http://127.0.0.1:{port}/ping/curl-h2c"],
            text=True,
            timeout=10,
        )
        assert '"hello":"curl-h2c"' in out1 and '"proto":"h2c"' in out1, out1

        out2 = subprocess.check_output(
            [curl, "-fsS", "--http2-prior-knowledge", "-X", "POST", "-d", "wire-payload",
             f"http://127.0.0.1:{port}/echo"],
            text=True,
            timeout=10,
        )
        assert out2 == "wire-payload", out2
        proc.wait(timeout=5)
    finally:
        stop_proc(proc)
    print("  [PASS] curl --http2-prior-knowledge interop (GET + POST)")

    # 2. TLS ALPN h2 interop via H2Listener.bind_tls
    proc, port = start_interop_server(
        server_bin,
        {"H2_MODE": "tls", "H2_CERT": str(cert), "H2_KEY": str(key), "H2_MAX_REQS": "1"},
    )
    try:
        out = subprocess.check_output(
            [curl, "-fsS", "--http2", "--cacert", str(cert),
             "--resolve", f"localhost:{port}:127.0.0.1",
             f"https://localhost:{port}/ping/curl-tls"],
            text=True,
            timeout=10,
        )
        assert '"hello":"curl-tls"' in out and '"proto":"h2"' in out, out
        proc.wait(timeout=5)
    finally:
        stop_proc(proc)
    print("  [PASS] curl --http2 TLS ALPN interop (H2Listener.bind_tls)")

    # 3. WebServer.with_tls(TlsConfig.with_h2(serve_h2_tls_stream)) interop
    proc, port = start_interop_server(
        server_bin,
        {"H2_MODE": "webserver_tls", "H2_CERT": str(cert), "H2_KEY": str(key)},
    )
    try:
        out = subprocess.check_output(
            [curl, "-fsS", "--http2", "--cacert", str(cert),
             "--resolve", f"localhost:{port}:127.0.0.1",
             f"https://localhost:{port}/ping/webserver-h2"],
            text=True,
            timeout=10,
        )
        assert '"hello":"webserver-h2"' in out and '"proto":"h2"' in out, out
    finally:
        stop_proc(proc, graceful=True)
    print("  [PASS] curl --http2 WebServer.with_tls + serve_h2_tls_stream interop")


def main() -> int:
    kova_bin = resolve_kova_bin()
    check_backend_agnostic_surface()
    link_flags = ensure_native_built()

    with tempfile.TemporaryDirectory(prefix="kova-web-transport-") as tmpdir:
        tmp = Path(tmpdir)
        cert, key = generate_self_signed_cert(tmp)
        env = {**os.environ, "KOVA_TEST_CERT": str(cert), "KOVA_TEST_KEY": str(key)}

        test_cmd = [
            str(kova_bin), "test", "tests/transport_h2_h3_test.kova",
            "--sanitize=mem", *link_flags,
        ]
        print(f"[test:transport] {' '.join(test_cmd)}")
        subprocess.run(test_cmd, cwd=str(UNIT_TEST_DIR), env=env, check=True)
        print("  [PASS] Kova H2/QUIC/H3 loopback tests (--sanitize=mem, 0 leaks)")

        run_curl_h2_interop(kova_bin, link_flags, tmp, cert, key)

    print("\nALL TIER 2A H2/QUIC/H3 TRANSPORT CHECKS PASSED 100%!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
