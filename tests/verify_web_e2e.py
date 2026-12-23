#!/usr/bin/env python3
"""End-to-end live concurrent HTTP & graceful shutdown verification for `kova-pl/web`.

Compiles and executes:
1. `kova-web` package checks & pure-Kova unit test suite (`tests/web_unit_test.kova`)
2. `examples/tasks_api/` showcase REST API built on `kova-web`
3. Live HTTP verification against the running `tasks_api` binary:
   - Route groups (`/api/v1`), `:id` & `{id}` path parameters, query parameters
   - Automatic `404 Not Found` and `405 Method Not Allowed` with accurate `Allow` header
   - CORS `OPTIONS` preflight & `Access-Control-Allow-*` headers
   - `X-Request-Id` generation & propagation
   - `BodyLimit` middleware returning `413 Payload Too Large` JSON envelope
   - Custom Bearer Auth middleware (`401 Unauthorized` vs `200 OK`)
   - Full CRUD + optimistic concurrency (`409 Conflict`) + stats
   - TRUE CONCURRENCY TEST: 1 idle keep-alive TCP socket held open while 10 parallel
     HTTP requests on separate connections all finish immediately (< 200ms)
   - GRACEFUL SHUTDOWN TEST: send `SIGTERM` while keep-alive socket is open, assert
     clean exit code 0!
"""

from __future__ import annotations

import concurrent.futures
import http.client
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parent.parent
UNIT_TEST_DIR = REPO_ROOT / "tests" / "unit"
EXAMPLE_DIR = REPO_ROOT / "examples" / "tasks_api"
API_TOKEN = "kova-e2e-secret-token"
MAX_BODY = 512


def resolve_kova_bin() -> Path:
    env_override = os.environ.get("KOVA_BIN")
    if env_override:
        p = Path(env_override)
        if p.is_file():
            return p
        raise RuntimeError(f"KOVA_BIN does not exist: {p}")
    which_kova = shutil.which("kova")
    for candidate in (Path(which_kova),) if which_kova else ():
        if candidate and candidate.is_file():
            return candidate
    raise RuntimeError("Unable to locate kova compiler binary (set KOVA_BIN=/path/to/kova)")


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def http_req(
    port: int,
    method: str,
    path: str,
    body: Any | None = None,
    raw_body: bytes | None = None,
    headers: dict[str, str] | None = None,
    keep_alive: bool = False,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
    try:
        hdrs: dict[str, str] = {"Connection": "keep-alive" if keep_alive else "close"}
        payload: bytes | None = None
        if raw_body is not None:
            payload = raw_body
            hdrs.setdefault("Content-Type", "application/json")
        elif body is not None:
            payload = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        if headers:
            hdrs.update(headers)
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, data
    finally:
        conn.close()


def expect_json(
    status: int,
    headers: dict[str, str],
    data: bytes,
    expected_status: int,
    label: str,
) -> dict[str, Any]:
    if status != expected_status:
        raise AssertionError(
            f"[{label}] expected HTTP {expected_status}, got {status}: {data.decode('utf-8', 'replace')}"
        )
    ctype = headers.get("content-type", "")
    if not ctype.startswith("application/json"):
        raise AssertionError(f"[{label}] expected application/json Content-Type, got {ctype!r}")
    parsed = json.loads(data.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise AssertionError(f"[{label}] expected JSON object, got {parsed!r}")
    return parsed


def run_checked(cmd: list[str], cwd: Path, label: str) -> subprocess.CompletedProcess[str]:
    print(f"[{label}] {' '.join(cmd)}")
    res = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True)
    if res.stdout.strip():
        print(res.stdout.strip())
    if res.stderr.strip():
        print(res.stderr.strip(), file=sys.stderr)
    if res.returncode != 0:
        raise RuntimeError(f"[{label}] failed with exit code {res.returncode}")
    if "warning[" in res.stdout or "warning[" in res.stderr:
        raise AssertionError(f"[{label}] produced compiler warnings")
    return res


def start_server(binary: Path, port: int, log_path: Path) -> tuple[subprocess.Popen[bytes], Any]:
    env = os.environ.copy()
    env["KOVA_HOST"] = "127.0.0.1"
    env["KOVA_PORT"] = str(port)
    env["KOVA_API_TOKEN"] = API_TOKEN
    env["KOVA_MAX_BODY"] = str(MAX_BODY)

    log_file = open(log_path, "wb")
    proc = subprocess.Popen(
        [str(binary)],
        env=env,
        stdout=log_file,
        stderr=subprocess.STDOUT,
    )

    deadline = time.monotonic() + 5.0
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            log_file.flush()
            out = log_path.read_text(encoding="utf-8", errors="replace")
            raise RuntimeError(f"Server exited prematurely with code {proc.returncode}:\n{out}")
        try:
            st, hdrs, body = http_req(port, "GET", "/healthz")
            if st == 200:
                parsed = expect_json(st, hdrs, body, 200, "startup /healthz")
                assert parsed["status"] == "ok", parsed
                return proc, log_file
        except Exception as exc:
            last_err = exc
            time.sleep(0.05)

    proc.kill()
    proc.wait(timeout=3.0)
    log_file.close()
    raise RuntimeError(f"Timed out waiting for tasks_api on port {port}: {last_err}")


def main() -> int:
    kova_bin = resolve_kova_bin()
    passed = 0

    def mark(name: str) -> None:
        nonlocal passed
        passed += 1
        print(f"  [PASS] {name}")

    # Phase 1: Check library & run unit tests
    run_checked([str(kova_bin), "check", str(REPO_ROOT)], REPO_ROOT, "check:web")
    mark("kova check kova-web (zero errors/warnings)")

    run_checked([str(kova_bin), "fetch", str(UNIT_TEST_DIR)], UNIT_TEST_DIR, "fetch:unit")
    run_checked([str(kova_bin), "test", str(UNIT_TEST_DIR), "--sanitize=mem"], UNIT_TEST_DIR, "test:web")
    mark("kova test kova-web unit tests (--sanitize=mem, 0 leaks)")

    # Phase 2: Build examples/tasks_api
    run_checked([str(kova_bin), "fetch", str(EXAMPLE_DIR)], EXAMPLE_DIR, "fetch:tasks_api")

    with tempfile.TemporaryDirectory(prefix="kova-web-e2e-") as tmp:
        tmp_dir = Path(tmp)
        binary = tmp_dir / "tasks_api"
        log_path = tmp_dir / "tasks_api.log"

        run_checked(
            [str(kova_bin), "build", str(EXAMPLE_DIR), "-o", str(binary)],
            EXAMPLE_DIR,
            "build:tasks_api",
        )
        mark("kova build examples/tasks_api (zero errors/warnings)")

        port = find_free_port()
        proc, log_file = start_server(binary, port, log_path)
        idle_sock: socket.socket | None = None
        try:
            auth_hdr = {"Authorization": f"Bearer {API_TOKEN}"}

            # 1. Public /healthz + X-Request-Id generation & propagation
            st, hdrs, body = http_req(port, "GET", "/healthz")
            parsed = expect_json(st, hdrs, body, 200, "healthz")
            assert parsed["status"] == "ok"
            assert hdrs.get("x-request-id"), f"missing X-Request-Id: {hdrs}"
            assert parsed["request_id"] == hdrs["x-request-id"]
            assert hdrs.get("access-control-allow-origin") == "*"
            mark("GET /healthz + generated X-Request-Id + CORS header")

            st, hdrs, body = http_req(
                port, "GET", "/healthz", headers={"X-Request-Id": "e2e-trace-77"}
            )
            parsed = expect_json(st, hdrs, body, 200, "healthz propagated rid")
            assert hdrs.get("x-request-id") == "e2e-trace-77"
            assert parsed["request_id"] == "e2e-trace-77"
            mark("X-Request-Id propagation")

            # 2. CORS OPTIONS preflight (bypasses Auth on /api/v1/tasks)
            st, hdrs, body = http_req(
                port,
                "OPTIONS",
                "/api/v1/tasks",
                headers={
                    "Origin": "https://dashboard.kova.dev",
                    "Access-Control-Request-Method": "POST",
                },
            )
            assert st == 204, f"expected 204 preflight, got {st}"
            assert hdrs.get("access-control-allow-origin") == "*"
            assert "POST" in hdrs.get("access-control-allow-methods", "")
            assert "Authorization" in hdrs.get("access-control-allow-headers", "")
            mark("CORS OPTIONS preflight 204")

            # 3. Auth middleware: 401 without token or with wrong token
            st, hdrs, body = http_req(port, "GET", "/api/v1/tasks")
            err = expect_json(st, hdrs, body, 401, "missing auth")
            assert err["error"]["code"] == "unauthorized"

            st, hdrs, body = http_req(
                port, "GET", "/api/v1/tasks", headers={"Authorization": "Bearer wrong-token"}
            )
            err = expect_json(st, hdrs, body, 401, "wrong auth")
            assert err["error"]["code"] == "unauthorized"
            mark("Auth middleware rejects missing/invalid bearer token with 401")

            # 4. Route group CRUD: POST create, GET :id, PATCH {id}, query filters, DELETE :id
            st, hdrs, body = http_req(
                port,
                "POST",
                "/api/v1/tasks",
                body={"title": "Build kova-web", "description": "Fast & clean", "priority": 1},
                headers=auth_hdr,
            )
            t1 = expect_json(st, hdrs, body, 201, "create task 1")
            assert t1["id"] == 1 and t1["status"] == "todo" and t1["version"] == 1

            st, hdrs, body = http_req(
                port,
                "POST",
                "/api/v1/tasks",
                body={"title": "Write E2E", "status": "doing", "priority": 2},
                headers=auth_hdr,
            )
            t2 = expect_json(st, hdrs, body, 201, "create task 2")
            assert t2["id"] == 2 and t2["status"] == "doing"
            mark("POST /api/v1/tasks (201 Created with Auth)")

            # GET /api/v1/tasks/:id (colon param)
            st, hdrs, body = http_req(port, "GET", "/api/v1/tasks/1", headers=auth_hdr)
            got1 = expect_json(st, hdrs, body, 200, "get :id")
            assert got1["title"] == "Build kova-web"
            mark("GET /api/v1/tasks/:id (colon param)")

            # PATCH /api/v1/tasks/{id} (brace param) + optimistic lock 409
            st, hdrs, body = http_req(
                port,
                "PATCH",
                "/api/v1/tasks/1",
                body={"version": 1, "status": "done", "priority": 2},
                headers=auth_hdr,
            )
            patched = expect_json(st, hdrs, body, 200, "patch {id}")
            assert patched["status"] == "done" and patched["version"] == 2

            st, hdrs, body = http_req(
                port,
                "PATCH",
                "/api/v1/tasks/1",
                body={"version": 1, "status": "todo"},
                headers=auth_hdr,
            )
            conflict = expect_json(st, hdrs, body, 409, "patch stale version")
            assert conflict["error"]["code"] == "conflict"
            mark("PATCH /api/v1/tasks/{id} (brace param + 409 conflict)")

            # Query params (?status=doing&limit=1&offset=0)
            st, hdrs, body = http_req(
                port, "GET", "/api/v1/tasks?status=doing&limit=5&offset=0", headers=auth_hdr
            )
            listed = expect_json(st, hdrs, body, 200, "list query filter")
            assert listed["total"] == 1 and len(listed["items"]) == 1
            assert listed["items"][0]["id"] == 2
            mark("GET /api/v1/tasks?status=doing&limit=5&offset=0 (query params)")

            # Stats + custom per-request state propagated from Auth middleware
            st, hdrs, body = http_req(port, "GET", "/api/v1/stats", headers=auth_hdr)
            stats = expect_json(st, hdrs, body, 200, "stats")
            assert stats == {"total": 2, "todo": 0, "doing": 1, "done": 1}, stats
            assert hdrs.get("x-auth-subject") == "api-client"
            mark("GET /api/v1/stats + per-request Auth state propagation")

            # 5. 404 Not Found & 405 Method Not Allowed + Allow header
            st, hdrs, body = http_req(port, "GET", "/api/v1/nonexistent", headers=auth_hdr)
            e404 = expect_json(st, hdrs, body, 404, "404 route")
            assert e404["error"]["code"] == "not_found"

            st, hdrs, body = http_req(port, "DELETE", "/healthz")
            e405 = expect_json(st, hdrs, body, 405, "405 /healthz")
            assert e405["error"]["code"] == "method_not_allowed"
            assert hdrs.get("allow") == "GET", f"unexpected Allow header: {hdrs}"

            st, hdrs, body = http_req(port, "PUT", "/api/v1/tasks/1", headers=auth_hdr)
            e405_task = expect_json(st, hdrs, body, 405, "405 /api/v1/tasks/1")
            assert e405_task["error"]["code"] == "method_not_allowed"
            assert hdrs.get("allow") == "GET, PATCH, DELETE", f"unexpected Allow: {hdrs}"
            mark("Automatic 404 and 405 + accurate Allow header")

            # 6. BodyLimit middleware -> 413 Payload Too Large JSON envelope
            oversized = json.dumps({"title": "x" * (MAX_BODY + 200)}).encode("utf-8")
            st, hdrs, body = http_req(
                port, "POST", "/api/v1/tasks", raw_body=oversized, headers=auth_hdr
            )
            e413 = expect_json(st, hdrs, body, 413, "413 body limit")
            assert e413["error"]["code"] == "payload_too_large"
            mark("BodyLimit middleware returns 413 JSON error")

            # DELETE /api/v1/tasks/:id
            st, hdrs, body = http_req(port, "DELETE", "/api/v1/tasks/2", headers=auth_hdr)
            assert st == 204 and body == b"", f"expected 204 delete, got {st} {body!r}"
            mark("DELETE /api/v1/tasks/:id (204 No Content)")

            # 6b. ctx.json_valid[CreateUser]()? live E2E: 201 OK, 400 malformed JSON, 422 validation errors
            st, hdrs, body = http_req(
                port,
                "POST",
                "/api/v1/users",
                body={
                    "username": "ada_lovelace",
                    "email": "ada@example.com",
                    "age": 36,
                    "role": "admin",
                    "nickname": "ada",
                    "tags": [{"name": "kova2026"}],
                },
                headers=auth_hdr,
            )
            u_ok = expect_json(st, hdrs, body, 201, "create valid user")
            assert u_ok["username"] == "ada_lovelace" and u_ok["email"] == "ada@example.com"
            assert u_ok["age"] == 36 and u_ok["role"] == "admin"
            mark("POST /api/v1/users valid payload -> 201 Created")

            # Malformed JSON -> 400 Bad Request
            st, hdrs, body = http_req(
                port, "POST", "/api/v1/users", raw_body=b"{malformed json", headers=auth_hdr
            )
            u_400_syn = expect_json(st, hdrs, body, 400, "malformed JSON syntax")
            assert u_400_syn["error"]["code"] == "bad_request"

            st, hdrs, body = http_req(
                port, "POST", "/api/v1/users", body={"username": "ada_lovelace"}, headers=auth_hdr
            )
            u_400_miss = expect_json(st, hdrs, body, 400, "missing required JSON fields")
            assert u_400_miss["error"]["code"] == "bad_request"
            mark("POST /api/v1/users malformed/incomplete JSON -> 400 Bad Request")

            # Valid JSON + failing @validate rules -> 422 Unprocessable Entity
            st, hdrs, body = http_req(
                port,
                "POST",
                "/api/v1/users",
                body={
                    "username": "ab",
                    "email": "not-an-email",
                    "age": 12,
                    "role": "superuser",
                    "nickname": "x",
                    "tags": [{"name": "!"}],
                },
                headers=auth_hdr,
            )
            u_422 = expect_json(st, hdrs, body, 422, "validation failure")
            assert u_422["error"]["code"] == "validation_failed", u_422
            field_errs = u_422["error"]["errors"]
            assert isinstance(field_errs, list) and len(field_errs) >= 7, u_422
            err_pairs = {(e["field"], e["code"]) for e in field_errs}
            assert ("username", "min_len") in err_pairs, err_pairs
            assert ("email", "email") in err_pairs, err_pairs
            assert ("age", "min") in err_pairs, err_pairs
            assert ("role", "one_of") in err_pairs, err_pairs
            assert ("nickname", "min_len") in err_pairs, err_pairs
            assert ("tags[0].name", "min_len") in err_pairs, err_pairs
            assert ("tags[0].name", "ascii_alnum") in err_pairs, err_pairs
            assert all(isinstance(e.get("message"), str) and len(e["message"]) > 0 for e in field_errs)

            # Upper range bound + empty nested Vec -> 422
            st, hdrs, body = http_req(
                port,
                "POST",
                "/api/v1/users",
                body={
                    "username": "grace",
                    "email": "grace@example.org",
                    "age": 150,
                    "role": "member",
                    "tags": [],
                },
                headers=auth_hdr,
            )
            u_422_upper = expect_json(st, hdrs, body, 422, "validation upper range failure")
            upper_pairs = {(e["field"], e["code"]) for e in u_422_upper["error"]["errors"]}
            assert ("age", "max") in upper_pairs, upper_pairs
            assert ("tags", "min_len") in upper_pairs, upper_pairs
            mark("POST /api/v1/users failing @validate rules -> 422 Unprocessable Entity with field errors JSON")

            # 7. TRUE CONCURRENCY TEST:
            # Open 1 slow/idle keep-alive TCP socket, send 1 request, hold it open idle!
            idle_sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
            idle_sock.sendall(
                b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n"
            )
            first_chunk = idle_sock.recv(4096)
            assert b"200 OK" in first_chunk and b"keep-alive" in first_chunk.lower(), first_chunk

            # While idle_sock stays open and silent, fire 10 parallel HTTP requests!
            def parallel_worker(idx: int) -> tuple[int, int]:
                s, h, b = http_req(
                    port,
                    "GET",
                    "/api/v1/tasks/1",
                    headers={**auth_hdr, "X-Request-Id": f"conc-{idx}"},
                )
                obj = expect_json(s, h, b, 200, f"concurrent-{idx}")
                assert obj["id"] == 1
                assert h.get("x-request-id") == f"conc-{idx}"
                return idx, s

            t_start = time.monotonic()
            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
                futs = [pool.submit(parallel_worker, i) for i in range(10)]
                results = [f.result(timeout=3.0) for f in futs]
            elapsed_ms = (time.monotonic() - t_start) * 1000.0
            assert len(results) == 10
            assert elapsed_ms < 200.0, (
                f"Expected 10 parallel requests to finish < 200ms while keep-alive is idle, "
                f"took {elapsed_ms:.1f}ms"
            )
            mark(f"TRUE CONCURRENCY: 10 parallel requests finished in {elapsed_ms:.1f}ms (< 200ms) while idle keep-alive held open")

            # 8. GRACEFUL SHUTDOWN TEST:
            # Send SIGTERM while idle keep-alive socket is still connected; assert exit code 0!
            t_sig = time.monotonic()
            proc.send_signal(signal.SIGTERM)
            rc = proc.wait(timeout=5.0)
            drain_ms = (time.monotonic() - t_sig) * 1000.0
            assert rc == 0, f"Expected clean exit code 0 on SIGTERM, got {rc}"
            mark(f"GRACEFUL SHUTDOWN: SIGTERM drained cleanly with exit code 0 in {drain_ms:.1f}ms")

            # Verify access logs were emitted
            log_file.flush()
            logs = log_path.read_text(encoding="utf-8", errors="replace")
            assert "ready host=127.0.0.1" in logs, logs
            assert "access method=GET path=/healthz status=200" in logs, logs
            assert "request_id=e2e-trace-77" in logs, logs
            mark("AccessLog structured output verified in server logs")

        finally:
            if idle_sock is not None:
                try:
                    idle_sock.close()
                except Exception:
                    pass
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=3.0)
            log_file.close()

    print(f"\nALL {passed} E2E CHECKS PASSED 100%!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
