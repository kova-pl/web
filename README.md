# `kova-pl/web` (`package web`)

High-level, ergonomic, production HTTP Web Framework for **Kova** — built cleanly on top of `std.http`, `std.task`, `std.sync`, and `std.signal`.

**Kova 高层生产级 Web 框架 (`package web`)** — 基于 `std.http`、`std.task`、`std.sync` 与 `std.signal` 构建，提供声明式路由、嵌套路由组、闭包处理器、可组合中间件管线、并发协程连接调度与优雅停机能力。

---

## Core Features / 核心特性

- **`Ctx` Extractors & Typed Responses (`src/context.kova`)**
  - Path params (`ctx.param("id")`, `ctx.param_i64("id")`), percent-decoded query map (`ctx.query("status")`, `ctx.query_i64("limit")`, `ctx.query_bool(...)`), case-insensitive headers (`ctx.header("authorization")`), cookies (`ctx.cookie("sid")`), bounded body guard (`ctx.body_text(max_bytes)`), validated JSON extraction (`ctx.json[T]()`, `ctx.json_valid[T]()?` with automatic `400 Bad Request` / `422 Unprocessable Entity` field errors via `std.validate`), `request_id`, deadline tracking, and per-request key-value state (`ctx.with_state(...)` / `ctx.state(...)`).
  - `Response` builders: `Response.ok_json`, `Response.created_json`, `Response.json`, `Response.text`, `Response.no_content`, `Response.redirect`, `Response.error(WebError)` with uniform `{"error":{"code":"...","message":"..."}}` JSON envelopes and CRLF-safe custom headers.
- **Declarative `Router`, Nested `.group()` & Capturing Closures (`src/router.kova`)**
  - Supports **both** `:id` and `{id}` path parameter syntax, plus `*rest` catch-all wildcards with deterministic precedence (`literal > param > wildcard`).
  - `.group("/api/v1")` nested route prefixing with group-scoped middlewares (e.g. Bearer Auth / Role guards).
  - Real capturing closure handlers (`|ctx| app.handle_list(ctx)`) and fallible `*_try` routes (`fn(Ctx) -> Result[Response, WebError]`).
  - Automatic `404 Not Found` and `405 Method Not Allowed` with accurate `Allow` header.
- **Composable `Middleware` Pipeline (`src/middleware.kova`)**
  - `Next` continuation (`fn(Ctx, Next) -> Response`) with built-in production middlewares:
    - `RequestId` (`X-Request-Id` generation & propagation)
    - `AccessLog` (structured access logging with `method`, `path`, `status`, `latency_us`, `request_id`, plus custom sink support)
    - `Recovery` (fault & invalid-status boundary)
    - `BodyLimit(max_bytes)` (automatic JSON `413 Payload Too Large`)
    - `Cors(CorsConfig)` (`Access-Control-Allow-*` + automatic `OPTIONS` preflight `204`)
    - `ConcurrencyLimit(max_inflight)` (`PermitPool`-backed backpressure -> `503 Service Unavailable`)
    - `Timeout(Duration)` (request deadline propagation + `504 Gateway Timeout`)
    - Custom user middleware closures (Bearer Auth, RBAC, tracing, etc.).
- **Concurrent Coroutine `WebServer` + Graceful Shutdown (`src/server.kova`)**
  - `WebServer.new(router).bind(host, port).with_max_body(bytes).with_keep_alive(bool).serve()`
  - Per-connection virtual-thread coroutine dispatch via `TaskMgr.isolated` + `TaskScope`: idle keep-alive clients never block concurrent requests.
  - Native `std.signal.ShutdownSignal` (`SIGINT` / `SIGTERM`) wiring with `ServerShutdown` in-flight drain.

---

## Quickstart / 快速开始

### 1. Add `web` to `mod.kova` / 在 `mod.kova` 中声明依赖

```kova
Mod {
    name: "my_service",
    version: "0.1.0",
    allow_experimental: ["std.http", "std.fs", "std.compress", "std.tls", "std.signal", "std.validate"],
    deps: {
        web: { path: "../kova-web" },
    },
}
```

The 0.5 file compiler resolves local imports next to the entry file. The test and example directories include a relative `web` link to `src`. When using the same layout in a local checkout, point the link beside your entry file at this package's `src` directory.

### 2. Define Routes, Middleware & Start `WebServer` / 定义路由与启动服务

```kova
package my_service

import std.fmt.{fmt_i64}
import std.time.{Duration}
import web.{
    AccessLog, BodyLimit, ConcurrencyLimit, Cors, Ctx, Next,
    Recovery, RequestId, Response, Router, Timeout, WebError, WebServer,
}

fn main() -> i64 {
    let router = Router.new()
    defer router.destroy()

    // Global middleware pipeline / 全局中间件管线
    let _ = router.use_middleware(Recovery.new())
    let _ = router.use_middleware(RequestId.new())
    let _ = router.use_middleware(AccessLog.new())
    let _ = router.use_middleware(Cors.permissive())
    let _ = router.use_middleware(BodyLimit.new(65536))
    let _ = router.use_middleware(ConcurrencyLimit.new(512))
    let _ = router.use_middleware(Timeout.new(Duration.from_secs(10)))

    // Public endpoint / 公开路由
    let _ = router.get("/healthz", |ctx: Ctx| -> Response {
        return Response.ok_json("{\"status\":\"ok\",\"request_id\":\"" + ctx.request_id + "\"}")
    })

    // Authenticated route group supporting both `:id` and `{id}` / 带鉴权的嵌套路由组
    let mut v1 = router.group("/api/v1")
    let token = "secret-token"
    v1 = v1.use_middleware(|ctx: Ctx, next: Next| -> Response {
        if ctx.header("authorization") != Some("Bearer " + token) {
            return Response.error(WebError.Unauthorized("invalid bearer token"))
        }
        return next.run(ctx.with_state("auth_subject", "api-client"))
    })

    let _ = v1.get_try("/items/:id", |ctx: Ctx| -> Result[Response, WebError] {
        let id = ctx.param_i64("id")?
        return Ok(Response.ok_json("{\"id\":" + fmt_i64(id) + "}"))
    })
    let _ = v1.patch("/items/{id}", |ctx: Ctx| -> Response {
        let id = ctx.param("id") ?? ""
        return Response.ok_json("{\"updated\":\"" + id + "\"}")
    })

    WebServer.new(router)
        .bind("127.0.0.1", 8080)
        .with_max_body(65536)
        .with_keep_alive(true)
        .serve() catch _ { return 1 }

    return 0
}
```

---

## Production routes / 生产路由

See [the live test server](tests/unit/tests/live.kova) for a compiling example. Keep captured values in the scope that calls `serve()`. Kova 0.5 can allocate a returned closure’s environment on the stack. Register global callbacks with `router.use_middleware(middleware_fn(callback))`, group callbacks with `group.use_middleware(callback)`, and built-in group middleware with `group.layer(...)`. For JSON input, implement `JsonBody.from_json_body` by calling the DTO’s derived `from_json_typed` as in [tasks_api](examples/tasks_api/src/main.kova).

### TLS and client certificates

```kova
let config = TlsConfig.new("server.pem", "server.key").with_client_ca("clients.pem")
let server = WebServer.new(router).bind("127.0.0.1", 8443).with_tls(config)
```

Omit `with_client_ca` for server-only TLS. Certificates load before the ready callback. `ctx.alpn()` returns the negotiated protocol or `None`. HTTP/1.1 is the default. Adding `with_h2(handler)` advertises `h2` first and passes that connection to the handler as a borrowed `std.tls.TlsStream`. The handler supplies HTTP/2 framing and routing. The TLS adapter uses the Kova 0.5 runtime ABI for client CA configuration and managed HTTP sockets. Recheck it when upgrading the compiler or stdlib.

### HTTP/2, QUIC, and HTTP/3 transport (`web.transport.*`)

Backend-agnostic, RAII (`@unique` + `Drop`) transport modules live under `src/transport/`:

- **`web.transport.h2`**: `H2Config`, `H2Header`, `H2Request`, `H2Response`, `H2FlowWindow`, `H2ClientConn`, `H2ServerConn`, `H2Listener`, `H2Err`, multiplexed streams, flow control (`consume_window`, `flow_window`), `ping`, `goaway`, `reset_stream`, `serve_router`, and `serve_h2_tls_stream` (for `TlsConfig.with_h2(...)`).
- **`web.transport.quic`**: `QuicConfig`, `QuicEndpoint`, `QuicConn`, `QuicStreamId`, `QuicStreamChunk`, `QuicErr`, bidirectional and unidirectional streams, stream reset / stop-sending, and unreliable datagrams over UDP.
- **`web.transport.h3`**: `H3Config`, `H3Header`, `H3Request`, `H3Response`, `H3Client`, `H3Server`, `H3Err`, QPACK header compression, multiplexed request/response framing over QUIC, `serve_requests` router integration, and `alt_svc_middleware`.

Build the native transport archive and run the full loopback, `curl --http2` interoperability, and `--sanitize=mem` verification suite:

```bash
python3 scripts/build_native.py
python3 tests/verify_transport_h2_h3.py
```

### Multipart uploads

Call `ctx.multipart(MultipartLimits { max_parts: 8, max_part_bytes: 1048576, max_total_bytes: 4194304 })` once in the handler. Call `next_part()` for metadata, then `read_chunk()` until `None` for each part. Release each returned `Bytes` after processing it. Each chunk contains at most 8192 bytes. Part headers are capped at 16 KiB. Treat filenames as untrusted metadata. Map `TooLarge` and `TooManyParts` to 413 in the handler.

The total budget includes headers and delimiters. Set `with_max_body`, `with_wire_max_body` and any `BodyLimit` middleware accordingly. The server closes multipart connections after the response because a handler can leave data unread.

### Static assets and streams

```kova
let _ = router.static_files("/assets", StaticConfig {
    root: "public", index_file: "index.html", max_age: 3600,
    precompressed: true, dynamic: true,
})
let _ = router.ws("/echo", |_ctx: Ctx, mut socket: WsConn| -> void {
    let frame = socket.read_frame() catch { return }
    socket.write_frame(move frame) catch {}
})
let _ = router.sse("/events", |_ctx: Ctx, mut stream: SseStream| -> void {
    stream.push(SseEvent.named("status", "ready")) catch {}
})
```

Import `WsConn` and `StaticConfig` from `web` and `SseStream` and `SseEvent` from `std.http.sse`. Static files are read into memory up to `max_file_bytes` (16 MiB by default). The server looks for `.zst`, `.br` and `.gz` sidecars. Dynamic compression is opt-in. ETags and single byte ranges refer to the selected representation.

Stream callbacks run after middleware accepts the initial response. Returning from the callback ends the stream. WebSocket reads require masked client frames and enforce the server body limit per frame. The application handles control frames and message assembly. SSE uses the standard library’s chunked writer and its response byte budget.

## Project Layout / 目录结构

```text
kova-web/
├── mod.kova                 # Package manifest (`package web`)
├── README.md                # Bilingual API & quickstart guide
├── src/
│   ├── lib.kova             # Package entry & convenience constructors
│   ├── context.kova         # Ctx, RouteParams, QueryMap, Response, WebError
│   ├── middleware.kova      # Next pipeline & 7 built-in middlewares
│   ├── router.kova          # Router, RouteGroup, :id/{id}/*wild matcher, 404/405
│   ├── multipart.kova       # Bounded multipart reader
│   ├── static_files.kova    # Confined static files, validators and ranges
│   ├── streams.kova         # WebSocket and SSE connections
│   ├── tls.kova             # Prepared TLS, mTLS and ALPN
│   └── server.kova          # Concurrent coroutine WebServer + std.signal drain
├── examples/
│   └── tasks_api/           # Full REST API showcase (Auth + CRUD + Concurrency)
└── tests/
    ├── unit/tests/          # Pure-Kova unit tests and live fixture
    ├── verify_web_protocols.py  # Live TLS, uploads, static files, WS and SSE
    └── verify_web_e2e.py    # Live concurrent keep-alive & SIGTERM E2E verifier
```

---

## Running Tests & Verification / 运行测试与端到端验证

```bash
# Type-check library / 静态类型与效果检查
kova check src/lib.kova

# Run pure-Kova unit tests / 运行单元测试
kova test tests/unit/tests/web_test.kova --sanitize=mem

# Run full live concurrent HTTP + keep-alive + SIGTERM graceful shutdown E2E suite
# 运行完整实时并发 HTTP + Keep-Alive + SIGTERM 优雅停机端到端验证
python3 tests/verify_web_e2e.py
# Requires openssl for temporary test certificates
python3 tests/verify_web_protocols.py
```

## Security, contracts and in-process testing

See [the executable examples](tests/unit/tests/prod_security_openapi_test.kova) for the imports, key setup and complete tests.

### Middleware configuration

Register `SecurityHeaders.new()` before guards to cover rejected requests. Use `SecurityHeaders { csp: "...", hsts: "" }.middleware()` to override the default policy or omit a header. Existing handler headers take precedence.

- `JwtAuth.new(keys, issuer, audience)` verifies EdDSA bearer tokens. Supply `Jwks { keys: [...] }` with unique `kid` values and Ed25519 public keys encoded as unpadded base64url in `Jwk.x`. Keep the backing slice alive while serving. Use `jwt_sign(kid, seed, claims_json)` with a 32-byte seed. The verifier requires integer `exp`, matching `iss` and matching string or array `aud`. It checks `nbf` and `iat` when present. Read the verified JSON from `ctx.state("jwt_claims")`. The accepted JOSE header fields are `alg`, `kid` and optional `typ: JWT`.
- `SessionMiddleware.new(store)` loads `ctx.state("session")` from a signed cookie. Create the store with `SessionStore.new(secret, ttl_seconds)` and an independent random secret of at least 32 bytes. Issue a cookie with `store.save(ctx, response, value)`. Contents are readable. Keep secrets out of the payload. Clearing the browser cookie with `store.cookie.clear(response)` leaves previously issued copies valid until expiry. Check server-side state when immediate revocation is required.
- `CsrfGuard.new()` compares the `csrf` cookie against `X-CSRF-Token` or a URL-encoded `_csrf` field. Issue an unpredictable token and supply it to the client. The form fallback reads at most 64 KiB. GET, HEAD and OPTIONS bypass this check.
- `RealIp.from_header("10.0.0.0/8,127.0.0.1", "X-Forwarded-For")` reads only the configured header behind a trusted peer. Use `RealIp.new(trusted)` for automatic selection only when the edge sanitizes all three supported headers. Read `ctx.state("real_ip")` for the resolved client and `ctx.peer_ip` for the transport peer.

### Contract registration

Call `describe` immediately after each route during single-threaded setup. Tags are comma-separated. Request and response schemas refer to component names. Supply trusted JSON objects for `schemas`, `security_schemes` and custom `responses`. Custom responses replace the default 200 response. The built-in security scheme is named `bearerAuth`.

```kova
let _ = router.get("/items/:id", handler).describe(RouteMeta {
    summary: "Read item", operation_id: "readItem", tags: "items",
    response_schema: "Item", security: "bearerAuth",
})
let info = OpenApiInfo {
    title: "Items", version: "1",
    schemas: "{\"Item\":" + json_schema[Item]() + "}",
}
let _ = router.serve_openapi("/openapi.json", info)
```

Register the document last to capture a snapshot. Use `router.openapi_json(info)` for direct generation. The schema helper maps scalar types, optional fields, array lengths and common `@validate` constraints. Supply explicit component JSON for nested object properties and array element schemas.

### Deterministic requests

```kova
let clock = VirtualClock.new(100)
defer clock.destroy()
let app = TestApp.new(router).with_clock(clock)
let req = app.get("/items/42").header("Authorization", "Bearer " + token)
let before = req.send()
clock.advance(Duration.from_secs(60))
let after = req.send()
```

The shared clock advances both request deadlines and Unix time. Advance it inside a handler to exercise timeout boundaries. For a frozen snapshot, bind the instant during client construction and dispatch after the scope returns.

```kova
let slot = VirtualClock.slot()
let frozen = slot.with(clock.timestamp_ns(), || { return TestApp.new(router) })
let result = frozen.get("/items/42").send()
```

TestApp borrows the router and dispatches through `handle_ctx`. Use `.peer(ip)` to simulate transport metadata, `.bytes(buffer)` for a borrowed `Bytes` payload and `.json(body)` for JSON text. Decode the response with `result.json[MyDto]()` for a `JsonBody` type.
