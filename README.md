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
    allow_experimental: ["std.http", "std.signal", "std.validate"],
    deps: {
        web: { path: "../kova-web" },
    },
}
```

### 2. Define Routes, Middleware & Start `WebServer` / 定义路由与启动服务

```kova
package my_service

import std.time.{Duration}
import web.{
    AccessLog, BodyLimit, ConcurrencyLimit, Cors, Ctx, Middleware, Next,
    Recovery, RequestId, Response, Router, Timeout, WebError, WebServer,
}

fn require_bearer(token: String) -> Middleware {
    return |ctx: Ctx, next: Next| -> Response {
        if ctx.header("authorization") != Some("Bearer " + token) {
            return Response.error(WebError.Unauthorized("invalid bearer token"))
        }
        return next.run(ctx.with_state("auth_subject", "api-client"))
    }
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
    v1 = v1.use_middleware(require_bearer("secret-token"))

    let _ = v1.get_try("/items/:id", |ctx: Ctx| -> Result[Response, WebError] {
        let id = ctx.param_i64("id")?
        return Ok(Response.ok_json("{\"id\":" + std.fmt.fmt_i64(id) + "}"))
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
│   └── server.kova          # Concurrent coroutine WebServer + std.signal drain
├── examples/
│   └── tasks_api/           # Full REST API showcase (Auth + CRUD + Concurrency)
└── tests/
    ├── web_unit_test.kova   # Pure-Kova unit test suite
    └── verify_web_e2e.py    # Live concurrent keep-alive & SIGTERM E2E verifier
```

---

## Running Tests & Verification / 运行测试与端到端验证

```bash
# Type-check library / 静态类型与效果检查
kova check .

# Run pure-Kova unit tests / 运行单元测试
kova fetch tests/unit && kova test tests/unit

# Run full live concurrent HTTP + keep-alive + SIGTERM graceful shutdown E2E suite
# 运行完整实时并发 HTTP + Keep-Alive + SIGTERM 优雅停机端到端验证
python3 tests/verify_web_e2e.py
```
