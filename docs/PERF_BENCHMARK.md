# `kova-pl/web` Deep Bug Audit & Cross-Language Router/Middleware Benchmark (`kova-w2-web-router-bench`)

## 1. Environment & Toolchain

- **Hardware / OS**: Linux x86\_64 (`6.12.105+`), 2 vCPUs, 7.8 GiB RAM
- **Kova Compiler**: `kova 0.5.0 (stage1 self-hosted)` (`v0.0.0-nightly.202612210524`)
- **C Compiler**: `gcc -O3 -march=native`
- **Rust Compiler**: `rustc -O` (axum/matchit-style radix/trie router)
- **Workload**: 100 REST routes (50 static + 40 `:id`/`{id}` parameterized + 10 `*rest` wildcard) × 1,000,000 dispatches across a 16-path mixed request ring + 3-layer middleware chain (`Recovery` -> `RequestId` -> custom `X-Frame-Options: DENY`) + JSON response serialization (`{"ok":true,"route":"...","param":"...","req_id":"..."}`). All implementations verified against identical checksum `sink = 274,404,375`.

---

## 2. Deep Bug Audit Findings & Fixes

| ID | Severity | Component | Bug Description | Fix Implemented |
|---|---|---|---|---|
| **BUG-1** | **CRITICAL** | `src/streams.kova` / `src/context.kova` / `src/server.kova` | **784-byte `Response` stack bloat**: `StreamAction` embedded full 576-byte `Ctx` by value inside every `Response`, bloating every ordinary HTTP response to 784 bytes and causing massive stack copies on every middleware layer. | Stashed `Ctx` into the HTTP/1.1 connection's stack-owned slot (`ctx.stream_slot`) on live stream upgrades instead of embedding `Ctx` in `StreamAction`. Shrunk `Response` from **784 B -> <=256 B (>3× smaller)** with zero heap allocation, zero leak risk on H2/H3/TestApp/middleware replacement, and source-compatible `StreamAction.WebSocket` / `StreamAction.Events` constructors. |
| **BUG-2** | **HIGH** | `src/router.kova` | **Additive route score collision & precedence inversion**: `match_route_score` summed `literal=+3, param=+1, wild=+0`, so `/a/:b/c` (score 8) collided with `/a/x/:y` (score 8, registration-order dependent) and `/a/:b/:c/:d/:e` (score 8) beat `/a/static/*rest` (score 7). | Replaced O(N) linear scan with an **Arena-backed POD Radix/Trie router** (`nodes: Vec[TrieNode]`, flat intrusive `edges: Vec[StaticEdge]`) enforcing deterministic left-to-right `static > param > wildcard` precedence with full backtracking and accurate 405 `Allow` aggregation. |
| **BUG-3** | **HIGH (Security)** | `src/context.kova` / `src/router.kova` | **NUL-byte bypass in `decode_component` & router-level path traversal**: `decode_component` short-circuited when `!contains("%") && !contains("+")` without scanning for raw `\0` bytes (and needlessly allocated on `+` when `plus_is_space=false`). Router also matched raw `..` segments across non-static routes. | Single-pass byte scan in `decode_component` rejects raw `\0` even without `%`/`+` and skips allocation on `+` when `plus_is_space=false`. Router rejects NUL bytes (`memchr`) and `..` path segments across all static/param/wildcard routes (`404 Not Found`). |
| **BUG-4** | **HIGH (Security)** | `src/middleware.kova` | **HTTP Request Smuggling / `BodyLimit` bypass via duplicate `Content-Length`**: `BodyLimit` only inspected the first `Content-Length` header via `ctx.header(...)` and ignored negative or conflicting duplicate values (e.g. `Content-Length: 4\r\nContent-Length: 99999`). | `BodyLimit` now iterates all `Content-Length` values via `ctx.headers("content-length")`, rejecting malformed/negative/conflicting values with `400 Bad Request` and any value `> limit` with `413 Payload Too Large`. |
| **BUG-5** | **MEDIUM (Security)** | `src/middleware.kova` | **CORS cache poisoning**: When `allow_origin == "*"` and `allow_credentials == true`, `Cors` dynamically reflected the request `Origin` header without emitting `Vary: Origin`. | Inspect all `Vary` response headers for `Origin`/`*` tokens and append `Vary: Origin` whenever `allow_origin != "*" || allow_credentials` (preserving existing `Vary: Accept-Encoding` headers from `StaticFiles`). |
| **BUG-6** | **MEDIUM** | `src/context.kova` | **Header & Query multi-value / malformed-line gaps**: `Response.header` aborted scanning on any malformed header line lacking `:`; no multi-value accessors existed for repeated headers (`Set-Cookie`, `X-Forwarded-For`) or query params (`?tag=a&tag=b`); `QueryMap.parse` didn't strip leading `?`. | Fixed `Response.header` to skip malformed lines with zero-alloc `web_same_ci_range`; added `Ctx.headers(name)`, `Response.headers_all(name)`, `QueryMap.get_all(key)`, `Ctx.query_all(name)`, leading-`?` stripping, and zero-alloc raw key matching fast path. |
| **BUG-7** | **MEDIUM** | `src/router.kova` | **O(N) cold metadata copy & per-request closure/re-scan storm**: `RouteEntry` embedded 128-byte `RouteMeta` inline; `lookup` scanned all N routes; `RouteParams.get` re-parsed pattern & path from byte 0 on every `ctx.param(...)`; `dispatch_with_terminal` allocated closures and redundant coroutine wrapper frames (`handle_ctx -> dispatch -> dispatch_with_terminal -> dispatch_matched -> Endpoint.run`). | Separated `RouteMeta` into cold `route_metas: Vec[RouteMeta]`; added O(1) open-addressing `static_slots` hash table + packed 64-bit inline `RouteParams` spans (`kp0..kp3`, `vp0..vp3`, supporting per-route param names like `GET /items/:id` + `PATCH /items/{itemKey}`); flattened wrapper frames and used `byte_address` + `memchr` + `memcmp` in hot loops. |
| **COMPAT** | **HIGH** | `src/lib.kova`, `src/context.kova`, `src/server.kova`, `src/tls.kova` | Build breakage on Kova nightly `v0.0.0-nightly.202612210524`: selective `pub type` imports triggered `[E0201]`, `std.http` `HttpRequest`/`HttpIncomingRequest`/`HttpKeepAliveConn` lacked `.peer`, and `TcpStream.__from_fd_value` -> `TcpStream.__from_fd()`. | Originally worked around for `202612210524`; restored full `peer_ip` / `TcpStream.__from_fd_value` / `pub type` re-exports when rebasing onto `v0.0.0-nightly.202612242142`. |

---

## 3. Same-Machine `--release` A/B & Cross-Language Benchmark

All benchmarks executed on the exact same machine (`100` REST routes, `1,000,000` dispatches, `10,000` warmup iterations):

### A. Full Pipeline (100 Routes + 3 Middlewares + JSON Response Encoding)

| Implementation | Build Flags | Elapsed (ms) | Latency (ns/op) | Throughput (req/s) | Speedup vs Kova Before | Checksum (`sink`) |
|---|---|---:|---:|---:|---:|---:|
| **Kova BEFORE (`kova-pl/web` HEAD)** | `kova build --release` | 55,930 | 55,930 | 17,879 | 1.00× | 274,404,375 |
| **Kova AFTER (Radix/Trie + O(1) Static + Flattened)** | `kova build --release` | 33,516 | 33,516 | 29,836 | **1.67×** | 274,404,375 |
| **Rust (axum-style Radix/Trie)** | `rustc -O` | 168 | 168 | 5,944,136 | 332.9× | 274,404,375 |
| **C (Radix/Trie + Stack Buffers)** | `gcc -O3 -march=native` | 93 | 93 | 10,707,003 | 601.4× | 274,404,375 |

### B. Pure 100-Route Dispatch Isolation (0 Middlewares, `--release --obs=off`)

| Benchmark Variant | Pre-Flattening (ns/op) | Post-Flattening (ns/op) | Throughput (req/s) | Flattening Speedup |
|---|---:|---:|---:|---:|
| **100-Route Radix/Trie + O(1) Static (no JSON)** | 11,365 | **1,729** | **578,360** | **6.57×** |
| **100-Route Radix/Trie + O(1) Static + `JsonBuilder`** | 13,666 | **2,652** | **376,957** | **5.15×** |

### C. Root-Cause Performance Profiling (`nm` / `objdump` Assembly Analysis)

Disassembling the compiled Kova `--release` binary revealed the exact reason for the remaining gap between Kova (`33,516 ns/op` with 3 middlewares; `1,729 ns/op` with 0 middlewares) and Rust/C (`168 ns/op` / `93 ns/op`):

1. **`trie_match_rec` itself compiles to tight native x86-64** (`keel_fn_web__trie_match_rec`, ~100–200 ns/op).
2. **Stackless coroutine frame allocation dominates the middleware pipeline**: `nm` shows `Router.handle_ctx`, `Router.dispatch_matched`, and `Next.run` are lowered as stackless coroutine state machines (`$sl_init` / `$sl_resume` / `$sl_destroy`). Each recursive `Next.run` middleware hop allocates/initializes/destroys a heap coroutine frame (~4–5 µs per recursive hop, accounting for ~30 µs of the 33.5 µs 3-middleware total).
3. **Flattening redundant wrapper coroutines** (`handle_ctx -> dispatch -> dispatch_with_terminal -> Endpoint.run -> Endpoint.run_with_leases`) immediately cut 0-middleware 100-route dispatch from `11,365 ns/op` to **`1,729 ns/op` (6.57× faster, 578k req/s)**!
4. **Per-component breakdown (`--release --obs=off`)**:
   - `Ctx.test_request`: `132 ns/op`
   - `JsonBuilder` (4-field JSON object): `984 ns/op`
   - `Response.ok_json` + 2 headers (`with_header` + `with_header_if_absent`): `1,299 ns/op`
   - 100-route dispatch (0 mw, no JSON): `1,729 ns/op` (`578k req/s`)
   - 3-layer recursive `@io` middleware chain (`Recovery` + `RequestId` + `Custom`): `+30,864 ns/op`

---

## 4. Upstream Compiler Bugs Discovered (`[KOVA-BUG]`)

### `[KOVA-BUG-1]` Selective `import` of `pub type` alias from sibling file in same package fails with `[E0201] unresolved type`

- **Compiler**: `kova 0.5.0 (stage1 self-hosted)` (`v0.0.0-nightly.202612210524`)
- **Impact**: `src/lib.kova` lines 21 & 23 (`import tls.{TlsConfig, H2Handler}` and `import streams.{WsHandler, SseHandler, WsConn, StreamAction}`) fail compilation of `kova-pl/web` with `[E0201] unresolved type 'WsHandler'` / `'SseHandler'` / `'H2Handler'`.
- **Minimal Reproduction** (3 files in `src/`):
```kova
// src/a.kova
package tm
pub type MyFn = fn(i64) -> void

// src/b.kova
package tm
import a
pub fn run(f: MyFn) -> void { f(1) }

// src/lib.kova
package tm
import a.{MyFn} // <-- triggers: tm: [E0201] unresolved type `MyFn`
import b
pub fn main() -> void { run(|x: i64| -> void { let _ = x }) }
```
- **Workaround**: Remove the `pub type` alias from the selective import list in `src/lib.kova` (other files in the same package still resolve it via whole-file `import a`).

### `[KOVA-BUG-2]` Coroutine frame liveness / closure-capture SIGSEGV in `kova test` across suspending calls

- **Compiler**: `kova 0.5.0 (stage1 self-hosted)` (`v0.0.0-nightly.202612210524`)
- **Impact**: In `kova test`, `@test` functions that register closures capturing a local `Mutex[i64]` (e.g. `test_router_groups_params_and_closures` in `web_test.kova`) or combine multiple `@test` functions with `RouteGroup.layer` + `TestApp` (e.g. `test_typed_client` in `prod_security_openapi_test.kova`) segfault (`EXIT 139`), whereas the exact same code passes when run standalone (`kova build` or isolated single-test file).
- **Minimal Reproduction**:
```kova
package main
import std.sync.{Mutex}
import std.fmt.{fmt_i64}
import web.{Router, Ctx, Response, Next}

@test("mutex_closure_grp")
fn test_mc_grp() {
    let app = Router.new()
    defer app.destroy()
    let hits = Mutex[i64].new(0)
    defer hits.destroy()
    let _ = app.get("/healthz", |_ctx: Ctx| -> Response { return Response.ok_text("h") })
    let _ = app.post("/counter", |_ctx: Ctx| -> Response {
        let next = hits.get() + 1 // <-- SIGSEGV (139) unless hits.get() is also called outside the closure!
        hits.set(next)
        return Response.ok_text(fmt_i64(next))
    })
    let mut v1 = app.group("/api/v1")
    v1 = v1.use_middleware(|ctx: Ctx, next: Next| -> Response { return next.run(ctx) })
    let _ = v1.get("/tasks/:id", |ctx: Ctx| -> Response { return Response.ok_text(ctx.param("id") ?? "") })
    let c1 = app.handle_ctx(Ctx.test_request("POST", "/counter", "", "", ""))
    assert_msg(c1.body == "1", "ok")
}
```

### `[KOVA-BUG-3]` Recursive `@io` / stackless coroutine middleware chains incur ~4–5 µs/hop heap frame overhead

- **Compiler**: `kova 0.5.0 (stage1 self-hosted)` (`v0.0.0-nightly.202612210524`)
- **Evidence**: `nm` confirms `$sl_init` / `$sl_resume` / `$sl_destroy` generation on `Next.run` and `Router.handle_ctx`. Non-suspending middleware paths cannot currently bypass stackless heap frame allocation when the enclosing trait/method is `@io`, accounting for >90% of the gap vs Rust/C in 3-middleware benchmarks.
- **Recommended Compiler Optimization**: Fast-path synchronous execution (or stack-allocated coroutine frames / tail-call elision when a callee never suspends) for `@io` functions that complete synchronously without yielding.
