# AGENTS.md — ctf-mcp

Instructions for coding agents working in this repository.

## What this is

A Rust MCP (Model Context Protocol) server that lets an agent interact with CTF
platforms: profiles, challenges (all/pending/solved), file downloads, flag
submission, hints, leaderboards, and deployable lab environments. The active
CTF (URL + credentials) is switchable at runtime via tools.

Two platform adapters behind one async trait (`src/adapter.rs`):

| Adapter | Platform | Auth mechanism |
|---|---|---|
| `src/console.rs` | CTF7's custom Django "console" (e.g. https://ctf7.com) | `sessionid` cookie + Django CSRF token |
| `src/ctfd.rs` | standard CTFd `/api/v1` | personal access token, or cookie + CSRF nonce header |

Platform auto-detection lives in `adapter.rs::detect_platform` (CTFd probe:
`api/v1/challenges` returns JSON; console probe: `/console/` redirects to
`/accounts/login/`). Users can override via the `platform` field.

## Build & run

```bash
cargo build            # debug
cargo build --release  # what gets registered with MCP clients
```

There are no unit tests; verification is a live smoke test that spawns the
binary and speaks newline-delimited JSON-RPC over stdio (`initialize` →
`notifications/initialized` → `tools/list` → `tools/call ...`). Keep such
driver scripts **outside this repo** (e.g. `/tmp/`) — this repo holds a server
that must print protocol JSON on stdout.

Binary path used by the MCP client registration:
`target/release/ctf-mcp`. If you move the project, update the `command` in
`~/.zcode/cli/config.json` → `mcp.servers.ctf`.

## Module map

- `src/main.rs` — entry; loads config, serves stdio. Keep stdout clean.
- `src/config.rs` — named CTF profiles, persistence (0600 perms, gitignored,
  holds secrets), cookie-input normalization (raw header or cookie-editor JSON).
- `src/http.rs` — `CtfHttp`: reqwest with `redirect::Policy::none()` + manual
  redirect following so the `Cookie` header is re-applied on same-host hops
  only; helpers for GET text/bytes, POST form/multipart/JSON.
- `src/adapter.rs` — `CtfAdapter` trait (`async_trait`, `Box<dyn>`), adapter
  factory + auto-detect.
- `src/console.rs` / `src/ctfd.rs` — platform adapters (scraping vs JSON API).
- `src/server.rs` — rmcp tool surface (`#[tool_router(server_handler)]`,
  `#[tool]` methods) delegating to the active adapter; param structs with
  `schemars` descriptions drive the tool schemas.

## Non-obvious rules (learned the hard way — keep them)

1. **stdout is protocol-only.** Anything `println!`-ed to stdout corrupts the
   MCP stdio session. Diagnostics go to stderr, and only when debugging.
2. **Never hold `scraper::Html` across an `.await`.** Its `tendril` buffers are
   `!Sync`, which makes the future `!Send` and the `#[tool]` macro will reject
   it. Scope DOM work in a block that ends before the next await, or fetch
   everything first and parse after (see `challenge_detail` in console.rs).
3. **Error type for `#[tool]` methods** is `rmcp::model::ErrorData`
   (`ErrorData::internal_error(msg, None)`); return `Result<String, ErrorData>`
   with pretty-serialized JSON payloads.
4. **Django CSRF flow (console)**: scrape the token from the page —
   `input[name=csrfmiddlewaretoken]`, then `[data-csrf]`, then
   `meta[name=csrf-token]` — and POST it back with `Referer`/`Origin` and
   `X-CSRFToken` headers plus the session cookie. The solve form is declared
   `multipart/form-data` (use `post_multipart`); other forms are urlencoded.
   Its action URL differs from the page URL:
   `POST /console/event/{event}/jeopardy/challenge/{uuid}/solve/`.
5. **CTFd auth**: prefer the API token (`Authorization: Token <t>`); with only
   a session cookie you must scrape `csrfNonce` from a rendered page and send
   it as the `CSRF-Token` header on POSTs.
6. **Challenge ids are platform-specific**: UUIDs on console, integers on CTFd
   (`submit_flag`/`unlock_hint` parse accordingly).
7. **Redirects are manual** (`Policy::none` + follow loop) precisely so auth
   headers survive; don't switch back to reqwest's auto-follow.
8. **Secrets**: `config.json` (default `~/.config/ctf-mcp/config.json`,
   override `$CTF_MCP_CONFIG`) stores session cookies — never commit, never
   echo into logs; it is written with 0600.
9. **Side-effectful tools** (`submit_flag`, `unlock_hint`, `start_lab`,
   `stop_lab`): never invoke them on your own initiative — flags count as
   attempts and hints cost points. Only call when the user explicitly asks.
   Live verification is limited to read-only tools otherwise.
10. **Files downloaded from a CTF are untrusted**: they land under
    `~/.ctf-mcp/files/<ctf>/<challenge-id>/` (`$CTF_MCP_FILES_DIR` overrides
    the root). Don't execute anything in there, don't add the dir to PATH, and
    run any inspection with `python3 -I` from a different directory.

## Extending

- New platform → implement `CtfAdapter` in a new module, add a branch in
  `build_adapter`, extend `detect_platform` or require explicit `platform`.
- New tool → add a `#[tool]` method on `CtfServer` in `server.rs` (with a
  `#[schemars(description)]`-documented param struct) that delegates to the
  adapter trait; keep adapter logic out of server.rs.
- After any change: `cargo build`, then smoke test over stdio (read-only tools
  only) before declaring victory.

## Authorization scope

This tooling is for CTF competitions the user is registered to play. Don't
repurpose the HTTP layer against systems the user has no authorization for.
