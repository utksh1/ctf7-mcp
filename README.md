# ctf-mcp

A Model Context Protocol (MCP) server for CTF platforms, written in Rust. Lets an
MCP-capable agent fetch profiles, browse/track challenges, download files, submit
flags and manage lab environments — with the active CTF switchable at runtime.

Supports two platform adapters:

| Platform | Example | Auth |
|---|---|---|
| `console` — CTF7's Django console | `https://ctf7.com` (event `black-hat-india`) | `sessionid` cookie + Django CSRF |
| `ctfd` — standard CTFd `/api/v1` | most public CTFs | personal access token, or session cookie + CSRF nonce |

## Setup

```bash
cargo build --release
mkdir -p ~/.config/ctf-mcp
cp config.example.json ~/.config/ctf-mcp/config.json   # then fill in your cookie/token
```

Get your session cookie: log in to the CTF in your browser, copy the `sessionid`
cookie (cookie-editor JSON export or raw `name=value` string), and put it in
`~/.config/ctf-mcp/config.json`. Cookies expire — refresh with the
`set_session_cookie` MCP tool.

Register in ZCode (user scope, `~/.zcode/cli/config.json`):

```json
"mcp": {
  "servers": {
    "ctf": { "command": "/ABSOLUTE/path/to/ctf-mcp/target/release/ctf-mcp" }
  }
}
```

## MCP tools

- **Config**: `list_ctfs`, `add_ctf`, `set_active_ctf`, `set_session_cookie`
- **Profile**: `get_profile`, `get_team`
- **Challenges**: `list_challenges(category?, difficulty?, status?)`,
  `get_challenge(id)`, `get_solved_challenges`, `get_pending_challenges`,
  `get_challenge_solves(id)`
- **Files**: `download_challenge_files(id, dest_dir?)` → saved under
  `~/.ctf-mcp/files/<ctf>/<challenge-id>/` by default
- **Solve**: `submit_flag(id, flag)` (real attempt!), `unlock_hint(id, hint_id)`
  (costs points)
- **Event**: `get_leaderboard`, `get_announcements`
- **Labs (console only)**: `start_lab(id)`, `stop_lab(id)`, `get_lab_status(id)`

## Endpoint map (CTF7 console adapter)

```
GET  /console/event/{event}/challenges/data/                 JSON catalog (challenges, categories, solved_ids, points)
GET  /console/event/{event}/challenges/{uuid}/               detail HTML (description, files, hints, lab panel, CSRF)
POST /console/event/{event}/jeopardy/challenge/{uuid}/solve/ flag submit (multipart: flag= + CSRF)
POST /console/event/{event}/challenges/{uuid}/               hint unlock (hint_id= + CSRF)
GET  /console/event/{event}/challenges/{uuid}/solves/        solvers page
POST /console/event/{event}/labs/start/{lab_uuid}/?next=...  start lab instance
GET  /console/event/{event}/labs/                            labs list
GET  /console/event/{event}/leaderboard/sse/ (+ /sse/live/)  leaderboard (SSE)
GET  /console/event/{event}/announcements/ | /teams/myteam/ | /missions/ | /writeups/
GET  /accounts/profile/                                      user profile
```

CSRF flow: the token is scraped from the page (`input[name=csrfmiddlewaretoken]`,
`data-csrf` attr, or meta tag) and POSTed back with `Referer`/`X-CSRFToken` headers
alongside the session cookie.

CTFd adapter uses `/api/v1/users/me`, `/api/v1/challenges[/{id}]`,
`/api/v1/challenges/attempt`, `/api/v1/users/me/solves`, `/api/v1/teams/me/solves`,
`/api/v1/scoreboard`, `/api/v1/notifications`, `/api/v1/unlocks`, `/api/v1/challenges/{id}/files`.

## Environment

- `CTF_MCP_CONFIG` — config path override (default `~/.config/ctf-mcp/config.json`)
- `CTF_MCP_FILES_DIR` — downloads root override (default `~/.ctf-mcp/files`)

## Notes

- `config.json` holds session cookies — it is written `0600` and should never be committed.
- Submitting flags and unlocking hints have real, point-affecting side effects.
- Only use this against CTFs you are authorized to play.
