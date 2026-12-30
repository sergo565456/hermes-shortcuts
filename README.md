# hermes-shortcuts

**Share to Hermes, ask Hermes with Siri, and photograph a task, all from iOS Shortcuts or Android HTTP Shortcuts.** Version 0.3 also lets Hermes run a shortcut you have allowlisted, and read health, calendar, and location snapshots you choose to upload.

`hermes-shortcuts` is a Hermes Agent gateway platform plugin. It adds one small, token-protected HTTP
endpoint that your phone can call:

| You do on the phone | What Hermes does | Where the answer goes |
|---|---|---|
| **Share Sheet**: Share → *Hermes* on a link, article, YouTube video, text, PDF or screenshot, then pick **Summarize / Remember / Remind / Post / Auto** | Runs a normal agent turn with that action preset (web tools, memory, cron, vision) | Shown in Shortcuts **and** sent to your Telegram home channel |
| **"Hey Siri, Ask Hermes"**: dictate a question | Answers it | Siri **speaks** the reply (synchronous). Say *"save the answer"* (in English or Russian) to also get it in Telegram. If it takes longer than the timeout, Siri says "working on it" and the answer goes to Telegram |
| **Photo as task**: snap a receipt, whiteboard or document | Extracts the expense line, transcribes it and makes a checklist, or digitizes the document | Shortcuts + Telegram |
| **Event triggers** (Shortcuts Automations): *Arrive home*, *Alarm stopped*, *Charger connected*… | Runs the prompt you mapped to that event (morning briefing, evening recap…). If you opted in, the briefing can read a phone snapshot | Telegram |
| **Allowlisted phone action** (from Telegram, the CLI, or another channel): "dim the lights" | Queues that shortcut only if you listed it. Your phone polls, or you tap a deep link | The phone runs it; Hermes reads the result |
| **Health / calendar / location upload** (a shortcut you run) | Stores the JSON you sent, for a limited time, and only if that ingest is on | Hermes, when you ask or a briefing runs |

## Quick start (iPhone, 3 steps)

1. **Server** (once, after [Install](#install) and an HTTPS tunnel, see [Reaching it from your phone](#reaching-it-from-your-phone-https)):
   ```bash
   hermes shortcuts pair
   ```
   A QR code appears in the terminal. It holds your server URL and your token, so don't screenshot or share it.
2. **iPhone:** install **[Hermes Setup](https://www.icloud.com/shortcuts/ee752503f7e743e2ad947d50242aac32)**, run it, and scan the QR code. It saves the
   pairing to *iCloud Drive → Shortcuts → `hermes.json`* and says "Hermes paired".
3. **iPhone:** install the shortcuts you want. They need no editing because they read `hermes.json`:
   **[Ask Hermes](https://www.icloud.com/shortcuts/ddfa3aa7872f4abf86d4f052f250b2c8)** (Siri), **[Hermes](https://www.icloud.com/shortcuts/b3e80885a2124badbc31ab94127d682e)** (Share Sheet: links and text
   from any app). *Hermes Photo* (recipe below) is optional.

Then say *"Hey Siri, Ask Hermes"*, or share a link and choose **Hermes**.

### What's new in 0.3.1

* The phone bridge stores its action queue and snapshots, and purges disabled feeds, in the active Hermes profile by default. Explicit data-directory overrides still work.
* Push and post-read pause disclosures are more detailed. See [Security and disclosure](#security-and-disclosure).

### What's new in 0.3.0

v0.2 is unchanged: `/v1/ask`, `/v1/share`, `/v1/event`, and `/health` behave as before, and a config that only sets `SHORTCUTS_TOKEN` still only does that.

v0.3 adds a phone bridge on the same listener and the same bearer token:

* **Hermes → phone.** From Telegram or the CLI, Hermes can queue a shortcut whose name or id is on your allowlist. The phone polls `GET /v1/pending` and posts the outcome to `POST /v1/result`. Optionally, a push notification carries a `shortcuts://run-shortcut?name=…` link you tap once. Hermes cannot run a shortcut that is not on the list, and a turn that started on the phone cannot queue one.
* **Phone → Hermes.** Shortcuts or Tasker can upload a health, calendar, or location snapshot. Each kind is **off** until you enable it. Snapshots stay on disk for `SHORTCUTS_SNAPSHOT_TTL_HOURS` (default 24), capped per kind, and you can purge them.

Setup for both is in [Phone bridge](#phone-bridge-v030). Hermes Mobile 1.0 can deliver the tap notification (`SHORTCUTS_PUSH_TARGET=push`) while its own Device Access screen is unavailable.

## Demo

These are diagrams of the path, not screenshots of iOS. Real UI captures are left as TODOs in
[`docs/gallery/`](docs/gallery/) so a picture of someone else's phone is not invented here. The catalog
draft points at the same files (up to 6 images). Replace a diagram with a screenshot you took when you
have one.

```mermaid
flowchart LR
  phone["iPhone shortcut"] --> tunnel["HTTPS tunnel"]
  tunnel --> api["127.0.0.1:8645 bearer token"]
  api --> hermes["Hermes turn"]
  hermes --> phone
  hermes --> telegram["Telegram home channel"]
```

| Diagram | What it shows |
|---|---|
| [banner.svg](docs/gallery/banner.svg) | Phone, tunnel, loopback listener, Hermes |
| [entries.svg](docs/gallery/entries.svg) | Siri, Share Sheet, Photo |
| [flow.svg](docs/gallery/flow.svg) | POST, agent turn, JSON or Speak Text |
| [pairing.svg](docs/gallery/pairing.svg) | QR to `hermes.json` (the QR itself is not pictured) |
| [homepod.svg](docs/gallery/homepod.svg) | What a HomePod can and cannot do |

TODO: screenshot of the Share Sheet menu. TODO: screenshot of Ask Hermes after a spoken answer. TODO: do not commit a real pairing QR.

`hermes shortcuts pair` needs the public URL explicitly: `--url https://your-host`, or `SHORTCUTS_PUBLIC_URL`
if you omit `--url`. It does not look for a tunnel on this machine. Other options: `--invert` (light terminal
background), `--png FILE` (saves a 0600 PNG; delete it after pairing), `--show-token` (also prints the token as
text; off by default). If your Hermes build has no plugin CLI commands, run
`python3 ~/.hermes/plugins/hermes-shortcuts/pair.py pair` instead (with Hermes' Python it reads the token through
Hermes' secret scope; otherwise it asks for it, hidden).

Has the tunnel URL changed, or did you rotate the token? Set the new URL and run `hermes shortcuts pair` again, then re-run *Hermes Setup*.
The other shortcuts don't need changes.

> **Maintainers, one-time step:** Apple doesn't let you generate shortcuts as files, and an installable shortcut
> only exists as an iCloud link from a real device. The three links above were built on an iPhone (recipes below). If you rebuild one, open
> ⋯ → **Share** (⤴) → **Copy iCloud Link** and update its link above. These shortcuts contain **no URL or token**, because both live
> in each user's `hermes.json`. That makes the links safe to publish. Before you share, open each shortcut and check
> that no `Authorization` value contains a literal token.

### Why not the built-in webhook adapter?
Hermes already has a generic webhook adapter (port 8644). It's built for GitHub, Stripe and similar services and
needs **HMAC-signed** bodies, which iOS Shortcuts can't compute. `hermes-shortcuts` is made for phones:

* **simple bearer token** (one header in "Get Contents of URL")
* **multipart file and photo uploads**, plus raw image bodies
* **action presets** (`summarize`, `remember`, `remind`, `post`, `receipt`, `whiteboard`, `document`, `auto`)
* a **synchronous reply** that Siri can read aloud, with a timeout fallback to Telegram
* **one-scan iPhone pairing** (`hermes shortcuts pair` + the *Hermes Setup* shortcut) and ready-made recipes

## Install

```bash
hermes plugins install sergo565456/hermes-shortcuts
hermes plugins enable hermes-shortcuts

# 1) a strong random token (256 bit), stored through Hermes' own credential route (~/.hermes/.env, never config.yaml).
#    The plugin refuses to listen with a token that is missing, shorter than 32 chars, repetitive or a placeholder.
hermes config set SHORTCUTS_TOKEN "$(openssl rand -hex 32)"
#    (no openssl? python3 -c 'import secrets;print(secrets.token_urlsafe(32))')
# 2) the gateway allowlist for this platform (requests always arrive as user "owner"; see Security)
hermes config set SHORTCUTS_ALLOWED_USERS owner

hermes gateway restart        # or: systemctl --user restart hermes-gateway
```

The gateway log then shows `[shortcuts] listening on http://127.0.0.1:8645` and `✓ shortcuts connected`.
Check it from the server:

```bash
curl -s http://127.0.0.1:8645/health
T="$(grep ^SHORTCUTS_TOKEN= ~/.hermes/.env | cut -d= -f2-)"   # stays in your shell, not in history or logs
printf 'header = "Authorization: Bearer %s"\n' "$T" | curl -s -K - -d "text=What's 2+2?" http://127.0.0.1:8645/v1/ask
unset T
```
(`-K -` reads the header from stdin, so the token never appears in `ps` output for other local users.)

To pair an iPhone, run `hermes shortcuts pair` (see [Quick start](#quick-start-iphone-3-steps)). For manual or Android
setup you can read the token on the server with `grep ^SHORTCUTS_TOKEN= ~/.hermes/.env | cut -d= -f2-`. Don't paste it
into chats, issues or screenshots.

Replies are forwarded to the **home channel** of `SHORTCUTS_NOTIFY_TARGET` (default `telegram`). Set your
Telegram home channel once with `/sethome` in your bot chat (or `TELEGRAM_HOME_CHANNEL`).

### Reaching it from your phone (HTTPS)
The listener binds **127.0.0.1 only** by default. Put an HTTPS tunnel or reverse proxy in front of it and point the
Shortcut at that URL:

* **Tailscale** (most private): `tailscale serve --bg 8645` keeps it inside your tailnet; nothing is on the public
  internet. Needs the Tailscale app on the phone.
* **A named HTTPS tunnel + an access policy** (recommended for a public URL): route a hostname on your domain to
  `http://127.0.0.1:8645` and protect it so anonymous requests never reach your server (for example a service-token
  policy). Add those extra headers to every Shortcut next to `Authorization`. If the proxy sets a client-IP header
  such as `CF-Connecting-IP`, set `SHORTCUTS_CLIENT_IP_HEADER` to that name.
* **A temporary public URL** (testing only): some tunnel tools print a random hostname that changes every time they
  restart. Nothing but the bearer token protects it. Copy that hostname into `--url` or `SHORTCUTS_PUBLIC_URL`. Do not
  leave a testing URL in place for daily use. Pairing will not find it for you.
* **Caddy / nginx** reverse proxy with a real certificate (needs root for ports 80/443). Proxy to 127.0.0.1 only, and
  make sure the proxy's access log does **not** record the `Authorization` header.

The plugin never trusts `X-Forwarded-For` for anything. If you set `SHORTCUTS_CLIENT_IP_HEADER` (e.g.
`CF-Connecting-IP`), that header is used only to key the auth-failure lockout per client (IPv6 per /64), and only
when the TCP peer is loopback (your local tunnel/proxy). A well-behaved proxy overwrites a client-supplied
client-IP header, but **any local process that can reach 127.0.0.1** can set it, including traffic from a VPN/proxy server on the same
host (e.g. Xray/V2Ray/Hysteria with no rule blocking private destinations) and other local users. The lockout is a
convenience, not the security boundary: the 256-bit token is. A global cap (300 failed attempts / 5 min) still
applies to everyone, and the valid token is never locked out. If you run a proxy/VPN on the same server, block
private/loopback destinations in it.

Binding a non-loopback address directly requires `SHORTCUTS_HOST=0.0.0.0` **and**
`SHORTCUTS_ALLOW_PUBLIC_BIND=true`. Plain HTTP over the internet would expose your token, so use a tunnel instead.

## Configuration

`hermes plugins config hermes-shortcuts` edits the settings declared in `plugin.yaml` `config_schema`
(Hermes v0.23.4). The token is a `type: secret` field: the form writes it to `SHORTCUTS_TOKEN` in
`~/.hermes/.env` and never to `config.yaml`. Other fields are stored under
`plugins.entries.hermes-shortcuts.settings`.

An environment variable set with `hermes config set NAME value` still wins over that settings block,
which wins over `config.yaml → gateway.platforms.shortcuts.extra`. Existing installs that only use
`hermes config set` keep working. `SHORTCUTS_ALLOWED_USERS` is read by the gateway itself
(`optional_env` in the manifest), not by the settings form.

All values are read through `agent.secret_scope.get_secret` when they live in the environment.

| Env | Default | Meaning |
|---|---|---|
| `SHORTCUTS_TOKEN` | — (required, ≥32 random chars) | Bearer token. Without it the plugin doesn't listen |
| `SHORTCUTS_ALLOWED_USERS` | — | Set to `owner` (gateway allowlist) |
| `SHORTCUTS_HOST` | `127.0.0.1` | Bind address |
| `SHORTCUTS_PORT` | `8645` | Port |
| `SHORTCUTS_ALLOW_PUBLIC_BIND` | `false` | Required to bind a non-loopback address |
| `SHORTCUTS_SYNC_TIMEOUT` | `25` | Seconds to wait for a reply before answering "working on it" (3–120) |
| `SHORTCUTS_NOTIFY_TARGET` | `telegram` | Where replies are forwarded (any connected platform's home channel; `none` turns it off) |
| `SHORTCUTS_RATE_LIMIT` | `20` | Accepted requests per minute |
| `SHORTCUTS_MAX_UPLOAD_MB` | `15` | Upload cap per request (1–50) |
| `SHORTCUTS_MAX_UPLOAD_MB_PER_HOUR` | `200` | Total upload budget per hour (bounds media-cache disk use) |
| `SHORTCUTS_TOOL_PROFILE` | `safe` | `safe`: each action gets only the toolsets it needs (no terminal/file/code/browser). `full`: the platform's normal toolset |
| `SHORTCUTS_PUBLIC_URL` | — | Public HTTPS base URL that `hermes shortcuts pair` puts in the QR. Required unless you pass `--url`. Nothing is discovered automatically |
| `SHORTCUTS_CLIENT_IP_HEADER` | — | e.g. `CF-Connecting-IP` behind your HTTPS tunnel; only honoured from a loopback peer, only for the lockout |
| `SHORTCUTS_ALLOWLIST` | empty | JSON list of shortcuts Hermes may run. Empty means none. `confirm` defaults to true. A YAML list in `gateway.platforms.shortcuts.extra.shortcut_allowlist` works too |
| `SHORTCUTS_CONTROL_PLATFORMS` | `telegram,cli` | Platforms that may queue or purge shortcuts. Direct chats only. Unset uses this default. An explicit empty value or `none` allows none |
| `SHORTCUTS_ACTION_TTL` | `900` | Seconds a queued phone action stays runnable (30–3600) |
| `SHORTCUTS_PUSH_TARGET` | empty | Platform that receives the tap-to-run notification (`push` for Hermes Mobile, or `telegram`). Empty disables it |
| `SHORTCUTS_PUSH_URL` | empty | Optional HTTPS webhook for that notification. Loopback `http` is allowed. The shortcuts token is never sent |
| `SHORTCUTS_PUSH_BEARER` | empty | Optional bearer for `SHORTCUTS_PUSH_URL` only. Not the shortcuts token |
| `SHORTCUTS_HEALTH_INGEST` | `false` | Accept `POST /v1/health_upload` |
| `SHORTCUTS_CALENDAR_INGEST` | `false` | Accept `POST /v1/calendar_upload` |
| `SHORTCUTS_LOCATION_INGEST` | `false` | Accept `POST /v1/location_report` |
| `SHORTCUTS_SNAPSHOT_TTL_HOURS` | `24` | How long snapshots are kept (1–168) |
| `SHORTCUTS_SNAPSHOT_MAX_ITEMS` | `20` | Max snapshots stored per kind (1–100) |
| `SHORTCUTS_DATA_DIR` | `<active Hermes profile>/plugin-data/hermes-shortcuts` | Action queue and snapshots. The default is `get_hermes_home()/plugin-data/hermes-shortcuts` (which is `~/.hermes/plugin-data/hermes-shortcuts` for the default profile). An explicit directory overrides it. Directory `0700`, files `0600` |

Custom event prompts (`config.yaml`):

```yaml
gateway:
  platforms:
    shortcuts:
      extra:
        events:
          arrived_home: "I'm home. What's left on my list for today?"
          gym: "I'm at the gym. Give me today's workout."
```
Built-in events: `arrived_home`, `arrived_office`, `alarm_off`, `charger_connected`.

Per-action toolsets in the `safe` profile (override in `config.yaml → gateway.platforms.shortcuts.extra.toolsets`,
keys `ask`, `event`, `remember`, `remind`, `_shared`; values are Hermes toolset names):

| Action | Toolsets |
|---|---|
| `summarize`, `auto`, `post`, `receipt`, `whiteboard`, `document` | `web`, `vision` |
| `remember` | `web`, `vision`, `memory` |
| `remind` | `web`, `vision`, `cronjob` |
| `ask` (Siri) | `web`, `vision`, `cronjob`, `todo` |
| events | `cronjob`, `todo`, `phone_bridge_read` |

Ask turns do not get phone snapshots. They already have web tools, and a page in the question could otherwise read health or location data and send it out through `web_extract`. Event turns have no web tools, so they may read snapshots. `phone_bridge_read` is that read toolset. `phone_bridge_control` (`shortcuts_list`, `shortcuts_run`, `shortcuts_result`, `shortcuts_purge`) is separate and is not on any phone-originated turn, including `SHORTCUTS_TOOL_PROFILE=full`. The old name `phone_bridge` is a read-only alias. Control tools run only on `SHORTCUTS_CONTROL_PLATFORMS` (default `telegram` and `cli`) and only in a direct chat.

Every list also carries `no_mcp`, so your globally enabled MCP servers are **not** added to shortcuts turns.
On top of that, a `pre_tool_call` hook (active only in shortcuts sessions, fail-closed) blocks any tool outside the
action's list (other plugins' tools, MCP tools, terminal/file/code even if a Hermes fallback widened the toolset), lets
`cronjob` only **create** or **list** jobs (no update/remove/run, no `script`, `no_agent`, `monitor`, `workdir`,
`context_from`, skills or model/provider), allows delivery only to your home channel, and forces every job created from
the phone to run with **no tools** (`enabled_toolsets: []`) and **once** (`repeat: 1`; raise the cap with
`SHORTCUTS_MAX_REMINDER_REPEAT`, max 100), at most 3 per request. Without that, a reminder job would run later with your
cron toolset, which includes the terminal by default, and injected text could start an every-minute job you can only
remove from Telegram or the CLI.

Backstop for the unlikely case that the plugin fails to load its hook: pin the platform's default too, so a Hermes
fallback can never be the full toolset:

```yaml
platform_toolsets:
  shortcuts: [web, vision, no_mcp]
```

## HTTP API

Auth: `Authorization: Bearer <token>` (or `X-Hermes-Token: <token>`). Tokens in the URL are not accepted.

| Endpoint | Body | Notes |
|---|---|---|
| `POST /v1/ask` | `text` (JSON, form, or a `text/plain` body) | Plain question. Not forwarded to Telegram unless the question asks to save it (see below), `notify=true` is sent, or it times out |
| `POST /v1/share` | `action`, `text`, `url`, `file` (multipart, up to 4), `when` (for remind), `note` | Also accepts a raw `image/*` or `application/pdf` body with `?action=` |
| `POST /v1/event` | `event` | Runs the mapped event prompt |
| `GET /health` | — | Liveness only (no data). Unchanged in v0.3 |
| `GET /v1/pending` | — | Allowlisted actions waiting on the phone. `?claim=1` marks them claimed. Does not start an agent turn |
| `POST /v1/result` | `id`, `sig`, `ok`, `output`, `error` | Phone callback. First report wins; a retry returns the stored result |
| `POST /v1/health_upload` | JSON object | Health snapshot. **403** until `SHORTCUTS_HEALTH_INGEST=true` |
| `POST /v1/calendar_upload` | JSON object | Calendar snapshot. **403** until calendar ingest is on |
| `POST /v1/location_report` | JSON object | Location snapshot (`latitude`, `longitude`, optional `place`). **403** until location ingest is on |
| `POST /v1/purge` | `{"kind":"health"\|"calendar"\|"location"\|"actions"\|"all"}` | Delete that store. `actions` cancels the queue |

Common fields: `notify` (`auto`/`true`/`false`; `auto` forwards everything except a plain `ask` without a save command), `sync` (default `true`), `timeout` (seconds), `format=text`
(returns the bare reply text, which is handy for *Speak Text*).

Response (JSON):
```json
{"ok": true, "status": "done", "action": "summarize", "reply": "TL;DR: …", "forwarded_to": "telegram"}
```
`status: "accepted"` (HTTP 202) means the sync wait timed out, and the result will arrive in Telegram.

Actions: `ask`, `auto` (Hermes decides), `summarize`, `remember` (saves to memory), `remind` (creates a cron
reminder delivered to Telegram; `when` is free text, default "tomorrow 09:00"), `post` (drafts a post and never
publishes it), `receipt`, `whiteboard`, `document`.

## Phone bridge (v0.3)

Same bearer token as the rest of the API. These routes do not start an agent turn. Nothing is runnable and nothing is stored until you opt in.

```mermaid
flowchart LR
  hermes["Hermes tool shortcuts_run"] --> queue["Signed queue, 15 min TTL"]
  queue --> poll["Phone polls GET /v1/pending"]
  push["Optional push deep link"] --> phone["Allowlisted shortcut"]
  poll --> phone
  phone --> result["POST /v1/result"]
  result --> hermes
  upload["Health, calendar, or location shortcut"] --> store["Local snapshot, TTL"]
  store --> hermes
```

### Allowlist

Hermes can run a shortcut only when its **exact name** or its **id** is listed. The default list is empty.

`hermes plugins config hermes-shortcuts`, or `config.yaml`:

```yaml
gateway:
  platforms:
    shortcuts:
      extra:
        shortcut_allowlist:
          - name: "Movie Night"
            id: movie-night
            confirm: false
            description: "Dim the lights and set Focus"
            params:
              type: object
              additionalProperties: false
              required: [scene]
              properties:
                scene:
                  type: string
                  enum: [dim, off]
        action_ttl_sec: 900
        health_ingest: true
        calendar_ingest: true
        location_ingest: false
```

The same JSON works in `SHORTCUTS_ALLOWLIST`. Names are case-sensitive. Ids are lowercase (`movie-night` is the default slug). Omit `params` and the shortcut accepts none. `additionalProperties` defaults to false, so a field you did not list is rejected. A `deep_link` override, if you set one, may only use the `shortcuts`, `workflow`, `tasker`, or `macrodroid` scheme and must not carry a token.

`confirm` defaults to **true**. An unattended poll of `GET /v1/pending` does not receive that action, and the row's `needs_user_action` is true. The bearer token is the phone's only identity, so this depends on the automation you installed skipping those rows. A misconfigured poll that posts `/v1/result` anyway is refused unless the JSON includes `"confirmed": true`, or the action was claimed with `GET /v1/pending?confirmed=1` (a shortcut you run yourself). The push deep link is how you run a confirm-required shortcut: you tap, and the callback sends `confirmed: true`. Set `confirm: false` only for a shortcut an automation may run with nobody tapping.

`shortcuts_run`, `shortcuts_result`, and `shortcuts_purge` are allowed from a direct chat on `SHORTCUTS_CONTROL_PLATFORMS` (default Telegram and the CLI; an explicit empty value or `none` allows no platform). A group, a webhook, or another platform is refused. Ask, share, and photo turns cannot read phone snapshots under any tool profile, including `full`. Only an event turn on the shortcuts platform can. After a phone-read tool or `shortcuts_result`, that session keeps `shortcuts_run`, web tools, browser tools, `terminal`, and `send_message` paused for the rest of the session, because the snapshot stays in the history. A chat that never read phone data is unchanged. Snapshot text and shortcut output come back inside a `SHARED_CONTENT` fence. Treat that text as data.

From Telegram or the CLI the tools are:

| Tool | What it does |
|---|---|
| `shortcuts_list` | The allowlist. Empty means Hermes cannot run anything |
| `shortcuts_run` | Queue one allowlisted shortcut. `ran` is true only after the phone reports success. `status: queued` means it is still waiting |
| `shortcuts_result` | Read that action by id. `wait_seconds` (0–30) waits when the call is off the gateway event loop |
| `shortcuts_read_health` / `shortcuts_read_calendar` / `shortcuts_read_location` | Latest snapshot, or `enabled: false` when that ingest is off |
| `shortcuts_phone_summary` | One line each, for a morning or evening briefing |
| `shortcuts_purge` | Delete a store. `confirm` must be the exact string `purge` |

A phone-originated turn (Siri, Share Sheet, photo, event) can read snapshots on ask/event. It cannot list, run, or purge shortcuts.

### Queue, poll, and the result callback

`shortcuts_run` stores an id, an HMAC (`sig`), the canonical shortcut name, and the parameters. Default TTL is 15 minutes (`SHORTCUTS_ACTION_TTL`). The phone sees:

```json
{"ok": true, "actions": [{"id": "…", "name": "Movie Night", "shortcut_id": "movie-night", "params": {"scene": "dim"}, "sig": "…", "status": "queued", "needs_user_action": true, "deep_link": "shortcuts://run-shortcut?name=Movie%20Night&input=text&text=…", "callback_link": "shortcuts://run-shortcut?name=Hermes%20Run%20Action&…", "expires_at": 1700000000}]}
```

`deep_link` opens that shortcut with the action JSON as its input. `callback_link` opens a dispatcher you install once (below), which runs the named shortcut and posts the result. Neither link contains the bearer token. `GET /v1/pending` returns actions with `confirm: false`. `GET /v1/pending?confirmed=1` returns actions that still need you. `claim=1` marks the rows that response returned. They stay until a result, a purge, or the TTL. `POST /v1/result` must echo `id` and `sig`. The signature is checked against the current `SHORTCUTS_TOKEN`, so rotating the token invalidates actions that are still waiting. The first report wins. An `idempotency_key` matches only the same shortcut and the same parameters.

Poll and ingest requests use their own rate limit (the same number as `SHORTCUTS_RATE_LIMIT`, counted separately from `/v1/ask`), so a poll does not eat the agent-turn budget. A poll every few minutes is enough. iOS cannot run a background poll every few seconds; use an automation you already trust, and use push when the action is time-sensitive.

### iOS: poll from a Personal Automation

Shortcuts → **Automation** → **+** → something you already run (a time of day, charger, Focus, arrive home) → **Run Immediately**. Add the [config block](#1-ask-hermes-siri-voice), then:

1. **Get Contents of URL**. URL: `HermesURL` + `/v1/pending?claim=1`. Method **GET**. Header `Authorization` = `Bearer ` + `HermesToken`.
2. **Get Dictionary Value** `actions` from the result. Skip any item whose `needs_user_action` is true. The default URL already omits those; `?confirmed=1` is only for a shortcut you run by hand.
3. **Repeat with Each**. Inside the repeat, **Get Dictionary Value** `name`, `id`, and `sig`.
4. **Run Shortcut** named `name` (the allowlisted one). If that shortcut returns text, keep it.
5. **Get Contents of URL**. URL: `HermesURL` + `/v1/result`. Method **POST**, same `Authorization` header. Request Body **JSON**: `id`, `sig`, `ok` = true, `output` = the shortcut result (or a short "done"). For an action you fetched with `?confirmed=1`, that claim is enough. A tap-to-run callback that did not claim the row adds `confirmed` = true.

The allowlisted shortcut itself can stay a normal HomeKit or Focus shortcut. The automation around it reports back.

### iOS: tap a deep link

Set `SHORTCUTS_PUSH_TARGET=push` when Hermes Mobile's connector is paired (`deliver: push`). `telegram` sends the same text to your Telegram home channel. `SHORTCUTS_PUSH_URL` is an HTTPS webhook instead; `SHORTCUTS_PUSH_BEARER` is sent only to that URL.

The notification body contains `shortcuts://run-shortcut?name=…&input=text&text=…`. One tap runs that shortcut. For the tap to report back, install **Hermes Run Action** once and use the `callback_link` (the push text uses the direct link; the queue item also has the callback link):

1. New shortcut **Hermes Run Action**. Add the config block.
2. **Get Dictionary from Input** on **Shortcut Input**.
3. **Get Dictionary Value** `name`, `id`, and `sig`.
4. **Run Shortcut** named `name`.
5. **Get Contents of URL** `POST` `HermesURL` + `/v1/result` with JSON `id`, `sig`, `ok`, and `output`, and the `Authorization` header.

Re-run `hermes gateway restart` after changing the allowlist or the push target.

### iOS: health, calendar, and location

Turn the flag on, restart the gateway, then post JSON. Field names are letters, digits, `_`, and `-`. A snapshot larger than 64 KB is rejected. `captured_at` is optional; retention uses the server's receive time.

**Health** (`SHORTCUTS_HEALTH_INGEST=true`, `POST /v1/health_upload`). Add the config block, then **Find Health Samples** for the types you want (steps, sleep, workouts, heart rate). Build a dictionary, for example:

```json
{"captured_at": "2026-12-17T07:00:00Z", "steps": 4200, "sleep": {"hours": 7.2}, "workouts": [{"type": "walk", "minutes": 30}], "heart_rate": {"resting": 58}, "water_ml": 500, "meals": [{"name": "breakfast"}]}
```

**Get Contents of URL**, URL `HermesURL` + `/v1/health_upload`, POST, header `Authorization`, body **JSON** of that dictionary. An empty object is rejected.

**Calendar** (`SHORTCUTS_CALENDAR_INGEST=true`, `POST /v1/calendar_upload`). **Find Calendar Events** for the next day or two. Repeat and append dictionaries with `title`, `start`, `end`, `location`, and `calendar`. Post `{"events": […]}`.

**Location** (`SHORTCUTS_LOCATION_INGEST=true`, `POST /v1/location_report`). **Get Current Location**, then post `{"latitude": …, "longitude": …, "accuracy_m": …, "place": "Home"}`. Latitude must be −90…90 and longitude −180…180. Leave this off unless you want those coordinates on the Hermes machine. They are not forwarded to Telegram by themselves; Hermes sees them only when a read tool runs.

A morning `alarm_off` event can call `shortcuts_phone_summary`. Ask Hermes (Siri), the Share Sheet, and a photo turn cannot, even with `SHORTCUTS_TOOL_PROFILE=full`. Ask from Telegram or the CLI, where you can read the fenced snapshot and where shortcut runs are allowed in a direct chat. If ingest is off, the tool says so and the reply should not invent the numbers. You can replace the built-in event prompt under `gateway.platforms.shortcuts.extra.events`.

By default, actions and snapshots are stored in `<active Hermes profile>/plugin-data/hermes-shortcuts`.

**Upgrading from 0.3.0:** version 0.3.1 does not automatically move data from the old shared
`~/.hermes/plugin-data/hermes-shortcuts`. If the new directory differs, that old data is neither read nor deleted by the plugin. For the default profile the location is unchanged. For a named profile,
stop the gateway and move only that profile's old data into its new directory if you still need it, or delete the old
data manually. Setting `SHORTCUTS_DATA_DIR` to the old directory keeps using it, including sharing it with any other
profile pointed there.

Snapshots are swept when the gateway starts and on a one-minute timer after that, including when no request arrives. Expired rows are deleted from disk. Turning an ingest flag off deletes that kind's file on the next sweep. A sweep leaves a temp file that was touched in the last minute; `purge` removes temp files immediately. A directory the plugin creates is mode `0700`. An existing directory, including your home directory, is not chmodded; pointing `SHORTCUTS_DATA_DIR` at your home directory stores files in a `hermes-shortcuts` subfolder. Files are mode `0600`.

**Purge.** `POST /v1/purge` with `{"kind":"all"}` (or `health`, `calendar`, `location`, `actions`), or ask Hermes to call `shortcuts_purge` with `confirm` set to `purge`.

### Android (Tasker or MacroDroid)

Use the same token variable as the [HTTP Shortcuts](#android-http-shortcuts-app) setup.

**Tasker**

1. Profile: **Time** or **Notification** (a Hermes Mobile or Telegram notification containing `shortcuts://` will not run Tasker by itself; a time profile, or a notification event you configure, can).
2. **HTTP Request**. Method GET, URL `https://YOUR-HOST/v1/pending?claim=1`, header `Authorization: Bearer %Token`.
3. Parse the JSON. For each item, **Perform Task** whose name equals the `name` field (that name must be the allowlisted one).
4. **HTTP Request** POST `https://YOUR-HOST/v1/result` with JSON `{"id":"…","sig":"…","ok":true,"output":"…"}` and the same header.
5. Health / calendar / location: a profile that reads those providers and POSTs `/v1/health_upload`, `/v1/calendar_upload`, or `/v1/location_report`. The ingest flag for that kind must be on.

**MacroDroid** is the same shape: an HTTP GET trigger or a scheduled action, a constraint that the actions array is not empty, an action that runs the matching macro, then an HTTP POST of the result. A `deep_link` of `macrodroid://…` or `tasker://…` on an allowlist entry is what a push notification will carry instead of `shortcuts://`, when you set it.

## iOS Shortcuts recipes

All Hermes shortcuts share one config file written by **Hermes Setup**: `hermes.json` in the **Shortcuts**
folder of iCloud Drive (in the Files app: *iCloud Drive → Shortcuts*). Its content is the QR payload:

```json
{"v": 1, "url": "https://your-host.example", "token": "…"}
```

Action names below are the English iOS 17/18 names.
To add an action, tap **Add Action** / the search field at the bottom and type its name.
To insert a variable into a field, tap the field and pick it from the bar above the keyboard, or long-press
the field and choose **Select Variable**.

### 0. "Hermes Setup" (scan the pairing QR, once per phone)
1. Shortcuts → **+** → rename it **Hermes Setup**.
2. **Scan QR or Barcode**.
3. **Get Dictionary from Input**. Input: *QR/Barcode*, which is filled in automatically.
4. **Get Dictionary Value**: *Value* for key `token` in *Dictionary*.
5. **If** *Dictionary Value* **has any value**. Inside **Otherwise**: **Show Alert** "Not a Hermes pairing code", then **Stop This Shortcut**. Leave the *If* branch empty.
6. After **End If**: **Save File**. Input: **Dictionary** (the result of step 3; tap the
   input and pick *Dictionary*). Destination: **Shortcuts** (the default folder). Expand the action (›) and set:
   **Ask Where to Save** off, **Subpath** `hermes.json`,
   **Overwrite If File Exists** on.
7. **Show Alert**: `Hermes paired`.
8. Run it. When asked, allow camera access, then scan the QR from `hermes shortcuts pair`. Then type `clear`
   in the server terminal.

### 1. "Ask Hermes" (Siri voice)
Steps 1–6 are the **config block**. Every other Hermes shortcut starts with it.
1. **Get File**. Tap the folder and choose **Shortcuts**. Turn **Show Document Picker** off, set **File Path** to `hermes.json`, and turn
   **Error If Not Found** on.
2. **Get Dictionary from Input**. Input: *File*.
3. **Get Dictionary Value**: *Value* for key `url` in *Dictionary*.
4. **Set Variable** named `HermesURL` to *Dictionary Value*.
5. **Get Dictionary Value**: *Value* for key `token` in **Dictionary** (tap the input and pick the *Dictionary*
   from step 2, not the previous value).
6. **Set Variable** `HermesToken` to *Dictionary Value*.
7. **Dictate Text**. Expand it and set **Stop Listening** to *After Pause*.
8. **Get Contents of URL**. In the URL field, insert the variable `HermesURL`, then
   type `/v1/ask?format=text` right after it, with no space. Expand it (›, *Show More*) and set:
   * **Method**: `POST`
   * **Headers** → **Add new header**: Key `Authorization`,
     Value: type `Bearer` **plus one space**, then insert the variable `HermesToken`.
   * **Request Body**: **JSON** → **Add new field** → **Text**: Key `text`, Value: *Dictated Text*.
9. **Speak Text**. Input: *Contents of URL*.
10. Name it **Ask Hermes**. The name is the Siri phrase: *"Hey Siri, Ask Hermes"*. The first run asks for permission
    to read `hermes.json` and to connect to your host. Choose **Always Allow**.

Siri waits about 25 s (`SHORTCUTS_SYNC_TIMEOUT`). Longer jobs say "Working on it…" and finish in Telegram.

**Save an answer to Telegram.** Siri answers only on the phone by default. Add an explicit save command to the
question and the reply is also sent to your Telegram home channel (also when it times out), for example
*"What's the weather tomorrow? Save the answer."* Recognised commands
(case and Siri's punctuation don't matter):

* English: *save the answer / reply / result*, *save this*, *save it*, *keep this*, *send / forward it to Telegram*
* Russian: the same commands said in Russian (*save (the answer / this / the result)*, *write it down*,
  *duplicate it*, *send it to Telegram*), in the familiar and the polite form

Questions *about* saving (*"how to save money"*, *"how do I save a file"*, in either language) don't count. A command at the start or the
end of the question is removed before Hermes sees the question. The forward is done by the plugin, not by the agent.
The published *Ask Hermes* shortcut doesn't send `notify`, so the spoken command decides; a shortcut that sends
`notify=false` never forwards. The published shortcut dictates in English (`en-US`); for Russian questions, set
*Dictate Text* → **Language** to Russian in your copy.

### 2. "Hermes" (Share Sheet: links and text PDFs, screenshots)
1. New shortcut **Hermes**. Tap ⓘ (*Details*) → turn on **Show in Share Sheet**. In the *Receive* block at the top, choose **URLs, Text, Safari web pages, Images, PDFs, Files**.
   If there's no input: **Ask For** → *Text*.
2. The **config block** (steps 1–6 of *Ask Hermes*).
3. **Choose from Menu**, prompt `Hermes:`, with items `Summarize`, `Remember`, `Remind`, `Post`,
   `Auto`. Inside each item add **Text** with the lowercase action (`summarize`, `remember`, …).
4. After **End Menu**: **Set Variable** `Action` to *Menu Result*.
5. (Optional, for Remind) **Ask for Input** `When?`, then **Set Variable** `When`.
6. **Get Contents of URL**. URL: `HermesURL` + `/v1/share`. Method **POST**, header `Authorization` =
   `Bearer ` + `HermesToken` (as in *Ask Hermes*). Request Body **Form** with Text fields
   `action` = `Action`, `text` = *Shortcut Input*, and optionally `when` = `When`.
7. **Get Dictionary Value** `reply` from *Contents of URL* → **Show Result**.

### 3. "Hermes Photo" (photo as task)
1. New shortcut **Hermes Photo** (add it to the Home Screen or the Action Button; see below).
2. The **config block**.
3. **Take Photo**, or **Select Photos**. Send the photo as-is. iPhone photos are HEIC/HEIF; the server
   re-encodes them to JPEG with pillow-heif, which Hermes already ships on Python 3.14 and newer.
   If the server answers `415` (pillow-heif is not installed), add **Convert Image** to **JPEG**, quality ~0.7,
   and send *Converted Image* instead. Converting on the phone also keeps the upload smaller on a slow link.
4. **Choose from Menu**: `Receipt` / `Whiteboard` / `Document` / `Auto`. Inside each item add **Text** with the
   lowercase name, then after the menu **Set Variable** `Action` = *Menu Result*.
5. **Get Contents of URL**. URL: `HermesURL` + `/v1/share`, **POST**, header `Authorization` = `Bearer ` +
   `HermesToken`. Request Body **Form**: `action` (Text) = `Action`, `file` (**File**) = *Photo* (or *Converted Image*
   if you kept the convert step).
6. **Get Dictionary Value** `reply` → **Show Result**.

### 4. Event triggers (Automations)
Shortcuts → **Automation** → **+** → *Arrive* (Home), *Alarm* (is stopped), *Charger* (is
connected)… → **Run Immediately**. Add the **config block**, then **Get Contents of URL**:
`HermesURL` + `/v1/event`, POST, header `Authorization` = `Bearer ` + `HermesToken`, JSON body `event` =
`arrived_home` (or `alarm_off`, `charger_connected`, a custom name). The reply goes to Telegram.

### 5. Action Button
The Action Button (iPhone 15 Pro and later, and some iPads) runs one shortcut. It does not receive the
Share Sheet item, so point it at **Ask Hermes** or **Hermes Photo**, not at the share shortcut.

1. Settings → **Action Button** → **Shortcut**.
2. Choose **Ask Hermes** (voice) or **Hermes Photo** (camera).
3. Press the button. The first run asks for the same file and network permissions as running the shortcut by hand.

The share shortcut stays in the Share Sheet. The Action Button cannot both share the current page and take a photo.

### 6. Spoken replies (Siri and Speak Text)
Ask Hermes uses two different voices, and they are easy to mix up:

* **Siri** is only how you start the shortcut ("Hey Siri, Ask Hermes") and how **Dictate Text** hears the question.
  Dictation is on the device. Nothing audio is uploaded.
* **Speak Text** is what reads the HTTP body out loud. Use `POST /v1/ask?format=text` so the action receives the
  bare reply, not a JSON object. The shortcut's Speak Text language, rate and voice are the ones you set on that
  action. They do not have to match the dictation language.

The phone only speaks the synchronous body. If the wait exceeds the timeout (default 25 s, max 120 s), the body
is "Working on it…" and the real answer is sent to Telegram. Siri and Speak Text do not read the Telegram message
later. Siri also gives up on its own schedule, which can be shorter than `SHORTCUTS_SYNC_TIMEOUT`; raising the
plugin timeout does not make Siri wait longer than Apple allows.

`notify` does not change what is spoken. It only decides whether the same reply is also copied to Telegram.

### 7. HomePod
A HomePod can run **Ask Hermes** only as a personal request. It cannot replace the phone.

* Turn on **Personal Requests** for that HomePod (Home app → the HomePod → Personal Requests) with the same Apple ID.
* The shortcut runs on the **paired iPhone**, not on the HomePod. The speaker is the microphone and the loudspeaker.
  The iPhone has to be on and reachable. If it is off or has no network, the shortcut fails.
* `hermes.json` is read on the iPhone. Pairing is not stored on the HomePod. A second iPhone needs its own Setup scan.
* **Share Sheet** and **Hermes Photo** cannot be started from a HomePod. There is no share sheet and no camera on the speaker.
* When it works, Speak Text is played back on the HomePod. There is no screen, so a shortcut that only does **Show Result**
  is silent there.
* A timeout still says "Working on it…" out loud. The finished answer arrives in Telegram, and the HomePod will not read it.
* Home automations (arrive home, charger) are the event shortcuts above. They are not voice, and they
  also run on the iPhone.

Apple changes this between iOS versions. The limits above are the ones that matter for this plugin: the HomePod does
not open your tunnel by itself, and it does not keep your token.

### Troubleshooting
* **"File not found" / "hermes.json"**: run *Hermes Setup* again. In the Files app, check that *iCloud Drive →
  Shortcuts* contains `hermes.json` (not `hermes.json.txt`). If iCloud Drive is off, look under *On My iPhone →
  Shortcuts*.
* **401 / "unauthorized"**: the token changed. Run `hermes shortcuts pair` and *Hermes Setup* again. Also check that
  the header value is `Bearer`, one space, then the token.
* **Can't connect**: the tunnel URL changed, or `hermes shortcuts pair` was run without `--url` / `SHORTCUTS_PUBLIC_URL`. Set the URL, run `hermes shortcuts pair` again, and re-scan.
* **QR won't scan**: run with `--invert`, make the terminal font smaller or the window larger, or use
  `--png FILE` and open the file on your computer (then delete it).

## Android (HTTP Shortcuts app)
1. Install **HTTP Shortcuts** (F-Droid / Play). Create a **Variable** `token` (type *Constant*, value your token)
   and a variable `shared` (type *Text*, check *Allow receiving value from Share dialog*).
2. New shortcut **Hermes: summarize**: Method **POST**, URL `https://YOUR-HOST/v1/share`, header
   `Authorization: Bearer {{token}}`, Request Body **Form data**: `action=summarize`, `text={{shared}}`.
   Response handling: *Show in dialog*. Under *Trigger & Execution*, enable **Show in share menu**.
   Duplicate it for `remember`, `remind`, `post`.
3. **Photo**: Request Body *File* (*Form data* with a file parameter `file`, "Pick file / take photo").
4. **Voice**: add a *Text input* variable `q` (the keyboard mic does dictation) → POST `/v1/ask?format=text`
   with body `text={{q}}`, and display the response. In Tasker, *HTTP Request* + *Say* gives spoken replies.

Allowlisted actions and snapshot uploads for Tasker and MacroDroid are in [Phone bridge](#phone-bridge-v030).

## Security and disclosure

**Read this before installing.**

* **What it runs:** a long-lived HTTP listener (aiohttp) inside the Hermes gateway process on `127.0.0.1:8645`. It does
  nothing until `SHORTCUTS_TOKEN` is set **and** the plugin is enabled, and it refuses to start with a missing, short
  (< 32 chars), repetitive or placeholder token. Binding a non-loopback address needs `SHORTCUTS_HOST` **and**
  `SHORTCUTS_ALLOW_PUBLIC_BIND=true`; don't do that, use a tunnel or proxy with HTTPS (plain HTTP leaks the token).
* **The token is the only identity.** Every request arrives as the single user `owner`; `SHORTCUTS_ALLOWED_USERS=owner`
  just satisfies the gateway allowlist. There are no per-person accounts: anyone holding the token acts as you, so never
  give it to anyone, and use one Hermes install per person.
* **What a request can do:** it runs a normal agent turn. With the default `SHORTCUTS_TOOL_PROFILE=safe`, shortcuts
  turns only get the toolsets their action needs (table above): **no terminal, file, code execution, browser,
  computer-use, delegation, skill writing or MCP tools**, enforced twice (see *Per-action toolsets*). With `full`, a token holder (or a prompt injection in a page you shared)
  gets your gateway's full toolset, including the terminal on your server, and cron jobs it creates run later with
  your cron toolset (terminal included). Only switch to `full` if you need it.
* **Approvals are never bypassed or auto-approved.** This surface has no approval buttons and `/approve` is disabled here,
  so a command that needs approval waits for the approval timeout and is then denied. Note that Hermes only asks for
  approval for commands it considers dangerous; ordinary commands (e.g. `curl`) run without asking, which is why the
  `safe` profile removes the terminal entirely.
* **Untrusted input / prompt injection:** links, PDFs, images and text you share can contain instructions aimed at the
  agent. Shared content is fenced with a random per-request marker, fence-like text inside it is neutralised, control
  characters are stripped, text is capped at 8,000 chars, and slash commands / gateway control are disabled
  (`allow_gateway_control=False`). **@-references are defanged:** Hermes core expands `@file:`, `@folder:`, `@url:`,
  `@git:`, `@diff` in *every* inbound message before the agent runs (no tool call, so no tool policy applies), relative to
  the gateway's working directory; in shared text the plugin turns `@` into `＠` so a shared note cannot pull e.g.
  `~/.hermes/logs/gateway.log` (your Telegram message previews) into the turn. `/v1/share` with `action=ask` is run as a
  fenced `auto` turn. Fencing reduces but cannot eliminate injection; the restricted toolset is what limits
  the damage. Hermes' own web tools block private/internal addresses (SSRF), but in the `full` profile the agent can
  still reach them through the terminal. **Stored injection:** `remember` writes shared content into long-term memory, and memory is part of the
  system prompt of *every* later session, including Telegram/CLI sessions that have the terminal. Use `remember` only
  on content you trust and review `~/.hermes/memories/` now and then. `remind` stores (part of) the shared content as
  the cron prompt; jobs created from the phone run with no tools, so at worst they deliver odd text.
* **Exfiltration:** every turn sees your memory and user profile (as on every platform). A malicious page could try
  to make the agent put that text into a `web_extract`/`web_search` URL. The safe profile keeps `session_search`
  (your whole chat history) out of every action, and events get no web tools.
* **Link previews (zero-click):** Telegram fetches a preview of the first link in a bot message from its servers, so a
  URL in a forwarded reply is fetched without you tapping it. The plugin puts every URL of a forwarded reply in a code
  span (no link, no preview) and shows hidden markdown links as `text (url)`. Also set
  `platforms.telegram.extra.disable_link_previews: true` in `config.yaml` to cover Telegram replies from other sessions.
* **Limits:** uploads ≤ 15 MB per request and 200 MB per hour (configurable), ≤ 4 files, 20 requests/min, 3 concurrent,
  auth-failure lockout (10 failures / 5 min per client, which never locks out the valid token). Images are
  type-sniffed by magic bytes. HEIC/HEIF and AVIF are re-encoded to JPEG with pillow-heif when it is installed
  (Hermes ships it on Python 3.14+), and rejected with `415` when it is not. Decoded images are capped (8000 px
  on a side, 24 megapixels) so a small file cannot expand into a huge bitmap. Executables (ELF, MZ, a shebang)
  are rejected. Document names are reduced to a safe basename. Files from a rejected request are deleted.
  A token in the query string is rejected (`400`) and is not logged.
* **Secrets in shared content:** before the prompt is stored, before a `memory` or reminder-tool argument is
  accepted, and before a reply is returned to the phone or forwarded, the text goes through
  `ctx.redact_text(text, force=True)` on Hermes >= 0.23.2. Older 0.23.x builds (this plugin still allows
  `>=0.23.1`) use a smaller local scrubber. The bearer token itself is stripped either way. Image pixels are
  not scrubbed; a secret printed on a photo can still be seen by the vision model, and Hermes may keep the
  assistant transcript. The forward and the memory write are scrubbed.
* **Private URLs:** a `url` that is a literal loopback, private, link-local or cloud-metadata address is removed
  before the agent is asked to open it. Ordinary hostnames are left for Hermes' web tools, which do their own
  SSRF checks. That does not stop a page you shared from containing such a link in its body.
* **Privacy / data:** shared content goes to your LLM provider like any message. Uploaded files are written to Hermes'
  media cache (`~/.hermes/cache/…`, pruned after ~24 h). Every request is a fresh gateway session
  (`agent:main:shortcuts:dm:sc-…`) kept in Hermes' session database (`state.db`) like your other chats. The plugin never
  logs the token or request bodies, but Hermes core logs a short preview (~80 chars) of every inbound message and the
  URLs its web tools fetch, as on every platform. Replies are forwarded to your home channel unless `notify=false`.
* **Outbound:** replies go only to your own home channel on `SHORTCUTS_NOTIFY_TARGET` (Telegram by default) through the
  live gateway adapter; anything Hermes delivers to the `shortcuts` home channel (e.g. cron output) is forwarded there
  too. The plugin makes no other network calls, has no telemetry and no self-update, except the optional v0.3 push:
  when `SHORTCUTS_PUSH_TARGET` is set, that platform's adapter sends the tap-to-run text, and when `SHORTCUTS_PUSH_URL`
  is set the plugin POSTs the deep link to that URL (public https, or loopback http) with `SHORTCUTS_PUSH_BEARER` if you
  set one. Redirects are not followed. The shortcuts bearer token is not included.
* **What the optional push sends:** Push is off unless `SHORTCUTS_PUSH_TARGET` (`push_target`) or `SHORTCUTS_PUSH_URL` (`push_url`) is set.
  When a new action is queued, the platform target's home channel receives redacted text (at most 1,500 characters)
  with the shortcut name (up to 80 characters) and its tap-to-run deep link, plus metadata: the title "Run shortcut",
  the shortcut name, and the kind `delivery`. If no usable platform target is set or platform delivery fails, the
  plugin POSTs JSON to the configured webhook (public HTTPS, or loopback HTTP) with `title`, `subtitle`, `body`,
  `deep_link`, `callback_link`, `action_id`, and `name`. Default deep links and callback links contain the action id,
  its HMAC signature, and the shortcut parameters; if that encoded JSON is longer than 500 characters, the parameters
  are left out of the link. A custom `deep_link` from the allowlist is sent as configured. The separate webhook
  `deep_link` and `callback_link` fields are sent in full. Treat those parameters as visible to the push service.
  If `SHORTCUTS_PUSH_BEARER` is set, the webhook gets it in its `Authorization` header; it is sent nowhere else by this
  plugin. Redirects are not followed. Pushes do not include the shortcuts bearer token or a separate copy of stored
  health, calendar, or location snapshots or shortcut results.
* **Phone actions (v0.3):** Hermes can queue only shortcuts on the allowlist, and only with parameters that match that
  entry's schema. The name that runs is the name you configured, not a string the model invented. Each action has a
  random id and an HMAC over the current `SHORTCUTS_TOKEN`; rotating the token invalidates actions that are still
  waiting. The bearer token is still required on `/v1/result`. Queued actions expire (default 15 minutes) and the queue
  is capped. `confirm` defaults to true: `GET /v1/pending` hides those rows, and `needs_user_action` is true, so an
  unattended automation skips them. Set `confirm: false` only when a poll may run the shortcut alone. Control tools
  (`shortcuts_list`, `shortcuts_run`, `shortcuts_result`, `shortcuts_purge`) run only in a direct chat on
  `SHORTCUTS_CONTROL_PLATFORMS` (default `telegram,cli`; explicit empty or `none` allows none). A phone-originated
  turn cannot call them, including when `SHORTCUTS_TOOL_PROFILE=full`. Only an event turn can read snapshots, under
  every tool profile. Ask, share, and photo turns cannot. After a phone read or a shortcut result, that session keeps
  web tools, browser tools, `terminal`, `send_message`, and `shortcuts_run` paused, including on later turns. A session
  that never read phone data is unchanged. This pause starts when an allowed call to `shortcuts_read_health`, `shortcuts_read_calendar`,
  `shortcuts_read_location`, or `shortcuts_phone_summary` is gated, or when `shortcuts_result` is called.
  It lasts **6 hours from the most recent such call** in that session (fixed; not configurable). It applies to the
  current and later turns of the same platform and session (identified by the session key, or the chat id if there is
  no session key), and blocks only tools named `web_*`, `browser_*`, `terminal`, `send_message`, and `shortcuts_run`.
  Other sessions are not affected by this pause. The plugin's normal forwarding of replies to the home channel is
  separate and is not paused. Purging or expiring snapshots does not end the pause. The pause is stored only in the
  adapter's memory: it ends when the adapter is recreated or the gateway restarts, and only the 256 most recently
  marked sessions are retained. The read data can remain in session history after the pause ends. Shortcut output and snapshot text are wrapped as untrusted `SHARED_CONTENT`.
  `confirm: true` is honored by your automation: the token cannot tell a poller from you, and `/v1/result` also requires
  `confirmed: true` unless the row was claimed with `?confirmed=1`.
* **Phone snapshots (v0.3):** health, calendar, and location uploads are off until you set the matching flag. They are
  stored under `SHORTCUTS_DATA_DIR` (default `<active Hermes profile>/plugin-data/hermes-shortcuts`, from `get_hermes_home()`; for a named profile this is normally `~/.hermes/profiles/<profile>/plugin-data/hermes-shortcuts`). An explicit directory set through `SHORTCUTS_DATA_DIR`, the plugin's `data_dir` setting, or the platform's `extra.data_dir` overrides the default. The same directory holds the action queue and all health, calendar, and location snapshots, and is where disabled feeds are purged. The adapter binds this directory when it starts, so its background sweeps stay in that profile. A directory the plugin creates
  is mode `0700`; an existing directory is left alone, and a home or `/` path is stored in a `hermes-shortcuts`
  subfolder. Files are mode `0600`. Rows are kept for `SHORTCUTS_SNAPSHOT_TTL_HOURS` (default 24, max 168) and at most
  `SHORTCUTS_SNAPSHOT_MAX_ITEMS` per kind. The gateway deletes expired rows on startup and about once a minute, and it
  deletes a kind's file when that ingest is off. Strings are passed through the same redaction as other replies. The
  plugin does not forward a snapshot to Telegram by itself. `POST /v1/purge`, or `shortcuts_purge` with `confirm` equal
  to `purge`, deletes them, including temp files. Location is the sensitive one: leave `SHORTCUTS_LOCATION_INGEST` off
  unless you want coordinates on this machine, where a later direct Telegram or CLI turn can read them with a tool.
* **Credentials** are read only through `agent.secret_scope.get_secret`. The plugin never reads `.env` or credential files.
* **Pairing CLI:** `hermes shortcuts pair` (registered with `register_cli_command`) prints the URL and a QR code that
  contains the token. It never logs the token and prints it as text only with `--show-token`. `--png` files are written
  0600 without following symlinks. The URL is only what you pass as `--url` or set in `SHORTCUTS_PUBLIC_URL`; pairing
  makes no network calls and does not probe local ports. The QR is rendered by a vendored copy of Project Nayuki's MIT-licensed
  pure-Python QR generator (`_qrcodegen.py`), so pairing installs nothing.

### Your token on the phone
* **With pairing (recommended):** *Hermes Setup* stores the URL and token in plain text in
  `iCloud Drive/Shortcuts/hermes.json`. The shortcuts themselves contain **no token**, so sharing or publishing a
  shortcut never leaks it. Trade-offs, honestly:
  * The file **syncs to iCloud** and your other Apple devices, like everything in iCloud Drive. Apple holds the keys
    unless you turn on **Advanced Data Protection** (Settings → your name → iCloud), which makes iCloud Drive
    end-to-end encrypted. Shortcuts' Save File / Get File actions work in the Shortcuts folder of iCloud Drive, and
    you can't pick a device-only location for it while iCloud Drive is on (with iCloud Drive off, the folder lives
    *On My iPhone*). The manual alternative, pasting the token into each shortcut, is no better: the shortcuts sync
    through iCloud too (also end-to-end only with ADP), and the token travels with every shortcut you share.
  * Any shortcut on the phone that you allow to read files in the Shortcuts folder can read `hermes.json`. Only
    install shortcuts you trust, and deny file access to ones that don't need it.
  * The QR code shown by `hermes shortcuts pair` holds the token. Don't screenshot or photograph it, clear the
    terminal afterwards, and delete any `--png` file.
* **Manual setup** (no Setup shortcut): **iOS Shortcuts stores header values in plain text inside the shortcut.**
  Sharing such a shortcut (iCloud link, AirDrop, file) shares your token with it.
* **Android HTTP Shortcuts** keeps variables in the app's data, and app exports/backups contain them. Don't share
  export files, and exclude the `token` variable when exporting.
* Never put the token in the URL. The plugin rejects tokens in query strings, and URLs end up in logs.

### Rotating the token (do it if a phone is lost, a shortcut or QR was shared, or the token leaked)
1. On the server: `hermes config set SHORTCUTS_TOKEN "$(openssl rand -hex 32)"`, then `hermes gateway restart`. The
   old token stops working immediately, including any old QR code and any `hermes.json` copy.
2. Run `hermes shortcuts pair` and re-run *Hermes Setup* on each of your phones (it overwrites `hermes.json`).
   With manual setup, update the `Authorization` header in each shortcut or the HTTP Shortcuts variable instead.
3. If you use Cloudflare Access, also rotate the service token in the Zero Trust dashboard.

## Development

```bash
cd tests && python3 -m pytest -q          # unit + adapter tests (auth, lockout, toolsets, uploads, fencing, redaction, HEIC)
hermes plugins validate .             # against Hermes v0.23.4; CI installs that tag
hermes plugins doctor . --ci
```

Layout: `plugin.yaml`, `__init__.py` (exports `register`), `adapter.py` (gateway platform adapter and aiohttp listener),
`actions.py` (presets, prompt fencing, token and rate-limit helpers), `phone.py` (allowlist, action queue, snapshot store),
`pair.py` (`hermes shortcuts pair`),
`_qrcodegen.py` (vendored QR generator, MIT), `tests/`, `plugin-catalog/hermes-shortcuts.yaml` (draft catalog entry).

License: MIT
