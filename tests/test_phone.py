"""v0.3 phone bridge: allowlist, queue, snapshots, tools, and v0.2 routes."""
import asyncio
import json
import os
import stat
import sys
import threading
import types
import urllib.parse

import aiohttp
import pytest

import conftest as C
from test_security import GOOD, H, _port, _with_adapter, run

C.load_plugin()
AD = sys.modules["hermes_shortcuts.adapter"]
A = sys.modules["hermes_shortcuts.actions"]
P = sys.modules["hermes_shortcuts.phone"]
PKG = sys.modules["hermes_shortcuts"]

ALLOW = [{
    "name": "Movie Night",
    "id": "movie-night",
    "description": "Dim the lights",
    "params": {
        "type": "object",
        "properties": {"scene": {"type": "string", "enum": ["dim", "off"]}},
        "required": ["scene"],
        "additionalProperties": False,
    },
}, {
    "name": "Note",
    "id": "note",
    "params": {
        "type": "object",
        "properties": {"text": {"type": "string", "maxLength": 500}},
        "required": ["text"],
        "additionalProperties": False,
    },
}]
SECRET = "sk-abcdefghijklmnopqrstuvwxyz"


def _extra(**over):
    extra = {"shortcut_allowlist": ALLOW, "action_ttl_sec": 60, "health_ingest": True,
             "calendar_ingest": True, "location_ingest": True, "snapshot_ttl_hours": 24,
             "snapshot_max_items": 2}
    extra.update(over)
    return extra


def _go(fn, tmp_path, extra=None, **env):
    return run(_with_adapter(fn, extra=_extra() if extra is None else extra,
                             SHORTCUTS_DATA_DIR=str(tmp_path), **env))


def test_version_is_0_3_0():
    root = __import__("pathlib").Path(__file__).resolve().parents[1]
    assert "version: 0.3.0" in (root / "plugin.yaml").read_text(encoding="utf-8")
    catalog = (root / "plugin-catalog" / "hermes-shortcuts.yaml").read_text(encoding="utf-8")
    assert 'version: "0.3.0"' in catalog
    assert "shortcuts_run" in catalog
    assert PKG.__version__ == "0.3.0" == P.VERSION
    assert "phone_bridge" in A.toolsets_for_action("ask")
    assert "phone_bridge" in A.toolsets_for_action("event:alarm_off")
    assert "phone_bridge" not in A.toolsets_for_action("summarize")
    assert "phone_bridge" not in A.toolsets_for_action("auto")
    assert "phone_bridge" not in A.toolsets_for_action("remember")


def test_allowlist_is_strict_and_links_are_scheme_limited():
    entries, problems = P.parse_allowlist([
        {"name": "Ok Name", "id": "ok"},
        {"name": "Ok Name"},
        {"name": "Bad", "deep_link": "javascript:alert(1)"},
        {"name": "Also Bad", "deep_link": "https://example.com/run?token=abc"},
        {"name": "Tasker", "id": "tasker", "deep_link": "tasker://run/Lights"},
        {"name": "../etc/passwd"},
        "nope",
    ])
    assert [e["id"] for e in entries] == ["ok", "tasker"]
    assert problems and all("javascript" not in p for p in problems)
    one, none = P.parse_allowlist({"name": "Movie Night"})
    assert one[0]["id"] == "movie-night" and none == []
    empty, bad = P.parse_allowlist("{")
    assert empty == [] and bad == ["allowlist is not valid JSON"]
    assert P.find_shortcut(entries, "ok")["name"] == "Ok Name"
    assert P.find_shortcut(entries, "Ok Name")["id"] == "ok"
    assert P.find_shortcut(entries, "ok name") is None
    assert P.find_shortcut(entries, "Run Shell") is None
    assert P.push_url_allowed("https://example.com/hook")
    assert P.push_url_allowed("http://127.0.0.1:9/hook")
    assert not P.push_url_allowed("http://10.1.2.3/hook")
    assert not P.push_url_allowed("https://user:pw@example.com/hook")
    assert not P.push_url_allowed("https://example.com/hook?token=abc")
    assert not P.push_url_allowed("javascript:alert(1)")


def test_queue_ttl_signature_persistence_and_wait(tmp_path):
    stamp = {"t": 1_700_000_000.0}
    allow, problems = P.parse_allowlist(ALLOW)
    assert not problems
    path = tmp_path / "actions.json"
    q = P.ActionQueue(path, ttl=30, clock=lambda: stamp["t"])
    assert q.enqueue([], "movie-night", {}, token=GOOD)["error"] == "no shortcuts are allowlisted"
    refused = q.enqueue(allow, "Run Shell", {"scene": "dim"}, token=GOOD)
    assert refused["ok"] is False and "error" in refused and "deep_link" not in refused
    bad = q.enqueue(allow, "movie-night", {"scene": "party", "cmd": "rm -rf"}, token=GOOD, redact=lambda s: s)
    assert bad["ok"] is False and "party" not in json.dumps(bad) and "rm" not in json.dumps(bad)
    res = q.enqueue(allow, "movie-night", {"scene": "dim"}, token=GOOD, idempotency_key="bed", redact=lambda s: s)
    rec = res["action"]
    assert res["duplicate"] is False
    assert "name=Movie%20Night" in rec["deep_link"] and "name=Movie+Night" not in rec["deep_link"]
    assert "Hermes%20Run%20Action" in rec["callback_link"]
    assert GOOD not in rec["deep_link"] and GOOD not in rec["callback_link"]
    again = q.enqueue(allow, "Movie Night", {"scene": "off"}, token=GOOD, idempotency_key="bed")
    assert again["duplicate"] is True and again["action"]["id"] == rec["id"]
    assert q.enqueue(allow, "movie-night", {"scene": "dim"}, token=GOOD, idempotency_key="bad key")["error"] == "invalid idempotency_key"
    loaded = P.ActionQueue(path, ttl=30, clock=lambda: stamp["t"])
    assert loaded.get(rec["id"])["status"] == "queued"
    assert P.sign_action(GOOD, action_id=rec["id"], name=rec["name"], params=rec["params"],
                         expires_at=int(rec["expires_at"])) == rec["sig"]

    def finish(_delay):
        q.complete({"id": rec["id"], "sig": rec["sig"], "output": "dimmed"}, redact=lambda s: s)

    assert q.wait(rec["id"], 5, finish)["output"] == "dimmed"
    dup = q.complete({"id": rec["id"], "sig": rec["sig"], "ok": False, "output": "nope", "error": "x"},
                     redact=lambda s: s)
    assert dup["duplicate"] is True and dup["action"]["output"] == "dimmed" and dup["action"]["status"] == "done"
    assert q.complete({"id": rec["id"], "sig": "ab" * 32}, redact=lambda s: s)["status"] == 403
    assert q.complete({"id": "f" * 32, "sig": rec["sig"]}, redact=lambda s: s)["status"] == 404

    queued = q.enqueue(allow, "movie-night", {"scene": "off"}, token=GOOD, redact=lambda s: s)["action"]
    stamp["t"] += 31
    assert q.pending(claim=True) == []
    assert q.get(queued["id"])["status"] == "expired"
    assert q.complete({"id": queued["id"], "sig": queued["sig"], "output": "late"}, redact=lambda s: s)["status"] == 410
    mode = stat.S_IMODE(path.stat().st_mode)
    assert mode == 0o600


def test_snapshots_are_bounded_and_location_is_checked(tmp_path):
    stamp = {"t": 1_700_000_000.0}
    store = P.SnapshotStore(tmp_path / "data", ttl_sec=3600, max_items=2, clock=lambda: stamp["t"])
    with pytest.raises(P.SnapshotError) as empty:
        P.prepare_snapshot("health", {}, lambda s: s)
    assert empty.value.status == 400
    with pytest.raises(P.SnapshotError) as lat:
        P.prepare_snapshot("location", {"latitude": 120, "longitude": 0}, lambda s: s)
    assert "latitude" in lat.value.message
    first = store.put("health", {"steps": 10, "note": SECRET + " " + GOOD}, redact=lambda s: s.replace(SECRET, "«redacted»").replace(GOOD, "«token»"))
    assert first["count"] == 1
    store.put("health", {"steps": 20, "sleep": {"hours": 7.5}, "workouts": [{"type": "walk"}]}, redact=lambda s: s)
    third = store.put("health", {"steps": 30}, redact=lambda s: s)
    assert third["count"] == 2
    items = store.items("health")
    assert [it["data"]["steps"] for it in items] == [20, 30]
    assert SECRET not in json.dumps(items) and GOOD not in json.dumps(items)
    assert "steps 30" in P.summarize("health", items[-1]) and "7.5" not in P.summarize("health", items[-1])
    store.put("calendar", {"events": [{"title": "Standup", "start": "09:00"}, {"title": "Lunch", "start": "12:00"}]},
              redact=lambda s: s)
    assert P.summarize("calendar", store.items("calendar")[-1]).startswith("Standup")
    store.put("location", {"latitude": 37.8, "longitude": -122.4, "place": "Home", "accuracy_m": 12}, redact=lambda s: s)
    assert P.summarize("location", store.items("location")[-1]) == "Home"
    raw = (tmp_path / "data" / "snapshots_health.json").read_text(encoding="utf-8")
    assert SECRET not in raw and GOOD not in raw
    assert stat.S_IMODE((tmp_path / "data").stat().st_mode) == 0o700
    assert stat.S_IMODE((tmp_path / "data" / "snapshots_health.json").stat().st_mode) == 0o600
    stamp["t"] += 3601
    assert store.items("health") == []
    store.purge("location")
    assert store.items("location") == []
    off = P.read_payload("location", False, [], history=False)
    assert off["enabled"] is False and off["latest"] is None


def test_http_bridge_allowlist_ingest_and_v02(tmp_path):
    async def fn(ad, ok, s, u):
        assert ok
        assert not hasattr(ad, "last_event")
        r = await s.get(u + "/health")
        assert await r.json() == {"ok": True}
        r = await s.get(u + "/v1/pending")
        assert r.status == 401 and (await r.json())["error"] == "unauthorized"
        r = await s.get(u + "/v1/pending?token=abc", headers=H)
        assert r.status == 400 and (await r.json())["error"] == "do not put the token in the URL"
        r = await s.get(u + "/v1/pending", headers=H)
        assert r.status == 200 and (await r.json()) == {"ok": True, "actions": []}

        missing = ad.phone_run({"name": "Run Shell", "params": {"scene": "dim"}})
        assert missing["ok"] is False and missing["error"] == "shortcut is not allowlisted"
        leaked = ad.phone_run({"name": "movie-night", "params": {"scene": GOOD, "cmd": "rm"}})
        assert leaked["ok"] is False and GOOD not in json.dumps(leaked) and "rm" not in json.dumps(leaked)
        noted = ad.phone_run({"name": "note", "params": {"text": "see " + GOOD + " " + SECRET}})
        assert noted["ran"] is False and noted["status"] == "queued" and noted["needs_user_action"] is True
        assert GOOD not in json.dumps(noted) and SECRET not in json.dumps(noted)
        r = await s.get(u + "/v1/pending?claim=1", headers=H)
        body = await r.json()
        assert r.status == 200 and len(body["actions"]) == 1
        action = body["actions"][0]
        assert action["status"] == "claimed" and action["name"] == "Note"
        assert GOOD not in json.dumps(action) and SECRET not in json.dumps(action)
        assert action["params"]["text"] != "see " + GOOD + " " + SECRET
        r = await s.post(u + "/v1/result", headers=H, json={"id": action["id"], "sig": "ab" * 32, "output": "x"})
        assert r.status == 403
        r = await s.post(u + "/v1/result", headers=H, json={"id": action["id"], "sig": action["sig"], "ok": True, "output": "saved"})
        assert r.status == 200 and (await r.json())["action"]["output"] == "saved"
        r = await s.post(u + "/v1/result", headers=H, json={"id": action["id"], "sig": action["sig"], "ok": False, "output": "other"})
        again = await r.json()
        assert again["duplicate"] is True and again["action"]["output"] == "saved"
        assert ad.phone_result({"id": action["id"]})["ran"] is True

        queued = ad.phone_run({"name": "movie-night", "params": {"scene": "dim"}, "idempotency_key": "bed"})
        same = ad.phone_run({"name": "Movie Night", "params": {"scene": "off"}, "idempotency_key": "bed"})
        assert queued["id"] == same["id"] and same["duplicate"] is True
        assert urllib.parse.parse_qs(urllib.parse.urlsplit(queued["deep_link"]).query)["name"] == ["Movie Night"]
        r = await s.post(u + "/v1/purge", headers=H, json={"kind": "actions"})
        assert (await r.json())["actions_cancelled"] >= 1
        r = await s.get(u + "/v1/pending", headers=H)
        assert (await r.json())["actions"] == []
        r = await s.post(u + "/v1/result", headers=H, json={"id": queued["id"], "sig": ad._actions.get(queued["id"])["sig"], "output": "too late"})
        assert r.status == 409

        r = await s.post(u + "/v1/health_upload", headers=H, data={"steps": "1"})
        assert r.status == 415
        r = await s.post(u + "/v1/health_upload", headers=H, json={})
        assert r.status == 400
        r = await s.post(u + "/v1/health_upload", headers=H, json={"steps": 4200, "sleep": {"hours": 7.2}, "note": GOOD})
        assert r.status == 200 and (await r.json())["kind"] == "health"
        assert not hasattr(ad, "last_event")
        health = ad.phone_read("health", {})
        assert health["enabled"] is True and health["latest"]["data"]["steps"] == 4200
        assert GOOD not in json.dumps(health)
        assert "steps 4200" in health["summary"] and "7.2" in health["summary"]
        r = await s.post(u + "/v1/calendar_upload", headers=H, json={"events": [{"title": "Standup", "start": "09:00"}]})
        assert r.status == 200
        r = await s.post(u + "/v1/location_report", headers=H, json={"latitude": 95, "longitude": 0})
        assert r.status == 400
        r = await s.post(u + "/v1/location_report", headers=H, json={"latitude": 37.8, "longitude": -122.4, "place": "Home"})
        assert r.status == 200
        summary = ad.phone_summary()
        assert "Standup" in summary["summary"]["calendar"] and summary["summary"]["location"] == "Home"
        blob = "x" * (P.MAX_SNAPSHOT_BYTES + 50)
        r = await s.post(u + "/v1/health_upload", headers=H, json={"steps": 1, "blob": blob})
        assert r.status == 413
        assert ad.phone_purge({"kind": "health", "confirm": "no"})["ok"] is False
        assert ad.phone_purge({"kind": "all", "confirm": "purge"})["ok"] is True
        assert ad.phone_read("health", {})["latest"] is None
        assert ad.phone_read("location", {})["latest"] is None

        r = await s.post(u + "/v1/ask?format=text", data={"text": "hello"}, headers=H)
        assert r.status == 200 and (await r.text()).startswith("reply:")
        r = await s.post(u + "/v1/share", data={"action": "summarize", "url": "https://example.com"}, headers=H)
        assert r.status == 200 and (await r.json())["action"] == "summarize"
        r = await s.post(u + "/v1/event", json={"event": "alarm_off", "notify": False}, headers=H)
        assert r.status == 200 and (await r.json())["action"] == "event:alarm_off"
    _go(fn, tmp_path)


def test_ingest_disabled_by_default_and_bridge_limit_is_separate(tmp_path):
    async def fn(ad, ok, s, u):
        r = await s.post(u + "/v1/health_upload", headers=H, json={"steps": 1})
        assert r.status == 403 and (await r.json())["error"] == "health ingest is disabled"
        r = await s.post(u + "/v1/calendar_upload", headers=H, json={"events": []})
        assert r.status == 403
        r = await s.post(u + "/v1/location_report", headers=H, json={"latitude": 1, "longitude": 2})
        assert r.status == 403 and (await r.json())["error"] == "location ingest is disabled"
        assert ad.phone_read("health", {})["enabled"] is False
        assert ad.phone_run({"name": "anything"})["error"] == "no shortcuts are allowlisted"
        assert list(tmp_path.glob("snapshots_*.json")) == []
        ad._bridge_limiter = A.SlidingWindow(1, 60)
        assert (await s.get(u + "/v1/pending", headers=H)).status == 200
        assert (await s.get(u + "/v1/pending", headers=H)).status == 429
        r = await s.post(u + "/v1/ask?format=text", data={"text": "still open"}, headers=H)
        assert r.status == 200 and (await r.text()).startswith("reply:")
    _go(fn, tmp_path, extra={})


def test_removed_allowlist_entry_is_not_delivered(tmp_path):
    async def fn(ad, ok, s, u):
        view = ad.phone_run({"name": "movie-night", "params": {"scene": "dim"}})
        assert view["status"] == "queued"
        ad._allowlist = []
        r = await s.get(u + "/v1/pending", headers=H)
        assert (await r.json())["actions"] == []
        assert ad._actions.get(view["id"])["status"] == "cancelled"
    _go(fn, tmp_path, extra={"shortcut_allowlist": ALLOW, "action_ttl_sec": 60})


def test_plugin_setting_allowlist_and_env_precedence(tmp_path):
    ctx = types.SimpleNamespace(get_config=lambda key, default=None: {
        "shortcut_allowlist": json.dumps([{"name": "Movie Night", "id": "movie-night"}]),
        "health_ingest": True,
    }.get(key, default))
    saved, saved_secrets = AD._CTX, dict(C.SECRETS)
    AD._CTX = ctx
    C.SECRETS.clear()
    C.SECRETS.update({"SHORTCUTS_TOKEN": GOOD, "SHORTCUTS_DATA_DIR": str(tmp_path), "SHORTCUTS_HEALTH_INGEST": "false"})
    try:
        ad = AD.ShortcutsAdapter(sys.modules["gateway.config"].PlatformConfig({}))
        assert [e["id"] for e in ad._allowlist] == ["movie-night"]
        assert ad._ingest_enabled["health"] is False  # env false wins over the settings form
    finally:
        AD._CTX = saved
        C.SECRETS.clear()
        C.SECRETS.update(saved_secrets)


def test_phone_tools_blocked_on_phone_turns_including_full_profile(tmp_path):
    async def fn(ad, ok, s, u):
        loop = asyncio.get_running_loop()
        C.SESSION_ENV["HERMES_SESSION_PLATFORM"] = "shortcuts"
        ad._pending["sc-e"] = AD._Pending(action="event:alarm_off", notify=False, future=loop.create_future(), source_id="event")
        C.SESSION_ENV["HERMES_SESSION_CHAT_ID"] = "sc-e"
        assert AD._on_pre_tool_call("shortcuts_read_health", {}) is None
        assert AD._on_pre_tool_call("shortcuts_phone_summary", {}) is None
        assert AD._on_pre_tool_call("shortcuts_run", {"name": "movie-night"})["action"] == "block"
        assert AD._on_pre_tool_call("shortcuts_list", {})["action"] == "block"
        assert AD._on_pre_tool_call("shortcuts_purge", {"kind": "all", "confirm": "purge"})["action"] == "block"
        ad._pending["sc-s"] = AD._Pending(action="summarize", notify=False, future=loop.create_future())
        C.SESSION_ENV["HERMES_SESSION_CHAT_ID"] = "sc-s"
        blocked = AD._on_pre_tool_call("shortcuts_read_calendar", {})
        assert blocked and blocked["action"] == "block"
        ask = AD._Pending(action="ask", notify=False, future=loop.create_future(), source_id="siri")
        ad._pending["sc-a"] = ask
        C.SESSION_ENV["HERMES_SESSION_CHAT_ID"] = "sc-a"
        assert AD._on_pre_tool_call("shortcuts_read_location", {}) is None
        assert AD._on_pre_tool_call("shortcuts_result", {"id": "abc"})["action"] == "block"

    async def full(ad, ok, s, u):
        C.SESSION_ENV["HERMES_SESSION_PLATFORM"] = "shortcuts"
        C.SESSION_ENV["HERMES_SESSION_CHAT_ID"] = "sc-full"
        assert AD._on_pre_tool_call("terminal", {}) is None
        assert AD._on_pre_tool_call("shortcuts_run", {"name": "movie-night"})["action"] == "block"
        assert AD._on_pre_tool_call("shortcuts_read_health", {}) is None

    try:
        _go(fn, tmp_path)
        _go(full, tmp_path / "full", extra={}, SHORTCUTS_TOOL_PROFILE="full")
    finally:
        C.SESSION_ENV.clear()


def test_push_deep_link_and_webhook_omit_the_shortcuts_token(tmp_path):
    async def fn(ad, ok, s, u):
        sent = []

        class Push:
            async def send(self, chat_id, content, metadata=None):
                sent.append((chat_id, content, metadata))
                return types.SimpleNamespace(success=True, message_id="m")

        class Runner:
            adapters = {"push": Push()}
            config = types.SimpleNamespace(get_home_channel=lambda plat: types.SimpleNamespace(chat_id="device", thread_id=None))

        ad.gateway_runner = Runner()
        ad._push_target = "push"
        view = ad.phone_run({"name": "movie-night", "params": {"scene": "dim"}})
        assert view["push"] == "queued" and view["ran"] is False
        for _ in range(20):
            if sent:
                break
            await asyncio.sleep(0.01)
        assert sent and sent[0][0] == "device"
        assert "shortcuts://run-shortcut?" in sent[0][1]
        assert "Movie" in sent[0][1]
        assert GOOD not in sent[0][1]
        assert sent[0][2]["title"] == "Run shortcut"
        assert sent[0][2]["kind"] == "delivery"

        box = {}

        async def hook(request):
            box["body"] = await request.json()
            box["auth"] = request.headers.get("Authorization", "")
            return aiohttp.web.json_response({"ok": True})

        app = aiohttp.web.Application()
        app.router.add_post("/hook", hook)
        runner = aiohttp.web.AppRunner(app)
        await runner.setup()
        port = _port()
        await aiohttp.web.TCPSite(runner, "127.0.0.1", port).start()
        try:
            ad._push_target = ""
            ad._push_url = f"http://127.0.0.1:{port}/hook"
            C.SECRETS["SHORTCUTS_PUSH_BEARER"] = "push-bearer-value"
            rec = ad._actions.get(view["id"])
            assert await ad._push_action(rec) == "sent"
            assert box["body"]["deep_link"].startswith("shortcuts://run-shortcut?")
            assert GOOD not in json.dumps(box["body"])
            assert box["auth"] == "Bearer push-bearer-value"
            assert "push-bearer-value" not in json.dumps(box["body"])
            ad._push_url = "http://10.1.2.3/hook"
            assert await ad._push_action(rec) == "rejected"
            ad._push_url = ""
            ad._push_target = ""
            quiet = ad.phone_run({"name": "movie-night", "params": {"scene": "off"}})
            assert quiet["push"] == "not_configured"
        finally:
            await runner.cleanup()
    _go(fn, tmp_path)


def test_wait_off_the_event_loop_returns_the_phone_result(tmp_path):
    async def fn(ad, ok, s, u):
        box = {}

        def work():
            box["out"] = ad.phone_run({"name": "movie-night", "params": {"scene": "off"}, "wait_seconds": 5})

        thread = threading.Thread(target=work)
        thread.start()
        action = None
        for _ in range(80):
            r = await s.get(u + "/v1/pending", headers=H)
            rows = (await r.json()).get("actions") or []
            if rows:
                action = rows[0]
                break
            await asyncio.sleep(0.05)
        assert action and action["name"] == "Movie Night"
        r = await s.post(u + "/v1/result", headers=H, json={
            "id": action["id"], "sig": action["sig"], "ok": True, "output": "dimmed"})
        assert r.status == 200
        thread.join(6)
        assert box["out"]["ran"] is True and box["out"]["output"] == "dimmed" and box["out"]["status"] == "done"
    _go(fn, tmp_path)


def test_symlink_store_is_refused(tmp_path):
    async def fn(ad, ok, s, u):
        real = tmp_path / "elsewhere.json"
        real.write_text('{"v":1,"actions":[]}', encoding="utf-8")
        link = tmp_path / "actions.json"
        if link.exists() or link.is_symlink():
            link.unlink()
        link.symlink_to(real)
        out = ad.phone_run({"name": "movie-night", "params": {"scene": "dim"}})
        assert out["ok"] is False and out["error"] == "could not store the action"
        assert GOOD not in json.dumps(out)
        assert real.read_text(encoding="utf-8") == '{"v":1,"actions":[]}'
    _go(fn, tmp_path)


def test_register_exposes_phone_tools_and_idle_handler_fails_closed():
    seen = []

    class Ctx:
        def register_hook(self, *a, **k):
            pass

        def register_platform(self, *a, **k):
            pass

        def register_tool(self, **kwargs):
            seen.append(kwargs)

    saved_ctx, saved_adapter = AD._CTX, AD._ADAPTER
    try:
        AD.register(Ctx())
        names = [item["name"] for item in seen]
        assert names == [spec["name"] for spec in P.TOOL_SPECS]
        assert all(item["toolset"] == "phone_bridge" for item in seen)
        AD._ADAPTER = None
        handler = next(item["handler"] for item in seen if item["name"] == "shortcuts_list")
        assert json.loads(handler({}))["error"] == "shortcuts listener is not running"
    finally:
        AD._CTX = saved_ctx
        AD._ADAPTER = saved_adapter


def test_clock_expiry_on_the_listener(tmp_path):
    async def fn(ad, ok, s, u):
        stamp = {"t": 1_800_000_000.0}
        ad._now = lambda: stamp["t"]
        view = ad.phone_run({"name": "movie-night", "params": {"scene": "dim"}})
        assert view["status"] == "queued"
        stamp["t"] += 61
        r = await s.get(u + "/v1/pending", headers=H)
        assert (await r.json())["actions"] == []
        stored = ad._actions.get(view["id"])
        r = await s.post(u + "/v1/result", headers=H, json={"id": view["id"], "sig": stored["sig"], "output": "late"})
        assert r.status == 410
        assert ad.phone_result({"id": view["id"]})["status"] == "expired"
    _go(fn, tmp_path)
