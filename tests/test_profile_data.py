"""Profile-scoped storage for the phone bridge."""
import json
import stat
import sys
import types

import aiohttp
import pytest

import conftest as C
from test_security import H, _port, run

C.load_plugin()
AD = sys.modules["hermes_shortcuts.adapter"]
P = sys.modules["hermes_shortcuts.phone"]

PAYLOADS = {
    "health": ("/v1/health_upload", {"steps": 4200}),
    "calendar": ("/v1/calendar_upload", {"events": [{"title": "Standup", "start": "09:00"}]}),
    "location": ("/v1/location_report", {"latitude": 37.8, "longitude": -122.4, "place": "Home"}),
}


def use_profile(tmp_path, name):
    home = tmp_path / "profiles" / name
    C.PROFILE_HOME.set(home)
    return home / "plugin-data" / "hermes-shortcuts"


def adapter(enabled=True, **extra):
    C.SECRETS["SHORTCUTS_PORT"] = str(_port())
    config = {
        "shortcut_allowlist": [{"name": "Note", "id": "note", "confirm": False}],
        "health_ingest": enabled,
        "calendar_ingest": enabled,
        "location_ingest": enabled,
    }
    config.update(extra)
    ad = AD.ShortcutsAdapter(sys.modules["gateway.config"].PlatformConfig(config))
    ad._notify_target = "none"
    return ad


def seed(directory):
    store = P.SnapshotStore(directory, ttl_sec=3600, max_items=5)
    for kind, (_, payload) in PAYLOADS.items():
        store.put(kind, payload)
    return {p.name: p.read_bytes() for p in directory.iterdir() if p.is_file()}


def contents(directory):
    if not directory.exists():
        return {}
    return {p.name: p.read_bytes() for p in directory.iterdir() if p.is_file()}


def test_default_follows_active_profile(profiles, tmp_path):
    for name in ("alice", "bob"):
        expected = use_profile(tmp_path, name)
        for raw in ("", "   "):
            assert P.resolve_data_dir(raw) == expected
    assert not (profiles / ".hermes").exists()


@pytest.mark.parametrize("setting", ["", "   "])
def test_empty_adapter_setting_uses_profile(profiles, tmp_path, setting):
    expected = use_profile(tmp_path, "alice")
    assert adapter(data_dir=setting)._data_dir == expected


@pytest.mark.parametrize("source", ["env", "plugin", "extra"])
def test_explicit_override_wins_and_keeps_root_safeguards(profiles, tmp_path, monkeypatch, source):
    alice = use_profile(tmp_path, "alice")
    custom = tmp_path / "custom"

    def configure(value):
        extra = {}
        if source == "env":
            C.SECRETS["SHORTCUTS_DATA_DIR"] = str(value)
            monkeypatch.setattr(AD, "_CTX", types.SimpleNamespace(
                get_config=lambda key, default=None: str(tmp_path / "lower") if key == "data_dir" else default))
            extra["data_dir"] = str(tmp_path / "lowest")
        elif source == "plugin":
            monkeypatch.setattr(AD, "_CTX", types.SimpleNamespace(
                get_config=lambda key, default=None: str(value) if key == "data_dir" else default))
            extra["data_dir"] = str(tmp_path / "lowest")
        else:
            extra["data_dir"] = str(value)
        return extra

    def unexpected():
        raise AssertionError("an explicit override must not resolve the default profile directory")

    monkeypatch.setattr(sys.modules["hermes_constants"], "get_hermes_home", unexpected)
    custom_adapter = adapter(**configure(custom))
    assert custom_adapter._data_dir == custom
    assert custom_adapter._actions.path == custom / "actions.json"
    assert custom_adapter._snapshots.dir == custom
    assert custom_adapter.phone_run({"name": "note", "params": {}})["ok"]
    assert (custom / "actions.json").is_file()
    assert not alice.exists()

    rooted = adapter(**configure(profiles))
    assert rooted._data_dir == profiles / "hermes-shortcuts"


def test_missing_profile_resolver_does_not_fall_back_to_shared_home(profiles, monkeypatch):
    monkeypatch.setitem(sys.modules, "hermes_constants", None)
    with pytest.raises(ImportError):
        P.resolve_data_dir("")
    assert not (profiles / ".hermes").exists()


def test_actions_and_snapshots_are_stored_in_active_profile(profiles, tmp_path):
    legacy = profiles / ".hermes" / "plugin-data" / "hermes-shortcuts"
    old = seed(legacy)

    async def scenario():
        alice_dir = use_profile(tmp_path, "alice")
        bob_dir = use_profile(tmp_path, "bob")
        bob = adapter()

        use_profile(tmp_path, "alice")
        alice = adapter()
        # Later calls and background sweeps stay with the profile that created the adapter.
        use_profile(tmp_path, "bob")
        assert await alice.connect()
        try:
            assert alice._data_dir == alice_dir
            assert alice._actions.path == alice_dir / "actions.json"
            assert alice._snapshots.dir == alice_dir
            queued = alice.phone_run({"name": "note", "params": {}})
            assert queued["ok"], queued
            actions = json.loads((alice_dir / "actions.json").read_text())["actions"]
            assert [item["id"] for item in actions] == [queued["id"]]

            async with aiohttp.ClientSession() as session:
                url = f"http://127.0.0.1:{alice._port}"
                for kind, (route, payload) in PAYLOADS.items():
                    response = await session.post(url + route, headers=H, json=payload)
                    assert response.status == 200, await response.text()
                    path = alice_dir / f"snapshots_{kind}.json"
                    assert path.is_file()
                    assert stat.S_IMODE(path.stat().st_mode) == 0o600
                    assert len(alice._snapshots.items(kind)) == 1
                    assert bob._snapshots.items(kind) == []
            assert stat.S_IMODE(alice_dir.stat().st_mode) == 0o700
            assert not bob_dir.exists()

            alice_actions = alice._actions.get(queued["id"])
            assert alice_actions is not None
            assert bob._actions.get(queued["id"]) is None
        finally:
            await alice.disconnect()

        use_profile(tmp_path, "alice")
        restarted = adapter()
        assert restarted._actions.get(queued["id"]) is not None
        before = seed(bob_dir)
        assert restarted.phone_purge({"confirm": "purge", "kind": "all"})["ok"]
        for kind in PAYLOADS:
            assert not (alice_dir / f"snapshots_{kind}.json").exists()
        assert restarted._actions.get(queued["id"])["status"] == "cancelled"
        assert contents(bob_dir) == before

    run(scenario())
    assert contents(legacy) == old


@pytest.mark.parametrize("disabled", ["health", "calendar", "location", "all"])
def test_disabled_feed_purge_only_affects_own_profile(profiles, tmp_path, disabled):
    legacy = profiles / ".hermes" / "plugin-data" / "hermes-shortcuts"
    old = seed(legacy)
    alice_dir = use_profile(tmp_path, "alice")
    bob_dir = use_profile(tmp_path, "bob")
    seed(alice_dir)
    bob_before = seed(bob_dir)
    temp = alice_dir / f".snapshots_{'health' if disabled == 'all' else disabled}.json.tmp"
    temp.write_text("partial")

    use_profile(tmp_path, "alice")
    flags = {f"{kind}_ingest": disabled != "all" and kind != disabled for kind in PAYLOADS}
    alice = adapter(**flags)

    async def scenario():
        use_profile(tmp_path, "bob")
        assert await alice.connect()
        await alice.disconnect()

    run(scenario())
    for kind in PAYLOADS:
        removed = disabled in ("all", kind)
        assert (alice_dir / f"snapshots_{kind}.json").exists() is (not removed)

        # A later periodic sweep also removes a disabled feed only in this profile.
        p = P.SnapshotStore(alice_dir, ttl_sec=3600, max_items=5)
        p.put(kind, PAYLOADS[kind][1])
    assert not temp.exists()
    alice._maintain_snapshots(force=True)
    for kind in PAYLOADS:
        removed = disabled in ("all", kind)
        assert (alice_dir / f"snapshots_{kind}.json").exists() is (not removed)
    assert contents(bob_dir) == bob_before
    assert contents(legacy) == old


def test_expired_snapshot_sweep_stays_in_profile(profiles, tmp_path):
    alice_dir = use_profile(tmp_path, "alice")
    old_store = P.SnapshotStore(alice_dir, ttl_sec=3600, max_items=5, clock=lambda: 1)
    old_store.put("health", PAYLOADS["health"][1])
    bob_dir = use_profile(tmp_path, "bob")
    bob_store = P.SnapshotStore(bob_dir, ttl_sec=3600, max_items=5, clock=lambda: 1)
    bob_store.put("health", PAYLOADS["health"][1])
    before = contents(bob_dir)
    use_profile(tmp_path, "alice")
    alice = adapter()
    use_profile(tmp_path, "bob")
    alice._maintain_snapshots(force=True)
    assert not (alice_dir / "snapshots_health.json").exists()
    assert contents(bob_dir) == before
