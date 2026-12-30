"""Allowlisted phone actions and opt-in health, calendar, and location snapshots.

This module only asks Hermes for the active profile's home when resolving the default
data directory. It opens no socket and reads no environment variables.
The adapter passes the clock, the redact function, the bearer token (only as an
HMAC key, never stored), and the allowlist it already parsed.

A shortcut runs only when its name or id is on the allowlist and the parameters
match that entry's schema. The phone learns about work by polling ``/v1/pending``
and reports back to ``/v1/result`` with the action id and its HMAC. Snapshots
stay on disk only when that kind of ingest is enabled, and only for the configured
TTL and item cap.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import logging
import math
import os
import re
import secrets
import tempfile
import threading
import time
import unicodedata
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Optional

from . import actions as A

logger = logging.getLogger(__name__)

VERSION = "0.3.1"
DISPATCHER_NAME = "Hermes Run Action"
KINDS = ("health", "calendar", "location")
TERMINAL = frozenset({"done", "failed", "expired", "cancelled"})
ALLOWED_LINK_SCHEMES = frozenset({"shortcuts", "workflow", "tasker", "macrodroid"})

MAX_QUEUED = 20
MAX_STORED_ACTIONS = 100
MAX_RESULT_CHARS = 8000
MAX_SNAPSHOT_BYTES = 64 * 1024
MAX_LINK_TEXT = 500
KEEP_AFTER_EXPIRY = 3600
MAX_PARAMS = 20
MAX_SCHEMA_PROPS = 20

_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_ACTION_ID_RE = re.compile(r"^[a-f0-9]{32}$")
_SIG_RE = re.compile(r"^[a-f0-9]{64}$")
_KEY_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_KEY_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]{0,39}$")
_FIELD_RE = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
_SCALAR_TYPES = frozenset({"string", "integer", "number", "boolean"})


class SnapshotError(Exception):
    """A snapshot the phone sent that we will not store. ``message`` is safe to return."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def resolve_data_dir(raw: str) -> Path:
    """Store directory. A home directory or ``/`` gets a ``hermes-shortcuts`` subfolder so we never
    chmod or fill that root."""
    text = (raw or "").strip()
    if not text:
        # Lazy so the explicit override never depends on the active profile.
        # No fallback: failing to resolve the profile must not use shared data.
        from hermes_constants import get_hermes_home
        return Path(get_hermes_home()) / "plugin-data" / "hermes-shortcuts"
    path = Path(text).expanduser()
    try:
        resolved = path.resolve() if path.exists() else path
    except OSError:
        resolved = path
    home = Path.home()
    broad = {home, Path("/")}
    try:
        broad.add(home.resolve())
        broad.add(Path("/").resolve())
    except OSError:
        pass
    if path == home or resolved in broad:
        return path / "hermes-shortcuts"
    return path


def _field(name: Any) -> str:
    text = str(name)[:40]
    return text if _FIELD_RE.fullmatch(text) else "parameter"


def _clean_name(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    name = unicodedata.normalize("NFKC", value).strip()
    if not name or len(name) > 80:
        return None
    if A._CTRL.search(name) or A._INVISIBLE.search(name):
        return None
    if any(ch in name for ch in "/\\?#%\r\n\t"):
        return None
    if not re.search(r"[0-9A-Za-z]", name):
        return None
    return name


def slugify(name: str) -> str:
    folded = unicodedata.normalize("NFKC", name).strip().lower()
    slug = re.sub(r"[^a-z0-9]+", "-", folded).strip("-")[:64]
    return slug or "shortcut"


def _compile_pattern(pattern: str, label: str) -> Optional[str]:
    if not isinstance(pattern, str) or len(pattern) > 200:
        return f"{label} has an invalid pattern"
    try:
        re.compile(pattern)
    except re.error:
        return f"{label} has an invalid pattern"
    return None


def _parse_prop(spec: Any, label: str, depth: int) -> tuple[Optional[dict], Optional[str]]:
    if depth > 1 or not isinstance(spec, dict):
        return None, f"{label} schema must be a flat type"
    typ = spec.get("type")
    if typ not in _SCALAR_TYPES and typ != "array":
        return None, f"{label} has an unsupported type"
    out: dict[str, Any] = {"type": typ}
    if "enum" in spec:
        enum = spec.get("enum")
        if not isinstance(enum, list) or not enum or len(enum) > 20:
            return None, f"{label} has an invalid enum"
        for item in enum:
            if _check_type(item, typ if typ != "array" else "string") is not None:
                return None, f"{label} enum does not match its type"
        out["enum"] = list(enum)
    if typ == "string":
        for key, default, hi in (("minLength", 0, 500), ("maxLength", 500, 500)):
            if key in spec:
                try:
                    num = int(spec[key])
                except (TypeError, ValueError):
                    return None, f"{label} has an invalid {key}"
                if num < 0 or num > hi:
                    return None, f"{label} has an invalid {key}"
                out[key] = num
            elif key == "maxLength":
                out[key] = default
        if "pattern" in spec:
            err = _compile_pattern(spec.get("pattern"), label)
            if err:
                return None, err
            out["pattern"] = spec["pattern"]
    if typ in ("integer", "number"):
        for key in ("minimum", "maximum"):
            if key not in spec:
                continue
            num = _finite(spec.get(key))
            if num is None:
                return None, f"{label} has an invalid {key}"
            out[key] = num
    if typ == "array":
        items = spec.get("items") or {"type": "string"}
        parsed, err = _parse_prop(items, label + " items", depth + 1)
        if err or parsed is None or parsed["type"] == "array":
            return None, err or f"{label} items must be a scalar"
        out["items"] = parsed
        out["maxItems"] = 20
    return out, None


def _parse_schema(raw: Any, label: str) -> tuple[Optional[dict], Optional[str]]:
    """Return ``(schema or None, error)``. None means the shortcut takes no parameters."""
    if raw is None:
        return None, None
    if not isinstance(raw, dict) or raw.get("type", "object") != "object":
        return None, f"{label} parameter schema must be a JSON object schema"
    props = raw.get("properties") or {}
    if not isinstance(props, dict) or len(props) > MAX_SCHEMA_PROPS:
        return None, f"{label} parameter schema has invalid properties"
    parsed_props = {}
    for key, spec in props.items():
        if not isinstance(key, str) or not _FIELD_RE.fullmatch(key):
            return None, f"{label} has an invalid parameter name"
        parsed, err = _parse_prop(spec, key, 0)
        if err or parsed is None:
            return None, err or f"{key} schema is invalid"
        parsed_props[key] = parsed
    required = raw.get("required") or []
    if not isinstance(required, list) or any(not isinstance(k, str) or k not in parsed_props for k in required):
        return None, f"{label} parameter schema has an invalid required list"
    additional = raw.get("additionalProperties", False)
    if not isinstance(additional, bool):
        return None, f"{label} additionalProperties must be a boolean"
    if not parsed_props and not additional:
        return None, None
    return {"type": "object", "properties": parsed_props, "required": list(required),
            "additionalProperties": additional}, None


def _parse_link(raw: Any, label: str) -> tuple[Optional[str], Optional[str]]:
    if raw is None or raw == "":
        return None, None
    if not isinstance(raw, str) or len(raw) > 500 or A._CTRL.search(raw):
        return None, f"{label} deep_link is invalid"
    try:
        parts = urllib.parse.urlsplit(raw.strip())
    except ValueError:
        return None, f"{label} deep_link is invalid"
    if parts.scheme.lower() not in ALLOWED_LINK_SCHEMES or not parts.netloc and not parts.path:
        return None, f"{label} deep_link scheme is not allowed"
    if parts.username or parts.password:
        return None, f"{label} deep_link must not carry credentials"
    try:
        keys = urllib.parse.parse_qs(parts.query, keep_blank_values=True).keys()
    except ValueError:
        return None, f"{label} deep_link is invalid"
    if any(str(k).strip().lower() in A.QUERY_TOKEN_KEYS for k in keys):
        return None, f"{label} deep_link must not carry a token"
    return raw.strip(), None


def parse_allowlist(raw: Any) -> tuple[list[dict], list[str]]:
    """``(entries, problems)``. A broken document yields no entries (fail closed).

    One bad entry is dropped and reported; the rest are kept. Names and ids are unique.
    """
    problems: list[str] = []
    if raw is None or raw == "" or raw == []:
        return [], problems
    data = raw
    if isinstance(raw, str):
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return [], ["allowlist is not valid JSON"]
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return [], ["allowlist must be a JSON list"]
    entries: list[dict] = []
    names: set[str] = set()
    ids: set[str] = set()
    for item in data[:50]:
        if not isinstance(item, dict):
            problems.append("allowlist entry must be an object")
            continue
        name = _clean_name(item.get("name"))
        if name is None:
            problems.append("allowlist entry has a missing or invalid name")
            continue
        if name in names:
            problems.append("duplicate shortcut name")
            continue
        sid = item.get("id")
        if sid is None or sid == "":
            sid = slugify(name)
        if not isinstance(sid, str) or not _ID_RE.fullmatch(sid):
            problems.append("allowlist entry has an invalid id")
            continue
        if sid in ids:
            problems.append("duplicate shortcut id")
            continue
        description = item.get("description") or ""
        if not isinstance(description, str):
            problems.append("allowlist entry has an invalid description")
            continue
        description = A.clean_text(description, 200)
        schema, err = _parse_schema(item.get("params"), "shortcut")
        if err:
            problems.append(err)
            continue
        link, err = _parse_link(item.get("deep_link"), "shortcut")
        if err:
            problems.append(err)
            continue
        if "confirm" in item and not isinstance(item.get("confirm"), bool):
            problems.append("confirm must be a boolean")
            continue
        # Default true: an unattended poll must not run the shortcut until the owner opts out.
        confirm = True if "confirm" not in item else bool(item.get("confirm"))
        names.add(name)
        ids.add(sid)
        entries.append({"name": name, "id": sid, "description": description, "params": schema,
                        "deep_link": link, "confirm": confirm})
    return entries, problems


def find_shortcut(allowlist: list[dict], presented: Any) -> Optional[dict]:
    """Exact name, or exact id. The caller runs ``entry['name']``, never the presented string."""
    if not isinstance(presented, str):
        return None
    raw = unicodedata.normalize("NFKC", presented).strip()
    if not raw or len(raw) > 80:
        return None
    for entry in allowlist:
        if raw == entry["name"] or raw == entry["id"]:
            return entry
    return None


def _finite(value: Any) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    num = float(value)
    if math.isnan(num) or math.isinf(num):
        return None
    return num


def _check_type(value: Any, typ: str) -> Optional[str]:
    if typ == "string":
        return None if isinstance(value, str) else "expected string"
    if typ == "boolean":
        return None if isinstance(value, bool) else "expected boolean"
    if typ == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            return "expected integer"
        return None
    if typ == "number":
        return None if _finite(value) is not None else "expected number"
    return "unsupported type"


def _check_value(label: str, value: Any, spec: dict) -> Optional[str]:
    typ = spec["type"]
    if typ == "array":
        if not isinstance(value, list):
            return f"{label}: expected array"
        if len(value) > spec.get("maxItems", 20):
            return f"{label}: too many items"
        for item in value:
            err = _check_value(label, item, spec["items"])
            if err:
                return err
        return None
    err = _check_type(value, typ)
    if err:
        return f"{label}: {err}"
    if "enum" in spec and value not in spec["enum"]:
        return f"{label}: value is not allowed"
    if typ == "string":
        if len(value) < spec.get("minLength", 0) or len(value) > spec.get("maxLength", 500):
            return f"{label}: invalid length"
        if "pattern" in spec and re.fullmatch(spec["pattern"], value) is None:
            return f"{label}: does not match the allowed pattern"
    if typ in ("integer", "number"):
        num = _finite(value)
        if num is None:
            return f"{label}: expected number"
        if "minimum" in spec and num < spec["minimum"]:
            return f"{label}: below minimum"
        if "maximum" in spec and num > spec["maximum"]:
            return f"{label}: above maximum"
    return None


def validate_params(schema: Optional[dict], params: Any) -> list[str]:
    """Errors are field names and reasons, never the submitted values."""
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return ["params must be an object"]
    if len(params) > MAX_PARAMS:
        return ["too many parameters"]
    if not schema:
        return ["this shortcut accepts no parameters"] if params else []
    props = schema.get("properties") or {}
    errors = []
    for key in schema.get("required") or []:
        if key not in params:
            errors.append(f"missing parameter {key}")
    for key, value in params.items():
        label = _field(key)
        spec = props.get(key)
        if spec is None:
            if schema.get("additionalProperties") is True:
                if not isinstance(key, str) or not _FIELD_RE.fullmatch(key):
                    errors.append("unexpected parameter")
                elif _check_scalar(value) is not None:
                    errors.append(f"{label}: unsupported value")
            else:
                errors.append(f"unexpected parameter {label}" if label != "parameter" else "unexpected parameter")
            continue
        err = _check_value(label, value, spec)
        if err:
            errors.append(err)
    return errors


def _check_scalar(value: Any) -> Optional[str]:
    if isinstance(value, str):
        return None if len(value) <= 500 else "too long"
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return None if abs(value) <= 10**12 else "out of range"
    if isinstance(value, float) and _finite(value) is not None:
        return None
    return "unsupported"


def redact_strings(value: Any, redact: Optional[Callable[[str], str]], depth: int = 0) -> Any:
    if depth > 8:
        return None
    if isinstance(value, str):
        return redact(value) if redact else value
    if isinstance(value, list):
        return [redact_strings(v, redact, depth + 1) for v in value]
    if isinstance(value, dict):
        return {k: redact_strings(v, redact, depth + 1) for k, v in value.items() if isinstance(k, str)}
    return value


def canonical_params(params: Any) -> str:
    if not isinstance(params, dict):
        params = {}
    return json.dumps(params, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sign_action(token: str, *, action_id: str, name: str, params: dict, expires_at: int) -> str:
    body = json.dumps({"exp": int(expires_at), "id": action_id, "name": name, "params": params},
                      sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hmac.new(token.encode("utf-8"), body.encode("utf-8"), hashlib.sha256).hexdigest()


def _run_link(name: str, text: str) -> str:
    query = urllib.parse.urlencode({"name": name, "input": "text", "text": text}, quote_via=urllib.parse.quote)
    return "shortcuts://run-shortcut?" + query


def build_links(name: str, action_id: str, sig: str, params: dict, custom: Optional[str]) -> tuple[str, str]:
    payload = {"v": 1, "id": action_id, "sig": sig, "params": params}
    text = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    if len(text) > MAX_LINK_TEXT:
        text = json.dumps({"v": 1, "id": action_id, "sig": sig}, separators=(",", ":"))
    direct = custom or _run_link(name, text)
    return direct, _run_link(DISPATCHER_NAME, text)


def push_url_allowed(url: str) -> bool:
    """Public https, or http(s) to a loopback literal. No userinfo, query, or fragment."""
    if not isinstance(url, str) or not url or len(url) > 500 or A._CTRL.search(url):
        return False
    try:
        parts = urllib.parse.urlsplit(url.strip())
    except ValueError:
        return False
    if parts.username or parts.password or parts.query or parts.fragment or not parts.hostname:
        return False
    if parts.scheme == "https" and A.is_public_http_url(url.strip()):
        return True
    return parts.scheme in ("http", "https") and A.is_loopback(parts.hostname)


def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def _needs_user(rec: dict) -> bool:
    return bool(rec.get("confirm", True)) and rec.get("status") in ("queued", "claimed")


def public_action(rec: dict) -> dict:
    """Phone-facing view. Includes the signature the callback must echo. Never includes the bearer token."""
    out = {
        "id": rec["id"],
        "name": rec["name"],
        "shortcut_id": rec["shortcut_id"],
        "params": rec.get("params") or {},
        "status": rec["status"],
        "confirm": bool(rec.get("confirm", True)),
        "needs_user_action": _needs_user(rec),
        "ran": rec["status"] == "done",
        "expires_at": int(rec["expires_at"]),
        "sig": rec["sig"],
        "deep_link": rec["deep_link"],
        "callback_link": rec["callback_link"],
    }
    if rec["status"] in ("done", "failed", "expired", "cancelled"):
        out["output"] = rec.get("output") or ""
        if rec.get("error"):
            out["error"] = rec["error"]
    return out


def tool_action(rec: dict) -> dict:
    """Model-facing view. ``ran`` is true only after the phone reports success."""
    status = rec["status"]
    out = {
        "ok": status in ("queued", "claimed", "done"),
        "ran": status == "done",
        "id": rec["id"],
        "name": rec["name"],
        "shortcut_id": rec["shortcut_id"],
        "status": status,
        "confirm": bool(rec.get("confirm", True)),
        "needs_user_action": _needs_user(rec),
        "expires_at": int(rec["expires_at"]),
        "deep_link": rec.get("deep_link") or "",
        "callback_link": rec.get("callback_link") or "",
    }
    if rec.get("push"):
        out["push"] = rec["push"]
    if status in ("done", "failed", "expired", "cancelled"):
        output = rec.get("output") or ""
        out["output"] = A.fence_untrusted(output, source="shortcut result") if output else ""
        if rec.get("error"):
            out["error"] = A.fence_untrusted(str(rec["error"]), source="shortcut result")
    if status in ("failed", "expired", "cancelled"):
        out["ok"] = False
    return out


def _ensure_dir(path: Path) -> None:
    """Create ``path`` as 0700. A directory that already existed keeps its mode, and home or ``/``
    is never chmodded."""
    existed = path.exists()
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink():
        raise OSError("data directory is a symlink")
    if existed:
        return
    try:
        resolved = path.resolve()
    except OSError:
        resolved = path
    home = Path.home()
    try:
        broad = {home.resolve(), Path("/").resolve()}
    except OSError:
        broad = {home, Path("/")}
    if resolved in broad:
        raise OSError("refusing to chmod a home or root directory")
    os.chmod(path, 0o700)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError("short write")
        view = view[written:]


def _atomic_json(path: Path, payload: dict) -> None:
    """Write JSON as mode 0600. A symlink at ``path`` is refused. A failed write deletes its temp file."""
    _ensure_dir(path.parent)
    if path.is_symlink():
        raise OSError("refusing to write through a symlink")
    data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.")
    try:
        os.fchmod(fd, 0o600)
        _write_all(fd, data)
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp_name, path)
        tmp_name = ""
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_name:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _read_json(path: Path) -> Optional[dict]:
    try:
        if path.is_symlink():
            logger.warning("[shortcuts] refusing to read a symlinked store")
            return None
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except OSError:
        logger.warning("[shortcuts] could not read the phone store")
        return None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        logger.warning("[shortcuts] phone store ignored (invalid JSON)")
        return None
    return data if isinstance(data, dict) else None


class ActionQueue:
    """ID-tracked allowlisted actions with a TTL. The HMAC is what ``/v1/result`` must echo."""

    def __init__(self, path: Path, *, ttl: float, clock: Optional[Callable[[], float]] = None):
        self.path = Path(path)
        self.ttl = float(ttl)
        self.clock = clock or time.time
        self._lock = threading.Lock()
        self._items: list[dict] = []
        self._load()

    def _load(self) -> None:
        data = _read_json(self.path)
        items = data.get("actions") if isinstance(data, dict) else None
        if not isinstance(items, list):
            self._items = []
            return
        kept = []
        for rec in items:
            if isinstance(rec, dict) and _ACTION_ID_RE.fullmatch(str(rec.get("id") or "")) and rec.get("sig"):
                kept.append(rec)
        self._items = kept[-MAX_STORED_ACTIONS:]

    def _save(self) -> None:
        _atomic_json(self.path, {"v": 1, "actions": self._items[-MAX_STORED_ACTIONS:]})

    def _expire(self, rec: dict) -> bool:
        if rec.get("status") in ("queued", "claimed") and self.clock() >= float(rec.get("expires_at") or 0):
            rec["status"] = "expired"
            rec["ok"] = False
            rec["error"] = rec.get("error") or "expired"
            return True
        return False

    def _sweep_locked(self) -> None:
        now = self.clock()
        kept = []
        for rec in self._items:
            self._expire(rec)
            if rec.get("status") in TERMINAL and now > float(rec.get("expires_at") or 0) + KEEP_AFTER_EXPIRY:
                continue
            kept.append(rec)
        self._items = kept[-MAX_STORED_ACTIONS:]

    def _find(self, action_id: str) -> Optional[dict]:
        for rec in self._items:
            if rec.get("id") == action_id:
                return rec
        return None

    def enqueue(self, allowlist: list[dict], presented: Any, params: Any, *, token: str,
                idempotency_key: Any = None, redact: Optional[Callable[[str], str]] = None) -> dict:
        with self._lock:
            self._sweep_locked()
            key = ""
            if idempotency_key not in (None, ""):
                if not isinstance(idempotency_key, str) or not _KEY_RE.fullmatch(idempotency_key):
                    return {"ok": False, "error": "invalid idempotency_key"}
                key = idempotency_key
            if not allowlist:
                return {"ok": False, "error": "no shortcuts are allowlisted"}
            entry = find_shortcut(allowlist, presented)
            if entry is None:
                return {"ok": False, "error": "shortcut is not allowlisted"}
            if params is None:
                params = {}
            if not isinstance(params, dict):
                return {"ok": False, "error": "params must be an object"}
            cleaned = redact_strings(params, redact)
            errors = validate_params(entry.get("params"), cleaned)
            if errors:
                return {"ok": False, "error": "parameters do not match the allowlisted schema", "details": errors[:8]}
            if key:
                wanted = canonical_params(cleaned)
                matched = None
                conflict = False
                for rec in self._items:
                    self._expire(rec)
                    if rec.get("idempotency_key") != key or rec.get("status") not in ("queued", "claimed", "done", "failed"):
                        continue
                    if rec.get("shortcut_id") == entry["id"] and canonical_params(rec.get("params") or {}) == wanted:
                        matched = rec
                    else:
                        conflict = True
                if matched is not None:
                    return {"ok": True, "action": copy.deepcopy(matched), "duplicate": True}
                if conflict:
                    return {"ok": False, "error": "idempotency_key does not match the earlier action"}
            active = [r for r in self._items if r.get("status") in ("queued", "claimed")]
            if len(active) >= MAX_QUEUED:
                return {"ok": False, "error": "too many phone actions are already waiting"}
            if not isinstance(token, str) or len(token) < 32:
                return {"ok": False, "error": "shortcuts listener is not configured"}
            now = self.clock()
            expires = int(now + self.ttl)
            action_id = secrets.token_hex(16)
            sig = sign_action(token, action_id=action_id, name=entry["name"], params=cleaned, expires_at=expires)
            deep, callback = build_links(entry["name"], action_id, sig, cleaned, entry.get("deep_link"))
            rec = {
                "id": action_id, "name": entry["name"], "shortcut_id": entry["id"], "params": cleaned,
                "created_at": now, "expires_at": expires, "sig": sig, "status": "queued", "ok": None,
                "output": "", "error": "", "deep_link": deep, "callback_link": callback,
                "idempotency_key": key, "push": "", "confirm": bool(entry.get("confirm", True)),
                "human_claimed": False,
            }
            self._items.append(rec)
            try:
                self._save()
            except OSError:
                self._items.pop()
                raise
            logger.info("[shortcuts] queued phone action id=%s shortcut=%s", action_id[:8], entry["id"])
            return {"ok": True, "action": copy.deepcopy(rec), "duplicate": False}

    def get(self, action_id: str) -> Optional[dict]:
        if not isinstance(action_id, str):
            return None
        with self._lock:
            rec = self._find(action_id)
            if rec is None:
                return None
            if self._expire(rec):
                self._save()
            return copy.deepcopy(rec)

    def pending(self, *, claim: bool, accept: Optional[Callable[[dict], bool]] = None,
                include_confirm: bool = False) -> list[dict]:
        """Queued actions. The default omits entries that require a person to confirm (``confirm``
        true). ``include_confirm`` returns only those, for a shortcut the user runs on purpose."""
        with self._lock:
            out = []
            changed = False
            for rec in self._items:
                if self._expire(rec):
                    changed = True
                if rec.get("status") not in ("queued", "claimed"):
                    continue
                if bool(rec.get("confirm", True)) != bool(include_confirm):
                    continue
                if accept is not None and not accept(rec):
                    rec["status"] = "cancelled"
                    rec["error"] = "removed from allowlist"
                    changed = True
                    logger.info("[shortcuts] cancelled phone action id=%s (not allowlisted)", str(rec.get("id"))[:8])
                    continue
                if claim and rec.get("status") == "queued":
                    rec["status"] = "claimed"
                    if include_confirm:
                        rec["human_claimed"] = True
                    changed = True
                out.append(copy.deepcopy(rec))
                if len(out) >= 10:
                    break
            if changed:
                self._save()
            return out

    def complete(self, body: Any, *, redact: Optional[Callable[[str], str]] = None, token: str = "") -> dict:
        if not isinstance(body, dict):
            return {"ok": False, "status": 400, "error": "JSON body must be an object"}
        action_id = body.get("id")
        sig = body.get("sig")
        if not isinstance(action_id, str) or not _ACTION_ID_RE.fullmatch(action_id):
            return {"ok": False, "status": 400, "error": "missing action id"}
        if not isinstance(sig, str) or not _SIG_RE.fullmatch(sig):
            return {"ok": False, "status": 400, "error": "missing action signature"}
        with self._lock:
            rec = self._find(action_id)
            if rec is None:
                return {"ok": False, "status": 404, "error": "unknown action"}
            try:
                expected = sign_action(token or "", action_id=str(rec.get("id") or ""), name=str(rec.get("name") or ""),
                                       params=rec.get("params") if isinstance(rec.get("params"), dict) else {},
                                       expires_at=int(rec.get("expires_at") or 0))
                sig_ok = hmac.compare_digest(expected, sig)
            except (TypeError, ValueError):
                sig_ok = False
            if not sig_ok:
                return {"ok": False, "status": 403, "error": "bad action signature"}
            if self._expire(rec):
                self._save()
            if rec.get("status") == "expired":
                return {"ok": False, "status": 410, "error": "action expired"}
            if rec.get("status") == "cancelled":
                return {"ok": False, "status": 409, "error": "action was cancelled"}
            if rec.get("status") in ("done", "failed"):
                return {"ok": True, "status": 200, "duplicate": True, "action": copy.deepcopy(rec)}
            # confirm:true is a convention the phone automation must honor. The token alone cannot
            # tell a poller from a person, so an unclaimed action also requires confirmed:true here.
            if bool(rec.get("confirm", True)) and not rec.get("human_claimed") and body.get("confirmed") is not True:
                return {"ok": False, "status": 409, "error": "confirmed true is required for this action"}
            output = body.get("output", "")
            if output is None:
                output = ""
            if not isinstance(output, str):
                return {"ok": False, "status": 400, "error": "output must be a string"}
            error = body.get("error") or ""
            if error is None:
                error = ""
            if not isinstance(error, str):
                return {"ok": False, "status": 400, "error": "error must be a string"}
            ok_flag = body.get("ok")
            if ok_flag is None:
                ok_flag = error == ""
            if not isinstance(ok_flag, bool):
                return {"ok": False, "status": 400, "error": "ok must be a boolean"}
            output = redact(output) if redact else output
            error = redact(error) if redact else error
            rec["status"] = "done" if ok_flag else "failed"
            rec["ok"] = ok_flag
            rec["output"] = output[:MAX_RESULT_CHARS]
            rec["error"] = error[:500]
            rec["finished_at"] = self.clock()
            self._save()
            logger.info("[shortcuts] phone action id=%s status=%s", action_id[:8], rec["status"])
            return {"ok": True, "status": 200, "duplicate": False, "action": copy.deepcopy(rec)}

    def set_push_status(self, action_id: str, status: str) -> None:
        with self._lock:
            rec = self._find(action_id)
            if rec is None:
                return
            rec["push"] = str(status)[:32]
            self._save()

    def cancel_all(self) -> int:
        with self._lock:
            n = 0
            for rec in self._items:
                if rec.get("status") in ("queued", "claimed"):
                    rec["status"] = "cancelled"
                    rec["error"] = "purged"
                    rec["ok"] = False
                    n += 1
            if n:
                self._save()
            return n

    def wait(self, action_id: str, seconds: float, sleep: Callable[[float], None]) -> Optional[dict]:
        deadline = time.monotonic() + max(0.0, float(seconds))
        while True:
            rec = self.get(action_id)
            if rec is None or rec.get("status") in TERMINAL:
                return rec
            left = deadline - time.monotonic()
            if left <= 0:
                return rec
            sleep(min(0.05, left))


def _sanitize(value: Any, depth: int = 0) -> Any:
    if depth > 4:
        raise SnapshotError(400, "snapshot is too deep")
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        return A.clean_text(value, 2000)
    if isinstance(value, int) and not isinstance(value, bool):
        if abs(value) > 10**12:
            raise SnapshotError(400, "snapshot number is out of range")
        return value
    if isinstance(value, float):
        if _finite(value) is None:
            raise SnapshotError(400, "snapshot number is invalid")
        return value
    if isinstance(value, list):
        if len(value) > 40:
            raise SnapshotError(400, "snapshot list is too long")
        return [_sanitize(v, depth + 1) for v in value]
    if isinstance(value, dict):
        if len(value) > 40:
            raise SnapshotError(400, "snapshot has too many fields")
        out = {}
        for key, item in value.items():
            if not isinstance(key, str) or not _KEY_NAME_RE.fullmatch(key):
                raise SnapshotError(400, "snapshot field name is invalid")
            out[key] = _sanitize(item, depth + 1)
        return out
    raise SnapshotError(400, "snapshot value is unsupported")


def prepare_snapshot(kind: str, data: Any, redact: Optional[Callable[[str], str]]) -> dict:
    if kind not in KINDS:
        raise SnapshotError(404, "unknown snapshot kind")
    if not isinstance(data, dict):
        raise SnapshotError(400, "JSON body must be an object")
    cleaned = _sanitize(data)
    cleaned = redact_strings(cleaned, redact)
    if kind == "location":
        lat = _finite(cleaned.get("latitude"))
        lon = _finite(cleaned.get("longitude"))
        if lat is None or not -90 <= lat <= 90:
            raise SnapshotError(400, "latitude must be a number from -90 to 90")
        if lon is None or not -180 <= lon <= 180:
            raise SnapshotError(400, "longitude must be a number from -180 to 180")
        cleaned["latitude"] = lat
        cleaned["longitude"] = lon
        if "accuracy_m" in cleaned:
            acc = _finite(cleaned.get("accuracy_m"))
            if acc is None or not 0 <= acc <= 100000:
                raise SnapshotError(400, "accuracy_m must be a number from 0 to 100000")
            cleaned["accuracy_m"] = acc
        if "place" in cleaned and not isinstance(cleaned.get("place"), str):
            raise SnapshotError(400, "place must be a string")
        if isinstance(cleaned.get("place"), str):
            cleaned["place"] = cleaned["place"][:200]
    meaningful = set(cleaned) - {"captured_at"}
    if kind == "calendar" and "events" in cleaned and not isinstance(cleaned.get("events"), list):
        raise SnapshotError(400, "events must be a list")
    if not meaningful:
        raise SnapshotError(400, "snapshot is empty")
    encoded = json.dumps(cleaned, ensure_ascii=False).encode("utf-8")
    if len(encoded) > MAX_SNAPSHOT_BYTES:
        raise SnapshotError(413, "snapshot too large")
    return cleaned


def summarize(kind: str, item: Optional[dict]) -> str:
    if item is None:
        return f"no {kind} snapshot yet"
    data = item.get("data") or {}
    if kind == "health":
        parts = []
        if "steps" in data:
            parts.append(f"steps {data['steps']}")
        sleep = data.get("sleep")
        if isinstance(sleep, dict) and "hours" in sleep:
            parts.append(f"sleep {sleep['hours']}h")
        elif isinstance(sleep, (int, float)) and not isinstance(sleep, bool):
            parts.append(f"sleep {sleep}h")
        workouts = data.get("workouts")
        if isinstance(workouts, list):
            parts.append(f"workouts {len(workouts)}")
        heart = data.get("heart_rate")
        if isinstance(heart, dict) and "resting" in heart:
            parts.append(f"resting hr {heart['resting']}")
        if "water_ml" in data:
            parts.append(f"water {data['water_ml']}ml")
        meals = data.get("meals")
        if isinstance(meals, list):
            parts.append(f"meals {len(meals)}")
        return ", ".join(str(p) for p in parts) or "health snapshot stored"
    if kind == "calendar":
        events = data.get("events")
        if not isinstance(events, list) or not events:
            return "calendar snapshot stored"
        bits = []
        for ev in events[:5]:
            if not isinstance(ev, dict):
                continue
            title = str(ev.get("title") or "event")[:80]
            start = str(ev.get("start") or "")[:40]
            bits.append(f"{title} {start}".strip())
        text = "; ".join(bits) or "calendar snapshot stored"
        extra = len(events) - len(bits)
        if extra > 0:
            text += f"; +{extra} more"
        return text
    place = data.get("place")
    if isinstance(place, str) and place.strip():
        return place.strip()[:120]
    return f"{data.get('latitude')}, {data.get('longitude')}"


def _public_item(item: Optional[dict]) -> Optional[dict]:
    if item is None:
        return None
    data = item.get("data") or {}
    captured = data.get("captured_at") if isinstance(data.get("captured_at"), str) else ""
    return {"received_at": _iso(float(item["received_at"])), "captured_at": captured[:40], "data": data}


def _fenced_item(kind: str, item: Optional[dict]) -> Optional[dict]:
    pub = _public_item(item)
    if pub is None:
        return None
    raw = json.dumps(pub.get("data") or {}, ensure_ascii=False, sort_keys=True)
    pub["data"] = A.fence_untrusted(raw, source=f"{kind} snapshot")
    return pub


def read_payload(kind: str, enabled: bool, items: list[dict], *, history: bool) -> dict:
    if not enabled:
        return {"ok": True, "enabled": False, "kind": kind, "latest": None, "count": 0,
                "summary": f"{kind} ingest is off"}
    latest = items[-1] if items else None
    summary = summarize(kind, latest)
    if latest is not None:
        summary = A.fence_untrusted(summary, source=f"{kind} summary")
    body: dict[str, Any] = {
        "ok": True, "enabled": True, "kind": kind, "latest": _fenced_item(kind, latest),
        "summary": summary, "count": len(items),
    }
    if history:
        body["history"] = [_fenced_item(kind, it) for it in items[-5:]]
    if len(json.dumps(body, ensure_ascii=False)) > 8000 and latest is not None:
        body["latest"] = {"received_at": _iso(float(latest["received_at"])),
                          "data": A.fence_untrusted("(truncated)", source=f"{kind} snapshot")}
        body["summary"] = A.fence_untrusted(summarize(kind, latest), source=f"{kind} summary")
        body.pop("history", None)
    return body


class SnapshotStore:
    """Bounded per-kind JSON files. Disabled kinds are simply never written by the adapter."""

    def __init__(self, directory: Path, *, ttl_sec: float, max_items: int,
                 clock: Optional[Callable[[], float]] = None):
        self.dir = Path(directory)
        self.ttl = float(ttl_sec)
        self.max_items = max(1, int(max_items))
        self.clock = clock or time.time
        self._lock = threading.Lock()

    def _path(self, kind: str) -> Path:
        return self.dir / f"snapshots_{kind}.json"

    def _load(self, kind: str) -> list[dict]:
        data = _read_json(self._path(kind))
        items = data.get("items") if isinstance(data, dict) else None
        if not isinstance(items, list):
            return []
        return [it for it in items if isinstance(it, dict) and isinstance(it.get("received_at"), (int, float))]

    def _fresh(self, items: list[dict], now: float) -> list[dict]:
        return [it for it in items if now - float(it["received_at"]) < self.ttl][-self.max_items:]

    def put(self, kind: str, data: Any, *, redact: Optional[Callable[[str], str]] = None) -> dict:
        cleaned = prepare_snapshot(kind, data, redact)
        with self._lock:
            now = self.clock()
            items = self._fresh(self._load(kind), now)
            items.append({"received_at": now, "data": cleaned})
            items = items[-self.max_items:]
            _atomic_json(self._path(kind), {"v": 1, "items": items})
            logger.info("[shortcuts] stored %s snapshot bytes=%s count=%s", kind,
                        len(json.dumps(cleaned, ensure_ascii=False)), len(items))
            return {"count": len(items), "received_at": int(now)}

    def items(self, kind: str) -> list[dict]:
        with self._lock:
            now = self.clock()
            loaded = self._load(kind)
            fresh = self._fresh(loaded, now)
            path = self._path(kind)
            try:
                if not fresh:
                    if path.exists():
                        self._unlink_file(path)
                elif len(fresh) != len(loaded):
                    _atomic_json(path, {"v": 1, "items": fresh})
            except OSError:
                logger.warning("[shortcuts] could not sweep %s snapshots", kind)
            return copy.deepcopy(fresh)

    def _unlink_file(self, path: Path) -> None:
        if path.is_symlink():
            raise OSError("refusing to delete a symlink")
        try:
            path.unlink()
        except FileNotFoundError:
            return

    def _unlink_temps(self, path: Path, *, force: bool = False) -> None:
        """Remove crash leftovers. A sweep skips a temp file touched in the last minute so it does
        not delete a write that is still in flight. ``purge`` passes ``force``."""
        parent = path.parent
        if not parent.is_dir() or parent.is_symlink():
            return
        prefix = f".{path.name}."
        now = time.time()
        for child in parent.iterdir():
            if not child.name.startswith(prefix) or child.is_symlink() or not child.is_file():
                continue
            if not force:
                try:
                    age = now - child.stat().st_mtime
                except OSError:
                    continue
                if age < 60:
                    continue
            try:
                child.unlink()
            except OSError:
                logger.warning("[shortcuts] could not remove a snapshot temp file")

    def sweep_expired(self) -> None:
        """Drop expired snapshots for every kind and remove crash leftovers. Safe when ingest is off."""
        with self._lock:
            if not self.dir.is_dir() or self.dir.is_symlink():
                return
            now = self.clock()
            for kind in KINDS:
                path = self._path(kind)
                loaded = self._load(kind)
                fresh = self._fresh(loaded, now)
                if not fresh:
                    if path.exists():
                        self._unlink_file(path)
                elif len(fresh) != len(loaded):
                    _atomic_json(path, {"v": 1, "items": fresh})
                self._unlink_temps(path)

    def purge(self, kind: str) -> None:
        with self._lock:
            path = self._path(kind)
            self._unlink_file(path)
            self._unlink_temps(path, force=True)


def _schema(name: str, description: str, properties: dict, required: list[str]) -> dict:
    return {"name": name, "description": description, "parameters": {
        "type": "object", "properties": properties, "required": required, "additionalProperties": False,
    }}


TOOL_SPECS = [
    {"name": "shortcuts_list", "schema": _schema(
        "shortcuts_list",
        "List the shortcuts this install allows you to run on the user's phone. An empty list means "
        "the user has not allowlisted any shortcut. Never invent a shortcut name. This does not run anything.",
        {}, [])},
    {"name": "shortcuts_run", "schema": _schema(
        "shortcuts_run",
        "Queue one allowlisted shortcut on the user's phone (HomeKit, Focus, Tasker, or any shortcut "
        "they listed). `name` is the allowlist id or the exact shortcut name from shortcuts_list. "
        "Anything not on that list is refused. status queued means the phone has not run it yet; "
        "ran is true only when the phone reports success. Optional params must match that shortcut's "
        "schema. Optional wait_seconds (0-30) waits for the phone when this call is off the gateway "
        "event loop. Optional idempotency_key avoids a second queue entry for the same request.",
        {"name": {"type": "string", "description": "Allowlist id or exact shortcut name."},
         "params": {"type": "object", "description": "Parameters, only those the allowlist schema permits.",
                    "additionalProperties": True},
         "wait_seconds": {"type": "integer", "description": "How long to wait for the phone result. 0 returns immediately."},
         "idempotency_key": {"type": "string", "description": "Optional retry key, 1-64 chars [A-Za-z0-9._:-]."}},
        ["name"])},
    {"name": "shortcuts_result", "schema": _schema(
        "shortcuts_result",
        "Read the status and output of a queued phone action by id. status queued or claimed means the "
        "phone has not reported yet. status done means ran is true and output is the phone's text. "
        "status expired means the TTL elapsed. Optional wait_seconds (0-30) waits off the event loop.",
        {"id": {"type": "string", "description": "Action id returned by shortcuts_run."},
         "wait_seconds": {"type": "integer", "description": "How long to wait for a terminal status. 0 reads once."}},
        ["id"])},
    {"name": "shortcuts_read_health", "schema": _schema(
        "shortcuts_read_health",
        "Read the latest health snapshot the phone uploaded (sleep, steps, workouts, heart rate, water, "
        "meals, or whatever fields the shortcut sent). enabled false means the user has not turned health "
        "ingest on. This is stored phone data, not a live HealthKit query. Do not invent numbers.",
        {"include_history": {"type": "boolean", "description": "Include up to five recent snapshots."}}, [])},
    {"name": "shortcuts_read_calendar", "schema": _schema(
        "shortcuts_read_calendar",
        "Read the latest calendar snapshot the phone uploaded. enabled false means calendar ingest is off. "
        "Do not invent events.",
        {"include_history": {"type": "boolean", "description": "Include up to five recent snapshots."}}, [])},
    {"name": "shortcuts_read_location", "schema": _schema(
        "shortcuts_read_location",
        "Read the latest location snapshot the phone uploaded. enabled false means the user has not opted "
        "in. Treat coordinates as private. Do not invent a place.",
        {"include_history": {"type": "boolean", "description": "Include up to five recent snapshots."}}, [])},
    {"name": "shortcuts_phone_summary", "schema": _schema(
        "shortcuts_phone_summary",
        "One-line summaries of the latest health, calendar, and location snapshots. Use this for a morning "
        "or evening briefing. Each part says when that ingest is off. Do not invent data the summary does not contain.",
        {}, [])},
    {"name": "shortcuts_purge", "schema": _schema(
        "shortcuts_purge",
        "Delete stored phone snapshots and/or the queued phone actions. Call this only when the user "
        "explicitly asks to delete that phone data. confirm must be the exact string purge. kind is "
        "health, calendar, location, actions, or all.",
        {"kind": {"type": "string", "enum": ["health", "calendar", "location", "actions", "all"],
                  "description": "Which store to delete."},
         "confirm": {"type": "string", "description": "Must be the exact string purge."}},
        ["kind", "confirm"])},
]
