"""
jen/services/api_auth.py
──────────────────────────
v5.57.0 (Q73) — Bearer API-key auth, moved out of jen/routes/api.py so
`api_key_required()` (the plugin-API v3 decorator for routes mounted
under /api/v1/plugins/<plugin_id>/…) can reuse the exact same validation
without importing a route module. jen/routes/api.py's own REST v1 routes
import `api_auth`/`key_subnet_ids` from here unchanged.
"""

import hashlib
import json
import logging
import threading
from functools import wraps

from flask import g, jsonify, request

logger = logging.getLogger(__name__)


def api_auth():
    """Validate Bearer token. Returns key row (id, name, subnet_access,
    can_write) or None.

    v5.2.10 — last_used used to be written on every single authenticated
    API request, unconditionally, regardless of how recently it was last
    updated. Harmless at low traffic, but unnecessary write amplification
    for a value whose only real use (showing roughly when a key was last
    used, in the API keys list) doesn't need second-level precision. Now
    only updates once per 5-minute window per key, via a single
    conditional UPDATE — atomic and one round trip, not a separate
    SELECT-then-maybe-UPDATE that could race with itself under
    concurrent requests.
    """
    from jen.models.db import jen_db

    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    raw_key = auth[7:].strip()
    key_hash = hashlib.sha256(raw_key.encode()).hexdigest()
    try:
        with jen_db() as db, db.cursor() as cur:
            cur.execute(
                "SELECT id, name, subnet_access, subnet6_access, can_write FROM api_keys WHERE key_hash=%s AND active=1",
                (key_hash,),
            )
            row = cur.fetchone()
            if row:
                cur.execute(
                    "UPDATE api_keys SET last_used=NOW() WHERE id=%s "
                    "AND (last_used IS NULL OR last_used < NOW() - INTERVAL 5 MINUTE)",
                    (row["id"],),
                )
                db.commit()
        return row
    except Exception:
        return None


def key_subnet_ids(key_row):
    """Return the set of subnet_ids this key is scoped to, or None for
    unrestricted (all subnets) — same NULL-means-all convention as
    users.subnet_access. Malformed JSON is treated as unrestricted-deny
    (empty set) rather than unrestricted-allow, so a corrupt value can
    never silently grant more access than intended."""
    raw = key_row.get("subnet_access") if key_row else None
    if raw is None:
        return None
    try:
        ids = json.loads(raw) if isinstance(raw, str) else raw
        if any(isinstance(i, bool) for i in ids):
            return set()  # (Q281, DR) `true` is no subnet 1: a list with a bool in it is not a list of ids, as the accounts' reader (`read_subnet_scope`) and `key_subnet6_ids` read it
        return {int(i) for i in ids}
    except Exception:
        return set()


def key_subnet6_ids(key_row) -> set:
    """(Q280) The IPv6 subnet ids this key is given by their own id (`api_keys.subnet6_access`): a set, empty for NULL and for a value that
    cannot be read (`user.read_subnet_scope`, the one reader). NULL is none here, never every IPv6 subnet: a key with every subnet is one
    whose `subnet_access` is NULL."""
    from jen.models.user import read_subnet_scope

    return set(read_subnet_scope(key_row.get("subnet6_access") if key_row else None) or ())


def filter_subnet_ids(key_row, subnet_ids):
    """`subnet_ids` narrowed to what `key_row` can access (a list,
    unchanged in order) — the whole list back, unmodified, when the key
    is unrestricted."""
    scope = key_subnet_ids(key_row)
    if scope is None:
        return list(subnet_ids)
    return [sid for sid in subnet_ids if sid in scope]


# v5.65.8 (Q97) - the per-key write limiter used to live in jen/routes/api.py's own write gate, so a
# plugin's write endpoint (a wake packet per call, an IPAM entry) had no limit at all. It is here, and
# `api_key_required(write=True)` applies it, so every write - core or plugin - shares one budget per key.
WRITE_RATE_PER_MINUTE = 60
_write_hits: dict = {}
# Jen runs gunicorn with `--threads N`, so two requests of one key can be in this function at once: the
# read-filter-append below is not atomic without a lock and undercounts (v5.65.10, Q99 j).
_write_lock = threading.Lock()


def write_rate_limited(key_id) -> bool:
    """In-memory per-key limiter for the write endpoints: at most WRITE_RATE_PER_MINUTE calls in
    any rolling 60 s window. A write that turns out to be malformed still counts, by design: the budget
    is on calls, so a script cannot use bad requests to get around it."""
    import time as _time

    with _write_lock:
        now = _time.monotonic()
        hits = [t for t in _write_hits.get(key_id, []) if now - t < 60]
        if len(hits) >= WRITE_RATE_PER_MINUTE:
            _write_hits[key_id] = hits
            return True
        hits.append(now)
        _write_hits[key_id] = hits
        return False


def json_object_body():
    """The request's JSON body as a dict: `(dict, None)`, or `(None, (response, 400))` when the body is
    not a JSON object (an array, a string, a number, or bytes that are not JSON). No body at all is `{}`.
    v5.65.10 (Q99 d): a JSON array reached `body.get(...)` in several routes and raised (a 500), and core
    `/api/v1` writes turned a non-object into `{}` and answered a misleading "field is required"."""
    body = request.get_json(silent=True)
    if isinstance(body, dict):
        return body, None
    if body is None and not request.get_data():
        return {}, None
    return None, (jsonify({"error": "expected a JSON object"}), 400)


def str_field(body, name, max_len=None) -> str:
    """`body[name]` as a stripped string cut to `max_len`, `""` when it is missing, null or NOT A STRING.
    A non-string value (`{"mac": 5}`) is treated as absent rather than raising in the `re.sub` or
    `.strip()` that follows; the caller's own "is this valid" check then answers it."""
    value = body.get(name) if isinstance(body, dict) else None
    if not isinstance(value, str):
        return ""
    value = value.strip()
    return value[:max_len] if max_len is not None else value


RATE_LIMIT_MESSAGE = "Rate limit: at most 60 write requests per minute per key."


def api_key_required(write: bool = False):
    """Decorator for plugin routes mounted under
    /api/v1/plugins/<plugin_id>/… — the same Bearer auth jen/routes/api.py
    uses for its own REST v1 endpoints. Sets flask.g.api_key on success;
    401 JSON without a valid Bearer key, 403 JSON when write=True and the
    key's can_write flag is off. Bearer requests under /api/v1/ are
    already CSRF-exempt (jen/services/csrf.py)."""

    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            key = api_auth()
            if not key:
                return jsonify({"error": "Invalid or missing API key."}), 401
            if write and not key.get("can_write"):
                return jsonify(
                    {"error": "This API key is read-only. Create one with write access under Settings → API Keys."}
                ), 403
            if write and write_rate_limited(key["id"]):
                return jsonify({"error": RATE_LIMIT_MESSAGE}), 429
            g.api_key = key
            return fn(*args, **kwargs)

        return wrapper

    return decorator
