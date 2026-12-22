"""
tests/_kea_host_fakes.py
────────────────────────
v5.11.0 — FakeHelper stands in for jen/services/kea_host.py::helper_call
so route tests can drive the helper path (and the legacy fallback, via
`missing_for`) without SSH or a real Kea host.

    fake = FakeHelper()
    fake.configs[(1, "dhcp4")] = {"Dhcp4": {"subnet4": [{"id": 10}]}}
    monkeypatch.setattr(kea_host, "helper_call", fake.helper_call)
"""


class FakeHelper:
    def __init__(self):
        self.configs = {}  # (server_id, service) -> config dict
        self.shas = {}  # (server_id, service) -> sha256 string (v2 read-config)
        self.responses = {}  # op -> dict | callable(server, op, payload) -> dict
        self.calls = []  # list of (server_id, op, payload)
        self.missing_for = set()  # server ids that raise HelperMissing
        self.helper_version = 2  # what `version` and every envelope reports
        self.helper_build = None  # `helper_build` in the `version` reply (None: a pre-v7 helper that reports none)
        self.builds = {}  # server id -> build, overriding `helper_build` for that one server
        # Q219: `config-loaded` (helper build 22). By default the host's file was written BEFORE the daemon's last load (`loaded=True`); a test about a hand edit sets `loaded = False` (the file is newer
        # than the load), `config_loaded_unsupported` is a host below build 22 (`unknown-op`), `daemon_answers = False` a control socket that does not answer.
        self.loaded = True
        self.config_loaded_unsupported = False
        self.daemon_answers = True
        self.times_now = 1_800_000_000

    def helper_call(self, server, op, payload=None, timeout=60):
        from jen.services import kea_host

        sid = server.get("id")
        payload = dict(payload or {})
        self.calls.append((sid, op, payload))

        if sid in self.missing_for:
            raise kea_host.HelperMissing("fake: helper not installed on this host")

        if op == "version":
            reply = {"ok": True, "helper_version": self.helper_version, "python": "3.12.0"}
            build = self.builds.get(sid, self.helper_build)
            if build is not None:
                reply["helper_build"] = build
            return reply

        if op == "read-config":
            cfg = self.configs.get((sid, payload.get("service")))
            if cfg is None:
                return {"ok": False, "error": "missing", "helper_version": self.helper_version}
            out = {"ok": True, "config": cfg, "helper_version": self.helper_version}
            sha = self.shas.get((sid, payload.get("service")))
            if sha is not None:
                out["sha256"] = sha
            return out

        if op == "config-loaded" and (sid, payload.get("service")) not in self.responses:
            if self.config_loaded_unsupported:
                return {"ok": False, "error": "unknown-op", "helper_version": self.helper_version}
            cfg = self.configs.get((sid, payload.get("service")))
            if cfg is None:
                return {"ok": False, "error": "missing", "helper_version": self.helper_version}
            now = self.times_now
            out = {
                "ok": True,
                "config": cfg,
                "size": 1,
                "mtime": now - 100 if self.loaded else now - 5,
                "now": now,
                "daemon": {"pid": 1, "uptime": 3600, "reload": 50} if self.daemon_answers else None,
                "socket_note": "" if self.daemon_answers else "the socket did not answer",
                "helper_version": self.helper_version,
            }
            build = self.builds.get(sid, self.helper_build)
            if (
                build is not None
            ):  # (Q282) every reply of a real helper carries its own build; kea-dhcp6's proof reads it
                out["helper_build"] = build
            sha = self.shas.get((sid, payload.get("service")))
            if sha is not None:
                out["sha256"] = sha
            return out

        r = self.responses.get(op)
        if r is None:
            # A registered-but-forgotten op would otherwise look like a
            # HelperError; be loud instead.
            raise AssertionError(f"FakeHelper: no response registered for op {op!r}")
        return r(server, op, payload) if callable(r) else r

    # convenience
    def ops(self):
        """Every op sent, in order - except the `status` that follows each restart (Q270, BS1: Jen asks whether the unit stayed up), which `calls` still holds."""
        return [op for (_sid, op, p) in self.calls if not (op == "service" and p.get("action") == "status")]

    def payload_for(self, op):
        return next(p for (_sid, o, p) in self.calls if o == op)
