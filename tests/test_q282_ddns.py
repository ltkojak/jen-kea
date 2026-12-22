"""
tests/test_q282_ddns.py
───────────────────────
(Q282, lane A) The DDNS rows of the pass on Q281 that need the app and its database: R2 (the D2 address is shown as Kea holds it and written only when the operator changed it), C8's port,
EG's capabilities row through `from_status`, EH's two hints of the IPv6 Naming form, and M87 through the route. The pure half is `tests/test_q282_ddns_pure.py`; who may write is
`tests/test_q282_ddns_access.py`. The hosts are the fixture of `tests/test_q281_ddns6.py`.
"""

import re

import pytest

from tests import test_q281_ddns6 as _q281
from tests.test_q281_ddns6 import _audits, _files, _flashes, _form

world = _q281.world  # the fixture of the IPv6 DDNS tests, by its own name

SHOWN = re.compile(r'name="server-ip" value="([^"]*)"')
OPENED = re.compile(r'name="opened-server-ip" value="([^"]*)"')
FAMILIES = ["v4", "v6"]
DAEMON = {"v4": ("Dhcp4", "dhcp4"), "v6": ("Dhcp6", "dhcp6")}


def _url(family):
    return "/ddns?tab=naming&family=v6" if family == "v6" else "/ddns?tab=naming"


def _blocks(world, family, block):
    daemon, service = DAEMON[family]
    for sid in (1, 2):
        world.fake.configs[(sid, service)][daemon]["dhcp-ddns"] = dict(block)


def _block(world, family, sid):
    daemon, service = DAEMON[family]
    return world.fake.configs[(sid, service)][daemon]["dhcp-ddns"]


@pytest.mark.parametrize("family", FAMILIES)
class TestServerIpIsShownAsKeaHoldsItAndWrittenOnlyWhenChanged:
    """(R2) `pass/q281/s/out/<version>/C.jsonl`, document `C-block-enable-only`: Kea holds 127.0.0.1 for a block with `enable-updates` true and no `server-ip` (its `held_delta` is
    `{'/dhcp-ddns/enable-updates': True}` alone on 3.0.5, 3.2.1 and 3.3.4). Q281 showed `::1` for IPv6 and a suffix-only save then WROTE `::1` to every server."""

    def test_the_page_shows_127_0_0_1_for_a_block_that_leaves_it_out(
        self, logged_in_client, world, ipv6_flag_on, family
    ):
        _blocks(world, family, {"enable-updates": True})
        html = logged_in_client.get(_url(family)).data.decode()
        assert SHOWN.search(html).group(1) == "127.0.0.1" and OPENED.search(html).group(1) == "127.0.0.1"

    def test_the_page_shows_the_address_the_file_has(self, logged_in_client, world, ipv6_flag_on, family):
        _blocks(world, family, {"enable-updates": True, "server-ip": "192.0.2.1"})
        html = logged_in_client.get(_url(family)).data.decode()
        assert SHOWN.search(html).group(1) == "192.0.2.1" and OPENED.search(html).group(1) == "192.0.2.1"

    def test_a_save_of_the_suffix_alone_writes_no_server_ip(self, logged_in_client, world, ipv6_flag_on, family):
        _blocks(world, family, {"enable-updates": True})
        html = logged_in_client.get(_url(family)).data.decode()
        shown, opened = SHOWN.search(html).group(1), OPENED.search(html).group(1)
        r = logged_in_client.post(
            "/ddns/naming/save",
            data=_form(
                family=family,
                **{"server-ip": shown, "opened-server-ip": opened, "ddns-qualifying-suffix": "only.example.com"},
            ),
            follow_redirects=False,
        )
        assert r.status_code == 302
        daemon, service = DAEMON[family]
        for sid in (1, 2):
            assert world.fake.configs[(sid, service)][daemon]["ddns-qualifying-suffix"] == "only.example.com"
            assert "server-ip" not in _block(world, family, sid), sid
            assert _block(world, family, sid)["enable-updates"] is True

    def test_a_save_leaves_the_address_the_file_has(self, logged_in_client, world, ipv6_flag_on, family):
        _blocks(world, family, {"enable-updates": True, "server-ip": "192.0.2.1"})
        logged_in_client.post(
            "/ddns/naming/save",
            data=_form(
                family=family,
                **{
                    "server-ip": "192.0.2.1",
                    "opened-server-ip": "192.0.2.1",
                    "ddns-qualifying-suffix": "x.example.com",
                },
            ),
        )
        assert all(_block(world, family, sid)["server-ip"] == "192.0.2.1" for sid in (1, 2))

    def test_an_address_the_operator_changed_is_written_to_both_hosts(
        self, logged_in_client, world, ipv6_flag_on, family
    ):
        _blocks(world, family, {"enable-updates": True})
        logged_in_client.post(
            "/ddns/naming/save",
            data=_form(family=family, **{"server-ip": "192.0.2.9", "opened-server-ip": "127.0.0.1"}),
        )
        assert all(_block(world, family, sid)["server-ip"] == "192.0.2.9" for sid in (1, 2))

    def test_a_post_with_no_opened_address_writes_the_posted_one(self, logged_in_client, world, ipv6_flag_on, family):
        _blocks(world, family, {"enable-updates": True})
        logged_in_client.post("/ddns/naming/save", data=_form(family=family, **{"server-ip": "127.0.0.1"}))
        assert all(_block(world, family, sid)["server-ip"] == "127.0.0.1" for sid in (1, 2))

    def test_a_forged_opened_address_equal_to_the_posted_one_writes_none(
        self, logged_in_client, world, ipv6_flag_on, family
    ):
        _blocks(world, family, {"enable-updates": True})
        logged_in_client.post(
            "/ddns/naming/save",
            data=_form(family=family, **{"server-ip": "192.0.2.50", "opened-server-ip": " 192.0.2.50 "}),
        )
        assert all("server-ip" not in _block(world, family, sid) for sid in (1, 2))

    def test_an_opened_address_that_differs_is_the_earlier_meaning(self, logged_in_client, world, ipv6_flag_on, family):
        _blocks(world, family, {"enable-updates": True, "server-ip": "192.0.2.1"})
        logged_in_client.post(
            "/ddns/naming/save",
            data=_form(family=family, **{"server-ip": "127.0.0.1", "opened-server-ip": "192.0.2.1"}),
        )
        assert all(_block(world, family, sid)["server-ip"] == "127.0.0.1" for sid in (1, 2))

    def test_an_address_that_is_not_one_is_refused_before_anything_is_written(
        self, logged_in_client, world, ipv6_flag_on, family
    ):
        before = _files(world)
        logged_in_client.post(
            "/ddns/naming/save", data=_form(family=family, **{"server-ip": "nope", "opened-server-ip": "nope"})
        )
        assert _files(world) == before and world.calls("apply-config") == []

    def test_the_audit_row_of_the_ipv6_save_is_what_it_was(self, logged_in_client, world, ipv6_flag_on, db, family):
        if family == "v4":
            pytest.skip("the IPv4 save has no audit row of its own")
        _blocks(world, family, {"enable-updates": True})
        logged_in_client.post("/ddns/naming/save", data=_form(family=family, **{"opened-server-ip": "127.0.0.1"}))
        rows = _audits(db, "SAVE_DDNS6")
        assert len(rows) == 1 and rows[0][0] == "dhcp6" and "enable-updates=True suffix=lan6.example.com" in rows[0][1]


@pytest.mark.parametrize("family", FAMILIES)
class TestTheServerPortIsAWholeNumber:
    """(C8) The port went through `int()`: `+53001`, `53_001` and digits that are not ASCII were taken, where the `+5` of the Subnets page is refused."""

    @pytest.mark.parametrize("port", ["+53001", "53_001", "٥٣٠٠١", "５３００１", "53001.0", " +53001", "0x1f"])
    def test_a_port_that_is_not_ascii_digits_is_refused_with_the_port_sentence(
        self, logged_in_client, world, ipv6_flag_on, family, port
    ):
        before = _files(world)
        r = logged_in_client.post("/ddns/naming/save", data=_form(family=family, **{"server-port": port}))
        assert r.status_code == 302
        assert _files(world) == before and world.calls("apply-config") == []
        assert any("DDNS server port must be 1-65535." in f for f in _flashes(logged_in_client))

    def test_a_plain_port_is_still_written(self, logged_in_client, world, ipv6_flag_on, family):
        logged_in_client.post("/ddns/naming/save", data=_form(family=family, **{"server-port": "53002"}))
        assert all(_block(world, family, sid)["server-port"] == 53002 for sid in (1, 2))

    def test_a_blank_port_is_the_default(self, logged_in_client, world, ipv6_flag_on, family):
        logged_in_client.post("/ddns/naming/save", data=_form(family=family, **{"server-port": ""}))
        assert all(_block(world, family, sid)["server-port"] == 53001 for sid in (1, 2))


@pytest.mark.parametrize("family", FAMILIES)
def test_a_save_of_the_whole_form_keeps_the_keys_the_form_does_not_offer(logged_in_client, world, ipv6_flag_on, family):
    """(M87 of reader B, through the route) the file's `ddns-ttl*`, `max-queue-size`, `sender-ip` and `sender-port` are as they were on both hosts after a save."""
    daemon, service = DAEMON[family]
    ttls = {"ddns-ttl": 7200, "ddns-ttl-percent": 0.25, "ddns-ttl-min": 600, "ddns-ttl-max": 86400}
    extras = {"max-queue-size": 2048, "sender-ip": "127.0.0.1", "sender-port": 53002}
    for sid in (1, 2):
        world.fake.configs[(sid, service)][daemon].update(ttls)
        world.fake.configs[(sid, service)][daemon]["dhcp-ddns"].update(extras)
    logged_in_client.post("/ddns/naming/save", data=_form(family=family))
    for sid in (1, 2):
        d = world.fake.configs[(sid, service)][daemon]
        assert d["ddns-qualifying-suffix"] == "lan6.example.com"
        assert all(d[k] == v for k, v in ttls.items()) and all(d["dhcp-ddns"][k] == v for k, v in extras.items())


class TestTheHintsOfTheIpv6Form:
    """(EH) The NCR protocol hint and the generated-name example said what is true of kea-dhcp4 on the IPv6 half."""

    def test_the_ipv6_half_names_kea_dhcp6_and_an_ipv6_example(self, logged_in_client, world, ipv6_flag_on):
        html = logged_in_client.get("/ddns?tab=naming&family=v6").data.decode()
        assert "kea-dhcp6 sends name-change requests over UDP." in html
        assert 'becomes <span class="mono">myhost-2001-db8--5</span>' in html
        assert "specific reason to pick TCP" not in html and "prefix-10-0-0-5" not in html

    def test_the_ipv4_half_keeps_its_words(self, logged_in_client, world, ipv6_flag_on):
        html = logged_in_client.get("/ddns?tab=naming").data.decode()
        assert "How dhcp4 talks to D2 — UDP unless you have a specific reason to pick TCP." in html
        assert 'becomes <span class="mono">prefix-10-0-0-5</span>' in html
        assert "name-change requests" not in html and "myhost-2001" not in html


class TestTheCapabilitiesRowSaysWhenKeaDhcp6WasNotRead:
    """(EG) `from_status`, which Health hands the configs it read: kea-dhcp6's is handed in only when it was."""

    STATUS = {"server": {"id": 1, "name": "kea-a", "ssh_host": "10.0.0.1"}, "up": True, "version": "3.0.5"}
    CFG4 = {"hooks-libraries": [], "dhcp-ddns": {"enable-updates": False}}

    def _why(self, **kw):
        from jen.services import capabilities

        c = capabilities.from_status(self.STATUS, dhcp4_cfg=self.CFG4, **kw)
        return capabilities._WHY["ddns"](c), c

    def test_ipv6_on_and_dhcp6_not_handed_in(self, world, ipv6_flag_on):
        why, c = self._why()
        assert c.ddns is False and c.ddns6_unread is True
        assert why.startswith(
            "DDNS updates are off in kea-dhcp4 (kea-dhcp6 could not be read) (dhcp-ddns enable-updates)"
        )

    def test_ipv6_on_and_dhcp6_read(self, world, ipv6_flag_on):
        why, c = self._why(dhcp6_cfg={"dhcp-ddns": {"enable-updates": False}})
        assert c.ddns6_unread is False and "off in kea-dhcp4 and kea-dhcp6 (dhcp-ddns" in why

    def test_ipv6_off(self, world):
        why, c = self._why()
        assert c.ddns6_unread is False and "off in kea-dhcp4 (dhcp-ddns" in why and "kea-dhcp6" not in why

    def test_the_health_center_row_hands_in_only_what_it_read(self, world, ipv6_flag_on):
        from jen.services import health

        ctx = {
            "server_status": [self.STATUS],
            "active_server": {"id": 1, "name": "kea-a"},
            "dhcp4_config": self.CFG4,
            "dhcp6_config": {"dhcp-ddns": {"enable-updates": True}},
        }
        assert "DDNS updates" in health._capabilities(ctx).detail.split("on:", 1)[1].split("· off:", 1)[0]
        ctx["dhcp6_config"] = None
        assert "DDNS updates" in health._capabilities(ctx).detail.split("· off:", 1)[1]


@pytest.mark.parametrize("family", FAMILIES)
class TestTurningUpdatesOnOverAQueueOfZero:
    """(C4) The record is `pass/q282/s1/out/<version>/C6.jsonl` (`C4.jsonl` for kea-dhcp4), id `C6-on-queue-0`: the daemon does not start with `max-queue-size` 0 and updates on, on
    3.0.5, 3.2.1 and 3.3.4. The save is refused per server, from that server's OWN document, and the change set writes NO server."""

    def _holds_zero(self, world, family, *sids):
        daemon, service = DAEMON[family]
        for sid in sids:
            world.fake.configs[(sid, service)][daemon]["dhcp-ddns"]["max-queue-size"] = 0

    def _sentence(self, family, server):
        conf, daemon = ("kea-dhcp6.conf", "kea-dhcp6") if family == "v6" else ("kea-dhcp4.conf", "kea-dhcp4")
        return (
            f"DDNS updates cannot be turned on: the dhcp-ddns block of {conf} on {server} holds max-queue-size 0, "
            f"and {daemon} does not start with it. Remove that line from the file first."
        )

    def test_one_host_that_holds_it_stops_the_save_on_both(self, logged_in_client, world, ipv6_flag_on, family):
        self._holds_zero(world, family, 2)
        before = _files(world)
        r = logged_in_client.post("/ddns/naming/save", data=_form(family=family), follow_redirects=False)
        assert r.status_code == 302
        assert _files(world) == before, "host 1 is not written when host 2 refuses"
        assert world.calls("apply-config") == [] and world.calls("test-config") == []
        assert any(self._sentence(family, "kea-b") in f for f in _flashes(logged_in_client)), _flashes(logged_in_client)

    def test_the_other_host_is_named_when_it_is_the_one(self, logged_in_client, world, ipv6_flag_on, family):
        self._holds_zero(world, family, 1)
        logged_in_client.post("/ddns/naming/save", data=_form(family=family))
        assert any(self._sentence(family, "kea-a") in f for f in _flashes(logged_in_client))
        assert not any("kea-b" in f and "max-queue-size" in f for f in _flashes(logged_in_client))

    def test_no_audit_row_is_written(self, logged_in_client, world, ipv6_flag_on, db, family):
        self._holds_zero(world, family, 1, 2)
        logged_in_client.post("/ddns/naming/save", data=_form(family=family))
        assert _audits(db, "SAVE_DDNS6") == []

    def test_turning_updates_off_saves_and_keeps_the_line(self, logged_in_client, world, ipv6_flag_on, family):
        self._holds_zero(world, family, 1, 2)
        logged_in_client.post("/ddns/naming/save", data=_form(family=family, **{"enable-updates": ""}))
        for sid in (1, 2):
            block = _block(world, family, sid)
            assert block["enable-updates"] is False and block["max-queue-size"] == 0

    def test_a_queue_that_starts_is_saved(self, logged_in_client, world, ipv6_flag_on, family):
        daemon, service = DAEMON[family]
        for sid in (1, 2):
            world.fake.configs[(sid, service)][daemon]["dhcp-ddns"]["max-queue-size"] = 1
        logged_in_client.post("/ddns/naming/save", data=_form(family=family))
        assert all(_block(world, family, sid)["enable-updates"] is True for sid in (1, 2))


@pytest.mark.parametrize("family", FAMILIES)
class TestHostnameCharSetIsCheckedInKeasDialect:
    """(C8) Python's `re` took `(?i)[a-z]` and `[[:nosuch:]]`; Kea refuses both at the subnet level and, at the global level this form writes, loads them and then answers no
    client (`pass/q282/s1/out/<version>/B6.jsonl`, ids `B6-subnet-inline-flag`, `B6-global-inline-flag`, `B6-subnet-posix-bad-name`). The IPv4 half had no check at all."""

    @pytest.mark.parametrize(
        "pattern, construct",
        [
            ("(?i)[a-z]", "a group that starts with (?"),
            ("(?P<x>a)", "a group that starts with (?"),
            ("a{2", "a brace that is not a repeat count such as {2} or {2,3}"),
            ("[[:nosuch:]]", "a character class name Kea does not know"),
        ],
    )
    def test_a_pattern_python_takes_and_kea_refuses_changes_nothing(
        self, logged_in_client, world, ipv6_flag_on, family, pattern, construct
    ):
        before = _files(world)
        r = logged_in_client.post("/ddns/naming/save", data=_form(family=family, **{"hostname-char-set": pattern}))
        assert r.status_code == 302
        assert _files(world) == before and world.calls("apply-config") == []
        assert _flashes(logged_in_client) == [
            f"hostname-char-set is not a pattern Kea accepts: {construct} is not supported."
        ]

    def test_a_pattern_no_engine_takes_is_refused_on_the_ipv4_half_too(
        self, logged_in_client, world, ipv6_flag_on, family
    ):
        before = _files(world)
        logged_in_client.post("/ddns/naming/save", data=_form(family=family, **{"hostname-char-set": "["}))
        assert _files(world) == before and world.calls("apply-config") == []
        assert _flashes(logged_in_client) == [
            "hostname-char-set is not a pattern Kea accepts: a bracket expression that is never closed is not supported."
        ]

    @pytest.mark.parametrize("pattern", ["[^A-Za-z0-9.-]", "[^[:alnum:].-]", "\\d", "a*?"])
    def test_a_pattern_kea_takes_is_saved_on_both_hosts(self, logged_in_client, world, ipv6_flag_on, family, pattern):
        daemon, service = DAEMON[family]
        logged_in_client.post("/ddns/naming/save", data=_form(family=family, **{"hostname-char-set": pattern}))
        assert all(world.fake.configs[(sid, service)][daemon]["hostname-char-set"] == pattern for sid in (1, 2))


@pytest.mark.parametrize("family", FAMILIES)
class TestTheFormSaysKeaReadsBackslashDWAndSAsLetters:
    """(C8) `\\d`, `\\w` and `\\s` are the letters d, w and s in Kea (`B6-subnet-digit`, `-word`, `-space`): the save goes through, with a warning, and the field says so."""

    HINT = "Kea reads \\d, \\w and \\s as the letters d, w and s. Use [0-9], [A-Za-z0-9_] or a space."

    def _warnings(self, client):
        with client.session_transaction() as sess:
            return [msg for cat, msg in sess.get("_flashes", []) if cat == "warning"]

    @pytest.mark.parametrize("pattern", ["\\d", "[^\\w.-]", "x\\s"])
    def test_a_save_that_holds_one_goes_through_with_the_warning(
        self, logged_in_client, world, ipv6_flag_on, family, pattern
    ):
        daemon, service = DAEMON[family]
        logged_in_client.post("/ddns/naming/save", data=_form(family=family, **{"hostname-char-set": pattern}))
        assert all(world.fake.configs[(sid, service)][daemon]["hostname-char-set"] == pattern for sid in (1, 2))
        assert self.HINT in self._warnings(logged_in_client)

    def test_a_save_that_holds_none_has_no_warning(self, logged_in_client, world, ipv6_flag_on, family):
        logged_in_client.post("/ddns/naming/save", data=_form(family=family))
        assert self.HINT not in self._warnings(logged_in_client)

    def test_a_refused_save_has_no_warning(self, logged_in_client, world, ipv6_flag_on, family):
        logged_in_client.post("/ddns/naming/save", data=_form(family=family, **{"hostname-char-set": "\\d("}))
        assert self.HINT not in self._warnings(logged_in_client) and world.calls("apply-config") == []

    def test_the_page_says_it_under_the_field_when_the_file_holds_one(
        self, logged_in_client, world, ipv6_flag_on, family
    ):
        daemon, service = DAEMON[family]
        for sid in (1, 2):
            world.fake.configs[(sid, service)][daemon]["hostname-char-set"] = "[^\\w.-]"
        html = logged_in_client.get(_url(family)).data.decode()
        field = html.split('id="f-hostname-char-set-hint">', 1)[1].split("</div>", 1)[0]
        assert self.HINT in field

    def test_the_page_says_nothing_when_it_holds_none(self, logged_in_client, world, ipv6_flag_on, family):
        html = logged_in_client.get(_url(family)).data.decode()
        assert "as the letters d, w and s" not in html
