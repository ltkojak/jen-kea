"""Q291 lane P (C2-G1; rule LEAK-002): Kea's refusal of a configuration repeats what it refuses, a password too, and none of it reaches a page, a log or a record.

`tests/vectors/kea_says.json` is what kea-dhcp4, kea-dhcp6 and kea-dhcp-ddns 3.0.5, 3.2.1 and 3.3.4 said (on `-t` and on `config-test`) of a configuration in which one value was
a marker: `HEAD` and `TAIL` around the character that made the sentence differ, so that half a value is found too. Each row holds the document (the value and the keys beside it),
Kea's words and the answer Jen gives.

  TestNoValueIsInAnyAnswer     the function over every row, and over the sentences that name a key
  TestTheThreeCopies           the helper, the script for a host without one, and Jen's own hold the same code
  TestTheHelperAndTheScript    both are run, with Kea's words as their `-t`
  TestEveryWayIntoJen          a helper from before this release, the older script, the API: what `kea_host` and `kea_api_config` answer
  TestWhatIsShownAndKept       a change an operator makes: the page, every text column of Jen's database, Jen's log
"""

import copy
import html
import importlib.machinery
import importlib.util
import json
import logging
import os
import pathlib
import re
import subprocess
import sys
import types

import pytest

from jen.services import kea_authoring, kea_says
from tests import test_q282_transport6_routes as routes6

live_api = routes6.aw  # the fixture of a kea-dhcp6 on Live API

ROOT = pathlib.Path(__file__).resolve().parent.parent
ROWS = json.loads((ROOT / "tests" / "vectors" / "kea_says.json").read_text(encoding="utf-8"))["rows"]
HEAD, TAIL = "QZ7kHEAD", "QZ7kTAIL"
PLACE = re.compile(r"FILE:\d+[:.]\d+(?:-\d+)?|<(?:string|wire)>:\d+:\d+")
POSIX = pytest.mark.skipif(sys.platform == "win32", reason="the helper is POSIX only")

SECRET = "SENTINELx\u20ac"
DOCUMENT = {
    "Dhcp4": {
        "valid-lifetime": 3600,
        "control-sockets": [
            {"socket-type": "http", "authentication": {"clients": [{"user": "prom", "password": SECRET}]}}
        ],
        "subnet4": [{"id": 10, "subnet": "10.0.10.0/24"}],
    }
}
AS_KEA_SAYS_IT = (
    'Syntax check failed with: /etc/kea/.x.tmp:9.31-46 (near 12): Unsupported unicode escape in "SENTINELx\\u20ac"'
)
ON_AN_ERROR_LINE = (
    "ERROR [kea-dhcp4.dhcp4] DHCP4_PARSER_FAIL failed to create or run parser for configuration element control-sockets: "
    "user must not contain a ':': 'SENTINELx\u20ac' (/etc/kea/.x.tmp:9:31)"
)


def _free(text):
    return HEAD not in text and TAIL not in text


class TestNoValueIsInAnyAnswer:
    def test_the_vector_is_whole(self):
        seen = {(v, r["daemon"]) for r in ROWS for v in r["kea"]}
        assert seen == {(v, d) for v in ("3.0.5", "3.2.1", "3.3.4") for d in ("dhcp4", "dhcp6", "d2")}
        assert {r["asked"] for r in ROWS} == {"-t", "config-test", "config-set"}
        assert all(not _free(r["said"]) for r in ROWS)  # the control: each of them says it
        assert any("'" in r["said"] for r in ROWS) and any('"' in r["said"] for r in ROWS)
        assert any("database type: " + HEAD in r["said"] for r in ROWS)  # and one that quotes nothing

    def test_no_marker_is_left_and_the_answer_is_the_one_recorded(self):
        for row in ROWS:
            answer = kea_says.without_values(row["said"], row["document"])
            assert answer == row["answer"], row["said"]
            assert _free(answer), (row["place"], answer)

    def test_the_place_is_kept(self):
        """Every place Kea names is in the answer, in its order."""
        placed = 0
        for row in ROWS:
            places = PLACE.findall(row["said"])
            assert PLACE.findall(row["answer"]) == places, row["said"]
            placed += bool(places)
        assert placed > len(ROWS) // 2

    def test_a_reason_is_left(self):
        for row in ROWS:
            if row["shape"] == "nul":
                continue  # Kea's own sentence ends at the NUL
            words = re.findall(r"[a-z]{3,}", row["answer"].replace(kea_says._NOT_SHOWN, ""))
            assert len(words) >= 2, row["answer"]

    @pytest.mark.parametrize(
        ("said", "document", "answer"),
        [
            # the name of a key tells the operator what to look for
            (
                'F:3.5-9: got unexpected keyword "zz-key" in subnet4 map.',
                {"zz-key": "hunter22"},
                'F:3.5-9: got unexpected keyword "zz-key" in subnet4 map.',
            ),
            (
                "'max-row-errors' parameter is not an integer (<string>:1:5)",
                {"max-row-errors": "hunter22"},
                "'max-row-errors' parameter is not an integer (<string>:1:5)",
            ),
            # a quoted text that is the name of a key AND a value goes, and so does one that is no key of the document
            (
                'F:3.5-9: Bad escape in "password"',
                {"password": "password"},
                "F:3.5-9: Bad escape in [not shown]",
            ),
            ('F:3.5-9: Bad escape in "anything"', {"a": 1}, "F:3.5-9: Bad escape in [not shown]"),
            # a key that is no plain name can be a value somebody pasted in the wrong place
            ('unexpected keyword "my pass word" in x', {"my pass word": 1}, "unexpected keyword [not shown] in x"),
            # Kea's own words stay where a value of the file is spelled as they are
            (
                "ERROR [kea-dhcp4.dhcp4] DHCP4_X a string is missing (F:1:2)",
                {"name": "kea-dhcp4", "space": "dhcp4", "type": "string"},
                "ERROR [kea-dhcp4.dhcp4] DHCP4_X a string is missing (F:1:2)",
            ),
            # a short value goes where it stands alone, and is no part of a word
            (
                "invalid pool: pool in subnet-pools (F:1:2)",
                {"n": "pool"},
                "invalid [not shown] in subnet-pools (F:1:2)",
            ),
            # ... neither the start of one nor, at six characters, the end of one
            (
                "these pools are no subparser (F:1:2)",
                {"a": "pool", "b": "parser"},
                "these pools are no subparser (F:1:2)",
            ),
            # one word of a database's password, which Kea reads again as `name=value`
            (
                "Cannot parse battery, expected format is name=value",
                {"lease-database": {"password": "correct battery staple"}},
                "Cannot parse [not shown], expected format is name=value",
            ),
            (
                "Cannot parse battery, expected format is name=value",
                {"hosts-databases": [{"password": "correct battery staple"}]},
                "Cannot parse [not shown], expected format is name=value",
            ),
            # a TSIG secret pasted with its algorithm and name: Kea reads `name:secret:algorithm:bits` and names the piece in the place of the bits (3.0.5; the later ones refuse such a secret before they read it)
            (
                "Cannot make D2TsigKey: TSIG key with non-numeric digestbits: Kx2Mv7SECRET== (<string>:39:7)",
                {"tsig-keys": [{"name": "k1", "secret": "hmac-sha256:k1:Kx2Mv7SECRET=="}]},
                "Cannot make D2TsigKey: TSIG key with non-numeric digestbits: [not shown] (<string>:39:7)",
            ),
            # the same of an address pasted there
            (
                "TSIG key with non-numeric digestbits: Wq8Zr5@h.test/Kx2Mv7:hmac-sha256.:256 (F:39:7)",
                {"tsig-keys": [{"secret": "https://user:Wq8Zr5@h.test/Kx2Mv7"}]},
                "TSIG key with non-numeric digestbits: [not shown]:hmac-sha256.:256 (F:39:7)",
            ),
            # a TSIG secret that is no base64, as Kea's API answers it: each byte a character
            (
                "Cannot make D2TsigKey: attempt to decode a value not in base64 char set: cl\u00c3\u00a9secret (<string>:39:8)",
                {"tsig-keys": [{"secret": "cl\u00e9secret"}]},
                "Cannot make D2TsigKey: attempt to decode a value not in base64 char set: [not shown] (<string>:39:8)",
            ),
            # a value too short to be looked for, which is the name of a key as well
            ('F:3.5-9: Bad escape in "abc"', {"abc": "abc"}, "F:3.5-9: Bad escape in [not shown]"),
            # a value as the file spells it, outside quotes
            ("unknown type: ab\\u20accd (F:1:2)", {"type": "ab\u20accd"}, "unknown type: [not shown] (F:1:2)"),
            # the directory Kea was built with, which is the way out of the refusal; the path of the document goes
            (
                "invalid path specified: '/srv/kea', supported path is '/var/run/kea' (F:1:2)",
                {"socket-name": "/srv/kea/s"},
                "invalid path specified: [not shown], supported path is '/var/run/kea' (F:1:2)",
            ),
            (
                "invalid path specified: '/a', supported path is '/usr/lib/x86_64-linux-gnu/kea/hooks' (F:1:2)",
                {"library": "/a/b.so"},
                "invalid path specified: [not shown], supported path is '/usr/lib/x86_64-linux-gnu/kea/hooks' (F:1:2)",
            ),
            ("no such file: '/var/log/kea/secret'", {}, "no such file: [not shown]"),
            ("no such file: '/var/spool/hunter'", {}, "no such file: [not shown]"),
            ("no such file: '/etc/hunter'", {}, "no such file: [not shown]"),
            # a quote inside the quoted text does not end it
            ('bad text "ab\\"hunter22" here', {}, "bad text [not shown] here"),
            # an open quote that starts with a value, which is the name of a key as well
            ("failed to convert 'abc def (F:1:2)", {"abc": "abc"}, "failed to convert [not shown] (F:1:2)"),
            ("failed to convert 'abc def (F:1:2)", {"abc": 1}, "failed to convert abc [not shown] (F:1:2)"),
            # a quote that is never closed takes the rest of its line and leaves the place
            ("failed to convert 'abc def (F:1:2)\nnext", {}, "failed to convert [not shown] (F:1:2)\nnext"),
            ("", {"a": "b"}, ""),
            (None, None, ""),
        ],
    )
    def test_a_name_of_a_key_stays_and_a_value_goes(self, said, document, answer):
        assert kea_says.without_values(said, document) == answer
        assert kea_says.without_values(answer, document) == answer  # said again, it is the same


class TestTheThreeCopies:
    def test_the_helper_holds_the_same_code(self):
        helper = (ROOT / "jen-kea-helper").read_text(encoding="utf-8")
        assert helper.count(kea_says.source()) == 1

    def test_the_script_holds_the_same_code(self):
        script = kea_authoring.render_author_config_script("dhcp4", "/x/kea-dhcp4.conf", DOCUMENT, True, True)
        assert script.count(kea_says.source()) == 1


def _shapes():
    """One row for each thing Kea was asked and each daemon and character."""
    return list({(r["daemon"], r["shape"]): r for r in ROWS if r["asked"] == "-t"}.values())


@POSIX
class TestTheHelperAndTheScript:
    @pytest.fixture(scope="class")
    def helper(self):
        loader = importlib.machinery.SourceFileLoader("kea_helper_q291_says", str(ROOT / "jen-kea-helper"))
        module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
        loader.exec_module(module)
        return module

    def _ask(self, helper, monkeypatch, tmp_path, said, document):
        monkeypatch.setattr(helper, "_find_kea", lambda service: {"binary": "/x"})
        monkeypatch.setattr(
            helper.subprocess, "run", lambda *a, **k: types.SimpleNamespace(returncode=1, stdout=said, stderr="")
        )
        ok, result = helper._run_kea_test("dhcp4", str(tmp_path / "c.conf"), document, [])
        assert ok is False and result["error"] == "testerror"
        return result["detail"]

    def test_the_helper_says_no_value(self, helper, monkeypatch, tmp_path):
        for row in ROWS:
            said = self._ask(helper, monkeypatch, tmp_path, row["said"], row["document"])
            assert said and _free(said), (row["place"], said)

    def test_the_helper_says_the_place_and_the_reason(self, helper, monkeypatch, tmp_path):
        assert self._ask(helper, monkeypatch, tmp_path, AS_KEA_SAYS_IT, DOCUMENT) == (
            "Syntax check failed with: /etc/kea/.x.tmp:9.31-46 (near 12): Unsupported unicode escape in [not shown]"
        )

    def test_the_line_of_a_log_after_a_restore_says_no_value(self, helper):
        source = (ROOT / "jen-kea-helper").read_text(encoding="utf-8")
        said = re.findall(r"refused the restored config: \{([^}]*)\}", source)
        assert len(said) == 3 and all(s.startswith("without_values(") and s.endswith(", config)") for s in said), said

    def test_that_line_is_cut_after_its_values_are_taken_out(self, helper, monkeypatch):
        """Cut first, it ends inside a value, and the piece that is left is no value any more."""
        filler, secret = "F" * 300, "Kx2Mv7SECRETKx2Mv7SECRET"
        said = f"bad {filler} then {'why ' * 20}"
        said = said.ljust(390, ".") + secret + " at the end"
        for name, answer in (
            ("_resolve_unit", "unit"),
            ("_not_running", None),
            ("_inv_socket", ("socket", None)),
            ("_logger_entry", {}),
            ("_file_log_path", None),
            ("_inv_logger_now", None),
            ("_daemon_matches", False),
            ("_unit_main_pid", 4242),
            ("_await_reload", ("fail", None, said)),
        ):
            monkeypatch.setattr(helper, name, lambda *a, _answer=answer, **k: _answer)
        monkeypatch.setattr(helper.os, "kill", lambda pid, signal: None)
        _how, _evidence, error = helper._reload_daemon("dhcp4", {}, {"Dhcp4": {"a": filler, "b": secret}})
        assert error.startswith("Kea refused the restored config: bad [not shown] then why")
        assert "Kx2M" not in error and "[not shown] at the end" in error

    def test_the_script_says_no_value(self, tmp_path):
        """The script is run as on a Kea host, with a `kea-dhcp4` that says Kea's words."""
        rows = [
            *_shapes(),
            {"said": b'FILE:1:2: bad \xe9 in "caf\xe9"', "document": {"a": "caf\xe9"}, "place": "a byte"},
        ]
        (tmp_path / "bin").mkdir()
        kea = tmp_path / "bin" / "kea-dhcp4"
        kea.write_text(f'#!/bin/sh\ncat "{tmp_path}/said"\nexit 1\n', encoding="utf-8")
        kea.chmod(0o755)
        env = {**os.environ, "PATH": f"{tmp_path}/bin:{os.environ['PATH']}", "PYTHONIOENCODING": "utf-8"}
        for row in rows:
            row = dict(row)
            if isinstance(row["said"], bytes):
                (tmp_path / "said").write_bytes(row["said"])
                row["said"] = "FILE:1:2"
            else:
                (tmp_path / "said").write_text(row["said"], encoding="utf-8")
            script = kea_authoring.render_author_config_script(
                "dhcp4", str(tmp_path / "kea-dhcp4.conf"), row["document"], True, True
            )
            done = subprocess.run(
                [sys.executable, "-"],
                input=script,
                capture_output=True,
                text=True,
                timeout=60,
                env=env,
                encoding="utf-8",
            )
            assert done.stdout.startswith("testerror:"), (done.stdout, done.stderr[-400:])
            assert _free(done.stdout + done.stderr), (row["place"], done.stdout)
            assert PLACE.findall(done.stdout) or not PLACE.findall(row["said"]), done.stdout


def _answer(row):
    """What Jen says of the row: Kea's words without the values, and for a character Kea has no byte for what that means and where it is (CFG-027)."""
    from jen.services import kea_readiness

    if "Unsupported unicode escape" not in row["said"]:
        return row["answer"]
    place = kea_readiness.place_of_a_character(row["document"], 0xFF)
    return f"{row['answer']}. {kea_readiness.NOT_A_BYTE_WAY_OUT.format(where=f' at {place}' if place else '')}"


class TestEveryWayIntoJen:
    """A Kea host may run a helper from before this release, which sends Kea's own line: Jen takes the values out again where it reads the answer."""

    SERVER = {"id": 1, "name": "Kea A", "ssh_host": "192.0.2.5", "ssh_user": "kea"}

    def test_the_answer_of_an_older_helper(self):
        from jen.services import kea_host

        for row in ROWS:
            got = kea_host._from_helper_test(
                {"ok": False, "error": "testerror", "detail": row["said"]}, "ok", row["document"]
            )
            assert got["code"] == "testerror" and got["detail"] == _answer(row)

    def test_the_answer_of_the_older_script(self):
        from jen.services import kea_host

        for row in ROWS:
            got = kea_host._parse_legacy_script_out("testerror:" + row["said"], "", "legacy", 1, row["document"])
            assert got["code"] == "testerror" and got["detail"] == _answer(row)

    def test_every_call_gives_the_document(self):
        import inspect

        from jen.services import kea_host

        source = inspect.getsource(kea_host)
        calls = re.findall(r"(?<!def )(_from_helper_test|_parse_legacy_script_out)\(([^\n]*)\)", source)
        assert len(calls) == 4 and all(args.rstrip(")").endswith(", cfg") for _name, args in calls), calls

    def test_the_way_out_is_still_said(self):
        from jen.services import kea_readiness

        said = "use of clear text 'password' is NOT SECURE: SENTINELx (<string>:1:5)"
        got = kea_readiness.with_way_out(said, {"password": "SENTINELx", "NOT SECURE": "clear text"})
        assert kea_readiness.CREDENTIAL_WAY_OUT in got and "SENTINELx" not in got and "(<string>:1:5)" in got

    @pytest.mark.parametrize("command", ["config-test", "config-set"])
    def test_the_api(self, command, monkeypatch):
        from jen.services import kea, kea_api_config

        # Jen sends D2 no configuration over its API
        rows = [r for r in ROWS if r["asked"] != "-t" and {"Dhcp4", "Dhcp6"} & set(r["document"])]
        assert len(rows) > 50
        for row in rows:
            monkeypatch.setattr(
                kea, "kea_command", lambda *a, _said=row["said"], **k: {"result": 1, "text": _said, "arguments": {}}
            )
            service = "dhcp6" if row["daemon"] == "dhcp6" else "dhcp4"
            if command == "config-test":
                said = kea_api_config.test(self.SERVER, service, row["document"])["detail"]
            else:
                said = kea_api_config._set_until_answered(self.SERVER, service, row["document"], "")["text"]
            assert said == row["answer"]

    def test_a_long_refusal_is_cut_after_the_values_are_out(self, monkeypatch):
        from jen.services import kea, kea_api_config

        long = "x" * 980 + HEAD + TAIL
        monkeypatch.setattr(kea, "kea_command", lambda *a, **k: {"result": 1, "text": f"unknown type: {long} (F:1:2)"})
        got = kea_api_config.test(self.SERVER, "dhcp4", {"Dhcp4": {"type": long}})
        assert got["detail"] == "unknown type: [not shown] (F:1:2)"


class TestWhatIsShownAndKept:
    """C2's own case: the file holds a password with a euro sign, Jen writes it as `\\u20ac`, Kea refuses that, and an admin set one option."""

    def _everywhere(self, caplog):
        from jen.models.db import jen_db

        held = []
        with jen_db() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT table_name AS t, column_name AS c FROM information_schema.columns WHERE table_schema = DATABASE() "
                "AND data_type IN ('varchar', 'text', 'mediumtext', 'longtext', 'json')"
            )
            for row in cur.fetchall():
                row = {k.lower(): v for k, v in row.items()}
                cur.execute(
                    f"SELECT CAST(`{row['c']}` AS CHAR) AS v FROM `{row['t']}` WHERE `{row['c']}` LIKE '%%SENTINELx%%'"
                )
                held += [(row["t"], row["c"])] * len(cur.fetchall())
        return held, [r.getMessage() for r in caplog.records if "SENTINELx" in r.getMessage()]

    def _judge(self, client, page, caplog, *more, quoted=True):
        page = html.unescape(page)
        assert ("[not shown]" in page) is quoted, re.findall(r"❌[^<]{0,400}", page)  # Kea's refusal is on it
        assert ("9.31-46" in page or ":9:31" in page) is quoted
        held, logged = self._everywhere(caplog)
        assert "SENTINELx" not in page and held == [] and logged == []
        assert "SENTINELx" not in client.get("/servers").get_data(as_text=True)
        for kept in more:
            assert "SENTINELx" not in repr(kept)

    @pytest.mark.parametrize("mode", ["helper", "helper_apply", "script"])
    @pytest.mark.parametrize("said", [AS_KEA_SAYS_IT, ON_AN_ERROR_LINE], ids=["fallback line", "ERROR line"])
    def test_an_option_set_over_ssh(self, logged_in_client, monkeypatch, mock_kea, caplog, mode, said):
        from jen import extensions
        from jen.services import kea, kea_host
        from tests._kea_host_fakes import FakeHelper

        caplog.set_level(logging.DEBUG)
        monkeypatch.setattr(
            extensions, "KEA_SERVERS", [{"id": 1, "name": "Kea A", "ssh_host": "192.0.2.5", "ssh_user": "kea"}]
        )
        monkeypatch.setattr(extensions, "SUBNET_MAP", {10: {"name": "LAN", "cidr": "10.0.10.0/24"}})
        monkeypatch.setattr(kea, "kea_command", lambda *a, **k: {"result": 0, "arguments": copy.deepcopy(DOCUMENT)})
        fake = FakeHelper()
        fake.configs[(1, "dhcp4")] = copy.deepcopy(DOCUMENT)
        no = {"ok": False, "error": "testerror", "detail": said}
        fake.responses.update({"service": {"ok": True, "state": "active"}, "apply-config": no})
        fake.responses["test-config"] = no if mode == "helper" else {"ok": True}

        def call(server, op, *a, **k):
            if mode == "script" and op != "read-config":
                raise kea_host.HelperMissing("no helper on this host")
            return fake.helper_call(server, op, *a, **k)

        monkeypatch.setattr(kea_host, "helper_call", call)
        monkeypatch.setattr(
            kea_host, "_known_build", lambda server_id: 28
        )  # (an older one is refused before Kea: CFG-027)
        monkeypatch.setattr(kea_host, "_legacy_python3", lambda *a, **k: ("testerror:" + said, "", 1))
        page = logged_in_client.post(
            "/subnets/options/set",
            data={"level": "global", "key": "", "code": "41", "data": "10.0.0.1"},
            follow_redirects=True,
        ).get_data(as_text=True)
        self._judge(logged_in_client, page, caplog)

    @pytest.mark.parametrize("command", ["test_fails", "set_fails", "set_fails_always"])
    def test_an_option_set_over_the_api(self, logged_in_client, live_api, caplog, command):
        caplog.set_level(logging.DEBUG)
        # (with a letter Kea has a byte for: one it has none for Jen does not send, CFG-027)
        socket = json.loads(json.dumps(DOCUMENT["Dhcp4"]["control-sockets"]).replace("\\u20ac", "\\u00e9"))
        assert "\u00e9" in repr(socket)
        live_api.daemon.running["control-sockets"] = socket
        live_api.daemon.file = copy.deepcopy(live_api.daemon.running)
        setattr(
            live_api.daemon,
            command if command != "set_fails_always" else "set_fails",
            ON_AN_ERROR_LINE.replace("\u20ac", "\u00e9"),
        )
        live_api.daemon.set_fails_always = command == "set_fails_always"
        page = logged_in_client.post(
            "/subnets/options/set",
            data={"family": "v6", "level": "global", "key": "", "code": "23", "data": "2001:4860:4860::8888"},
            follow_redirects=True,
        ).get_data(as_text=True)
        assert ("config-set" in live_api.daemon.commands) is (command != "test_fails")
        said = [
            {k: v for k, v in (r if isinstance(r, dict) else vars(r)).items() if k not in ("config", "config_json")}
            for r in getattr(live_api.store, "rows", [])
        ]
        # where the undo is refused too, the page says that and quotes nothing of Kea's
        self._judge(logged_in_client, page, caplog, said, quoted=command != "set_fails_always")
