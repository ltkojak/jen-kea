"""
tests/test_q283_options_database.py
────────────────────────────────────
(Q283, E6) What Jen sends to Kea's hosts DATABASE is never the configuration file's escaped text.

Kea reads the `data` of a reservation in its configuration FILE with its escape (`\\,` is a comma, `\\\\` one backslash) and the `data` of a reservation in
a hosts DATABASE with none: split on every comma, every backslash kept (`pass/q283/e6/FACTS.md`, the option's bytes in the OFFER and the ACK of real
kea-dhcp4 3.0.5, 3.2.1 and 3.3.4). `dhcp_options.database_form` is the one function that turns the file form into the database form, and the importers'
database call is its one caller. Pure: `py -m pytest --noconftest tests/test_q283_options_database.py`.
"""

import ast
from pathlib import Path

from jen.services import dhcp_options as O

ROOT = Path(__file__).resolve().parent.parent
_TREE = [p for base in ("jen", "plugins") for p in sorted((ROOT / base).rglob("*.py"))]

BS = chr(92)
BOOT = f"boot{BS}x64{BS}wdsnbp.com"  # the WDS boot file of the row
BOTH = f"a{BS}b,c"


def _entry(code, text, opt_type="string"):
    return {
        "name": O.V4_OPTIONS[code]["name"],
        "code": code,
        "space": "dhcp4",
        "csv-format": True,
        "data": O.normalize(opt_type, text),
    }


class TestTheDatabaseFormOfATextOption:
    def test_a_backslash_a_comma_and_both_go_as_the_hex_of_the_intended_bytes(self):
        # the three values of the wire cells `bs-hex`, `comma-hex` and `both-hex`: the only form that sent the intended bytes from a database
        for text, hexed in (
            (BOOT, "626f6f745c7836345c7764736e62702e636f6d"),
            ("a,b", "612c62"),
            (BOTH, "615c622c63"),
        ):
            (out,) = O.database_form([_entry(67, text)])
            assert out == {
                "name": "boot-file-name",
                "code": 67,
                "space": "dhcp4",
                "csv-format": False,
                "data": hexed,
            }, text
            assert bytes.fromhex(out["data"]) == text.encode("utf-8")

    def test_a_text_with_neither_goes_as_the_plain_text(self):
        (out,) = O.database_form([_entry(67, "pxelinux.0")])
        assert out == {"name": "boot-file-name", "code": 67, "space": "dhcp4", "csv-format": True, "data": "pxelinux.0"}

    def test_no_text_entry_of_the_result_holds_a_backslash_or_a_comma(self):
        # the property, over every short string of the characters that matter: what goes to the database as TEXT is text Kea's database read sends whole
        alphabet = ["a", BS, ",", '"', " "]
        values = [""]
        for _ in range(4):
            values = values + [v + ch for v in values for ch in alphabet if len(v) < 4]
        for text in sorted(set(values)):
            if text != text.strip():
                continue  # `normalize` strips a value
            (out,) = O.database_form([_entry(66, text)])
            if out["csv-format"] is False:
                assert bytes.fromhex(out["data"]).decode("utf-8") == text
            else:
                assert out["data"] == text and BS not in text and "," not in text

    def test_non_ascii_text_is_the_hex_of_its_utf8_bytes(self):
        (out,) = O.database_form([_entry(66, "caf\u00e9,1")])
        assert out["csv-format"] is False and out["data"] == "636166c3a92c31"

    def test_what_is_not_a_catalog_text_option_is_untouched(self):
        dns = _entry(6, "10.0.0.1, 10.0.0.2", "ip-list")
        fqdn = _entry(119, "a.example, b.example", "fqdn-list")
        custom = {"name": "custom-224", "code": 224, "space": "dhcp4", "csv-format": False, "data": "0a5c2c"}
        other_space = {"code": 67, "space": "vendor-encapsulated-options-space", "csv-format": True, "data": "a\\,b"}
        given = [dns, fqdn, custom, other_space]
        out = O.database_form(given)
        assert out == given and all(a is b for a, b in zip(out, given, strict=True))

    def test_the_entries_given_are_not_changed(self):
        # the importer's rows are kept for a deferred retry and for the FILE path: they stay in the file form
        given = [_entry(67, BOOT), _entry(66, "a,b")]
        before = [dict(o) for o in given]
        O.database_form(given)
        assert given == before and given[0]["data"] == f"boot{BS}{BS}x64{BS}{BS}wdsnbp.com"

    def test_none_and_an_empty_list(self):
        assert O.database_form(None) == [] and O.database_form([]) == []

    def test_the_ipv6_family_reads_its_own_catalog(self):
        code = next(c for c, e in O.V6_OPTIONS.items() if e["type"] == "string")
        entry = {"code": code, "space": "dhcp6", "csv-format": True, "data": O.normalize("string", "a,b", "v6")}
        (out,) = O.database_form([entry], "v6")
        assert out["csv-format"] is False and out["data"] == "612c62"
        # and an IPv6 entry is no IPv4 text option
        assert O.database_form([entry]) == [entry]


class TestTheImportersRowsInTheDatabaseForm:
    """Jen's own importer output, through the function: the entries the wire run of `pass/q283/b1/` sends."""

    def _rows(self, value):
        from jen.services import win_dhcp_import as w

        entries, _timers, warnings = w._options_to_kea({67: value, 6: "10.0.0.1"}, "reservation 10.0.1.5")
        assert not warnings
        return entries

    def test_the_windows_importers_reservation_options(self):
        for value in (BOOT, "a,b", BOTH):
            entries = self._rows(value)
            by = {o["code"]: o for o in O.database_form(entries)}
            assert by[67]["csv-format"] is False and bytes.fromhex(by[67]["data"]) == value.encode()
            assert by[6] == next(o for o in entries if o["code"] == 6)
            # the FILE path keeps the escaped text
            assert next(o for o in entries if o["code"] == 67)["data"] == O.text_to_kea(value)


class TestATextHeldAsBytesIsReadAsTheText:
    def test_hex_text_reads_what_database_form_wrote_and_what_kea_answers(self):
        for text in (BOOT, "a,b", BOTH):
            (out,) = O.database_form([_entry(67, text)])
            assert O.hex_text(out) == text
            # `reservation-get` answers the hex in upper case (FACTS.md, `bs-hex`)
            assert O.hex_text({"code": 67, "csv-format": False, "data": out["data"].upper()}) == text

    def test_hex_text_is_none_for_everything_else(self):
        assert O.hex_text({"code": 67, "csv-format": True, "data": "612c62"}) is None  # a text, not bytes
        assert O.hex_text({"code": 67, "data": "612c62"}) is None
        assert O.hex_text({"code": 224, "csv-format": False, "data": "612c62"}) is None  # no catalog text option
        assert O.hex_text({"code": 6, "csv-format": False, "data": "0a000001"}) is None
        assert O.hex_text({"code": 67, "csv-format": False, "data": "ff"}) is None  # bytes that are not UTF-8 text
        assert O.hex_text({"code": 67, "csv-format": False, "data": "zz"}) is None
        assert O.hex_text(None) is None

    def test_explain_shows_a_reservations_text_held_as_bytes(self):
        from jen.services import dhcp_explain as ex

        rows = ex._merge_options(
            [
                ("global", [{"code": 67, "csv-format": True, "data": "old"}]),
                ("reservation", [{"code": 67, "data": "626F6F745C7836345C7764736E62702E636F6D", "csv-format": False}]),
                ("reservation", [{"code": 224, "data": "0A0B", "csv-format": False}]),
            ]
        )
        by = {r["code"]: r["data"] for r in rows}
        assert by[67] == BOOT and by[224] == "0A0B"

    def test_the_host_row_reader_marks_bytes_as_bytes(self):
        # `client_subject.load_reservations4` hands `_merge_options` a `formatted_value` as text and a `value` as `csv-format` false
        src = (ROOT / "jen/services/client_subject.py").read_text(encoding="utf-8")
        fn = next(
            n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.FunctionDef) and n.name == "load_reservations4"
        )
        text = ast.get_source_segment(src, fn)
        assert '"csv-format": False' in text and 'o["value_hex"]' in text

    def test_the_host_set_reads_a_file_reservations_hex_as_bytes(self):
        from jen.services.kea_store import host_set

        (o,) = host_set._options_of({"option-data": [{"code": 67, "csv-format": False, "data": "612c62"}]})
        assert o == {"code": 67, "formatted_value": None, "value_hex": "612C62"}


# ── the whole tree: who sends a reservation to a hosts database ─────────────────────────────────────────────────

# Every call of a database writer of a reservation in `jen/` and `plugins/`, and the form of the `option-data` it sends. A new caller fails
# `test_every_caller_of_a_database_writer_is_reviewed` until it is here with its reason; one that sends option-data built for the FILE (an importer, the Options
# page's `normalize`) goes through `dhcp_options.database_form` and is listed in FILE_FORM_CALLERS.
DATABASE_WRITERS = ("kea_add", "kea_update", "kea_add6", "kea_update6")
CALLERS = {
    (
        "jen/routes/subnets.py",
        "_finish_windows_import",
        "kea_add",
    ): "FILE FORM (both importers): through `database_form`",
    (
        "jen/routes/reservations.py",
        "add_reservation_post",
        "kea_add",
    ): "one domain-name-servers option: a list of addresses",
    (
        "jen/routes/reservations.py",
        "_edit_in_database",
        "kea_update",
    ): "`_carried`: the options as `reservation-get` gave them, re-sent as read",
    (
        "jen/routes/reservations.py",
        "_edit_in_database",
        "kea_add",
    ): "the original as `reservation-get` gave it, put back",
    ("jen/routes/reservations.py", "import_reservations", "kea_add"): "a CSV row: no option",
    (
        "jen/routes/api.py",
        "api_v1_reservation_create",
        "kea_add",
    ): "one domain-name-servers option: a list of addresses",
    (
        "jen/services/dbexport.py",
        "_restore_kea_api_rows",
        "kea_add",
    ): "a `kea-api` export: Kea's own objects of `reservation-get-page`, and the original put back",
    (
        "jen/routes/reservations.py",
        "_edit6_in_database",
        "kea_update6",
    ): "the original of `reservation-get` with its addresses and hostname edited; options as read",
    (
        "jen/routes/reservations.py",
        "_edit6_in_database",
        "kea_add6",
    ): "the original as `reservation-get` gave it, put back",
    ("jen/routes/reservations.py", "import_reservations6", "kea_add6"): "`reservation6`: no option",
    ("jen/services/reservations6_ops.py", "add6", "kea_add6"): "`reservation6`: no option",
    (
        "jen/routes/subnets.py",
        "_finish_import6",
        "kea_add6",
    ): "(Q285) the IPv6 importers' row with its `option-data` taken off: no option reaches the database (the report says how many were left out)",
}
FILE_FORM_CALLERS = {("jen/routes/subnets.py", "_finish_windows_import", "kea_add")}


def _calls():
    """(file, innermost def, writer, the Call node) for every call of a database writer in the tree."""
    out = []
    for p in _TREE:
        rel = p.relative_to(ROOT).as_posix()
        tree = ast.parse(p.read_text(encoding="utf-8"))

        def visit(node, fn, rel=rel):
            for child in ast.iter_child_nodes(node):
                f = child.name if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else fn
                if isinstance(child, ast.Call):
                    func = child.func
                    name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
                    if name in DATABASE_WRITERS:
                        out.append((rel, f, name, child))
                visit(child, f)

        visit(tree, None)
    return out


def _function(rel, name):
    tree = ast.parse((ROOT / rel).read_text(encoding="utf-8"))
    return next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == name)


def _simple_statements(fn):
    """Every statement of `fn` that holds no statement of its own (an assignment, an expression, a return), wherever it is nested."""
    return [
        n
        for n in ast.walk(fn)
        if isinstance(n, ast.stmt) and not any(isinstance(c, ast.stmt) for c in ast.walk(n) if c is not n)
    ]


def _root(node):
    while isinstance(node, (ast.Subscript, ast.Attribute)):
        node = node.value
    return node.id if isinstance(node, ast.Name) else None


def _text(src, node):
    """The node's own source without white space and without a comma before a closing bracket: a re-wrapped line reads the same, a changed one does not."""
    flat = "".join(ast.get_source_segment(src, node).split())
    for close in ")]}":
        flat = flat.replace("," + close, close)
    return flat


def _writer_calls(fn):
    return [
        n
        for n in ast.walk(fn)
        if isinstance(n, ast.Call) and getattr(n.func, "attr", getattr(n.func, "id", None)) in DATABASE_WRITERS
    ]


def _sent(root=ROOT):
    """{(file, def): {"calls": [...], "made": [...]}}: each call of a database writer in the def, and every simple statement of the def that makes what is
    sent: one that assigns to a name the call's argument reads (or to an item of one), one that calls a method of such a name, and one that holds the
    text "option-data". A name a `for` takes out of a list counts with that list, so `accepted.append(...)` is read where `for ... res in accepted` feeds
    the call. (Q284, GE 7) The census above keys on (file, def, writer): a listed def that began to send something else, or called its writer a second
    time, stayed green. This is what each listed def sends, as reviewed."""
    out = {}
    for rel, fn_name in sorted({(rel, fn) for rel, fn, _writer in CALLERS}):
        src = (root / rel).read_text(encoding="utf-8")
        fn = next(n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.FunctionDef) and n.name == fn_name)
        calls = _writer_calls(fn)
        names = {
            n.id
            for c in calls
            for a in list(c.args) + [k.value for k in c.keywords]
            for n in ast.walk(a)
            if isinstance(n, ast.Name)
        }
        for loop in [n for n in ast.walk(fn) if isinstance(n, (ast.For, ast.comprehension))]:
            if any(isinstance(n, ast.Name) and n.id in names for n in ast.walk(loop.target)) and _root(loop.iter):
                names.add(_root(loop.iter))
        made = set()
        for st in _simple_statements(fn):
            targets = (
                st.targets
                if isinstance(st, ast.Assign)
                else [st.target]
                if isinstance(st, (ast.AugAssign, ast.AnnAssign))
                else []
            )
            flat = [e for t in targets for e in (t.elts if isinstance(t, (ast.Tuple, ast.List)) else [t])]
            method = (
                isinstance(st, ast.Expr) and isinstance(st.value, ast.Call) and isinstance(st.value.func, ast.Attribute)
            )
            if (
                any(_root(t) in names for t in flat)
                or (method and _root(st.value.func.value) in names)
                or any(isinstance(n, ast.Constant) and n.value == "option-data" for n in ast.walk(st))
            ):
                made.add(_text(src, st))
        out[(rel, fn_name)] = {"calls": sorted(_text(src, c) for c in calls), "made": sorted(made)}
    return out


def _option_dicts(root=ROOT):
    """(file, def, the dict as source) for every dict written out with a "data" key in a listed def that is not a FILE FORM caller, and in each def of
    the same file that one of its `made` statements calls by a bare name (`_with_options`, `_import_reservation`): the options Jen itself writes there."""
    out = []
    file_form = {(rel, fn) for rel, fn, _writer in FILE_FORM_CALLERS}
    for rel, fn_name in sorted({(rel, fn) for rel, fn, _writer in CALLERS} - file_form):
        src = (root / rel).read_text(encoding="utf-8")
        tree = ast.parse(src)
        defs = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
        fn = defs[fn_name]
        called = {
            n.func.id
            for n in ast.walk(fn)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in defs
        }
        for name in [fn_name, *sorted(called)]:
            for n in ast.walk(defs[name]):
                if isinstance(n, ast.Dict) and any(isinstance(k, ast.Constant) and k.value == "data" for k in n.keys):
                    out.append((rel, name, n))
    return out


# What each listed caller sends, read by `_sent` and reviewed against the reason in CALLERS. A change to any line here is a change to what reaches a hosts
# database: read it against E6 (a text option goes through `database_form`, or Kea sends the client other bytes) before the line is brought up to date.
REVIEWED_SENT = {
    ("jen/routes/api.py", "api_v1_reservation_create"): {
        "calls": ["__writes.kea_add(res)"],
        "made": [
            'res={"subnet-id":subnet_id,"hw-address":mac,"ip-address":ip,"hostname":hostname}',
            'res["option-data"]=[{"name":"domain-name-servers","data":dns}]',
        ],
    },
    ("jen/routes/reservations.py", "_edit6_in_database"): {
        "calls": ["__writes6.kea_add6(original)", "__writes6.kea_update6(new)"],
        "made": [
            'new={"subnet-id":subnet_id,**__writes6.edited6(original,hostname,addresses,prefixes)}',
            'original={**{k:vfork,vinarguments.items()ifk!="host-id"},"subnet-id":subnet_id}',
        ],
    },
    ("jen/routes/reservations.py", "_edit_in_database"): {
        "calls": ["__writes.kea_add(original)", "__writes.kea_update(res)"],
        "made": [
            'options=[oforoinread.get("option-data")or[]ifisinstance(o,dict)]',
            'original=({k:vfork,vinread.items()ifk!="host-id"}|{"subnet-id":host["subnet_id"]}ifstateelse_with_options({"subnet-id":host["subnet_id"],id_type:identifier,"ip-address":ip,"hostname":host["hostname"]or"",**carried},original_dns_value))',
            'res={"subnet-id":host["subnet_id"],id_type:identifier,"ip-address":ip,"hostname":hostname,**carried}',
            # (Q291, E16, A5-4) Kea's own answer to `reservation-get`, sent back; `with_dns` writes DNS servers, a list of addresses (E6: no comma in one)
            'res["option-data"]=options',
        ],
    },
    ("jen/routes/reservations.py", "add_reservation_post"): {
        "calls": ["__writes.kea_add(res)"],
        "made": [
            'res={"subnet-id":subnet_id,"hw-address":mac,"ip-address":ip,"hostname":hostname}',
            'res["option-data"]=[{"name":"domain-name-servers","data":dns_override}]',
        ],
    },
    ("jen/routes/reservations.py", "import_reservations"): {
        "calls": ["__writes.kea_add(res)"],
        "made": [
            "accepted.append((line,subnet_id,_import_reservation(subnet_id,id_name,identifier,ip,hostname)))",
            "accepted=[]",
        ],
    },
    ("jen/routes/reservations.py", "import_reservations6"): {
        "calls": [
            '__writes6.kea_add6({"subnet-id":sid,**__writes6.reservation6(name,hexed,hostname,addresses,prefixes)})'
        ],
        "made": [
            "added.append(item)",
            "added=[]",
            "added=list(items)",
            "items,errors=_import6_rows(reader,found)",
            "line,sid,name,hexed,hostname,addresses,prefixes,_notes=item",
        ],
    },
    ("jen/routes/subnets.py", "_finish_windows_import"): {
        "calls": ["__writes.kea_add(sent)"],
        "made": [
            'sent=(dict(res,**{"option-data":__opts.database_form(res["option-data"])})ifres.get("option-data")elseres)'
        ],
    },
    ("jen/routes/subnets.py", "_finish_import6"): {
        "calls": ["__writes6.kea_add6(sent)"],
        "made": [
            'dropped=sum(1forresinreservation_rowsifres.get("option-data"))',
            'sent={k:vfork,vinres.items()ifk!="option-data"}',
        ],
    },
    ("jen/services/dbexport.py", "_restore_kea_api_rows"): {
        "calls": ["host_writes.kea_add(add)", 'host_writes.kea_add(dict(original,**{"subnet-id":subnet}))'],
        "made": [
            "add={k:vfork,vinraw.items()ifknotin_KEA_API_NOT_ADDABLE}",
            'original={k:vfork,vinfound["arguments"].items()ifknotin_KEA_API_NOT_ADDABLE}ifexistselseNone',
            'subnet=raw.get("subnet-id")ifisinstance(raw,dict)elseNone',
        ],
    },
    ("jen/services/reservations6_ops.py", "add6"): {
        "calls": ['__writes6.kea_add6({"subnet-id":subnet_id,**new})'],
        "made": [
            "new=__writes6.reservation6(id_type,identifier_hex,hostname,addresses,prefixes)",
            "subnet_id=int(subnet_raw)",
        ],
    },
}


class TestEveryWriterOfAReservationToAHostsDatabase:
    def test_the_tree_is_the_whole_tree(self):
        assert len(_TREE) > 150 and any(p.as_posix().endswith("plugins/dns-sync/plugin.py") for p in _TREE)

    def test_every_caller_of_a_database_writer_is_reviewed(self):
        found = {(rel, fn, name) for rel, fn, name, _node in _calls()}
        assert found == set(CALLERS), (
            "a caller of a hosts-database writer is new or gone: say which form of option-data it sends "
            f"(new {sorted(found - set(CALLERS))}, gone {sorted(set(CALLERS) - found)})"
        )

    def test_the_commands_are_sent_by_the_two_writer_modules_alone(self):
        # nothing sends `reservation-add` or `reservation-update` beside `host_writes` and `host6_writes`, so the list above is every sender
        senders = set()
        for p in _TREE:
            rel = p.relative_to(ROOT).as_posix()
            for node in ast.walk(ast.parse(p.read_text(encoding="utf-8"))):
                if isinstance(node, ast.Call) and any(
                    isinstance(a, ast.Constant) and a.value in ("reservation-add", "reservation-update")
                    for a in list(node.args) + [k.value for k in node.keywords]
                ):
                    senders.add(rel)
        assert senders == {"jen/services/kea_store/host_writes.py", "jen/services/kea_store/host6_writes.py"}

    def test_a_caller_that_sends_the_file_form_sends_it_through_database_form(self):
        for rel, fn, writer in FILE_FORM_CALLERS:
            body = _function(rel, fn)
            (call,) = [n for n in ast.walk(body) if isinstance(n, ast.Call) and getattr(n.func, "attr", None) == writer]
            (arg,) = call.args
            assert isinstance(arg, ast.Name), "the reservation sent is the one name the function made"
            made = [
                n.value
                for n in ast.walk(body)
                if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == arg.id for t in n.targets)
            ]
            assert len(made) == 1
            assert any(
                isinstance(n, ast.Call) and getattr(n.func, "attr", None) == "database_form" for n in ast.walk(made[0])
            ), f"{rel}: {fn} sends a reservation to the database without `database_form`"

    def test_database_form_is_called_by_that_caller_alone(self):
        callers = set()
        for p in _TREE:
            rel = p.relative_to(ROOT).as_posix()
            tree = ast.parse(p.read_text(encoding="utf-8"))
            for fn in [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]:
                for n in ast.walk(fn):
                    if isinstance(n, ast.Call) and (
                        getattr(n.func, "attr", None) == "database_form"
                        or getattr(n.func, "id", None) == "database_form"
                    ):
                        callers.add((rel, fn.name))
        assert callers == {(rel, fn) for rel, fn, _writer in FILE_FORM_CALLERS}

    def test_the_writers_themselves_send_the_reservation_as_given(self):
        # `kea_add` is also called with what Kea gave back (raw): an unescape inside it would change a value read from the database
        for rel in ("jen/services/kea_store/host_writes.py", "jen/services/kea_store/host6_writes.py"):
            src = (ROOT / rel).read_text(encoding="utf-8")
            assert "database_form" not in src and "text_from_kea" not in src and "text_to_kea" not in src

    def test_the_only_callers_of_the_option_builder_that_reach_a_database_are_the_importers_reservations(self):
        # `_options_to_kea` is the one builder of text options outside the Options page; its reservation level is the one that can reach a database
        calls = []
        for p in _TREE:
            rel = p.relative_to(ROOT).as_posix()
            for n in ast.walk(ast.parse(p.read_text(encoding="utf-8"))):
                if (
                    isinstance(n, ast.Call)
                    and getattr(n.func, "id", getattr(n.func, "attr", None)) == "_options_to_kea"
                ):
                    calls.append(rel)
        assert calls == ["jen/services/win_dhcp_import.py"] * 4

    def test_jen_builds_no_option_for_an_ipv6_reservation(self):
        # `dhcp6_options` of a hosts database is the same reader in Kea and was not measured: Jen writes no option of its own to an IPv6 reservation
        from jen.services.kea_store import host6_writes

        new = host6_writes.reservation6("duid", "0001", "h", ["2001:db8::5"], [])
        assert "option-data" not in new
        fn = _function("jen/services/kea_store/host6_writes.py", "reservation6")
        assert not any(isinstance(n, ast.Constant) and n.value == "option-data" for n in ast.walk(fn))

    def test_each_caller_calls_its_writer_as_often_as_was_reviewed(self):
        # (Q284, GE 7) a second call inside a listed def is the same (file, def, writer): the census above cannot see it
        counted = {}
        for rel, fn, name, _node in _calls():
            counted[(rel, fn, name)] = counted.get((rel, fn, name), 0) + 1
        reviewed = {}
        for (rel, fn), what in REVIEWED_SENT.items():
            for call in what["calls"]:
                writer = next(w for w in sorted(DATABASE_WRITERS, key=len, reverse=True) if f".{w}(" in call)
                reviewed[(rel, fn, writer)] = reviewed.get((rel, fn, writer), 0) + 1
        assert counted == reviewed, "a database writer is called more or less often inside a reviewed caller"

    def test_what_each_caller_sends_is_made_as_it_was_reviewed(self):
        # (Q284, GE 7) the argument of every call and every statement that makes it, as source: a listed caller that starts to send something else is red
        # until the new line has been read against E6 and REVIEWED_SENT says so
        found = _sent()
        assert set(found) == set(REVIEWED_SENT)
        for key in sorted(found):
            assert found[key] == REVIEWED_SENT[key], (
                f"{key[0]}: {key[1]} makes or sends its reservation another way than was reviewed"
            )

    def test_the_one_option_a_caller_writes_itself_is_the_list_of_name_servers(self):
        # (Q284, GE 7) outside the FILE FORM caller, the only option-data entry written out in a caller or in a def of its file that it calls is
        # `domain-name-servers`: addresses, which have neither a comma inside a value nor a backslash. A text option written there would be E6 again
        dicts = _option_dicts()
        assert len(dicts) >= 2, "the two routes that write a DNS override are read"
        for rel, fn, node in dicts:
            pairs = {k.value: v for k, v in zip(node.keys, node.values, strict=True) if isinstance(k, ast.Constant)}
            name = pairs.get("name")
            assert isinstance(name, ast.Constant) and name.value == "domain-name-servers", (
                f"{rel}: {fn} writes an option of its own that is not domain-name-servers: a text option goes through `database_form`"
            )


class TestAReservationReadBackIsSentAgainAsRead:
    def test_an_edit_carries_a_text_held_as_bytes_as_kea_gave_it(self):
        # `_carried` of a `reservation-get` reply: the hex entry goes back byte for byte (upper case, `csv-format` false), so Kea stores the same bytes
        src = (ROOT / "jen/routes/reservations.py").read_text(encoding="utf-8")
        fn = next(n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.FunctionDef) and n.name == "_carried")
        ns = {"_KEPT_RESERVATION_KEYS": ("client-classes",)}
        exec(  # the function's own source, in a namespace without Flask
            "def _is_dns_option(o):\n    return o.get('code') == 6\n" + ast.get_source_segment(src, fn), ns
        )
        held = {"code": 67, "name": "boot-file-name", "space": "dhcp4", "csv-format": False, "data": "612C62"}
        got = ns["_carried"]({"option-data": [{"code": 6, "data": "10.0.0.1"}, held], "hostname": "h"})
        assert got == {"option-data": [held]}
