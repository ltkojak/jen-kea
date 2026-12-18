"""
tests/_reservation_senders.py
─────────────────────────────
(Q278, BZ8) Who sends a Kea host-commands command, read from the SYNTAX of every module under `jen/` and `plugins/`, so that the spelling of a call
(`service="dhcp6"` as a keyword, a command named by keyword, a command in a variable) decides nothing. Two whole-tree tests hold the one-sender
rule with it: `tests/test_q277_host6.py::TestOnlyTheseModulesSendAReservationCommandToDhcp6` and
`tests/test_q270_r.py::TestEveryHostCommandNamesItsStore::test_the_commands_are_sent_by_no_one_else_in_the_tree`.

A module that sends one on purpose is named in `ALLOWED` with the commands it may send and WHY. Pure: no database, no Kea, no Flask.
"""

import ast
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent

#: Every host-commands command Jen knows of, `reservation-get-page` and `reservation-get-all` included.
COMMANDS = frozenset(
    {
        "reservation-add",
        "reservation-del",
        "reservation-get",
        "reservation-update",
        "reservation-get-page",
        "reservation-get-all",
    }
)

#: The functions that put a command on the wire.
SENDERS = frozenset({"kea_command", "kea6_command", "kea_command_all"})

#: `{module: (commands it may name, why)}`. A module NOT here names none of the commands, as a string, anywhere.
ALLOWED = {
    "jen/services/kea_store/host_writes.py": (
        {"reservation-add", "reservation-del", "reservation-get", "reservation-update"},
        "the IPv4 writes: the only module that adds, changes, deletes or reads ONE kea-dhcp4 reservation (`operation-target: database`)",
    ),
    "jen/services/kea_store/host6_writes.py": (
        {"reservation-add", "reservation-del", "reservation-get", "reservation-update"},
        "the IPv6 writes: the only module that adds, changes, deletes or reads ONE kea-dhcp6 reservation (KEASTORE-030)",
    ),
    "jen/services/kea_store/host_set.py": (
        {"reservation-get-page"},
        "the IPv4 read of a hosts database: `reservation-get-page` is sent there, with the one limit, and from nowhere else",
    ),
    "jen/services/kea_store/host6.py": (
        {"reservation-get-page"},
        "the IPv6 read of a hosts database kea-dhcp6 reaches itself: `reservation-get-page` is sent there, with the one limit",
    ),
}


def _name_of(node):
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return None


def _argument(call, position, keyword):
    """The node of the argument a call passes at `position` or by `keyword`, or None."""
    if len(call.args) > position and not any(isinstance(a, ast.Starred) for a in call.args[: position + 1]):
        return call.args[position]
    for item in call.keywords:
        if item.arg == keyword:
            return item.value
    return None


def _text(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def sources():
    """`[(posix path under the root, parsed module)]` of every module under `jen/` and `plugins/`."""
    out = []
    for base in ("jen", "plugins"):
        for path in sorted((ROOT / base).rglob("*.py")):
            out.append((path.relative_to(ROOT).as_posix(), ast.parse(path.read_text(encoding="utf-8"))))
    return out


def named_commands(tree):
    """`[(line, command)]` of every string in the module that IS one of the commands (a docstring that mentions one is not that string)."""
    return [(node.lineno, node.value) for node in ast.walk(tree) if _text(node) in COMMANDS]


def sends_to_dhcp6(tree):
    """`[(line, how)]` of every call that puts a `reservation-` command on the wire for dhcp6 or for a service the call does not name as a
    literal. `kea6_command` is dhcp6 by its name; `kea_command` and `kea_command_all` name the service as the second argument or as `service=`,
    and name dhcp4 when they name none."""
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or _name_of(node.func) not in SENDERS:
            continue
        command = _argument(node, 0, "command")
        spelled = _text(command)
        if spelled is None or not spelled.startswith("reservation-"):
            continue  # a command held in a variable is named, as a string, where it is made: `named_commands` holds that
        if _name_of(node.func) == "kea6_command":
            out.append((node.lineno, "kea6_command"))
            continue
        service = _argument(node, 1, "service")
        if service is None or _text(service) not in (None, "dhcp6"):
            continue  # dhcp4 (the default or named): the IPv4 guard's
        keyword = any(item.arg == "service" for item in node.keywords)
        out.append((node.lineno, "service as a keyword" if keyword else _name_of(node.func)))
    return out


def second_senders():
    """`[(path, line, what)]` the whole tree has that no `ALLOWED` entry covers: a command string named in a module that may not name it, and a
    `reservation-` command sent to dhcp6 (or to a service not named as a literal) by a module that does not send it to dhcp6 on purpose."""
    out = []
    for path, tree in sources():
        allowed = ALLOWED.get(path, (frozenset(), ""))[0]
        for line, command in named_commands(tree):
            if command not in allowed:
                out.append((path, line, command))
        if path not in ("jen/services/kea_store/host6.py", "jen/services/kea_store/host6_writes.py"):
            out.extend((path, line, how) for line, how in sends_to_dhcp6(tree))
    return out
