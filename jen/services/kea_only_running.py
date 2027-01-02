"""(Q291, E26; INV-016) What the running Kea has and its FILE does not say: what ends when Kea is made to read that file.

It is asked before a write that makes Kea read its file on a Live API server, AFTER the questions every such write is asked (the daemon's digest, the file's times), and it only ever adds a
refusal: it says "these are only in the running Kea", never "the file may be read". What the file says and Kea does not run is the older questions' business, not this one's.

THE DEFAULT IS "DIFFERS". Kea's `config-get` answers more than a file says (defaults, the value of the scope above, a second name of an option) and some of it in another spelling. Each such
thing is let through by a ROW that was recorded from a real Kea of that version at that place, and by nothing else:

- `jen/data/kea_defaults*` (recorded by the compatibility run): the defaults Kea writes out, by place.
- `jen/data/kea_reading*`, recorded from healthy pairs of a file and the `config-get` of the Kea that had just read it (`tests/vectors/q291_only_running.json.xz` holds the witnesses, and
  `tests/test_q291_only_running.py` replays them):
    `written`   {place: [values]}: what Kea writes at a place where the file says nothing, and the defaults file has no row for;
    `objects`   [places]: an object Kea writes whole where the file has none (each key in it is then asked by itself);
    `inherited` [places]: what Kea writes there is the value of the nearest scope above that the FILE gives one; where none does, `written` or the defaults file decides;
    `lifetimes` [places]: `valid-lifetime`, its `min-` and its `max-` (and the same of `preferred-lifetime`): `_lifetime` says what each is where the file does not;
    `paired`    {place: key}: written out from the other key of the same entry (an option's `name` from its `code`);
    `spelled`   {place: form}: Kea answers the value in a spelling of its own. A form is a function below, and it is used at the places that have a row only.

A Kea whose minor version nobody has recorded is read by the rows of the nearest lower one, as `kea_api_config.load_vector` does; a Kea that does not say its version has no rows, and then everything
its file does not say is named.

What is named is a PLACE: the key, and the subnet, pool, class or option it stands at. Never a value: a password, an option's text or a hook's parameter cannot come out of here."""

from __future__ import annotations

import functools
import ipaddress
import json
import pathlib
import re

from jen.services import kea_config_edit as _edit
from jen.services import kea_names as _names

DATA = pathlib.Path(__file__).resolve().parent.parent / "data"
_MINOR = re.compile(r"(\d+)\.(\d+)")
#: an object Kea keeps as it was written: it is compared as a whole, and named as a whole
_VERBATIM = ("user-context", "parameters")
_ABSENT = object()


# ── the forms ─────────────────────────────────────────────────────────────────────────────────────────────────────────


def _address(text: str):
    return ipaddress.ip_interface(text.replace(" ", ""))


def _hex_bytes(text: str) -> bytes:
    """The bytes of an option written with `csv-format: false`: `C000`, `0xc000`, `c0:00`, `c0 00`, or `'text'`; an odd digit more is a leading zero."""
    text = text.strip()
    if len(text) > 1 and text[0] == text[-1] == "'":
        return text[1:-1].encode("utf-8")
    if re.search(r"[: ]", text):
        return bytes(int(part, 16) for part in re.split(r"[: ]+", text))
    text = text[2:] if text.startswith("0x") else text
    return bytes.fromhex(text.zfill(len(text) + len(text) % 2))


def _pool(text: str):
    found = _edit.pool_range(text)
    if found is None:
        raise ValueError("not a pool")
    return found


def _identifier(text: str) -> bytes:
    found = _edit.identifier_bytes(text)
    if found is None:
        raise ValueError("not an identifier")
    return found


def _log_file(text: str) -> str:
    """Kea's packages put a log file with no directory under this one."""
    return text if "/" in text or text in ("stdout", "stderr", "syslog") else f"/var/log/kea/{text}"


#: `mac-sources` of kea-dhcp6: the second names Kea takes for a source, and the one it answers
_SOURCES = {"rfc6939": "client-link-addr-option", "rfc4649": "remote-id", "rfc4580": "subscriber-id"}


def _mac_source(text: str) -> str:
    return _SOURCES.get(text, text)


def _listed(text: str) -> list:
    return [part.strip() for part in text.split(",")]


FORMS = {
    "address": _address,
    "bytes": _hex_bytes,
    "pool": _pool,
    "identifier": _identifier,
    "capitals": str.upper,
    "log file": _log_file,
    "listed": _listed,
    "mac source": _mac_source,
}


def _same(a, b) -> bool:
    """Equal as JSON: a boolean is never a number."""
    if isinstance(a, bool) or isinstance(b, bool) or not (isinstance(a, (int, float)) and isinstance(b, (int, float))):
        return type(a) is type(b) and a == b
    return a == b


# ── the rows ──────────────────────────────────────────────────────────────────────────────────────────────────────────


class Rows:
    """The recorded rows of one Kea version and one daemon."""

    def __init__(self, reading: dict, defaults: dict):
        self.written = {place: list(values) for place, values in reading.get("written", {}).items()}
        self.inherited, self.lifetimes = (
            frozenset(reading.get("inherited", ())),
            frozenset(reading.get("lifetimes", ())),
        )
        self.paired, self.spelled = dict(reading.get("paired", {})), dict(reading.get("spelled", {}))
        self.objects, self.unshown = frozenset(reading.get("objects", ())), frozenset(reading.get("unshown", ()))
        self.paths, self.scalars = frozenset(defaults.get("paths", ())), defaults.get("scalars") or {}
        self.populated = defaults.get("populated") or {}

    def default(self, place: str, value) -> bool:
        """Is `value` what Kea writes at `place` where nothing in the file says it?"""
        if any(_same(value, known) for known in self.written.get(place, ())):
            return True
        if place not in self.paths:
            return False
        if isinstance(value, list):
            return value == self.populated.get(place, [])
        return not isinstance(value, dict) and place in self.scalars and _same(value, self.scalars[place])


@functools.lru_cache(maxsize=16)
def rows(version: str, service: str) -> Rows | None:
    """The rows of the Kea that answered `version`, or None: no version, or no recorded one at or below it."""
    found = _MINOR.search(version or "")
    if not found or service not in ("dhcp4", "dhcp6"):
        return None
    family, major, minor = "" if service == "dhcp4" else "6", int(found.group(1)), int(found.group(2))
    have = [n for n in range(minor + 1) if (DATA / f"kea_reading{family}_{major}.{n}.json").is_file()]
    if not have:
        return None
    family = f"{family}_{major}.{have[-1]}.json"
    try:
        reading = json.loads((DATA / f"kea_reading{family}").read_text(encoding="utf-8"))
        defaults = json.loads((DATA / f"kea_defaults{family}").read_text(encoding="utf-8"))
        return Rows(reading, defaults)
    except (OSError, ValueError, AttributeError, TypeError):
        return None


NO_ROWS = Rows({}, {})


# ── the places, in words ──────────────────────────────────────────────────────────────────────────────────────────────


def _word(value, size: int = 40) -> str:
    """A NAME a person gave a class, a network, a logger: printable, and cut."""
    text = "".join(ch for ch in str(value) if ch.isprintable())
    return text if len(text) <= size else text[:size] + "..."


def _subnet_words(entry: dict) -> str:
    number = entry.get("id")
    said = f"subnet {number}" if isinstance(number, int) and not isinstance(number, bool) else "a subnet"
    try:
        return f"{said} ({_address(entry['subnet']).network})"
    except (KeyError, ValueError, AttributeError):
        return said


def _entry_words(key: str, entry, at: str) -> str:
    """What one entry of the list `key` is called, where it stands (`at`)."""
    if not isinstance(entry, dict):
        return f"an entry of {key}{at}"
    if key in ("subnet4", "subnet6"):
        return _subnet_words(entry)
    if key == "shared-networks":
        return f"shared network {_word(entry.get('name', ''))}"
    if key == "client-classes":
        return f"client class {_word(entry.get('name', ''))}"
    if key == "loggers":
        return f"logger {_word(entry.get('name', ''))}"
    if key == "hooks-libraries":
        return f"hook library {_word(pathlib.PurePosixPath(str(entry.get('library', ''))).name)}"
    if key in ("option-data", "option-def"):
        code, space = entry.get("code"), entry.get("space")
        what = (
            f"option {code}"
            if isinstance(code, int) and not isinstance(code, bool)
            else f"option {_word(entry.get('name', ''))}"
        )
        what += f" of {_word(space)}" if isinstance(space, str) and space not in ("dhcp4", "dhcp6", "") else ""
        return f"{'the definition of ' if key == 'option-def' else ''}{what}{at}"
    return {
        "pools": "a pool",
        "pd-pools": "a delegated-prefix pool",
        "reservations": "a reservation",
        "control-sockets": "a control socket",
    }.get(key, f"an entry of {key}") + at


# ── which entry of the file an entry of the daemon is ─────────────────────────────────────────────────────────────────


def _tried(form, value):
    try:
        return form(value)
    except (ValueError, TypeError, AttributeError):
        return value


def _identity(key: str, entry):
    """What makes an entry of the list `key` the one it is, or None for a list whose entries are only told apart by their order."""
    if not isinstance(entry, dict):
        return None
    if key in ("subnet4", "subnet6"):
        return ("subnet", _tried(lambda t: _address(t).network, entry.get("subnet")))
    if key in ("shared-networks", "client-classes", "loggers"):
        return ("name", entry.get("name"))
    if key == "pools":
        return ("pool", _tried(_pool, entry.get("pool")))
    if key == "pd-pools":
        return ("prefix", _tried(_address, entry.get("prefix")), entry.get("prefix-len"))
    if key == "reservations":
        for kind in _edit.RESERVATION_IDENTIFIERS:
            if kind in entry:
                return (kind, _tried(_identifier, entry[kind]))
    if key == "control-sockets":
        return ("socket", entry.get("socket-type"), entry.get("socket-port"))
    if key == "hooks-libraries":
        return ("library", pathlib.PurePosixPath(str(entry.get("library", ""))).name)
    return None


def _is_the_option(mine: dict, theirs: dict, family: str) -> bool:
    """Is the file's option entry (or definition) `mine` the daemon's `theirs`? One that has only a code or only a name is the entry with that code or that name, in the same space."""
    if not isinstance(mine, dict) or not isinstance(theirs, dict):
        return False
    if mine.get("space", family) != theirs.get("space", family):
        return False
    shared = [k for k in ("code", "name") if k in mine and k in theirs]
    return bool(shared) and all(_same(mine[k], theirs[k]) for k in shared)


def _partners(key: str, running: list, said: list, family: str) -> list:
    """For each entry of the daemon's list the file's entry it is, or `_ABSENT`; no entry of the file is used twice."""
    left, out = list(range(len(said))), []
    for place, entry in enumerate(running):
        if key in ("option-data", "option-def"):
            fits = [i for i in left if _is_the_option(said[i], entry, family)]
            # several entries of one option stand in a list for several classes: the one that says the same classes is the one
            guards = lambda e: _names.get(e, _names.GUARD) or []  # noqa: E731
            fits = [i for i in fits if guards(said[i]) == guards(entry)] or fits
        elif isinstance(entry, dict) and _identity(key, entry) is not None:
            mine = _identity(key, entry)
            fits = [i for i in left if _identity(key, said[i]) == mine]
        else:
            fits = [place] if place in left else []
        if fits:
            left.remove(fits[0])
            out.append(said[fits[0]])
        else:
            out.append(_ABSENT)
    return out


# ── the question ──────────────────────────────────────────────────────────────────────────────────────────────────────


def _mode(entry) -> str:
    """The defaults of a relationship of the high-availability hook go by its mode, so the mode is part of the place."""
    return str(entry.get("mode", "")) if isinstance(entry, dict) else ""


def _lifetime(key: str, scopes: tuple, otherwise, in_a_class: bool):
    """What the file gives for one number of a lifetime, where the object itself does not say it. In a scope: that number of the nearest scope above which has it; a bound that no scope has is the
    lifetime in force there, and that is `otherwise` (Kea's default) where no scope gives one. A client class takes nothing from above, and a lifetime it does not say is the one bound it has."""
    life = key.removeprefix("min-").removeprefix("max-")
    if in_a_class:
        own = scopes[-1]
        return next((own[name] for name in (key, life, f"min-{life}", f"max-{life}") if name in own), _ABSENT)
    near = [scope[name] for name in dict.fromkeys((key, life)) for scope in reversed(scopes) if name in scope]
    if near or otherwise is not _ABSENT:
        return near[0] if near else otherwise
    # (`preferred-lifetime` has no default Kea writes out: with a bound alone, it and the bound that is missing are that bound)
    return next(
        (scope[name] for scope in reversed(scopes) for name in (f"min-{life}", f"max-{life}") if name in scope), _ABSENT
    )


class _Asked:
    def __init__(self, known: Rows, service: str):
        self.rows, self.family, self.places, self.entries = known, service, [], []

    def name(self, words: str):
        if words not in self.places:
            self.places.append(words)

    def objects(self, running: dict, said: dict, place: str, at: str, above: tuple):
        """`above`: the objects of the FILE this one stands in, outermost first. What a scope gives the ones below it is read from the file alone."""
        said = _names.renamed(said, _names.OLDER)
        # both names are left in an object that has both, and then the older one counts (`_names.get`; recorded pairs)
        if _names.older_held(said, _names.CONFLICT_MODE):
            said[_names.CONFLICT_MODE] = _names.get(said, _names.CONFLICT_MODE)
        scopes = (*above, said)
        for key, value in running.items():
            here = f"{place}.{key}" if place else key
            if key in said:
                self.values(value, said[key], here, key, at, scopes, (running, said))
            elif key == "user-context" and value == {"comment": said.get("comment", _ABSENT)}:
                continue  # Kea's parser moves a `comment` there (`kea_api_config._comment_moved`, Q282)
            else:
                self.absent(value, here, key, at, scopes, running)
        for key in (k for k in said if k not in running and f"{place}.{k}" in self.rows.unshown):
            # Kea shows such a key wherever it is set and nowhere else: this scope of the running Kea has the value of the one above, and the file ends that
            given = next((scope[key] for scope in reversed(above) if key in scope), _ABSENT)
            if given is not _ABSENT and not _same(given, said[key]):
                self.name(f"{key}{at}")

    def values(self, running, said, place: str, key: str, at: str, scopes: tuple, holders: tuple):
        if key in _VERBATIM:
            if key == "user-context" and isinstance(running, dict) and isinstance(said, dict):
                comment = holders[1].get("comment")
                said = {**said, "comment": comment} if isinstance(comment, str) else said
            if key == "parameters":
                self.parameters(running, said, place, at)
            elif running != said:
                self.name(f"{key}{at}")
            return
        if isinstance(running, dict) and isinstance(said, dict):
            self.objects(running, said, place, f" of {key}{at}", scopes)
        elif isinstance(running, list) and isinstance(said, list):
            self.lists(running, said, place, key, at, scopes)
        elif not self.spelled(running, said, place, holders):
            self.name(f"{key}{at}")

    def spelled(self, running, said, place: str, holders: tuple) -> bool:
        if _same(running, said):
            return True
        form = FORMS.get(self.rows.spelled.get(place, ""))
        if form is None or not isinstance(running, str) or not isinstance(said, str):
            return False
        if form is _hex_bytes and not all(holder.get("csv-format") is False for holder in holders):
            return False
        try:
            return form(running) == form(said)
        except (ValueError, TypeError):
            return False

    def parameters(self, running, said, place: str, at: str):
        """A hook's parameters are as they were written, but for the defaults a hook writes into them (`written` rows, as of the HA hook's peers)."""
        if not self.within(running, said, place):
            self.name(f"parameters{at}")

    def within(self, running, said, place: str) -> bool:
        if isinstance(running, dict) and isinstance(said, dict):
            return all(
                self.within(v, said[k], f"{place}.{k}") if k in said else self.written(v, f"{place}.{k}")
                for k, v in running.items()
            )
        if isinstance(running, list) and isinstance(said, list):
            return len(running) == len(said) and all(
                self.within(a, b, f"{place}[{_mode(b)}]") for a, b in zip(running, said, strict=True)
            )
        return _same(running, said)

    def written(self, value, place: str) -> bool:
        if isinstance(value, dict) and value:
            return place in self.rows.objects and all(
                self.written(inner, f"{place}.{key}") for key, inner in value.items()
            )
        return self.rows.default(place, value)

    def lists(self, running: list, said: list, place: str, key: str, at: str, scopes: tuple):
        if not any(isinstance(entry, (dict, list)) for entry in running):
            if len(running) != len(said) or not all(
                self.spelled(a, b, f"{place}[]", ({}, {})) for a, b in zip(running, said, strict=True)
            ):
                self.name(f"{key}{at}")
            return
        for entry, mine in zip(running, _partners(key, running, said, self.family), strict=True):
            words = _entry_words(key, entry, at)
            if mine is _ABSENT or not isinstance(entry, dict) or not isinstance(mine, dict):
                if mine is _ABSENT or entry != mine:
                    self.name(words)
                    self.entries.append(words)
            else:
                self.entry(entry, mine, f"{place}[]", key, words, scopes)

    def entry(self, running: dict, said: dict, place: str, key: str, words: str, scopes: tuple):
        if key == "option-data" and not running.get("data"):
            # no value is shown: whether Kea holds bytes it does not report is `reload_refusal`'s question (CFG-017)
            running = {k: v for k, v in running.items() if k not in ("data", "csv-format")}
        self.objects(running, said, place, f" at {words}", scopes)

    def absent(self, value, place: str, key: str, at: str, scopes: tuple, holder: dict):
        """A key the daemon has and the file does not say at this place."""
        if not self.expected(value, place, key, at, scopes, holder):
            if isinstance(value, list) and any(isinstance(entry, dict) for entry in value):
                for entry in value:
                    self.name(words := _entry_words(key, entry, at))
                    self.entries.append(words)
            else:
                self.name(f"{key}{at}")

    def expected(self, value, place: str, key: str, at: str, scopes: tuple, holder: dict) -> bool:
        """Is `value` the one Kea writes out at `place` for this file?"""
        if self.rows.paired.get(place) in scopes[-1]:
            return True
        if place in self.rows.lifetimes:
            life = key.removeprefix("min-").removeprefix("max-")
            given = _lifetime(key, scopes, self.rows.scalars.get(life, _ABSENT), place.startswith("client-classes[]."))
            if given is not _ABSENT:
                return _same(given, value)
        if place in self.rows.inherited:
            given = next((scope[key] for scope in reversed(scopes[:-1]) if key in scope), _ABSENT)
            if given is not _ABSENT:
                asked = _Asked(self.rows, self.family)
                asked.values(value, given, place, key, at, scopes, (holder, scopes[-1]))
                return not asked.places
        if self.rows.default(place, value):
            return True
        return bool(
            isinstance(value, dict)
            and value
            and key not in _VERBATIM
            and place in self.rows.objects
            and all(self.expected(v, f"{place}.{k}", k, at, (*scopes, {}), value) for k, v in value.items())
        )


def places(running: dict, said: dict, service: str, known: Rows | None, entries: bool = False) -> list:
    """The places of the section `running` (Kea's `config-get`) that the section `said` (its file) does not hold, in Kea's order, each once; [] when there is none. `known` None: no rows.
    `entries`: only those that are a whole entry of a list (a subnet, an option, a class, a hook) the file does not have."""
    asked = _Asked(known or NO_ROWS, service)
    asked.objects(running, said, "", "", ())
    return list(dict.fromkeys(asked.entries)) if entries else asked.places
