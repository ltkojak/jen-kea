"""(Q291, C2-G1) Kea's own words about a configuration, without the configuration.

A refusal of Kea's repeats what it refuses: `Unsupported unicode escape in "<the whole string>"`, `user must not contain a ':': '<the user>'`, `unknown backend
database type: <the value>`. The string can be a password, and the sentence goes to a page, to Jen's log and to the records of a change. `without_values` gives the
sentence with every value of the configuration taken out and the rest - the place, the reason, the name of a key - as Kea said it.

It knows no sentence of Kea's: a list of them would miss the next one. It knows the DOCUMENT Kea was given and how quoted text looks:

1. every string of the document (four characters or more) goes wherever it stands, quoted or not, as it is and in the forms it is written in a file;
2. then every run of quoted text goes, whatever is in it, unless it is the plain name of a KEY of the document that is no value of it: `got unexpected keyword
   "client-class" in subnet4 map` names what to look for, and Jen shows the names of keys everywhere.
   A directory Kea was built with (`supported path is '/var/log/kea'`) is no one's value either and stays.

Measured on kea-dhcp4, kea-dhcp6 and kea-dhcp-ddns 3.0.5, 3.2.1 and 3.3.4: `tests/vectors/kea_says.json`. The helper on the Kea host holds the same code between the same
two marks, and the script for a host without one is built from it (`tests/test_q291_p_kea_says.py`)."""

import inspect
import json
import re

# -- without_values: the same text in jen-kea-helper --
_NOT_SHOWN = "[not shown]"
# a file's `loggers` and `space` keys hold these, and so does every line of Kea's log: Kea's own words, no one's secret
_KEAS_OWN = frozenset(
    (
        "kea-dhcp4",
        "kea-dhcp6",
        "kea-dhcp-ddns",
        "dhcp4",
        "dhcp6",
        "FATAL",
        "ERROR",
        "WARN",
        "INFO",
        "DEBUG",
        "string",
        "binary",
        "boolean",
        "mysql",
        "postgresql",
        "memfile",
    )
)
# the directories Kea was built with, which it names where a path is refused: "invalid path specified: '...', supported path is '/var/log/kea'"
_KEAS_DIRECTORY = re.compile(r"(?:/var/(?:lib|log|run)|/run|/etc)/kea|/usr/lib/(?:[a-z0-9_]+-linux-gnu/)?kea/hooks")
_A_KEYS_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
_QUOTED = re.compile(r"\"(?:\\.|[^\"\\\n])*(?:\"|$)|(?<![A-Za-z0-9])'[^'\n]*(?:'|$)", re.M)
_PLACE_AT_THE_END = re.compile(r"(?: ?\([^()\s]*:\d+:\d+\))+$")


def _strings_of(document):
    """(every string value, every key) of a document, at any depth. A string of a database entry also counts word by word: Kea makes one line of `name=value` words
    of the entry and reads that again, so its refusal can quote one word of a password."""
    values, keys, left = set(), set(), [(document, False)]
    while left:
        item, of_a_database = left.pop()
        if isinstance(item, dict):
            keys.update(k for k in item if isinstance(k, str))
            left.extend((held, of_a_database or "database" in str(k)) for k, held in item.items())
        elif isinstance(item, (list, tuple)):
            left.extend((held, of_a_database) for held in item)
        elif isinstance(item, str):
            values.add(item)
            values.update(item.split() if of_a_database else ())
    return values, keys


def _as_written(value):
    """The forms one string has in a message: itself, as JSON writes it (Kea's reader quotes the file), and each of its lines, or its part before a NUL (a C++
    message ends there), on its own, and what stands between two colons of it: Kea reads a TSIG secret as `name:secret:algorithm:bits` and names the piece it does not take."""
    forms = {value, json.dumps(value)[1:-1], json.dumps(value, ensure_ascii=False)[1:-1]}
    # Kea holds bytes: U+0080 to U+00FF is ONE byte to it, which a reader of its output takes for no UTF-8, and over its API it answers every byte as a character
    forms.add(value.encode("latin-1", "replace").decode("utf-8", "replace"))
    forms.add(value.encode("utf-8", "replace").decode("latin-1"))
    for part in [value, *re.split(r"[\x00-\x1f\x7f]", value)]:
        forms.update((part, part.strip(), part.replace(" ", "")))  # a subnet is quoted without its spaces
    forms |= {piece for form in tuple(forms) for piece in form.split(":")}
    return {f for f in forms if len(f) >= 4}


def without_values(text, document=None):
    """`text` with no value of `document` and no quoted text in it, but the name of a key of it."""
    text = str(text or "")
    values, keys = _strings_of(document)
    forms = set()
    for value in values | {k for k in keys if not _A_KEYS_NAME.fullmatch(k)}:
        forms |= _as_written(value)
    for form in sorted(forms - _KEAS_OWN, key=lambda f: (-len(f), f)):
        if form in text:
            # a short one only where it stands alone: "pool" is a word of Kea's as well as the name of a class
            alone = len(form) < 8
            before = r"(?<![A-Za-z0-9_-])" if alone and form[0].isalnum() else ""
            after = r"(?![A-Za-z0-9_-])" if alone and form[-1].isalnum() else ""
            text = re.sub(before + re.escape(form) + after, lambda _m: _NOT_SHOWN, text)

    def quoted(found):
        run = found.group(0)
        name = run[1:-1]
        if len(run) > 2 and run[-1] == run[0]:
            if _KEAS_DIRECTORY.fullmatch(name):
                return run
            return run if name in keys and name not in values and _A_KEYS_NAME.fullmatch(name) else _NOT_SHOWN
        # a quote that is never closed takes the rest of its line, and leaves the place and a key's name it opens with
        place, name = _PLACE_AT_THE_END.search(run), _A_KEYS_NAME.match(run, 1)
        named = name is not None and name.group(0) in keys and name.group(0) not in values
        return (name.group(0) + " " if named else "") + _NOT_SHOWN + (place.group(0) if place else "")

    text = _QUOTED.sub(quoted, text)
    return re.sub(r"(?:\[not shown\][\s.:/]*){2,}", _NOT_SHOWN + " ", text).strip()


# -- end of without_values --


def source() -> str:
    """The code between the two marks, for the script Jen sends to a Kea host that has no helper."""
    whole = inspect.getsource(inspect.getmodule(without_values))
    return whole.split("# -- without_values: the same text in jen-kea-helper --\n", 1)[1].split(
        "# -- end of without_values --", 1
    )[0]
