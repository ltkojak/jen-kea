"""(Q291, B2-F9, B2-F10) The keys Kea renamed, and the one place that knows both names.

A configuration FILE may hold the older name of a key: Kea's parser takes it, renames it, and the daemon answers `config-get` with the newer one. The list is Kea's
own: every "is deprecated", "use ... instead" and "Substituting" of the kea-dhcp4, kea-dhcp6 and kea-dhcp-ddns programs of 3.0.5, 3.2.1 and 3.3.4, and every
keyword of the 3.0.5 parsers that 3.3.4 no longer has; each was then given to the real programs alone, as its newer name, and both together
(`tests/vectors/kea_names.json`).

    older                          newer                           older name taken by   both in one object
    client-class                   client-classes (a list)         3.0, 3.2              refused
    require-client-classes         evaluate-additional-classes     3.0, 3.2              refused
    only-if-required               only-in-additional-list         3.0, 3.2              refused
    control-socket                 control-sockets (a list)        3.0, 3.2              refused
    ddns-use-conflict-resolution   ddns-conflict-resolution-mode   3.0, 3.2, 3.3         refused; taken where the older is written last, and then IT counts
    output_options                 output-options                  3.0, 3.2, 3.3         refused
    hosts-database                 hosts-databases (a list)        3.0, 3.2, 3.3         taken by 3.0 and 3.2, refused by 3.3

`reservation-mode` is not here: no Kea 3 reads it, a file that holds it does not load.

The rule: `get` answers one value whichever name the object holds. `put` and `drop` leave one name, the newer one, at the place the key had. A key Jen is not
changing keeps the name it has. `client-classes` is ALSO the name of things that were never renamed (a daemon's class definitions, the classes of a reservation
and of an option entry): those are read as they are."""

GUARD = "client-classes"
ADDITIONAL = "evaluate-additional-classes"
ONLY = "only-in-additional-list"
SOCKETS = "control-sockets"
CONFLICT_MODE = "ddns-conflict-resolution-mode"
OUTPUTS = "output-options"
HOST_STORES = "hosts-databases"

#: newer name -> older name
OLDER = {
    GUARD: "client-class",
    ADDITIONAL: "require-client-classes",
    ONLY: "only-if-required",
    SOCKETS: "control-socket",
    CONFLICT_MODE: "ddns-use-conflict-resolution",
    OUTPUTS: "output_options",
    HOST_STORES: "hosts-database",
}
#: older name -> newer name
NEWER = {old: new for new, old in OLDER.items()}

#: where the older value was ONE thing and the newer is a list: the type of that thing
_ONE = {GUARD: str, SOCKETS: dict, HOST_STORES: dict}


def as_new(name: str, value):
    """The value of the older name of `name` in the newer form. A value that is not of the type Kea takes is answered as it is."""
    if name in _ONE and isinstance(value, _ONE[name]):
        return [value]
    if name == CONFLICT_MODE and isinstance(value, bool):
        return "check-with-dhcid" if value else "no-check-with-dhcid"
    return value


def held(container, name: str) -> bool:
    """Does the object hold the key `name`, under either name?"""
    return isinstance(container, dict) and (name in container or OLDER[name] in container)


def older_held(container, name: str) -> bool:
    """Does the object hold the key `name` under its older name?"""
    return isinstance(container, dict) and OLDER[name] in container


def get(container, name: str, default=None):
    """What the object says for the key `name`, in the newer form, under whichever name it holds it."""
    if not held(container, name):
        return default
    old = OLDER[name]
    if name == HOST_STORES and name in container and old in container and isinstance(container[name], list):
        # the one pair Kea 3.0 and 3.2 take side by side: every store counts
        return as_new(name, container[old]) + container[name] if isinstance(container[old], dict) else container[name]
    if old not in container or (name in container and name != CONFLICT_MODE):
        return container[name]
    return as_new(name, container[old])


def put(container: dict, name: str, value) -> None:
    """Write the key `name`: under the newer name, at the place the object has the key (a rename is no reorder in a diff), the older name gone."""
    old = OLDER[name]
    if old in container:
        if name in container:
            del container[old]
        else:
            items = [(name if key == old else key, item) for key, item in container.items()]
            container.clear()
            container.update(items)
    container[name] = value


def drop(container: dict, name: str) -> None:
    """Take the key `name` out, under both names."""
    container.pop(name, None)
    container.pop(OLDER[name], None)


def renamed(container: dict, names) -> dict:
    """A copy of ONE object with the keys of `names` (newer names) under the newer name and the rest as it is. An object that holds both names keeps both."""
    out = {}
    for key, value in container.items():
        new = NEWER.get(key)
        if new in names and new not in container:
            out[new] = as_new(new, value)
        else:
            out[key] = value
    return out
