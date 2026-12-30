"""(Q290, PW; CFG-017) A revision taken from Kea's API, written over a configuration file.

Kea's `config-get` answers `data` "" both for an option that has no value and for one whose bytes it does not report, so a revision of kind `kea` can carry "" where the file on the host has
bytes. Writing such a revision into the file (a restore on File over SSH) would erase them. `keep` puts the file's own entry back at each such place. Pure: it asks no Kea, reads no file and
changes neither argument.
"""

import copy

from jen.services import dhcp_options as _options

_SECTIONS = {"dhcp4": ("Dhcp4", "v4"), "dhcp6": ("Dhcp6", "v6")}


def keep(revision_cfg: dict, file_cfg: dict, service: str) -> tuple:
    """`(cfg, kept)`: `revision_cfg` with the file's own entry in place of each entry that `dhcp_options.asked` names and for which `file_cfg` has bytes at the same place. `kept` is those
    entries, as `asked` lists them (for `dhcp_options.lost_words`). Nothing is changed in either argument, and nothing else differs in `cfg`.

    The match is made entry by entry, with the same names for a place and an option that `dhcp_options.losses` uses. `said_by` keys its answer by the WORDS for a place, and two reservations of
    one subnet have the same words: the bytes of one would be given to the other."""
    top, family = _SECTIONS.get(service, (None, None))
    section = revision_cfg.get(top) if top and isinstance(revision_cfg, dict) else None
    there = file_cfg.get(top) if top and isinstance(file_cfg, dict) else None
    if not isinstance(section, dict) or not isinstance(there, dict):
        return revision_cfg, []
    cfg = copy.deepcopy(revision_cfg)
    section = cfg[top]
    wanted = {id(x.entry): x for x in _options.asked(section, family)}
    if not wanted:
        return cfg, []

    places: dict = {}
    for node, _words, kind, subnet in _options._scopes(there, family):
        if _options._opts(node):
            places.setdefault(_options._place(node, kind, subnet), []).append(node)
    wide, file_wide = _options._definitions(section), _options._definitions(there)

    kept: list = []
    for node, _words, kind, subnet in _options._scopes(section, family):
        place = _options._place(node, kind, subnet)
        if place is None:
            continue
        own = _options._definitions(node) if kind == "class" else {}
        for entry in _options._opts(node):
            loss = wanted.get(id(entry))
            if loss is None:
                continue
            key = _options._coded(entry, own, wide, family)
            theirs = next(
                (
                    o
                    for n in places.get(place, ())
                    for o in _options._opts(n)
                    if _options._coded(o, _options._definitions(n), file_wide, family) == key
                    and str(o.get("data") or "").strip()
                ),
                None,
            )
            if theirs is None:
                continue
            entry.clear()
            entry.update(copy.deepcopy(theirs))
            kept.append(loss)
    return cfg, kept


def named(revision_cfg, service: str) -> str:
    """(Q290, QO) `dhcp_options.lost_words` of the places in a revision taken from Kea's API that hold "" where Kea may have served bytes it does not report; "" when it names none."""
    top, family = _SECTIONS.get(service, (None, None))
    section = revision_cfg.get(top) if top and isinstance(revision_cfg, dict) else None
    return _options.lost_words(_options.asked(section, family)) if isinstance(section, dict) else ""
